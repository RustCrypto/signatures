//! Round 3 - Compute responses
//!
//! For more details, refer to [Figure 6](https://eprint.iacr.org/2026/013.pdf) of the original paper 2026/013.

use crate::ml_dsa::algebra::{AlgebraExt, Elem, Vector};
use crate::ml_dsa::crypto::H;
use crate::ml_dsa::ntt::{Ntt, NttInverse};
use crate::ml_dsa::param::SignatureParams;
use crate::ml_dsa::sampling::sample_in_ball;
use crate::ml_dsa::util::B64;
use crate::ml_dsa::MlDsaParams;
use crate::ml_dsa::MuBuilder;
use crate::thml_dsa::fvec::FVec;
use crate::thml_dsa::recover::recover_share;
use crate::thml_dsa::{
    Round1State, Round2BroadcastData, Round2State, Round3BroadcastData, SigningError,
    SigningParams, ThresholdParams, ThresholdSigningKey,
};
use hybrid_array::typenum::Unsigned;
use hybrid_array::Array;
use std::collections::BTreeSet;

/// Unpack w vectors from bytes (reverse of pack_w in round1.rs)
/// Each polynomial is 23 bits per coefficient, 256 coefficients = 736 bytes
fn unpack_w<P: MlDsaParams>(
    buf: &[u8],
    k_iterations: usize,
) -> Result<Vec<Vector<P::K>>, SigningError>
where
    P::K: Unsigned,
{
    const POLY_Q_SIZE: usize = (23 * 256) / 8; // 736 bytes per polynomial
    let single_commitment_size = P::K::USIZE * POLY_Q_SIZE;
    let expected_size = k_iterations * single_commitment_size;

    if buf.len() < expected_size {
        return Err(SigningError::InvalidState);
    }

    let mut ws = Vec::with_capacity(k_iterations);
    let mut offset = 0;

    for _ in 0..k_iterations {
        let mut w = Vector::<P::K>::default();

        for poly in w.0.iter_mut() {
            let mut v: u32 = 0;
            let mut j: u32 = 0;
            let mut k: usize = 0;

            for coeff in poly.0.iter_mut() {
                // Read bytes until we have 23 bits
                while j < 23 {
                    if offset + k >= buf.len() {
                        return Err(SigningError::InvalidState);
                    }
                    v |= (buf[offset + k] as u32) << j;
                    j += 8;
                    k += 1;
                }

                // Extract 23 bits
                *coeff = Elem::new(v & ((1 << 23) - 1));
                v >>= 23;
                j -= 23;
            }

            offset += POLY_Q_SIZE;
        }

        ws.push(w);
    }

    Ok(ws)
}

/// Sum the parties' commitments separately for each signing attempt.
pub fn aggregate_commitments<P: MlDsaParams>(
    round2_msgs: &[Round2BroadcastData],
    params: &ThresholdParams,
) -> Result<Vec<Vector<P::K>>, SigningError> {
    let k_iterations = params.K as usize;

    if round2_msgs.is_empty() {
        return Err(SigningError::NotEnoughSigners);
    }

    // Unpack first message to get the structure
    let first_ws = unpack_w::<P>(&round2_msgs[0].w_packed, k_iterations)?;
    let mut w_finals = first_ws;

    // Aggregate remaining messages
    for msg in round2_msgs.iter().skip(1) {
        let ws = unpack_w::<P>(&msg.w_packed, k_iterations)?;
        for (w_final, w) in w_finals.iter_mut().zip(ws.iter()) {
            *w_final = &*w_final + w;
        }
    }

    Ok(w_finals)
}

/// Computes `mu = H(tr || 0x00 || ctx_len || ctx || msg)` per FIPS 204.
///
/// Returns an error when `ctx.len() > 255`.
pub fn compute_mu_from_tr(tr: &B64, msg: &[u8], ctx: &[u8]) -> Result<B64, SigningError> {
    if ctx.len() > 255 {
        return Err(SigningError::ContextLengthTooLong);
    }

    Ok(MuBuilder::new(tr, ctx).message(&[msg]))
}

/// Process Round 3: compute responses
pub fn round3<P>(
    sk: &ThresholdSigningKey<P>,
    round2_msgs: &[Round2BroadcastData],
    round1_state: &Round1State<P>,
    round2_state: &Round2State,
    params: &ThresholdParams,
    signing_params: &SigningParams,
) -> Result<Round3BroadcastData, SigningError>
where
    P: MlDsaParams + SignatureParams,
    P::K: Unsigned,
    P::L: Unsigned,
    P::ZSize: Unsigned,
{
    // Check if there are enough signers and this party is allowed
    let signer_count = signing_params.active_signers.count_ones();
    if signer_count < params.T as u32 {
        return Err(SigningError::NotEnoughSigners);
    }
    if (signing_params.active_signers & (1 << sk.id)) == 0 {
        return Err(SigningError::PartyNotInSigningSet);
    }

    // Step 4: verify each Round 2 opening against the Round 1 hash for that sender.
    if round2_state.commitment_hashes.len() != round2_msgs.len() {
        return Err(SigningError::InvalidState);
    }

    let mut seen_senders = BTreeSet::new();
    for msg in round2_msgs {
        if !seen_senders.insert(msg.sender) {
            return Err(SigningError::DuplicateMessage);
        }
        let stored_hash = round2_state
            .commitment_hashes
            .get(&msg.sender)
            .ok_or(SigningError::InvalidState)?;
        let computed_hash = {
            let mut h = [0u8; 32];
            H::default()
                .absorb(&sk.tr)
                .absorb(&[msg.sender])
                .absorb(&msg.w_packed)
                .squeeze(&mut h);
            h
        };
        if computed_hash != *stored_hash {
            return Err(SigningError::CommitmentHashMismatch);
        }
    }

    // Step 6: compute mu = H(tr || 0x00 || ctx_len || ctx || msg)
    let mu = compute_mu_from_tr(&sk.tr, &signing_params.message, &signing_params.context)?;

    // Step 7: aggregate commitments: w_final[i] = Σ w[i] from all parties
    let w_finals = aggregate_commitments::<P>(round2_msgs, params)?;

    // Step 11-12: recover partial secret
    let (s1_hat, s2_hat) = recover_share(sk, signing_params.active_signers, params)?;

    // Fixed K slots: rejected iterations
    // keep a zero `z` encoding so aggregation stays aligned per index `i`.
    let k_iterations = params.K as usize;
    let slot = P::ZSize::USIZE;
    let z_zero = P::encode_z(&Vector::<P::L>::default());
    let mut responses = vec![0u8; k_iterations * slot];
    for i in 0..k_iterations {
        responses[i * slot..(i + 1) * slot].copy_from_slice(z_zero.as_slice());
    }

    // For each K iteration
    for i in 0..k_iterations {
        // Step 8: decompose w into (w1, w0) using Decompose with TwoGamma2 (not Power2Round)
        // Use high_bits which internally uses decompose with TwoGamma2
        let w1 = w_finals[i].high_bits::<P::TwoGamma2>();

        // Step 9: compute c_tilde = H(mu || w1_packed)
        let w1_packed = P::encode_w1(&w1);
        let mut c_tilde: Array<u8, P::Lambda> = Array::default();
        H::default()
            .absorb(&mu)
            .absorb(&w1_packed)
            .squeeze(&mut c_tilde);

        // Step 10: sample c = SampleInBall(c_tilde, TAU)
        let c_poly = sample_in_ball(&c_tilde, P::TAU);
        let c_hat = c_poly.ntt();

        // Step 13
        //   1. compute z_part = c * s1 (in NTT domain, then back)
        let mut z_l = Vector::<P::L>::default();
        for j in 0..P::L::USIZE {
            let cs1j = (&c_hat * &s1_hat.0[j]).ntt_inverse();
            z_l.0[j] = cs1j;
        }
        // Normalize is not needed - NTT inverse already produces normalized results

        //   2. similarly for y = c * s2
        let mut y_k = Vector::<P::K>::default();
        for j in 0..P::K::USIZE {
            let cs2j = (&c_hat * &s2_hat.0[j]).ntt_inverse();
            y_k.0[j] = cs2j;
        }
        // Normalize is not needed - NTT inverse already produces normalized results

        //   3. compute z_float = [c*s1, c*s2] + fvec_state[i] (the original (r,e))
        let z_float_base = FVec::<P>::from_vectors(&z_l, &y_k);
        let mut z_float = FVec::<P>::new();
        z_float.add(&z_float_base, &round1_state.fvec_states[i]);

        //   4. check if ||z||_2 > r (slot i stays zero-encoded, like Go).
        if z_float.excess(params.r, params.nu) {
            continue;
        }

        // Round to integer vectors
        let (z, _) = z_float.round_to_vectors();

        let z_packed = P::encode_z(&z);
        responses[i * slot..(i + 1) * slot].copy_from_slice(z_packed.as_slice());
    }

    Ok(Round3BroadcastData {
        sender: sk.id,
        responses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ml_dsa::param::SignatureParams;
    use crate::ml_dsa::util::B32;
    use crate::ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
    use crate::thml_dsa::round1::round1;
    use crate::thml_dsa::round2::round2;
    use crate::thml_dsa::ThmldsaVariantMarker;
    use crate::thml_dsa::{
        get_threshold_params_for_type, threshold_keygen_from_seed, SigningParams,
    };

    #[test]
    fn test_round3_runs_mldsa44() {
        test_round3_runs::<MlDsa44>();
    }
    #[test]
    fn test_round3_runs_mldsa65() {
        test_round3_runs::<MlDsa65>();
    }
    #[test]
    fn test_round3_runs_mldsa87() {
        test_round3_runs::<MlDsa87>();
    }

    fn test_round3_runs<P: MlDsaParams + ThmldsaVariantMarker>() {
        // This is a structure test - full integration test will be in aggregate tests
        let seed = B32::default();
        let params = get_threshold_params_for_type::<P>(2, 3).unwrap();

        let (_, sks) = threshold_keygen_from_seed::<P>(&seed, &params).unwrap();
        let sk = sks[0].as_ref().unwrap();

        let signing_params = SigningParams {
            message: b"test message".to_vec(),
            context: vec![],
            active_signers: 0b111,
        };
        let mut rng = rand::rng();
        let (round1_broadcast, round1_state) =
            round1::<P, _>(sk, &params, &signing_params, &mut rng).unwrap();

        let round1_msgs = vec![round1_broadcast.clone()];
        let (round2_broadcast, round2_state) =
            round2::<P>(sk, &round1_msgs, &round1_state, &signing_params, &params).unwrap();

        let round2_msgs = vec![round2_broadcast];

        let round3_broadcast = round3::<P>(
            sk,
            &round2_msgs,
            &round1_state,
            &round2_state,
            &params,
            &signing_params,
        )
        .unwrap();

        assert_eq!(round3_broadcast.sender, sk.id);
        let expected_len = (params.K as usize) * <P as SignatureParams>::ZSize::USIZE;
        assert_eq!(round3_broadcast.responses.len(), expected_len);
    }
}
