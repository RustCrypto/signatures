//! The coordinator aggregates responses and generates the final signature
//!
//! For more details, refer to [Figure 7](https://eprint.iacr.org/2026/013.pdf) of the original paper 2026/013.

use crate::ml_dsa::algebra::{add_assign, AlgebraExt, NttVector, Vector};
use crate::ml_dsa::crypto::H;
use crate::ml_dsa::hint::Hint;
use crate::ml_dsa::ntt::{mat_vec, Ntt, NttInverse};
use crate::ml_dsa::param::{EncodedZ, SignatureParams};
use crate::ml_dsa::sampling::sample_in_ball;
use crate::ml_dsa::{MlDsaParams, VerifyingKey};
use crate::thml_dsa::round3::{aggregate_commitments, compute_mu_from_tr};
use crate::thml_dsa::{
    Round2BroadcastData, Round3BroadcastData, SigningError, SigningOutput, SigningParams,
    ThresholdParams,
};
use hybrid_array::typenum::Unsigned;
use hybrid_array::Array;

/// Aggregate responses from all parties
fn aggregate_responses<P>(
    round3_msgs: &[Round3BroadcastData],
    params: &ThresholdParams,
) -> Result<Vec<Vector<P::L>>, SigningError>
where
    P: MlDsaParams + SignatureParams,
    P::L: Unsigned,
    P::ZSize: Unsigned,
{
    let (first, rest) = round3_msgs
        .split_first()
        .ok_or(SigningError::NotEnoughSigners)?;

    // Validate every length before decoding the first slot.
    let expected_size = usize::from(params.K) * P::ZSize::USIZE;
    for msg in round3_msgs {
        if msg.responses.len() != expected_size {
            return Err(SigningError::InvalidState);
        }
    }

    // Each checked message contains exactly K encoded vectors and no
    // remainder. Borrow them directly, using the first party's responses
    // as the initial sums and adding matching slots from the other parties.
    let (slots, _) = EncodedZ::<P>::slice_as_chunks(&first.responses);
    let mut z_finals: Vec<_> = slots.iter().map(P::decode_z).collect();
    for msg in rest {
        let (slots, _) = EncodedZ::<P>::slice_as_chunks(&msg.responses);
        for (sum, slot) in z_finals.iter_mut().zip(slots) {
            add_assign(sum, &P::decode_z(slot));
        }
    }

    Ok(z_finals)
}

/// Aggregate responses and generate final signature
pub fn aggregate<P: MlDsaParams + SignatureParams>(
    pk: &VerifyingKey<P>,
    round2_msgs: &[Round2BroadcastData],
    round3_msgs: &[Round3BroadcastData],
    signing_params: &SigningParams,
    params: &ThresholdParams,
) -> Result<SigningOutput, SigningError>
where
    P::K: Unsigned,
    P::L: Unsigned,
    P::ZSize: Unsigned,
{
    // Step 2: compute mu = H(tr || 0x00 || ctx_len || ctx || msg)
    let mu = compute_mu_from_tr(&pk.tr, &signing_params.message, &signing_params.context)?;

    // Step 3: aggregate all commitments
    let w_finals = aggregate_commitments::<P>(round2_msgs, params)?;

    // Step 7: aggregate all z_i responses
    let z_finals = aggregate_responses::<P>(round3_msgs, params)?;

    // For each K iteration, try to generate a valid signature
    for i in 0..params.K as usize {
        if i >= z_finals.len() || i >= w_finals.len() {
            continue;
        }

        // Step 4: decompose w_final using Decompose (with TwoGamma2) to get w1 for c_tilde
        let w1 = w_finals[i].high_bits::<P::TwoGamma2>();

        let z = &z_finals[i];

        // Step 10: check ||z||∞ >= γ1 - β
        if z.infinity_norm() >= P::GAMMA1_MINUS_BETA {
            continue;
        }

        // Step 5: compute c_tilde = H(mu || w1_packed)
        let w1_packed = P::encode_w1(&w1);
        let mut c_tilde: Array<u8, P::Lambda> = Array::default();
        H::default()
            .absorb(&mu)
            .absorb(&w1_packed)
            .squeeze(&mut c_tilde);

        // Step 6: sample c = SampleInBall(c_tilde, TAU)
        let c_poly = sample_in_ball(&c_tilde, P::TAU);
        let c_hat = c_poly.ntt();

        // Step 8:
        //   1. Compute Az using matrix multiplication (keep in NTT domain for subtraction)
        let z_hat = z.ntt();
        let Az_hat = mat_vec(&pk.A_hat, &z_hat);

        //   2. Compute 2^d * c * t1 in NTT domain
        //      pk.t1_2d_hat is already 2^d * t1 in NTT domain
        let mut ct1_2d_hat = NttVector::<P::K>::default();
        for j in 0..P::K::USIZE {
            ct1_2d_hat.0[j] = &c_hat * &pk.t1_2d_hat.0[j];
        }

        //   3. Compute r = Az - 2^d * c * t1 (subtract in NTT domain, then convert back)
        let r_hat = &Az_hat - &ct1_2d_hat;
        let r = r_hat.ntt_inverse();

        //   4. Compute f = r - w_final
        let f = &r - &w_finals[i];

        // Step 10: Check ||f||∞ > γ2
        if f.infinity_norm() > P::Gamma2::U32 {
            continue;
        }

        // Step 9: Compute hint
        //   1. low_bits decomposition of w_final using Decompose (with TwoGamma2) for hint computation
        let w0 = w_finals[i].low_bits::<P::TwoGamma2>();

        //   2. Compute hints: w0pf = w0 + f, then MakeHint(w0pf, w1)
        let w0pf = &w0 + &f;
        let hint = Hint::<P>::new(&w0pf, &w1);

        // Step 11: Check hint hamming weight > ω
        if hint.hamming_weight() > P::Omega::USIZE {
            continue;
        }

        // Pack signature: c_tilde || z || hint
        let z_encoded = P::encode_z(z);
        let hint_encoded = hint.bit_pack();
        let signature = P::concat_sig(c_tilde, z_encoded, hint_encoded);

        return Ok(SigningOutput {
            signature: signature.to_vec(),
        });
    }

    Err(SigningError::SignatureGenerationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ml_dsa::algebra::Elem;
    use crate::ml_dsa::util::B32;
    use crate::ml_dsa::MlDsa44;
    use crate::thml_dsa::{
        get_threshold_params_for_type, threshold_keygen_from_seed, ThresholdParams,
    };

    #[test]
    fn aggregate_response_slots() {
        let params = get_threshold_params_for_type::<MlDsa44>(2, 3).unwrap();
        let mut messages = [0, 1].map(|sender| Round3BroadcastData {
            sender,
            responses: Vec::new(),
        });

        // Distinguish adjacent slots and exercise reduction across zero.
        // In slot i the two contributions sum to (i + 1) - 1 = i.
        let mut expected = Vec::new();
        for i in 0..u32::from(params.K) {
            let mut z = Vector::default();
            z.0[0].0[0] = Elem::new(i + 1);
            messages[0]
                .responses
                .extend_from_slice(&MlDsa44::encode_z(&z));
            z.0[0].0[0] = -Elem::new(1);
            messages[1]
                .responses
                .extend_from_slice(&MlDsa44::encode_z(&z));
            z.0[0].0[0] = Elem::new(i);
            expected.push(z);
        }

        assert_eq!(
            aggregate_responses::<MlDsa44>(&messages, &params).unwrap(),
            expected
        );
        messages[1].responses.pop();
        assert_eq!(
            aggregate_responses::<MlDsa44>(&messages, &params),
            Err(SigningError::InvalidState)
        );
    }

    #[test]
    fn test_aggregate_structure() {
        // Structure test - full integration test will be in participant tests
        let seed = B32::default();
        let params = ThresholdParams {
            T: 2,
            N: 3,
            K: 2,
            nu: 3.0,
            r: 252_778.0,
            r_prime: 252_833.0,
        };

        let (pk, _sks) = threshold_keygen_from_seed::<MlDsa44>(&seed, &params).unwrap();

        let signing_params = SigningParams {
            message: b"test message".to_vec(),
            context: vec![],
            active_signers: 0b111,
        };

        // Empty messages should fail
        let result = aggregate::<MlDsa44>(&pk, &[], &[], &signing_params, &params);

        assert!(result.is_err());
    }
}
