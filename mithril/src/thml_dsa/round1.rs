//! Round 1 - Commitment
//!
//! For more details, refer to [Figure 6](https://eprint.iacr.org/2026/013.pdf) of the original paper 2026/013.

use crate::ml_dsa::algebra::{add_assign, Vector};
use crate::ml_dsa::crypto::H;
use crate::ml_dsa::ntt::{mat_vec, Ntt, NttInverse};
use crate::ml_dsa::MlDsaParams;
use crate::thml_dsa::fvec::FVec;
use crate::thml_dsa::sampling::sample_hyperball;
use crate::thml_dsa::{
    Round1BroadcastData, Round1State, SigningError, SigningParams, ThresholdParams,
    ThresholdSigningKey,
};
use hybrid_array::typenum::{Unsigned, U23};
use module_lattice::EncodedPolynomialSize;
use rand_core::CryptoRng;

/// Commitment state for threshold signing round 1
#[derive(Clone)]
pub struct ThCommitmentState<P: MlDsaParams> {
    /// The masked vector r (before NTT)
    pub r: Vector<P::L>,
    /// The error vector e
    pub e: Vector<P::K>,
}

/// Commitment output for threshold signing round 1
#[derive(Clone)]
pub struct ThCommitment<P: MlDsaParams> {
    /// w = A * r_hat + e (high bits will be extracted later)
    pub w: Vector<P::K>,
}

/// Pack commitment vectors into bytes using Q-bit encoding (23 bits per coefficient).
/// This matches the Go implementation's PackW function.
///
/// Each polynomial has 256 coefficients, each encoded with 23 bits.
/// Total bytes per polynomial: 23 * 256 / 8 = 736 bytes
fn pack_w<P: MlDsaParams>(ws: &[Vector<P::K>]) -> Vec<u8> {
    const POLY_Q_SIZE: usize = EncodedPolynomialSize::<U23>::USIZE;
    let single_commitment_size = P::K::USIZE * POLY_Q_SIZE;
    let mut buf = vec![0u8; ws.len() * single_commitment_size];

    let mut offset = 0;
    for w in ws {
        for poly in w.0.iter() {
            // Pack polynomial with 23-bit encoding (matches Go's PolyPackW)
            let mut v: u32 = 0;
            let mut j: u32 = 0;
            let mut k: usize = 0;

            for coeff in poly.0.iter() {
                v |= coeff.0 << j;
                j += 23;
                while j >= 8 {
                    buf[offset + k] = v as u8;
                    v >>= 8;
                    j -= 8;
                    k += 1;
                }
            }
            offset += POLY_Q_SIZE;
        }
    }

    buf
}

/// Round 1: Sample commitments and generate commitment hash.
///
/// This implements ShareSign_1 from the threshold protocol:
/// 1. Sample (r, e) from hyperball surface with radius r_prime
/// 2. Compute w = A * NTT(r) + e
/// 3. Pack w and compute commitment hash H(tr || id || w_packed)
///
/// Returns (broadcast_data, state) where:
/// - broadcast_data contains the commitment hash to broadcast to other parties
/// - state contains the secret (r, e) values and w vectors for later rounds
pub fn round1<P: MlDsaParams, R: CryptoRng>(
    sk: &ThresholdSigningKey<P>,
    params: &ThresholdParams,
    signing_params: &SigningParams,
    rng: &mut R,
) -> Result<(Round1BroadcastData, Round1State<P>), SigningError> {
    let signer_count = signing_params.active_signers.count_ones();
    if signer_count < params.T as u32 {
        return Err(SigningError::NotEnoughSigners);
    }
    if (signing_params.active_signers & (1 << sk.id)) == 0 {
        return Err(SigningError::PartyNotInSigningSet);
    }

    // Sample ρ', the 64-byte random seed for commitment randomness
    let mut rhop = [0u8; 64];
    rng.fill_bytes(&mut rhop);

    let k_iterations = params.K as usize;
    let mut ws = Vec::with_capacity(k_iterations);
    let mut fvec_states = Vec::with_capacity(k_iterations);

    for i in 0..k_iterations {
        // Step 1: Sample (r, e) from hyperball surface with radius r_prime
        let samples = sample_hyperball::<P>(params.r_prime, params.nu, &rhop.into(), i as u16)?;
        // Create FVec from hyperball samples
        let fvec = FVec::<P>::from_hyperball_sample(&samples);
        // Round to integer vectors: r ∈ Vector<L>, e ∈ Vector<K>
        let (r, e): (Vector<P::L>, Vector<P::K>) = fvec.round_to_vectors();

        // Compute w = A*r + e. Only the matrix product is in the NTT
        // domain, so add the error after the inverse transform.
        let mut w = mat_vec(&sk.A_hat, &r.ntt()).ntt_inverse();
        add_assign(&mut w, &e);

        ws.push(w);
        fvec_states.push(fvec);
    }

    // Step 3: Compute commitment hash: H(tr || id || w_packed)
    // Compute packed w for hashing
    let w_packed = pack_w::<P>(&ws);

    let mut commitment_hash = [0u8; 32];
    H::default()
        .absorb(&sk.tr)
        .absorb(&[sk.id])
        .absorb(&w_packed)
        .squeeze(&mut commitment_hash);

    Ok((
        Round1BroadcastData {
            sender: sk.id,
            commitment_hash,
        },
        Round1State {
            w: ws,
            w_packed,
            fvec_states,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ml_dsa::util::B32;
    use crate::ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
    use crate::thml_dsa::{
        get_threshold_params_for_type, round3::aggregate_commitments, threshold_keygen_from_seed,
        Round2BroadcastData, SigningParams, ThmldsaVariantMarker,
    };

    fn round1_runs_for<P: MlDsaParams + ThmldsaVariantMarker>() {
        let seed = B32::default();
        let params = get_threshold_params_for_type::<P>(2, 3).unwrap();
        let signing_params = SigningParams {
            message: vec![],
            context: vec![],
            active_signers: 0b011,
        };

        let (_, sks) = threshold_keygen_from_seed::<P>(&seed, &params).unwrap();
        let sk = sks[0].as_ref().unwrap();

        let mut rng = rand::rng();
        let result = round1::<P, _>(sk, &params, &signing_params, &mut rng);

        assert!(result.is_ok());
        let (broadcast, state) = result.unwrap();

        // Check that we got the expected number of commitments
        assert_eq!(state.w.len(), params.K as usize);
        assert_eq!(state.fvec_states.len(), params.K as usize);

        // Check that commitment hash is non-zero
        assert_ne!(broadcast.commitment_hash, [0u8; 32]);

        // Check sender ID
        assert_eq!(broadcast.sender, sk.id);
    }

    #[test]
    fn test_round1_runs_mldsa44() {
        round1_runs_for::<MlDsa44>();
    }
    #[test]
    fn test_round1_runs_mldsa65() {
        round1_runs_for::<MlDsa65>();
    }
    #[test]
    fn test_round1_runs_mldsa87() {
        round1_runs_for::<MlDsa87>();
    }

    fn pack_w_size_for<P: MlDsaParams + ThmldsaVariantMarker>() {
        let seed = B32::default();
        let params = get_threshold_params_for_type::<P>(2, 3).unwrap();
        let signing_params = SigningParams {
            message: vec![],
            context: vec![],
            active_signers: 0b011,
        };

        let (_, sks) = threshold_keygen_from_seed::<P>(&seed, &params).unwrap();
        let sk = sks[0].as_ref().unwrap();

        let mut rng = rand::rng();
        let (_, state) = round1::<P, _>(sk, &params, &signing_params, &mut rng).unwrap();

        const POLY_Q_SIZE: usize = (23 * 256) / 8; // 736 bytes per polynomial
        let k_dim = <P::K as Unsigned>::USIZE;
        let expected_size = params.K as usize * k_dim * POLY_Q_SIZE;
        assert_eq!(state.w_packed.len(), expected_size);

        // With one contribution the sum must reproduce every original
        // coefficient, including the last window of each 23-byte block.
        let mut msg = Round2BroadcastData {
            sender: sk.id,
            w_packed: state.w_packed,
        };
        assert_eq!(
            aggregate_commitments::<P>(std::slice::from_ref(&msg), &params).unwrap(),
            state.w
        );

        msg.w_packed.pop();
        assert_eq!(
            aggregate_commitments::<P>(&[msg], &params),
            Err(SigningError::InvalidState)
        );
    }

    #[test]
    fn test_pack_w_size_mldsa44() {
        pack_w_size_for::<MlDsa44>();
    }
    #[test]
    fn test_pack_w_size_mldsa65() {
        pack_w_size_for::<MlDsa65>();
    }
    #[test]
    fn test_pack_w_size_mldsa87() {
        pack_w_size_for::<MlDsa87>();
    }
}
