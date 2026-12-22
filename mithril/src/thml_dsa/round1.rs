//! Round 1 - Commitment
//!
//! For more details, refer to [Figure 6](https://eprint.iacr.org/2026/013.pdf) of the original paper 2026/013.

use crate::algebra::{add_assign, Vector};
use crate::ntt::{mat_vec, Ntt, NttInverse};
use crate::thml_dsa::fvec::FVec;
use crate::thml_dsa::sampling::sample_hyperball;
use crate::thml_dsa::{
    Round1BroadcastData, Round1State, SigningError, SigningParams, ThresholdParams,
    ThresholdSigningKey,
};
use crate::MlDsaParams;
use hybrid_array::typenum::{Unsigned, U23};
use module_lattice::EncodedPolynomialSize;
use rand_core::CryptoRng;
use shake::{
    digest::{ExtendableOutput, Update},
    Shake256,
};
use std::sync::Arc;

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
    /// The commitment w = A*r + e in the coefficient domain.
    pub w: Vector<P::K>,
}

/// Encode the commitments in the little-endian format used by Go's PackW.
///
/// Eight 23-bit coefficients occupy 184 bits, exactly 23 bytes. Write
/// two whole words and the low seven bytes of a third. Each polynomial
/// contains 32 such groups, so there are no padding bits.
fn pack_w<P: MlDsaParams>(ws: &[Vector<P::K>]) -> Arc<[u8]> {
    let len = ws.len() * P::K::USIZE * EncodedPolynomialSize::<U23>::USIZE;

    // Fill a single shared buffer before giving round two a reference.
    let mut packed = Arc::<[u8]>::from_iter(std::iter::repeat_n(0, len));
    let buf = Arc::get_mut(&mut packed).expect("new allocation");
    let (blocks, _) = buf.as_chunks_mut::<23>();
    let groups = ws
        .iter()
        .flat_map(|w| &w.0)
        .flat_map(|poly| poly.0.as_chunks::<8>().0);

    for (block, group) in blocks.iter_mut().zip(groups) {
        // Coefficient i starts at bit 23*i. The word boundaries split
        // c after 64 - 2*23 = 18 bits and f after 128 - 5*23 = 13.
        let [a, b, c, d, e, f, g, h] = group.map(|x| u64::from(x.0));
        let lo = a | (b << 23) | (c << 46);
        let mid = (c >> 18) | (d << 5) | (e << 28) | (f << 51);
        let hi = (f >> 13) | (g << 10) | (h << 33);
        block[..8].copy_from_slice(&lo.to_le_bytes());
        block[8..16].copy_from_slice(&mid.to_le_bytes());
        block[16..].copy_from_slice(&hi.to_le_bytes()[..7]);
    }
    packed
}

/// Bind a packed opening to its sender and the hash of the group key.
/// Round three checks this exact transcript before deriving a challenge.
pub(super) fn commitment_hash(tr: &crate::B64, sender: u8, packed: &[u8]) -> [u8; 32] {
    let mut hash = [0u8; 32];
    Shake256::default()
        .chain(tr)
        .chain([sender])
        .chain(packed)
        .finalize_xof_into(&mut hash);
    hash
}

/// Sample and commit to a batch of openings (ShareSign_1 in Figure 6).
///
/// For each candidate, sample (r, e) on the hyperball surface of radius
/// `r_prime` and round the coordinates. The public matrix is stored in
/// the transform domain, so w = NTT_inverse(A_hat * NTT(r)) + e.
/// Broadcast H(tr || id || w_packed) and keep the secret samples and
/// openings for the following rounds.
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
        let mut w = mat_vec(sk.aggregation_key.matrix(), &r.ntt()).ntt_inverse();
        add_assign(&mut w, &e);

        ws.push(w);
        fvec_states.push(fvec);
    }

    // Commit to the exact opening that round two will reveal.
    let w_packed = pack_w::<P>(&ws);
    let commitment_hash = commitment_hash(&sk.tr, sk.id, &w_packed);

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
    use crate::thml_dsa::{
        get_threshold_params_for_type, round3::aggregate_commitments, threshold_keygen_from_seed,
        Round2BroadcastData, SigningParams, ThmldsaVariantMarker,
    };
    use crate::B32;
    use crate::{MlDsa44, MlDsa65, MlDsa87};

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

        msg.w_packed = msg.w_packed[..expected_size - 1].into();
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
