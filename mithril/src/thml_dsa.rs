//! Threshold ML-DSA implementation.
//!
//! The caller chooses the transport and Serde format for [`Round1BroadcastData`],
//! [`Round2BroadcastData`], [`Round3BroadcastData`], and [`SigningOutput`].
//! Human-readable formats encode byte fields as lowercase hexadecimal strings.
//! Other formats receive the original byte sequences.

use crate::sampling::{expand_a, expand_s};
use crate::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed};
use crate::{B32, B64};

use crate::algebra::{add_assign, public_key_high_bits, NttVector, Vector};
use crate::ntt::{mat_vec, Ntt, NttInverse};
use hybrid_array::{
    typenum::{Unsigned, U6},
    Array,
};
use module_lattice::montgomery;
use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use std::collections::HashMap;

mod aggregation_key;
mod data;
mod error;
mod fvec;
mod recover;
mod sampling;

pub mod aggregate;
pub mod participant;
pub mod round1;
pub mod round2;
pub mod round3;

pub const MAX_PARTIES: u8 = 6;

/// ML-DSA variant for threshold parameters (runtime view).
/// Each variant has its own (K, r, r_prime) tables per (T, N); see Go
/// thmldsa44, thmldsa65, thmldsa87 in implementation/sign/thmldsa/.
///
/// Use [`ThmldsaVariantMarker`] to map the type-level parameter sets
/// ([`MlDsa44`], [`MlDsa65`], [`MlDsa87`]) to this enum when you have a generic `P`;
/// use [`get_threshold_params_for_type`] when you have the type at compile time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThmldsaVariant {
    /// ML-DSA-44 (security category 2)
    MlDsa44,
    /// ML-DSA-65 (security category 3)
    MlDsa65,
    /// ML-DSA-87 (security category 5)
    MlDsa87,
}

/// Links the ml_dsa parameter set types to [`ThmldsaVariant`].
/// Implemented for [`MlDsa44`], [`MlDsa65`], and [`MlDsa87`] so threshold params
/// can be obtained from the type: [`get_threshold_params_for_type`].
pub trait ThmldsaVariantMarker: MlDsaParams {
    /// The threshold variant corresponding to this parameter set.
    fn thmldsa_variant() -> ThmldsaVariant;
}

impl ThmldsaVariantMarker for MlDsa44 {
    fn thmldsa_variant() -> ThmldsaVariant {
        ThmldsaVariant::MlDsa44
    }
}
impl ThmldsaVariantMarker for MlDsa65 {
    fn thmldsa_variant() -> ThmldsaVariant {
        ThmldsaVariant::MlDsa65
    }
}
impl ThmldsaVariantMarker for MlDsa87 {
    fn thmldsa_variant() -> ThmldsaVariant {
        ThmldsaVariant::MlDsa87
    }
}

/// Parameters for threshold signing configuration.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ThresholdParams {
    /// T is the threshold - minimum number of parties needed to sign
    pub T: u8,
    /// N is the total number of parties
    pub N: u8,
    /// K is the number of iterations for the threshold protocol
    pub K: u16,
    /// nu is the increase factor for the threshold version
    pub nu: f64,
    /// r is the primary radius parameter
    pub r: f64,
    /// r_prime is the secondary radius parameter
    pub r_prime: f64,
}

/// Returns default threshold parameters for single-party signing.
pub fn default_threshold_params() -> ThresholdParams {
    ThresholdParams {
        T: 1,
        N: 1,
        K: 1,
        nu: 1.0,
        r: 221116.151669661,
        r_prime: 221041.3274003604,
    }
}

/// Get threshold parameters for a given ML-DSA variant, threshold T, and number of parties N.
/// Each variant (thmldsa44, thmldsa65, thmldsa87) has distinct `nu`, (K, r, r_prime) tables from the Go implementation.
pub fn get_threshold_params_for(
    variant: ThmldsaVariant,
    T: u8,
    N: u8,
) -> Result<ThresholdParams, ThresholdError> {
    if T < 2 {
        return Err(ThresholdError::ThresholdTooSmall);
    }
    if T > N {
        return Err(ThresholdError::ThresholdGreaterThanParties);
    }
    if N > MAX_PARTIES {
        return Err(ThresholdError::TooManyParties);
    }

    let nu = match variant {
        ThmldsaVariant::MlDsa44 => 3.0_f64,
        ThmldsaVariant::MlDsa65 => 6.0_f64,
        ThmldsaVariant::MlDsa87 => 7.0_f64,
    };
    let idx = (T - 2) as usize;

    let (K, r, r_prime) = match variant {
        ThmldsaVariant::MlDsa44 => match N {
            2 => (2_u16, 252_778.0, 252_833.0),
            3 => {
                let ks = [3, 4];
                let rs = [310_060.0, 246_490.0];
                let rps = [310_138.0, 246_546.0];
                (ks[idx], rs[idx], rps[idx])
            }
            4 => {
                let ks = [3, 7, 8];
                let rs = [305_919.0, 279_235.0, 243_463.0];
                let rps = [305_997.0, 279_314.0, 243_519.0];
                (ks[idx], rs[idx], rps[idx])
            }
            5 => {
                let ks = [3, 14, 30, 16];
                let rs = [285_363.0, 282_800.0, 259_427.0, 239_924.0];
                let rps = [285_459.0, 282_912.0, 259_526.0, 239_981.0];
                (ks[idx], rs[idx], rps[idx])
            }
            6 => {
                let ks = [4, 19, 74, 100, 37];
                let rs = [300_265.0, 277_014.0, 268_705.0, 250_590.0, 219_245.0];
                let rps = [300_362.0, 277_139.0, 268_831.0, 250_686.0, 219_301.0];
                (ks[idx], rs[idx], rps[idx])
            }
            _ => return Err(ThresholdError::UnsupportedParameters),
        },
        ThmldsaVariant::MlDsa65 => match N {
            2 => (3_u16, 501_495.0, 501_613.0),
            3 => {
                let ks = [5, 9];
                let rs = [540_212.0, 510_387.0];
                let rps = [540_378.0, 510_504.0];
                (ks[idx], rs[idx], rps[idx])
            }
            4 => {
                let ks = [6, 20, 26];
                let rs = [540_212.0, 506_761.0, 433_594.0];
                let rps = [540_378.0, 506_928.0, 433_711.0];
                (ks[idx], rs[idx], rps[idx])
            }
            5 => {
                let ks = [8, 62, 205, 78];
                let rs = [552_371.0, 552_909.0, 474_331.0, 425_914.0];
                let rps = [552_575.0, 553_145.0, 474_535.0, 426_032.0];
                (ks[idx], rs[idx], rps[idx])
            }
            6 => {
                let ks = [8, 95, 804, 1200, 250];
                let rs = [571_208.0, 536_793.0, 488_704.0, 461_324.0, 414_896.0];
                let rps = [571_412.0, 537_058.0, 488_969.0, 461_529.0, 415_013.0];
                (ks[idx], rs[idx], rps[idx])
            }
            _ => return Err(ThresholdError::UnsupportedParameters),
        },
        ThmldsaVariant::MlDsa87 => match N {
            2 => (3_u16, 503_119.0, 503_192.0),
            3 => {
                let ks = [4, 6];
                let rs = [631_601.0, 483_107.0];
                let rps = [631_703.0, 483_180.0];
                (ks[idx], rs[idx], rps[idx])
            }
            4 => {
                let ks = [4, 11, 14];
                let rs = [632_903.0, 551_752.0, 487_958.0];
                let rps = [633_006.0, 551_854.0, 488_031.0];
                (ks[idx], rs[idx], rps[idx])
            }
            5 => {
                let ks = [5, 26, 70, 35];
                let rs = [607_694.0, 577_400.0, 518_384.0, 468_214.0];
                let rps = [607_820.0, 577_546.0, 518_510.0, 468_287.0];
                (ks[idx], rs[idx], rps[idx])
            }
            6 => {
                let ks = [5, 39, 208, 295, 87];
                let rs = [665_106.0, 577_541.0, 517_689.0, 479_692.0, 424_124.0];
                let rps = [665_232.0, 577_704.0, 517_853.0, 479_819.0, 424_197.0];
                (ks[idx], rs[idx], rps[idx])
            }
            _ => return Err(ThresholdError::UnsupportedParameters),
        },
    };

    Ok(ThresholdParams {
        T,
        N,
        K,
        nu,
        r,
        r_prime,
    })
}

/// Get threshold parameters for the given ML-DSA parameter set type (recommended when you have `P`).
/// Uses the same tables as [`get_threshold_params_for`] via [`ThmldsaVariantMarker`].
pub fn get_threshold_params_for_type<P: ThmldsaVariantMarker>(
    T: u8,
    N: u8,
) -> Result<ThresholdParams, ThresholdError> {
    get_threshold_params_for(P::thmldsa_variant(), T, N)
}

/// Errors that can occur in threshold operations.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ThresholdError {
    /// Threshold must be at least 2
    ThresholdTooSmall,
    /// Threshold cannot exceed the number of parties
    ThresholdGreaterThanParties,
    /// Maximum 6 parties supported
    TooManyParties,
    /// Unsupported parameter combination
    UnsupportedParameters,
    /// Party index is out of bounds
    PartyIndexOutOfBounds,
}

/// A share of a threshold signing key.
#[derive(Clone)]
pub struct ThresholdSigningKeyShare<P: MlDsaParams> {
    /// Secret s1 component for this share.
    pub s1: Vector<P::L>,
    /// Secret s2 component for this share.
    pub s2: Vector<P::K>,
    // Cached values
    /// NTT(s₁)
    pub s1_hat: NttVector<P::L>,
    /// NTT(s₂)
    pub s2_hat: NttVector<P::K>,
}

/// A threshold ML-DSA signing key.
#[derive(Clone)]
pub struct ThresholdSigningKey<P: MlDsaParams> {
    /// Party identifier.
    pub id: u8,
    /// Public seed ρ.
    pub rho: B32,
    /// Secret seed K.
    pub K: B32,
    /// Transcript hash tr = H(pk).
    pub tr: B64,
    /// Accumulated s1 contribution.
    pub s1: Vector<P::L>,
    /// Accumulated s2 contribution.
    pub s2: Vector<P::K>,
    /// Shares for each subset this party belongs to.
    pub shares: HashMap<u8, ThresholdSigningKeyShare<P>>,

    // Derived values
    /// NTT of s1.
    pub s1_hat: NttVector<P::L>,
    /// NTT of s2.
    pub s2_hat: NttVector<P::K>,
    /// Public aggregation state shared by all parties in this group.
    pub aggregation_key: AggregationKey<P>,
}

type PartyKeys<P> = Array<Option<ThresholdSigningKey<P>>, U6>;

/// Generate the coordinator's [`AggregationKey`] and one signing key per party.
///
/// Distribute the ordinary [`AggregationKey::verifying_key`] to verifiers.
/// The seed determines all shares and must remain secret.
pub fn threshold_keygen_from_seed<P: MlDsaParams>(
    seed: &Seed,
    params: &ThresholdParams,
) -> Result<(AggregationKey<P>, PartyKeys<P>), ThresholdError> {
    // The threshold derivation reads rho, N party keys, then one seed
    // per subset from a single SHAKE256 stream. The dimensions bind it
    // to the chosen ML-DSA parameter set.
    let mut h = Shake256::default()
        .chain(seed)
        .chain([P::K::U8, P::L::U8])
        .finalize_xof();
    let mut rho = B32::default();
    h.read(&mut rho);
    let A_hat = expand_a::<P::K, P::L>(&rho);

    // The public key depends on t = A*s1 + s2. Since A is already in
    // transform form, only the sums of NTT(s1) and s2 are needed.
    let mut total_s1_hat = NttVector::<P::L>::default();
    let mut total_s2 = Vector::<P::K>::default();

    // Draw the N party seeds before the subset seeds, in the same order
    // as the reference implementation. Delay constructing the signing keys
    // until every party can share the group's public precomputations.
    let mut parties: Array<_, U6> = Array::from_fn(|i| {
        (i < usize::from(params.N)).then(|| {
            let mut k = B32::default();
            h.read(&mut k);
            (k, HashMap::new())
        })
    });

    // Each share belongs to N - T + 1 parties. At most T - 1 parties
    // can be outside such a subset, so any T signers include a holder.
    // Start with the numerically smallest mask of that weight.
    let initial_popcount = params.N - params.T + 1;
    let mut honest_signers: u8 = (1u8 << initial_popcount) - 1u8;
    let limit_signers = 1u8 << params.N;

    while honest_signers < limit_signers {
        let mut s_seed = B64::default();
        h.read(&mut s_seed);

        let s1 = expand_s::<P::L>(&s_seed, P::Eta::U32, 0);
        let s2 = expand_s::<P::K>(&s_seed, P::Eta::U32, P::L::USIZE);

        let share = ThresholdSigningKeyShare {
            s1_hat: s1.ntt(),
            s2_hat: s2.ntt(),
            s1,
            s2,
        };

        // Every set bit identifies a party that holds this share.
        for party_idx in 0..(params.N as usize) {
            if (honest_signers & (1u8 << party_idx)) != 0 {
                parties[party_idx]
                    .as_mut()
                    .ok_or(ThresholdError::PartyIndexOutOfBounds)?
                    .1
                    .insert(honest_signers, share.clone());
            }
        }

        // Count each subset once, regardless of how many parties hold it.
        // Linearity of the NTT lets us sum the cached transforms directly.
        for (acc, poly) in total_s1_hat.0.iter_mut().zip(&share.s1_hat.0) {
            acc.0 = montgomery::add(&acc.0, &poly.0);
        }
        add_assign(&mut total_s2, &share.s2);

        // Gosper's hack enumerates masks of fixed weight in seed order.
        // Adding the lowest set bit c carries through the lowest run of
        // ones. The XOR marks that run plus the carry. Discard two bits
        // and divide by c to put the remaining ones at the low end.
        let c = honest_signers & (!honest_signers + 1);
        let r = honest_signers + c;
        honest_signers = (((r ^ honest_signers) >> 2) / c) | r;
    }

    // Transform the product back before adding the coefficient-domain
    // sum of s2. Only the high part t1 is included in the verifying key.
    let mut t = mat_vec(&A_hat, &total_s1_hat).ntt_inverse();
    add_assign(&mut t, &total_s2);
    let t1 = public_key_high_bits(&t);
    let (key, tr) = AggregationKey::<P>::new(rho, t1, A_hat);

    let sks = Array::from_fn(|i| {
        let (K, shares) = parties[i].take()?;
        Some(ThresholdSigningKey {
            id: i as u8,
            rho,
            K,
            tr,
            s1: Vector::default(),
            s2: Vector::default(),
            shares,
            s1_hat: NttVector::default(),
            s2_hat: NttVector::default(),
            aggregation_key: key.clone(),
        })
    });

    Ok((key, sks))
}

pub use aggregate::aggregate;
pub use aggregation_key::AggregationKey;
pub use data::*;
pub use error::SigningError;
pub use participant::{SigningParticipant, SigningRound, SigningRoundMessage, SigningRoundOutput};

#[cfg(test)]
mod test {
    use super::*;
    use crate::algebra::{NttMatrix, NttPolynomial, NttVector, Polynomial, Vector};
    use crate::thml_dsa::data::{
        Round1State, Round2BroadcastData, Round2State, Round3BroadcastData,
    };
    use crate::thml_dsa::fvec::FVec;
    use crate::thml_dsa::round1::{ThCommitment, ThCommitmentState};
    use crate::{MlDsa44, MlDsa65, MlDsa87, B32};

    #[test]
    fn threshold_keygen_from_seed_runs() {
        let seed = B32::default();
        let params = get_threshold_params_for_type::<MlDsa44>(2, 3).unwrap();
        let _ = threshold_keygen_from_seed::<MlDsa44>(&seed, &params).unwrap();
    }

    fn print_sizes<P: MlDsaParams + ThmldsaVariantMarker>() {
        let k = P::K::USIZE;
        let l = P::L::USIZE;
        let name = match P::thmldsa_variant() {
            ThmldsaVariant::MlDsa44 => "MlDsa44",
            ThmldsaVariant::MlDsa65 => "MlDsa65",
            ThmldsaVariant::MlDsa87 => "MlDsa87",
        };

        println!("\n=== {} (K={}, L={}) ===", name, k, l);

        // Primitive sizes
        let poly = std::mem::size_of::<Polynomial>();
        let ntt_poly = std::mem::size_of::<NttPolynomial>();
        println!("  Polynomial:        {:>8} bytes", poly);
        println!("  NttPolynomial:     {:>8} bytes", ntt_poly);

        // Vectors
        let vec_k = std::mem::size_of::<Vector<P::K>>();
        let vec_l = std::mem::size_of::<Vector<P::L>>();
        let ntt_vec_k = std::mem::size_of::<NttVector<P::K>>();
        let ntt_vec_l = std::mem::size_of::<NttVector<P::L>>();
        println!("  Vector<K>:         {:>8} bytes  (K={})", vec_k, k);
        println!("  Vector<L>:         {:>8} bytes  (L={})", vec_l, l);
        println!("  NttVector<K>:      {:>8} bytes", ntt_vec_k);
        println!("  NttVector<L>:      {:>8} bytes", ntt_vec_l);

        // Matrix
        let ntt_matrix = std::mem::size_of::<NttMatrix<P::K, P::L>>();
        println!(
            "  NttMatrix<K,L>:    {:>8} bytes  ({}x{})",
            ntt_matrix, k, l
        );

        // Key types
        let ak = std::mem::size_of::<AggregationKey<P>>();
        let tsk = std::mem::size_of::<ThresholdSigningKey<P>>();
        let tsk_share = std::mem::size_of::<ThresholdSigningKeyShare<P>>();
        let shares_map = std::mem::size_of::<HashMap<u8, ThresholdSigningKeyShare<P>>>();
        println!("  AggregationKey:    {:>8} bytes  (shared handle)", ak);
        println!("  ThresholdSignKey:  {:>8} bytes", tsk);
        println!(
            "  ThresholdShare:    {:>8} bytes  (per share; stored on heap in HashMap)",
            tsk_share
        );
        println!(
            "  HashMap<u8,Share>: {:>8} bytes  (excludes heap storage)",
            shares_map
        );

        // Round data structures
        let fvec = std::mem::size_of::<FVec<P>>();
        let r1_state = std::mem::size_of::<Round1State<P>>();
        let cmt_state = std::mem::size_of::<ThCommitmentState<P>>();
        let cmt = std::mem::size_of::<ThCommitment<P>>();
        let r2_state = std::mem::size_of::<Round2State>();
        let r2_bcast = std::mem::size_of::<Round2BroadcastData>();
        let r3_bcast = std::mem::size_of::<Round3BroadcastData>();
        println!("  FVec:              {:>8} bytes  (heap: Vec<f64>)", fvec);
        println!(
            "  Round1State:       {:>8} bytes  (heap: Vec<...>)",
            r1_state
        );
        println!("  ThCommitState:     {:>8} bytes", cmt_state);
        println!("  ThCommitment:      {:>8} bytes", cmt);
        println!("  Round2State:       {:>8} bytes", r2_state);
        println!("  Round2Broadcast:   {:>8} bytes", r2_bcast);
        println!("  Round3Broadcast:   {:>8} bytes", r3_bcast);

        // Array<Option<ThresholdSigningKey>, U6> from keygen return
        let sks_array = std::mem::size_of::<Array<Option<ThresholdSigningKey<P>>, U6>>();
        println!(
            "  Array<Option<ThresholdSigningKey>,6>: {:>5} bytes  (6 slots)",
            sks_array
        );

        // Keygen return tuple
        let keygen_ret =
            std::mem::size_of::<(AggregationKey<P>, Array<Option<ThresholdSigningKey<P>>, U6>)>();
        println!(
            "  keygen return:     {:>8} bytes  (inline only)",
            keygen_ret
        );
    }

    #[test]
    fn test_struct_sizes() {
        print_sizes::<MlDsa44>();
        print_sizes::<MlDsa65>();
        print_sizes::<MlDsa87>();
    }
}
