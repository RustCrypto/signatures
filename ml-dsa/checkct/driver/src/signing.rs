//! Signing-stage probes. No intermediate value is declassified.
use crate::{
    B64, MlDsaParams,
    algebra::{NttPolynomial, NttVector, Vector, norm_reaches},
    driver::secret_poly,
    param::MaskSamplingSize,
    params::Params,
    rng::{PrivateRng, PublicRng},
    sampling::expand_mask_xof,
    signing_steps,
};
use checkct_macros::checkct;
use core::hint::black_box;
use hybrid_array::{Array, ArraySize, typenum::Unsigned};
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};

fn secret_vector<K: ArraySize>() -> Vector<K> {
    Vector::new(Array::from_fn(|_| secret_poly()))
}

fn secret_ntt_vector<K: ArraySize>() -> NttVector<K> {
    NttVector::new(Array::from_fn(|_| NttPolynomial::new(secret_poly().0)))
}

fn mask_xof<P: MlDsaParams>() {
    let mut rho = B64::default();
    PrivateRng.fill_bytes(&mut rho);
    let mut nonce = [0; 2];
    PublicRng.fill_bytes(&mut nonce);
    black_box(expand_mask_xof::<P::Gamma1>(
        &rho,
        u16::from_le_bytes(nonce),
    ));
}

fn mask_unpack<P: MlDsaParams>() {
    let mut bytes = Array::<u8, <P::Gamma1 as MaskSamplingSize>::SampleSize>::default();
    PrivateRng.fill_bytes(&mut bytes);
    black_box(P::Gamma1::unpack(&bytes));
}

#[cfg(not(target_arch = "riscv32"))]
fn commitment<P: MlDsaParams>() {
    use crate::ntt::Ntt;

    // TODO: Restore ExpandA here once BINSEC supports NEON TBL (binsec/binsec#74).
    let a_hat = if cfg!(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )) {
        use crate::algebra::{BaseField, Elem, NttMatrix};
        use module_lattice::Field;

        // A_hat is public and already in the NTT domain. Reducing each public
        // word modulo q lets the probe cover every valid coefficient.
        let coefficient = |_| Elem::new(PublicRng.next_u32() % BaseField::Q);
        NttMatrix::<P::K, P::L>::from_fn(|_| {
            NttVector::new(Array::from_fn(|_| {
                NttPolynomial::new(Array::from_fn(coefficient))
            }))
        })
    } else {
        crate::sampling::expand_a::<P::K, P::L>(&[0x2a; 32])
    };

    let y = secret_vector::<P::L>();
    black_box(a_hat.mul_ntt_inverse(&y.ntt()));
}

fn response<P: MlDsaParams>() {
    let mut r0 = secret_vector();
    let c_hat = NttPolynomial::new(secret_poly().0);
    let mut z = Vector::default();
    signing_steps::response::<P>(&mut z, &secret_vector(), &c_hat, &secret_ntt_vector());
    signing_steps::low_bits::<P>(&mut r0, &mut Vector::default(), &c_hat, &secret_ntt_vector());
    // Check both complete norm computations, stopping before rejection branches.
    black_box((
        norm_reaches(&z, P::GAMMA1_MINUS_BETA),
        norm_reaches(&r0, P::GAMMA2_MINUS_BETA),
        z,
        r0,
    ));
}

fn hint_polynomials<P: MlDsaParams>() {
    let mut r = secret_vector();
    let mut ct0 = Vector::default();
    signing_steps::hint_polynomials::<P>(
        &mut r,
        &mut ct0,
        &NttPolynomial::new(secret_poly().0),
        &secret_ntt_vector(),
    );
    black_box((norm_reaches(&ct0, P::Gamma2::U32), r));
}

fn hint<P: MlDsaParams>() {
    let h = crate::hint::Hint::<P>::from_low_bits(&secret_vector(), &secret_vector());
    // Use fresh secret inputs at this boundary to keep Thumb-2 solver queries
    // tractable. No input is declassified or constrained to an accepted attempt.
    black_box((h.hamming_weight(), h));
}

macro_rules! probes {
    ($p:ty, $response:ident, $polynomials:ident, $hint:ident, $commitment:ident) => {
        // On riscv32 the solver does not finish this probe within the CI limit of 120 seconds.
        #[cfg(not(target_arch = "riscv32"))]
        #[checkct]
        pub fn $commitment() {
            black_box(PublicRng.next_u32());
            commitment::<Params<$p>>();
        }
        #[checkct]
        pub fn $response() {
            black_box(PublicRng.next_u32());
            response::<Params<$p>>();
        }
        #[checkct]
        pub fn $polynomials() {
            black_box(PublicRng.next_u32());
            hint_polynomials::<Params<$p>>();
        }
        #[checkct]
        pub fn $hint() {
            black_box(PublicRng.next_u32());
            hint::<Params<$p>>();
        }
    };
}

probes!(
    MlDsa44,
    signing_response_44,
    signing_hint_polynomials_44,
    signing_hint_44,
    signing_commitment_44
);

probes!(
    MlDsa65,
    signing_response_65,
    signing_hint_polynomials_65,
    signing_hint_65,
    signing_commitment_65
);

probes!(
    MlDsa87,
    signing_response_87,
    signing_hint_polynomials_87,
    signing_hint_87,
    signing_commitment_87
);

// Gamma1 and its encoding size are shared by ML-DSA-65 and ML-DSA-87.
macro_rules! mask_probes {
    ($p:ty, $xof:ident, $unpack:ident) => {
        #[checkct]
        pub fn $xof() {
            mask_xof::<Params<$p>>();
        }
        #[checkct]
        pub fn $unpack() {
            black_box(PublicRng.next_u32());
            mask_unpack::<Params<$p>>();
        }
    };
}
mask_probes!(MlDsa44, signing_mask_xof_44, signing_mask_unpack_44);
mask_probes!(MlDsa65, signing_mask_xof_65_87, signing_mask_unpack_65_87);
