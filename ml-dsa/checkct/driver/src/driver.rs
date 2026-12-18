use crate::{
    algebra::{self, AlgebraExt, BaseField, Elem, NttPolynomial, Polynomial, Vector},
    ntt::{Ntt, dot_minus_ntt_inverse},
    param::SignatureParams,
    params::Params,
    rng::{PrivateRng, PublicRng},
};
use checkct_macros::checkct;
use core::{hint::black_box, slice};
use ctutils::{CtLt, CtSelect};
use hybrid_array::{Array, typenum::U1};
use ml_dsa::{MlDsa44, MlDsa65, MlDsaParams};
use module_lattice::Field;

// All canonical field elements are reachable. Use hardened selection rather
// than a secret-dependent guard (which would itself fail the analysis).
pub(crate) fn secret_elem() -> Elem {
    let x = PrivateRng.next_u32() & 0x7f_ffff;
    Elem::new(x - BaseField::Q.ct_select(&0, x.ct_lt(&BaseField::Q)))
}

pub(crate) fn secret_poly() -> Polynomial {
    Polynomial::new(Array::from_fn(|_| secret_elem()))
}

macro_rules! probe {
    ($name:ident, $body:expr) => {
        #[checkct]
        pub fn $name() {
            // Generated BINSEC scripts reference both RNG hooks.
            black_box(PublicRng.next_u32());
            black_box($body);
        }
    };
}

probe!(small_reduce, BaseField::small_reduce(PrivateRng.next_u32()));
probe!(field_add, secret_elem() + secret_elem());
probe!(field_sub, secret_elem() - secret_elem());
probe!(field_mul, secret_elem() * secret_elem());
probe!(field_neg, -secret_elem());
probe!(power2round, secret_poly().power2round());
probe!(decompose_44, decompose::<MlDsa44>());
probe!(decompose_65_87, decompose::<MlDsa65>());
probe!(
    norm_reaches,
    algebra::norm_reaches(
        &Vector::<U1>::new(Array::from([secret_poly()])),
        Params::<MlDsa65>::GAMMA1_MINUS_BETA,
    )
);
probe!(ntt, secret_poly().ntt());
probe!(row_sum_ntt_inverse, row_sum_inverse(None));
probe!(
    row_sum_minus_ntt_inverse,
    row_sum_inverse(Some((
        &NttPolynomial::new(secret_poly().0),
        &NttPolynomial::new(secret_poly().0),
    )))
);

fn row_sum_inverse(minus: Option<(&NttPolynomial, &NttPolynomial)>) -> Polynomial {
    let mut out = Polynomial::default();
    dot_minus_ntt_inverse(
        slice::from_ref(&NttPolynomial::new(secret_poly().0)),
        slice::from_ref(&NttPolynomial::new(secret_poly().0)),
        minus,
        &mut out,
    );
    out
}

fn decompose<P: MlDsaParams>() -> (Vector<U1>, Vector<U1>) {
    let mut r1 = Vector::<U1>::default();
    let mut r = Vector::new(Array::from([secret_poly()]));
    algebra::decompose::<U1, P::TwoGamma2>(&mut r1, &mut r);
    (r1, r)
}
