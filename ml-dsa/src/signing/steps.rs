//! Straight-line computations inside one signing attempt.
//!
//! Keep the rejection decisions in the caller so these computations can be
//! checked with all intermediate values still classified as secret.

use crate::{
    MlDsaParams,
    algebra::{NttPolynomial, NttVector, Vector, add_assign, sub_assign},
    ntt::mul_ntt_inverse,
};

/// Returns the response `z`, and replaces the low bits `w0` of `w` with `r0 = w0 - cs2`, the
/// value checked before hint generation.
///
/// `cs2` is at most `beta`, so `w0 - cs2` is below `gamma2 - beta` exactly when the low bits of
/// `w - cs2` are, and it then equals them.
#[inline]
pub(crate) fn response<P: MlDsaParams>(
    y: &Vector<P::L>,
    w0: &mut Vector<P::K>,
    c_hat: &NttPolynomial,
    s1_hat: &NttVector<P::L>,
    s2_hat: &NttVector<P::K>,
) -> Vector<P::L> {
    let mut z = mul_ntt_inverse(c_hat, s1_hat);
    add_assign(&mut z, y);
    let cs2 = mul_ntt_inverse(c_hat, s2_hat);
    sub_assign(w0, &cs2);
    z
}

/// Returns `ct0`, and adds it to `r0` for hint construction.
#[inline]
pub(crate) fn hint_polynomials<P: MlDsaParams>(
    r0: &mut Vector<P::K>,
    c_hat: &NttPolynomial,
    t0_hat: &NttVector<P::K>,
) -> Vector<P::K> {
    let ct0 = mul_ntt_inverse(c_hat, t0_hat);
    add_assign(r0, &ct0);
    ct0
}
