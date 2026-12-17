//! Straight-line computations inside one signing attempt.
//!
//! Keep the rejection decisions in the caller so these computations can be
//! checked with all intermediate values still classified as secret.

use crate::{
    MlDsaParams,
    algebra::{NttPolynomial, NttVector, Vector, add, sub},
    ntt::NttInverse,
};

/// Intermediate values used by the first rejection check and hint computation.
pub(crate) struct Response<P: MlDsaParams> {
    pub(crate) z: Vector<P::L>,
    pub(crate) r0: Vector<P::K>,
}

/// Compute the response `z` and `r0 = w0 - cs2`, the low bits checked before hint generation.
///
/// `w0` holds the low bits of `w`. `cs2` is at most `beta`, so `w0 - cs2` is below
/// `gamma2 - beta` exactly when the low bits of `w - cs2` are, and it then equals them.
#[inline]
pub(crate) fn response<P: MlDsaParams>(
    y: &Vector<P::L>,
    w0: &Vector<P::K>,
    c_hat: &NttPolynomial,
    s1_hat: &NttVector<P::L>,
    s2_hat: &NttVector<P::K>,
) -> Response<P> {
    let cs1 = (c_hat * s1_hat).ntt_inverse();
    let cs2 = (c_hat * s2_hat).ntt_inverse();
    let z = add(y, &cs1);
    let r0 = sub(w0, &cs2);
    Response { z, r0 }
}

/// Compute `ct0` and `w0 - cs2 + ct0` for hint construction.
#[inline]
pub(crate) fn hint_polynomials<P: MlDsaParams>(
    r0: &Vector<P::K>,
    c_hat: &NttPolynomial,
    t0_hat: &NttVector<P::K>,
) -> (Vector<P::K>, Vector<P::K>) {
    let ct0 = (c_hat * t0_hat).ntt_inverse();
    let r0_ct0 = add(r0, &ct0);
    (ct0, r0_ct0)
}
