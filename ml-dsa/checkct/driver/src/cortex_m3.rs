//! Link the production coefficient arithmetic used by key generation and signing.
//! Arguments stay opaque so LLVM cannot specialize the arithmetic to a test key.
use crate::{
    MlDsaParams,
    algebra::{AlgebraExt, NttMatrix, NttVector, Polynomial, Vector, decompose, norm_reaches},
    hint::Hint,
    ntt::{Ntt, NttInverse},
    params::Params,
    signing_steps,
};
use core::hint::black_box;
use hybrid_array::typenum::Unsigned;
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};

struct Inputs<P: MlDsaParams> {
    matrix: NttMatrix<P::K, P::L>,
    y: Vector<P::L>,
    c: Polynomial,
    s1_hat: NttVector<P::L>,
    s2_hat: NttVector<P::K>,
    t0_hat: NttVector<P::K>,
}

fn arithmetic<P: MlDsaParams>(input: &Inputs<P>) {
    let w = (&input.matrix * &input.y.ntt()).ntt_inverse();
    black_box(w.power2round());
    let (w1, w0) = decompose::<P::K, P::TwoGamma2>(&w);

    let c_hat = input.c.ntt();
    let signing_steps::Response { z, r0 } =
        signing_steps::response::<P>(&input.y, &w0, &c_hat, &input.s1_hat, &input.s2_hat);
    let (ct0, r) = signing_steps::hint_polynomials::<P>(&r0, &c_hat, &input.t0_hat);
    black_box((
        norm_reaches(&z, P::GAMMA1_MINUS_BETA),
        norm_reaches(&r0, P::GAMMA2_MINUS_BETA),
        norm_reaches(&ct0, P::Gamma2::U32),
    ));
    black_box(Hint::<P>::from_low_bits(&r, &w1));
}

#[unsafe(no_mangle)]
fn cortex_m3_44(input: &Inputs<Params<MlDsa44>>) {
    arithmetic(input);
}

#[unsafe(no_mangle)]
fn cortex_m3_65(input: &Inputs<Params<MlDsa65>>) {
    arithmetic(input);
}

#[unsafe(no_mangle)]
fn cortex_m3_87(input: &Inputs<Params<MlDsa87>>) {
    arithmetic(input);
}

pub(super) fn retain_probes() {
    black_box((
        cortex_m3_44 as *const (),
        cortex_m3_65 as *const (),
        cortex_m3_87 as *const (),
    ));
}
