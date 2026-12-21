//! FIPS 204 Algorithms 41, 42, and 45 with NEON intrinsics.
//!
//! Twiddle factors are plain residues, and a product with one takes three instructions
//! (Becker, Hwang, Kannwischer, Yang and Yang, "Neon NTT", ePrint 2021/986). Each transform makes
//! two passes with its vectors in registers, and a multiply takes the factor of a merged layer
//! from a lane. Pointwise products accumulate in 64-bit lanes so the row sum can be reduced once
//! per coefficient.

#![allow(
    clippy::as_conversions,
    reason = "conversions between the signed and unsigned forms"
)]

use super::{BaseField, NttPolynomial};
use core::arch::aarch64::{
    int32x4_t, int64x2_t, uint32x4_t, vaddq_s32, vdupq_n_s32, vdupq_n_s64, vget_low_s32,
    vmlal_high_s32, vmlal_s32, vmlsl_high_s32, vmlsl_s32, vmlsq_s32, vrshrq_n_s32, vsubq_s32,
    vtrn1q_s32, vtrn2q_s32, vuzp1q_s32, vuzp2q_s32, vzip1q_s32, vzip2q_s32,
};
use hybrid_array::{Array, typenum::U256};
use module_lattice::simd::{
    RoundedFactor32,
    neon::{
        self as simd, butterfly32 as butterfly, multiply32 as multiply,
        swap_halves32 as swap_halves,
    },
};
use module_lattice::{Field, montgomery::MontgomeryField};

use core::arch::aarch64::vld1q_s32;

type Elem = crate::algebra::Elem;

const Q: i32 = BaseField::Q.cast_signed();

// A coefficient is its `u32` and nothing else, so vectors load from polynomials.
const _: () =
    assert!(size_of::<Elem>() == size_of::<u32>() && align_of::<Elem>() == align_of::<u32>());

type Factor = RoundedFactor32<8_380_417>;
type VectorFactor = simd::Factor32<8_380_417>;
type Factors = simd::Factors32<8_380_417>;

/// Factors of one short layer, in the order consumed by each vector pair.
struct Lanes {
    factors: [Factors; 32],
}

impl Lanes {
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const fn new(table: &[Factor], first: usize, repeat: usize, inverse: bool) -> Self {
        assert!(4 % repeat == 0);
        let mut out = Self {
            factors: [const { Factors::new([Factor::from_residue(0); 4]) }; 32],
        };
        let mut pair = 0;
        while pair < 32 {
            let mut factors = [Factor::from_residue(0); 4];
            let mut lane = 0;
            while lane < 4 {
                let offset = (pair * 4 + lane) / repeat;
                let factor = table[if inverse {
                    first - offset
                } else {
                    first + offset
                }];
                // The inverse uses a-b, so negate both fixed-multiplier constants.
                factors[lane] = if inverse { factor.negated() } else { factor };
                lane += 1;
            }
            out.factors[pair] = Factors::new(factors);
            pair += 1;
        }
        out
    }
}

/// Fold the last inverse scaling into a twiddle without changing its lane position.
#[allow(clippy::cast_possible_truncation, reason = "the residue is below q")]
#[allow(clippy::cast_sign_loss, reason = "the residue is not negative")]
const fn times(a: Factor, b: Factor) -> Factor {
    Factor::from_residue((a.value() as i64 * b.value() as i64).rem_euclid(Q as i64) as u32)
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "canonical residues modulo q"
)]
const ZETAS: [Factor; 256] = {
    let powers = module_lattice::montgomery::powers::<256>(Q as u64, 1753);
    let mut out = [Factor::from_residue(0); 256];
    let mut i = 0;
    while i < out.len() {
        out[i] = Factor::from_residue(powers[i] as u32);
        i += 1;
    }
    out
};

/// `256^-1 mod q`, the final scaling of `NTT^-1`.
const INVERSE_256: Factor = Factor::from_residue(8_347_681);

/// `R mod q` for `R = 2^32`, the correction of a Montgomery reduction.
const R: Factor = Factor::from_residue(BaseField::MONTGOMERY.r_mod_q());

/// `256^-1 * R mod q`, the final scaling of `NTT^-1` for an input of `s / R`.
#[allow(clippy::cast_possible_truncation, reason = "the value is below q")]
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const INVERSE_256_R: Factor =
    Factor::from_residue((8_347_681 * BaseField::MONTGOMERY.r_mod_q() as u64 % Q as u64) as u32);

const NTT_LEN_2: Lanes = Lanes::new(&ZETAS, 64, 2, false);
const NTT_LEN_1: Lanes = Lanes::new(&ZETAS, 128, 1, false);
const NTT_INVERSE_LEN_1: Lanes = Lanes::new(&ZETAS, 255, 1, true);
const NTT_INVERSE_LEN_2: Lanes = Lanes::new(&ZETAS, 127, 2, true);

/// Factors of three merged layers on eight vectors. A multiply selects one by its lane.
///
/// The first vector holds the factor of the longest layer, the two of the next, and a scaling.
/// The second holds the four of the shortest layer.
struct Layers {
    factors: [Factors; 2],
}

impl Layers {
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const fn new(factors: [Factor; 8]) -> Self {
        Self {
            factors: [
                Factors::new([factors[0], factors[1], factors[2], factors[3]]),
                Factors::new([factors[4], factors[5], factors[6], factors[7]]),
            ],
        }
    }

    /// Takes the NTT layers with `blocks`, `2 * blocks` and `4 * blocks` blocks, for block `j` of
    /// the first.
    const fn forward(blocks: usize, j: usize) -> Self {
        Self::new([
            ZETAS[blocks + j],
            ZETAS[2 * blocks + 2 * j],
            ZETAS[2 * blocks + 2 * j + 1],
            Factor::from_residue(0),
            ZETAS[4 * blocks + 4 * j],
            ZETAS[4 * blocks + 4 * j + 1],
            ZETAS[4 * blocks + 4 * j + 2],
            ZETAS[4 * blocks + 4 * j + 3],
        ])
    }

    /// Takes the same layers of the inverse, with `scale` folded into the factor of the longest.
    const fn inverse(blocks: usize, j: usize, scale: Factor) -> Self {
        Self::new([
            times(inverse_zeta(blocks, j), scale),
            inverse_zeta(2 * blocks, 2 * j),
            inverse_zeta(2 * blocks, 2 * j + 1),
            scale,
            inverse_zeta(4 * blocks, 4 * j),
            inverse_zeta(4 * blocks, 4 * j + 1),
            inverse_zeta(4 * blocks, 4 * j + 2),
            inverse_zeta(4 * blocks, 4 * j + 3),
        ])
    }

    /// Returns both vectors of validated fixed multipliers.
    #[inline]
    #[target_feature(enable = "neon")]
    fn load(&self) -> [VectorFactor; 2] {
        [self.factors[0].load(), self.factors[1].load()]
    }
}

/// The factor of block `j` of the inverse NTT layer with `blocks` blocks.
const fn inverse_zeta(blocks: usize, j: usize) -> Factor {
    ZETAS[2 * blocks - 1 - j].negated()
}

const NTT_OUTER: Layers = Layers::forward(1, 0);
const NTT_INNER: [Layers; 8] = {
    let mut out = [const { Layers::forward(8, 0) }; 8];
    let mut j = 1;
    while j < 8 {
        out[j] = Layers::forward(8, j);
        j += 1;
    }
    out
};
const NTT_INVERSE_INNER: [Layers; 8] = {
    let mut out = [const { Layers::inverse(8, 0, Factor::from_residue(1)) }; 8];
    let mut j = 1;
    while j < 8 {
        out[j] = Layers::inverse(8, j, Factor::from_residue(1));
        j += 1;
    }
    out
};
const NTT_INVERSE_OUTER: Layers = Layers::inverse(1, 0, INVERSE_256);
const NTT_INVERSE_OUTER_R: Layers = Layers::inverse(1, 0, INVERSE_256_R);

/// Writes the lanes of `v` to coefficients `4 * i` to `4 * i + 3`.
#[allow(unsafe_code, reason = "reinterprets plain data")]
#[inline]
#[target_feature(enable = "neon")]
fn write(out: &mut Array<Elem, U256>, i: usize, v: uint32x4_t) {
    // SAFETY: both types are 16 bytes without padding, and every bit pattern is valid. On a
    // little-endian target the lanes of a vector are in memory order.
    let lanes: [u32; 4] = unsafe { core::mem::transmute(v) };
    for (out, x) in out[4 * i..4 * i + 4].iter_mut().zip(lanes) {
        *out = Elem::new(x);
    }
}

/// Maps `(-q, q)` to `[0, q)`.
#[inline]
#[target_feature(enable = "neon")]
fn canonical(a: int32x4_t) -> uint32x4_t {
    // A negative `a` shifts to -1 and so gains `q`. The `umin` of `a` and `a + q` does the same,
    // but BINSEC cannot interpret it.
    simd::canonical32::<8_380_417>(a)
}

#[cfg(test)]
#[allow(unsafe_code, reason = "loads from a reference")]
#[inline]
#[target_feature(enable = "neon")]
fn lanes(values: &[i32; 4]) -> int32x4_t {
    // SAFETY: the reference is valid for four values.
    unsafe { vld1q_s32(values.as_ptr()) }
}

/// Multiply by the fixed factor in lane `LANE` of the packed table.
#[inline]
#[target_feature(enable = "neon")]
fn multiply_lane<const LANE: i32>(a: int32x4_t, zetas: VectorFactor) -> int32x4_t {
    simd::multiply_lane32::<8_380_417, LANE>(a, zetas)
}

/// `a mod q` in `(-q, q)`.
#[inline]
#[target_feature(enable = "neon")]
fn reduce(a: int32x4_t) -> int32x4_t {
    vmlsq_s32(a, vrshrq_n_s32::<23>(a), vdupq_n_s32(Q))
}

/// `(a + b, (a - b) * zeta)`. The sum at most doubles.
#[inline]
#[target_feature(enable = "neon")]
fn inverse_butterfly(a: int32x4_t, b: int32x4_t, zeta: VectorFactor) -> (int32x4_t, int32x4_t) {
    simd::inverse_butterfly32::<8_380_417, false>(a, b, zeta)
}

/// `(a + b * zeta, a - b * zeta)` for the factor in lane `LANE`. Values grow by less than `q`.
#[inline]
#[target_feature(enable = "neon")]
fn butterfly_lane<const LANE: i32>(
    a: int32x4_t,
    b: int32x4_t,
    zetas: VectorFactor,
) -> (int32x4_t, int32x4_t) {
    let t = multiply_lane::<LANE>(b, zetas);
    (vaddq_s32(a, t), vsubq_s32(a, t))
}

/// `(a + b, (a - b) * zeta)` for the factor in lane `LANE`. The sum at most doubles, and the
/// product is in `(-q, q)`.
#[inline]
#[target_feature(enable = "neon")]
fn inverse_butterfly_lane<const LANE: i32>(
    a: int32x4_t,
    b: int32x4_t,
    zetas: VectorFactor,
) -> (int32x4_t, int32x4_t) {
    (
        vaddq_s32(a, b),
        multiply_lane::<LANE>(vsubq_s32(a, b), zetas),
    )
}

/// Three NTT layers on eight vectors held in registers, with the factors of [`Layers`].
#[inline]
#[target_feature(enable = "neon")]
fn ntt_layers(x: &mut [int32x4_t; 8], zetas: [VectorFactor; 2]) {
    let [long, short] = zetas;
    for m in 0..4 {
        (x[m], x[m + 4]) = butterfly_lane::<0>(x[m], x[m + 4], long);
    }
    for m in 0..2 {
        (x[m], x[m + 2]) = butterfly_lane::<1>(x[m], x[m + 2], long);
        (x[m + 4], x[m + 6]) = butterfly_lane::<2>(x[m + 4], x[m + 6], long);
    }
    (x[0], x[1]) = butterfly_lane::<0>(x[0], x[1], short);
    (x[2], x[3]) = butterfly_lane::<1>(x[2], x[3], short);
    (x[4], x[5]) = butterfly_lane::<2>(x[4], x[5], short);
    (x[6], x[7]) = butterfly_lane::<3>(x[6], x[7], short);
}

/// The inverse of [`ntt_layers`]. With `IS_LAST` it scales by the fourth value of `zetas`, of
/// which the product half takes its share in the factor.
#[inline]
#[target_feature(enable = "neon")]
fn ntt_inverse_layers<const IS_LAST: bool>(x: &mut [int32x4_t; 8], zetas: [VectorFactor; 2]) {
    let [long, short] = zetas;
    (x[0], x[1]) = inverse_butterfly_lane::<0>(x[0], x[1], short);
    (x[2], x[3]) = inverse_butterfly_lane::<1>(x[2], x[3], short);
    (x[4], x[5]) = inverse_butterfly_lane::<2>(x[4], x[5], short);
    (x[6], x[7]) = inverse_butterfly_lane::<3>(x[6], x[7], short);
    for m in 0..2 {
        (x[m], x[m + 2]) = inverse_butterfly_lane::<1>(x[m], x[m + 2], long);
        (x[m + 4], x[m + 6]) = inverse_butterfly_lane::<2>(x[m + 4], x[m + 6], long);
    }
    for m in 0..4 {
        (x[m], x[m + 4]) = inverse_butterfly_lane::<0>(x[m], x[m + 4], long);
        if IS_LAST {
            x[m] = multiply_lane::<3>(x[m], long);
        }
    }
}

/// Runs the two shortest NTT layers on the vectors `2 i` and `2 i + 1`.
#[inline]
#[target_feature(enable = "neon")]
fn ntt_short_layers(a: int32x4_t, b: int32x4_t, i: usize) -> (int32x4_t, int32x4_t) {
    let (a, b) = swap_halves(a, b);
    let zeta = NTT_LEN_2.factors[i].load();
    let (a, b) = butterfly(a, b, zeta);

    let (a, b) = (vtrn1q_s32(a, b), vtrn2q_s32(a, b));
    let zeta = NTT_LEN_1.factors[i].load();
    let (a, b) = butterfly(a, b, zeta);
    (vzip1q_s32(a, b), vzip2q_s32(a, b))
}

/// The inverse of [`ntt_short_layers`].
#[inline]
#[target_feature(enable = "neon")]
fn ntt_inverse_short_layers(a: int32x4_t, b: int32x4_t, i: usize) -> (int32x4_t, int32x4_t) {
    let (a, b) = (vuzp1q_s32(a, b), vuzp2q_s32(a, b));
    let zeta = NTT_INVERSE_LEN_1.factors[i].load();
    let (a, b) = inverse_butterfly(a, b, zeta);

    let (a, b) = (vtrn1q_s32(a, b), vtrn2q_s32(a, b));
    let zeta = NTT_INVERSE_LEN_2.factors[i].load();
    let (a, b) = inverse_butterfly(a, b, zeta);
    swap_halves(a, b)
}

/// Algorithm 41: `NTT`.
#[allow(unsafe_code, reason = "NEON is part of the target")]
pub(super) fn ntt(input: &Array<Elem, U256>, out: &mut Array<Elem, U256>) {
    // SAFETY: this module is compiled only with NEON in the target features.
    unsafe { ntt_neon(input, out) }
}

// Each pass keeps eight vectors in registers for three or five layers, as the s2n-bignum
// routine of mldsa-native does, so every coefficient is loaded and stored twice.
#[target_feature(enable = "neon")]
fn ntt_neon(input: &Array<Elem, U256>, out: &mut Array<Elem, U256>) {
    // The compiler would copy a factor it knows into a register of its own in every iteration.
    let zetas = core::hint::black_box(&NTT_OUTER).load();

    // Eight layers take canonical values to below `9q < 2^31`.
    let columns: [[int32x4_t; 8]; 8] = core::array::from_fn(|offset| {
        let mut x = core::array::from_fn(|m| coefficients(input, offset + 8 * m));
        ntt_layers(&mut x, zetas);
        x
    });

    for (j, zetas) in NTT_INNER.iter().enumerate() {
        let mut x: [_; 8] = core::array::from_fn(|offset| columns[offset][j]);
        ntt_layers(&mut x, zetas.load());
        for pair in 0..4 {
            let i = 4 * j + pair;
            let (a, b) = ntt_short_layers(x[2 * pair], x[2 * pair + 1], i);
            write(out, 2 * i, canonical(reduce(a)));
            write(out, 2 * i + 1, canonical(reduce(b)));
        }
    }
}

/// Algorithm 42: `NTT^-1`.
#[allow(unsafe_code, reason = "NEON is part of the target")]
pub(super) fn ntt_inverse(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    // SAFETY: this module is compiled only with NEON in the target features.
    unsafe { ntt_inverse_neon(input) }
}

#[target_feature(enable = "neon")]
fn ntt_inverse_neon(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    let mut out = Array::default();
    ntt_inverse_vectors(|i| coefficients(input, i), &NTT_INVERSE_OUTER, &mut out);
    out
}

/// Apply Algorithm 42 to the 64 vectors of `quad`, values in `(-q, q)`, and write the result to
/// `out`. `outer` holds the factors of the last three layers, with the final scaling wanted.
// The scaling is folded into the last layer, as in mldsa-native: its product half takes a
// scaled factor, and only its sum half is multiplied once more.
#[inline]
#[target_feature(enable = "neon")]
fn ntt_inverse_vectors(
    quad: impl Fn(usize) -> int32x4_t,
    outer: &Layers,
    out: &mut Array<Elem, U256>,
) {
    // Eight layers take values in `(-q, q)` to at most `256 (q - 1) < 2^31`, in the last layer,
    // whose halves both leave a product in `(-q, q)`.
    let blocks: [[int32x4_t; 8]; 8] = core::array::from_fn(|j| {
        let (x0, x1) = ntt_inverse_short_layers(quad(8 * j), quad(8 * j + 1), 4 * j);
        let (x2, x3) = ntt_inverse_short_layers(quad(8 * j + 2), quad(8 * j + 3), 4 * j + 1);
        let (x4, x5) = ntt_inverse_short_layers(quad(8 * j + 4), quad(8 * j + 5), 4 * j + 2);
        let (x6, x7) = ntt_inverse_short_layers(quad(8 * j + 6), quad(8 * j + 7), 4 * j + 3);

        let mut x = [x0, x1, x2, x3, x4, x5, x6, x7];
        ntt_inverse_layers::<false>(&mut x, NTT_INVERSE_INNER[j].load());
        x
    });

    // The compiler would copy a factor it knows into a register of its own in every iteration.
    let zetas = core::hint::black_box(outer).load();
    for offset in 0..8 {
        let mut x: [_; 8] = core::array::from_fn(|m| blocks[m][offset]);
        ntt_inverse_layers::<true>(&mut x, zetas);
        for (m, x) in x.into_iter().enumerate() {
            write(out, offset + 8 * m, canonical(x));
        }
    }
}

/// Load coefficients `4 * i` to `4 * i + 3`.
#[allow(unsafe_code, reason = "reinterprets plain data")]
#[inline]
#[target_feature(enable = "neon")]
fn coefficients(f: &Array<Elem, U256>, i: usize) -> int32x4_t {
    // A load from a copy of the values compiles to two 64-bit loads.
    let values = &f[4 * i..4 * i + 4];
    // SAFETY: the slice is valid for four values. An `Elem` holds only its `u32` and has its size
    // and alignment, as the assertion at the top of the module checks, so the slice is 16
    // initialised bytes aligned for `i32`, and every bit pattern is a valid `i32`.
    unsafe { vld1q_s32(values.as_ptr().cast()) }
}

/// Reduce four 64-bit values `a` with `|a| < 2^31 q`, as low and high lanes, to `a / R mod q` in
/// `(-q, q)`.
#[inline]
#[target_feature(enable = "neon")]
fn montgomery_reduce(low: int64x2_t, high: int64x2_t) -> int32x4_t {
    simd::montgomery_reduce32::<8_380_417>(low, high)
}
/// Accumulate `s = sum_j a[j] * b[j]` over a row of at most 256 terms for coefficients `8 * i`
/// to `8 * i + 7`, optionally subtract `c * d`, and reduce to `s / R mod q` in `(-q, q)` for
/// R = 2^32.
#[inline]
#[target_feature(enable = "neon")]
fn dot_minus_montgomery(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
    i: usize,
) -> [int32x4_t; 2] {
    // Two vectors share the loop over the row, and with it the cost of each step.
    let mut sums = [(vdupq_n_s64(0), vdupq_n_s64(0)); 2];
    for (a, b) in a.iter().zip(b) {
        for (k, (low, high)) in sums.iter_mut().enumerate() {
            let (a, b) = (coefficients(&a.0, 2 * i + k), coefficients(&b.0, 2 * i + k));
            *low = vmlal_s32(*low, vget_low_s32(a), vget_low_s32(b));
            *high = vmlal_high_s32(*high, a, b);
        }
    }
    if let Some((c, d)) = minus {
        for (k, (low, high)) in sums.iter_mut().enumerate() {
            let (c, d) = (coefficients(&c.0, 2 * i + k), coefficients(&d.0, 2 * i + k));
            *low = vmlsl_s32(*low, vget_low_s32(c), vget_low_s32(d));
            *high = vmlsl_high_s32(*high, c, d);
        }
    }
    sums.map(|(low, high)| montgomery_reduce(low, high))
}

/// FIPS 204 Algorithm 45 over a row of at most 256 terms. Accumulate
/// `sum_j a[j] * b[j]` and optionally subtract `c * d` before reduction.
#[allow(unsafe_code, reason = "NEON is part of the target")]
pub(super) fn dot_minus(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
) -> NttPolynomial {
    // SAFETY: this module is compiled only with NEON in the target features.
    unsafe { dot_minus_neon(a, b, minus) }
}

#[target_feature(enable = "neon")]
fn dot_minus_neon(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
) -> NttPolynomial {
    let r = VectorFactor::splat(R);
    let mut out = NttPolynomial::default();
    for i in 0..32 {
        for (k, sum) in dot_minus_montgomery(a, b, minus, i).into_iter().enumerate() {
            // For R = 2^32, reducing the sum s gives s/R mod q. Multiplication
            // by R mod q restores s mod q.
            let sum = multiply(sum, r);
            write(&mut out.0, 2 * i + k, canonical(sum));
        }
    }
    out
}

/// Apply Algorithm 42 to the row sum `s` of [`dot_minus`] and write the result to `out`. Its
/// final scaling restores `s` from `s / R`.
#[allow(unsafe_code, reason = "NEON is part of the target")]
pub(super) fn dot_minus_ntt_inverse(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
    out: &mut Array<Elem, U256>,
) {
    // SAFETY: this module is compiled only with NEON in the target features.
    unsafe { dot_minus_ntt_inverse_neon(a, b, minus, out) }
}

#[target_feature(enable = "neon")]
fn dot_minus_ntt_inverse_neon(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
    out: &mut Array<Elem, U256>,
) {
    let sums: [[int32x4_t; 2]; 32] = core::array::from_fn(|i| dot_minus_montgomery(a, b, minus, i));
    let sums = sums.as_flattened();
    ntt_inverse_vectors(|i| sums[i], &NTT_INVERSE_OUTER_R, out);
}

#[cfg(test)]
#[allow(unsafe_code, reason = "tests")]
#[allow(clippy::cast_possible_truncation, reason = "tests")]
#[allow(clippy::cast_possible_wrap, reason = "tests")]
#[allow(
    clippy::integer_division_remainder_used,
    reason = "test oracle on public values"
)]
mod tests {
    use super::*;

    #[target_feature(enable = "neon")]
    fn check_multiply(inputs: impl Iterator<Item = i32>, factor: Factor) {
        let vector_factor = VectorFactor::splat(factor);
        let mut inputs = inputs.peekable();
        while inputs.peek().is_some() {
            let values: [i32; 4] = core::array::from_fn(|_| inputs.next().unwrap_or(0));
            let product = multiply(lanes(&values), vector_factor);
            // SAFETY: both types are 16 bytes of plain data.
            let product = unsafe { core::mem::transmute::<int32x4_t, [i32; 4]>(product) };
            for (a, r) in values.iter().zip(product) {
                assert!(r.abs() < Q, "a = {a}");
                let expected = i64::from(*a) * i64::from(factor.value());
                assert_eq!(
                    i64::from(r).rem_euclid(i64::from(Q)),
                    expected.rem_euclid(i64::from(Q)),
                    "a = {a}"
                );
            }
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "exhaustive scan; run cargo test -p ml-dsa --release multiply_every_input_by_the_extreme_factors"
    )]
    fn multiply_every_input_by_the_extreme_factors() {
        let largest = ZETAS
            .iter()
            .max_by_key(|zeta| zeta.value())
            .expect("256 factors");
        let smallest = ZETAS
            .iter()
            .min_by_key(|zeta| zeta.value())
            .expect("256 factors");
        for factor in [*largest, *smallest] {
            // SAFETY: this module is compiled only with NEON in the target features.
            unsafe { check_multiply((0..=u32::MAX).map(u32::cast_signed), factor) };
        }
    }

    fn factors(table: &Layers) -> [Factor; 8] {
        core::array::from_fn(|i| table.factors[i / 4].factors()[i % 4])
    }

    #[test]
    fn multiply_spread_inputs_by_every_factor() {
        let spread = (0..=u32::MAX).step_by(65_521).map(u32::cast_signed);
        let edges = [i32::MIN, i32::MIN + 1, -1, 0, 1, i32::MAX - 1, i32::MAX];
        let scalings = factors(&NTT_INVERSE_OUTER)
            .into_iter()
            .chain(factors(&NTT_INVERSE_OUTER_R));
        for factor in ZETAS.into_iter().chain([INVERSE_256]).chain(scalings) {
            for factor in [factor, factor.negated()] {
                // SAFETY: this module is compiled only with NEON in the target features.
                unsafe { check_multiply(spread.clone().chain(edges), factor) };
            }
        }
    }

    #[target_feature(enable = "neon")]
    fn check_multiply_lane(factors: [Factor; 4]) {
        let zetas = Factors::new(factors).load();
        let a = lanes(&[256 * (Q - 1), -256 * (Q - 1), 1_000_003, -1]);
        let products = [
            multiply_lane::<0>(a, zetas),
            multiply_lane::<1>(a, zetas),
            multiply_lane::<2>(a, zetas),
            multiply_lane::<3>(a, zetas),
        ];
        for (factor, product) in factors.iter().zip(products) {
            let expected = multiply(a, VectorFactor::splat(*factor));
            // SAFETY: both types are 16 bytes of plain data.
            let (product, expected) = unsafe {
                (
                    core::mem::transmute::<int32x4_t, [i32; 4]>(product),
                    core::mem::transmute::<int32x4_t, [i32; 4]>(expected),
                )
            };
            assert_eq!(product, expected);
        }
    }

    #[test]
    fn multiply_lane_takes_the_factor_of_its_lane() {
        let tables = [&NTT_OUTER, &NTT_INVERSE_OUTER, &NTT_INVERSE_OUTER_R];
        for table in tables
            .into_iter()
            .chain(&NTT_INNER)
            .chain(&NTT_INVERSE_INNER)
        {
            let factors = factors(table);
            for &vector in factors.as_chunks::<4>().0 {
                // SAFETY: this module is compiled only with NEON in the target features.
                unsafe { check_multiply_lane(vector) };
            }
        }
    }

    #[test]
    fn canonical_maps_both_ends() {
        let values = [1 - Q, -1, 0, Q - 1];
        // SAFETY: this module is compiled only with NEON in the target features, and both
        // types are 16 bytes of plain data.
        let mapped =
            unsafe { core::mem::transmute::<uint32x4_t, [u32; 4]>(canonical(lanes(&values))) };
        for (a, r) in values.iter().zip(mapped) {
            assert_eq!(r.cast_signed(), a.rem_euclid(Q), "a = {a}");
        }
    }

    #[test]
    fn montgomery_reduce_within_the_accumulator_bound() {
        let largest = i64::from(Q - 1) * i64::from(Q - 1);
        let bound = 256 * largest;
        let spread = (-largest..=bound).step_by(2_147_483_629 * 1021);
        let edges = [-largest, -1, 0, 1, largest, bound - 1, bound];
        let mut inputs = spread.chain(edges).peekable();
        while inputs.peek().is_some() {
            let values: [i64; 4] = core::array::from_fn(|_| inputs.next().unwrap_or(0));
            // SAFETY: this module is compiled only with NEON in the target features, and each
            // pair of types is 16 bytes of plain data.
            let reduced: [i32; 4] = unsafe {
                let low = core::mem::transmute::<[i64; 2], int64x2_t>([values[0], values[1]]);
                let high = core::mem::transmute::<[i64; 2], int64x2_t>([values[2], values[3]]);
                core::mem::transmute(montgomery_reduce(low, high))
            };
            for (a, r) in values.iter().zip(reduced) {
                assert!(r.abs() < Q, "a = {a}");
                assert_eq!(
                    (i64::from(r) << 32).rem_euclid(i64::from(Q)),
                    a.rem_euclid(i64::from(Q)),
                    "a = {a}"
                );
            }
        }
    }

    #[test]
    fn ntt_inverse_of_signed_values() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % (2 * Q as u64 - 1)) as i32 - (Q - 1)
        };
        let extremes: [[i32; 256]; 3] = [
            [Q - 1; 256],
            [1 - Q; 256],
            core::array::from_fn(|i| if i % 2 == 0 { Q - 1 } else { 1 - Q }),
        ];
        let inputs = extremes
            .into_iter()
            .chain((0..64).map(|_| core::array::from_fn(|_| random())));
        for input in inputs {
            let canonical = Array::from_fn(|i| Elem::new(input[i].rem_euclid(Q) as u32));
            let mut inverse = Array::from_fn(|i| Elem::new(i as u32));
            // SAFETY: this module is compiled only with NEON in the target features, and each
            // reference is valid for four values.
            unsafe {
                ntt_inverse_vectors(
                    |i| vld1q_s32(input[4 * i..4 * i + 4].as_ptr()),
                    &NTT_INVERSE_OUTER,
                    &mut inverse,
                );
            }
            assert_eq!(inverse, ntt_inverse(&canonical));
        }
    }

    #[test]
    fn reduce_every_ntt_output() {
        let bound = 9 * Q;
        let mut a = -bound;
        while a <= bound {
            let values: [i32; 4] = core::array::from_fn(|i| (a + i as i32).min(bound));
            // SAFETY: this module is compiled only with NEON in the target features, and both
            // types are 16 bytes of plain data.
            let reduced: [i32; 4] = unsafe { core::mem::transmute(reduce(lanes(&values))) };
            for (a, r) in values.iter().zip(reduced) {
                assert!(r.abs() < Q, "a = {a}");
                assert_eq!(r.rem_euclid(Q), a.rem_euclid(Q), "a = {a}");
            }
            a += 4;
        }
    }
}
