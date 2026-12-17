//! FIPS 204 Algorithms 41, 42, and 45 with NEON intrinsics.
//!
//! Twiddle factors are plain residues, and a product with one takes three instructions
//! (Becker, Hwang, Kannwischer, Yang and Yang, "Neon NTT", ePrint 2021/986). Pointwise products
//! accumulate in 64-bit lanes so the row sum can be reduced once per coefficient.

#![allow(
    clippy::as_conversions,
    reason = "conversions between the signed and unsigned forms"
)]

use crate::algebra::{BaseField, Elem, NttPolynomial};
use core::arch::aarch64::{
    int32x4_t, int64x2_t, vaddq_s32, vandq_s32, vdup_n_s32, vdupq_n_s32, vdupq_n_s64, vget_low_s32,
    vld1q_s32, vmlal_high_s32, vmlal_s32, vmlsl_high_s32, vmlsl_s32, vmlsq_s32, vmulq_s32,
    vqrdmulhq_s32, vreinterpretq_s32_s64, vreinterpretq_s64_s32, vrshrq_n_s32, vshrq_n_s32,
    vsubq_s32, vtrn1q_s32, vtrn1q_s64, vtrn2q_s32, vtrn2q_s64, vuzp1q_s32, vuzp2q_s32, vzip1q_s32,
    vzip2q_s32,
};
use hybrid_array::{Array, typenum::U256};
use module_lattice::{Field, montgomery::MontgomeryField};

const Q: i32 = BaseField::Q.cast_signed();

/// `q^-1 mod 2^32`.
const QINV: i32 = BaseField::MONTGOMERY.qinv();

/// `base^exponent mod q`.
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const fn power(base: u64, exponent: u8) -> u64 {
    let mut out = 1;
    let mut i = 0;
    while i < exponent {
        out = out * base % Q as u64;
        i += 1;
    }
    out
}

/// Coefficients in vectors of four.
type Vectors = [int32x4_t; 64];

/// A factor `b` in `[-(q-1)/2, (q-1)/2]` and `round(b * 2^31 / q)`.
#[derive(Clone, Copy)]
struct Factor {
    plain: i32,
    twisted: i32,
}

impl Factor {
    #[allow(
        clippy::cast_possible_truncation,
        reason = "both values are below 2^30"
    )]
    #[allow(clippy::cast_possible_wrap, reason = "the residue is below q")]
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const fn new(residue: u32) -> Self {
        let q = Q as i64;
        let plain = if residue as i64 > (q - 1) / 2 {
            residue as i64 - q
        } else {
            residue as i64
        };
        Self {
            plain: plain as i32,
            twisted: ((2 * plain * (1 << 31) + q).div_euclid(2 * q)) as i32,
        }
    }

    const fn negated(self) -> Self {
        Self {
            plain: -self.plain,
            twisted: -self.twisted,
        }
    }
}

/// `zeta^BitRev8(i) mod q` as factors, for the FIPS 204 `zeta = 1753`.
#[allow(clippy::cast_possible_truncation, reason = "the values are below 2^32")]
const ZETAS: [Factor; 256] = {
    let mut out = [Factor::new(0); 256];
    let mut i = 0;
    while i < 256 {
        out[i] = Factor::new(power(1753, (i as u8).reverse_bits()) as u32);
        i += 1;
    }
    out
};

/// `256^-1 mod q`, the final scaling of `NTT^-1`.
#[cfg(test)]
const INVERSE_256: Factor = Factor::new(8_347_681);

/// `R mod q` for `R = 2^32`, the correction of a Montgomery reduction.
const R: Factor = Factor::new(BaseField::MONTGOMERY.r_mod_q());

/// `256^-1 * R mod q`, the final scaling of `NTT^-1` for an input of `s / R`.
#[allow(clippy::cast_possible_truncation, reason = "the value is below q")]
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const INVERSE_256_R: Factor =
    Factor::new((8_347_681 * BaseField::MONTGOMERY.r_mod_q() as u64 % Q as u64) as u32);

/// Factors of a layer shorter than a vector, for one pair of vectors each.
struct Lanes {
    plain: [[i32; 4]; 32],
    twisted: [[i32; 4]; 32],
}

impl Lanes {
    /// Takes the factors from `first` on, each for `repeat` lanes: upwards, or downwards and
    /// negated.
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const fn new(first: usize, repeat: usize, is_inverse: bool) -> Self {
        let mut out = Self {
            plain: [[0; 4]; 32],
            twisted: [[0; 4]; 32],
        };
        let mut pair = 0;
        while pair < 32 {
            let mut lane = 0;
            while lane < 4 {
                let offset = pair * (4 / repeat) + lane / repeat;
                let zeta = if is_inverse {
                    ZETAS[first - offset].negated()
                } else {
                    ZETAS[first + offset]
                };
                out.plain[pair][lane] = zeta.plain;
                out.twisted[pair][lane] = zeta.twisted;
                lane += 1;
            }
            pair += 1;
        }
        out
    }
}

const NTT_LEN_2: Lanes = Lanes::new(64, 2, false);
const NTT_LEN_1: Lanes = Lanes::new(128, 1, false);
const NTT_INVERSE_LEN_1: Lanes = Lanes::new(255, 1, true);
const NTT_INVERSE_LEN_2: Lanes = Lanes::new(127, 2, true);

#[allow(unsafe_code, reason = "reinterprets plain data")]
#[allow(clippy::cast_possible_wrap, reason = "the value is below q")]
fn load(input: &Array<Elem, U256>) -> Vectors {
    let f: [i32; 256] = core::array::from_fn(|i| input[i].0 as i32);
    // SAFETY: both types are 1024 bytes without padding, and every bit pattern is valid. On a
    // little-endian target the lanes of a vector are in memory order.
    unsafe { core::mem::transmute(f) }
}

/// Maps `(-q, q)` to `[0, q)` and writes the values to `out`.
#[allow(unsafe_code, reason = "reinterprets plain data")]
#[allow(clippy::cast_sign_loss, reason = "the values are in [0, q)")]
#[inline]
#[target_feature(enable = "neon")]
fn store(mut v: Vectors, out: &mut Array<Elem, U256>) {
    for x in &mut v {
        *x = vaddq_s32(*x, vandq_s32(vshrq_n_s32::<31>(*x), vdupq_n_s32(Q)));
    }
    // SAFETY: both types are 1024 bytes without padding, and every bit pattern is valid. On a
    // little-endian target the lanes of a vector are in memory order.
    let f: [i32; 256] = unsafe { core::mem::transmute(v) };
    for (out, x) in out.iter_mut().zip(f) {
        *out = Elem::new(x as u32);
    }
}

#[allow(unsafe_code, reason = "loads from a reference")]
#[inline]
#[target_feature(enable = "neon")]
fn lanes(values: &[i32; 4]) -> int32x4_t {
    // SAFETY: the reference is valid for four values.
    unsafe { vld1q_s32(values.as_ptr()) }
}

/// `a * b mod q` in `(-q, q)`, for every `a`.
#[inline]
#[target_feature(enable = "neon")]
fn multiply(a: int32x4_t, plain: int32x4_t, twisted: int32x4_t) -> int32x4_t {
    let quotient = vqrdmulhq_s32(a, twisted);
    vmlsq_s32(vmulq_s32(a, plain), quotient, vdupq_n_s32(Q))
}

/// `a mod q` in `(-q, q)`.
#[inline]
#[target_feature(enable = "neon")]
fn reduce(a: int32x4_t) -> int32x4_t {
    vmlsq_s32(a, vrshrq_n_s32::<23>(a), vdupq_n_s32(Q))
}

/// `(a + b * zeta, a - b * zeta)`. Values grow by less than `q`.
#[inline]
#[target_feature(enable = "neon")]
fn butterfly(
    a: int32x4_t,
    b: int32x4_t,
    plain: int32x4_t,
    twisted: int32x4_t,
) -> (int32x4_t, int32x4_t) {
    let t = multiply(b, plain, twisted);
    (vaddq_s32(a, t), vsubq_s32(a, t))
}

/// `(a + b, (a - b) * zeta)`. The sum at most doubles, and the product is in `(-q, q)`.
#[inline]
#[target_feature(enable = "neon")]
fn inverse_butterfly(
    a: int32x4_t,
    b: int32x4_t,
    plain: int32x4_t,
    twisted: int32x4_t,
) -> (int32x4_t, int32x4_t) {
    (vaddq_s32(a, b), multiply(vsubq_s32(a, b), plain, twisted))
}

/// Swaps the high half of `a` with the low half of `b`. Its own inverse.
#[inline]
#[target_feature(enable = "neon")]
fn swap_halves(a: int32x4_t, b: int32x4_t) -> (int32x4_t, int32x4_t) {
    let (a, b) = (vreinterpretq_s64_s32(a), vreinterpretq_s64_s32(b));
    (
        vreinterpretq_s32_s64(vtrn1q_s64(a, b)),
        vreinterpretq_s32_s64(vtrn2q_s64(a, b)),
    )
}

/// The factor of block `j` of the NTT layer with `blocks` blocks.
#[inline]
#[target_feature(enable = "neon")]
fn zeta(blocks: usize, j: usize) -> (int32x4_t, int32x4_t) {
    let zeta = ZETAS[blocks + j];
    (vdupq_n_s32(zeta.plain), vdupq_n_s32(zeta.twisted))
}

/// The factor of block `j` of the inverse NTT layer with `blocks` blocks.
#[inline]
#[target_feature(enable = "neon")]
fn inverse_zeta(blocks: usize, j: usize) -> (int32x4_t, int32x4_t) {
    let zeta = ZETAS[2 * blocks - 1 - j].negated();
    (vdupq_n_s32(zeta.plain), vdupq_n_s32(zeta.twisted))
}

/// Three NTT layers on eight vectors held in registers: the layers with `blocks`, `2 * blocks`
/// and `4 * blocks` blocks, of which `x` spans block `j` of the first.
#[inline]
#[target_feature(enable = "neon")]
fn ntt_layers(x: &mut [int32x4_t; 8], blocks: usize, j: usize) {
    let z = zeta(blocks, j);
    for m in 0..4 {
        (x[m], x[m + 4]) = butterfly(x[m], x[m + 4], z.0, z.1);
    }
    for half in 0..2 {
        let z = zeta(2 * blocks, 2 * j + half);
        for m in 4 * half..4 * half + 2 {
            (x[m], x[m + 2]) = butterfly(x[m], x[m + 2], z.0, z.1);
        }
    }
    for quarter in 0..4 {
        let z = zeta(4 * blocks, 4 * j + quarter);
        let m = 2 * quarter;
        (x[m], x[m + 1]) = butterfly(x[m], x[m + 1], z.0, z.1);
    }
}

/// The inverse of [`ntt_layers`].
#[inline]
#[target_feature(enable = "neon")]
fn ntt_inverse_layers(x: &mut [int32x4_t; 8], blocks: usize, j: usize) {
    for quarter in 0..4 {
        let z = inverse_zeta(4 * blocks, 4 * j + quarter);
        let m = 2 * quarter;
        (x[m], x[m + 1]) = inverse_butterfly(x[m], x[m + 1], z.0, z.1);
    }
    for half in 0..2 {
        let z = inverse_zeta(2 * blocks, 2 * j + half);
        for m in 4 * half..4 * half + 2 {
            (x[m], x[m + 2]) = inverse_butterfly(x[m], x[m + 2], z.0, z.1);
        }
    }
    let z = inverse_zeta(blocks, j);
    for m in 0..4 {
        (x[m], x[m + 4]) = inverse_butterfly(x[m], x[m + 4], z.0, z.1);
    }
}

/// Algorithm 41: `NTT`.
#[allow(unsafe_code, reason = "NEON is part of the target")]
pub(super) fn ntt(input: &Array<Elem, U256>, out: &mut Array<Elem, U256>) {
    // SAFETY: this module is compiled only with NEON in the target features.
    unsafe { ntt_neon(input, out) }
}

// Each pass keeps eight vectors in registers for several layers, as the s2n-bignum routine
// does, so every coefficient is loaded and stored twice.
#[target_feature(enable = "neon")]
fn ntt_neon(input: &Array<Elem, U256>, out: &mut Array<Elem, U256>) {
    let mut v = load(input);

    // Eight layers take canonical values to below `9q < 2^31`.
    for offset in 0..8 {
        let mut x: [_; 8] = core::array::from_fn(|m| v[offset + 8 * m]);
        ntt_layers(&mut x, 1, 0);
        for (m, x) in x.into_iter().enumerate() {
            v[offset + 8 * m] = x;
        }
    }

    for (j, block) in v.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        ntt_layers(block, 8, j);

        for (pair, out) in block.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            let i = 4 * j + pair;
            let (a, b) = swap_halves(out[0], out[1]);
            let zeta = (lanes(&NTT_LEN_2.plain[i]), lanes(&NTT_LEN_2.twisted[i]));
            let (a, b) = butterfly(a, b, zeta.0, zeta.1);

            let (a, b) = (vtrn1q_s32(a, b), vtrn2q_s32(a, b));
            let zeta = (lanes(&NTT_LEN_1.plain[i]), lanes(&NTT_LEN_1.twisted[i]));
            let (a, b) = butterfly(a, b, zeta.0, zeta.1);

            out[0] = reduce(vzip1q_s32(a, b));
            out[1] = reduce(vzip2q_s32(a, b));
        }
    }

    store(v, out);
}

/// Algorithm 42: `NTT^-1`.
#[cfg(test)]
#[allow(unsafe_code, reason = "NEON is part of the target")]
pub(super) fn ntt_inverse(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    // SAFETY: this module is compiled only with NEON in the target features.
    unsafe { ntt_inverse_neon(input) }
}

#[cfg(test)]
#[target_feature(enable = "neon")]
fn ntt_inverse_neon(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    let mut out = Array::default();
    ntt_inverse_vectors(load(input), INVERSE_256, &mut out);
    out
}

/// Apply Algorithm 42 to values in `(-q, q)`, with `scale` as the final scaling, and write the
/// result to `out`.
#[inline]
#[target_feature(enable = "neon")]
fn ntt_inverse_vectors(mut v: Vectors, scale: Factor, out: &mut Array<Elem, U256>) {
    // Eight layers take values in `(-q, q)` to at most `256 (q - 1) < 2^31` in magnitude.
    for (j, block) in v.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        for (pair, out) in block.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            let i = 4 * j + pair;
            let (a, b) = (vuzp1q_s32(out[0], out[1]), vuzp2q_s32(out[0], out[1]));
            let zeta = (
                lanes(&NTT_INVERSE_LEN_1.plain[i]),
                lanes(&NTT_INVERSE_LEN_1.twisted[i]),
            );
            let (a, b) = inverse_butterfly(a, b, zeta.0, zeta.1);

            let (a, b) = (vtrn1q_s32(a, b), vtrn2q_s32(a, b));
            let zeta = (
                lanes(&NTT_INVERSE_LEN_2.plain[i]),
                lanes(&NTT_INVERSE_LEN_2.twisted[i]),
            );
            let (a, b) = inverse_butterfly(a, b, zeta.0, zeta.1);

            (out[0], out[1]) = swap_halves(a, b);
        }

        ntt_inverse_layers(block, 8, j);
    }

    let scale = (vdupq_n_s32(scale.plain), vdupq_n_s32(scale.twisted));
    for offset in 0..8 {
        let mut x: [_; 8] = core::array::from_fn(|m| v[offset + 8 * m]);
        ntt_inverse_layers(&mut x, 1, 0);
        for (m, x) in x.into_iter().enumerate() {
            v[offset + 8 * m] = multiply(x, scale.0, scale.1);
        }
    }

    store(v, out);
}

/// Load coefficients `4 * i` to `4 * i + 3`.
#[allow(clippy::cast_possible_wrap, reason = "the value is below q")]
#[inline]
#[target_feature(enable = "neon")]
fn coefficients(f: &NttPolynomial, i: usize) -> int32x4_t {
    lanes(&core::array::from_fn(|j| f.0[4 * i + j].0 as i32))
}

/// Reduce four 64-bit values `a` with `|a| < 2^31 q`, as low and high lanes, to `a / R mod q` in
/// `(-q, q)`.
#[inline]
#[target_feature(enable = "neon")]
fn montgomery_reduce(low: int64x2_t, high: int64x2_t) -> int32x4_t {
    let low_halves = vuzp1q_s32(vreinterpretq_s32_s64(low), vreinterpretq_s32_s64(high));
    // `a - t q` is a multiple of `R` below `2^32 q` in magnitude, since `|t q| <= 2^31 q`.
    let t = vmulq_s32(low_halves, vdupq_n_s32(QINV));
    let low = vmlsl_s32(low, vget_low_s32(t), vdup_n_s32(Q));
    let high = vmlsl_high_s32(high, t, vdupq_n_s32(Q));
    vuzp2q_s32(vreinterpretq_s32_s64(low), vreinterpretq_s32_s64(high))
}

/// Accumulate `s = sum_j a[j] * b[j]` over a row of at most 256 terms, optionally subtract
/// `c * d`, and reduce to `s / R mod q` in `(-q, q)` for R = 2^32.
#[inline]
#[target_feature(enable = "neon")]
fn dot_minus_montgomery(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
) -> Vectors {
    let mut v: Vectors = [vdupq_n_s32(0); 64];
    for (i, v) in v.iter_mut().enumerate() {
        let (mut low, mut high) = (vdupq_n_s64(0), vdupq_n_s64(0));
        for (a, b) in a.iter().zip(b) {
            let (a, b) = (coefficients(a, i), coefficients(b, i));
            low = vmlal_s32(low, vget_low_s32(a), vget_low_s32(b));
            high = vmlal_high_s32(high, a, b);
        }
        if let Some((c, d)) = minus {
            let (c, d) = (coefficients(c, i), coefficients(d, i));
            low = vmlsl_s32(low, vget_low_s32(c), vget_low_s32(d));
            high = vmlsl_high_s32(high, c, d);
        }

        *v = montgomery_reduce(low, high);
    }
    v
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
    let r = (vdupq_n_s32(R.plain), vdupq_n_s32(R.twisted));
    let mut v = dot_minus_montgomery(a, b, minus);
    for v in &mut v {
        // For R = 2^32, reducing the sum s gives s/R mod q. Multiplication
        // by R mod q restores s mod q.
        *v = multiply(*v, r.0, r.1);
    }
    let mut out = NttPolynomial::default();
    store(v, &mut out.0);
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
    unsafe { ntt_inverse_vectors(dot_minus_montgomery(a, b, minus), INVERSE_256_R, out) }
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
        let (plain, twisted) = (vdupq_n_s32(factor.plain), vdupq_n_s32(factor.twisted));
        let mut inputs = inputs.peekable();
        while inputs.peek().is_some() {
            let values: [i32; 4] = core::array::from_fn(|_| inputs.next().unwrap_or(0));
            let product = multiply(lanes(&values), plain, twisted);
            // SAFETY: both types are 16 bytes of plain data.
            let product = unsafe { core::mem::transmute::<int32x4_t, [i32; 4]>(product) };
            for (a, r) in values.iter().zip(product) {
                assert!(r.abs() < Q, "a = {a}");
                let expected = i64::from(*a) * i64::from(factor.plain);
                assert_eq!(
                    i64::from(r).rem_euclid(i64::from(Q)),
                    expected.rem_euclid(i64::from(Q)),
                    "a = {a}"
                );
            }
        }
    }

    #[test]
    fn multiply_every_input_by_the_extreme_factors() {
        let largest = ZETAS.iter().max_by_key(|zeta| zeta.plain).unwrap();
        let smallest = ZETAS.iter().min_by_key(|zeta| zeta.plain).unwrap();
        for factor in [*largest, *smallest] {
            // SAFETY: this module is compiled only with NEON in the target features.
            unsafe { check_multiply((0..=u32::MAX).map(u32::cast_signed), factor) };
        }
    }

    #[test]
    fn multiply_spread_inputs_by_every_factor() {
        let spread = (0..=u32::MAX).step_by(65_521).map(u32::cast_signed);
        let edges = [i32::MIN, i32::MIN + 1, -1, 0, 1, i32::MAX - 1, i32::MAX];
        for factor in ZETAS.iter().chain([&INVERSE_256]) {
            for factor in [*factor, factor.negated()] {
                // SAFETY: this module is compiled only with NEON in the target features.
                unsafe { check_multiply(spread.clone().chain(edges), factor) };
            }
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
            let mut inverse = Array::default();
            // SAFETY: this module is compiled only with NEON in the target features, and both
            // types are 1024 bytes of plain data.
            unsafe {
                ntt_inverse_vectors(
                    core::mem::transmute::<[i32; 256], Vectors>(input),
                    INVERSE_256,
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
