//! FIPS 204 Algorithms 41, 42, and 45 with AVX2 intrinsics.
//!
//! Short NTT layers move their operands into whole vectors. Pointwise products
//! accumulate in 64-bit lanes so the row sum can be reduced once per coefficient.

#![allow(
    clippy::as_conversions,
    reason = "conversions between the signed and unsigned forms"
)]

use crate::algebra::{BaseField, Elem, NttPolynomial};
use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_add_epi64, _mm256_and_si256, _mm256_blend_epi32,
    _mm256_loadu_si256, _mm256_mul_epi32, _mm256_permute2x128_si256, _mm256_set1_epi32,
    _mm256_setzero_si256, _mm256_slli_epi32, _mm256_srai_epi32, _mm256_srli_epi64,
    _mm256_sub_epi32, _mm256_sub_epi64, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64,
    _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
};
use hybrid_array::{Array, typenum::U256};
use module_lattice::montgomery::MontgomeryField;

const Q: i32 = BaseField::MONTGOMERY.q();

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

/// `x * 2^32 mod q` in `(-q/2, q/2)`.
#[allow(clippy::cast_possible_truncation, reason = "the value is below q")]
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const fn to_montgomery(x: u64) -> i32 {
    let r = ((x << 32) % Q as u64) as i32;
    if r > (Q - 1) / 2 { r - Q } else { r }
}

/// `zeta^BitRev8(i) * 2^32 mod q`, centered, for the FIPS 204 `zeta = 1753`.
#[allow(clippy::cast_possible_truncation, reason = "the index is below 256")]
const ZETAS: [i32; 256] = {
    let mut out = [0; 256];
    let mut i = 0;
    while i < 256 {
        out[i] = to_montgomery(power(1753, (i as u8).reverse_bits()));
        i += 1;
    }
    out
};

/// `256^-1 * 2^32 mod q`, the final scaling of `NTT^-1` in Montgomery form.
#[cfg(test)]
const INVERSE_256: i32 = to_montgomery(8_347_681);

/// `256^-1 * R * 2^32 mod q` for `R = 2^32`, the final scaling of `NTT^-1` for an input of
/// `s / R` in Montgomery form.
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const INVERSE_256_R: i32 =
    to_montgomery(8_347_681 * BaseField::MONTGOMERY.r_mod_q() as u64 % Q as u64);

/// Coefficients in vectors of eight.
type Vectors = [__m256i; 32];

/// A factor in Montgomery form and its product with `q^-1 mod 2^32`, in every lane.
#[derive(Clone, Copy)]
struct Factor {
    zeta: __m256i,
    zeta_qinv: __m256i,
}

impl Factor {
    /// Repeats the factor `zeta` in every lane.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn splat(zeta: i32) -> Self {
        Self {
            zeta: _mm256_set1_epi32(zeta),
            zeta_qinv: _mm256_set1_epi32(zeta.wrapping_mul(QINV)),
        }
    }
}

/// Factors of a layer shorter than a vector, for one pair of vectors each.
struct Lanes {
    zeta: [[i32; 8]; 16],
    zeta_qinv: [[i32; 8]; 16],
}

impl Lanes {
    /// Takes the factors from `first` on, each for `repeat` lanes: upwards, or downwards and
    /// negated.
    #[allow(clippy::integer_division_remainder_used, reason = "constant")]
    const fn new(first: usize, repeat: usize, is_inverse: bool) -> Self {
        let mut out = Self {
            zeta: [[0; 8]; 16],
            zeta_qinv: [[0; 8]; 16],
        };
        let mut pair = 0;
        while pair < 16 {
            let mut lane = 0;
            while lane < 8 {
                let offset = pair * (8 / repeat) + lane / repeat;
                let zeta = if is_inverse {
                    -ZETAS[first - offset]
                } else {
                    ZETAS[first + offset]
                };
                out.zeta[pair][lane] = zeta;
                out.zeta_qinv[pair][lane] = zeta.wrapping_mul(QINV);
                lane += 1;
            }
            pair += 1;
        }
        out
    }

    /// Returns the factors of pair `i`.
    #[allow(unsafe_code, reason = "loads from references")]
    #[inline]
    #[target_feature(enable = "avx2")]
    fn factor(&self, i: usize) -> Factor {
        // SAFETY: each reference is valid for eight values.
        unsafe {
            Factor {
                zeta: _mm256_loadu_si256(self.zeta[i].as_ptr().cast()),
                zeta_qinv: _mm256_loadu_si256(self.zeta_qinv[i].as_ptr().cast()),
            }
        }
    }
}

const NTT_LEN_4: Lanes = Lanes::new(32, 4, false);
const NTT_LEN_2: Lanes = Lanes::new(64, 2, false);
const NTT_LEN_1: Lanes = Lanes::new(128, 1, false);
const NTT_INVERSE_LEN_1: Lanes = Lanes::new(255, 1, true);
const NTT_INVERSE_LEN_2: Lanes = Lanes::new(127, 2, true);
const NTT_INVERSE_LEN_4: Lanes = Lanes::new(63, 4, true);

#[allow(unsafe_code, reason = "reinterprets plain data")]
#[allow(clippy::cast_possible_wrap, reason = "the value is below q")]
fn load(input: &Array<Elem, U256>) -> Vectors {
    let f: [i32; 256] = core::array::from_fn(|i| input[i].0 as i32);
    // SAFETY: both types are 1024 bytes without padding, and every bit pattern is valid. The
    // lanes of a vector are in memory order.
    unsafe { core::mem::transmute(f) }
}

/// Maps `(-q, q)` to `[0, q)` and writes the values to `out`.
#[allow(unsafe_code, reason = "reinterprets plain data")]
#[allow(clippy::cast_sign_loss, reason = "the values are in [0, q)")]
#[inline]
#[target_feature(enable = "avx2")]
fn store(mut v: Vectors, out: &mut Array<Elem, U256>) {
    let q = _mm256_set1_epi32(Q);
    for x in &mut v {
        *x = _mm256_add_epi32(*x, _mm256_and_si256(_mm256_srai_epi32::<31>(*x), q));
    }
    // SAFETY: both types are 1024 bytes without padding, and every bit pattern is valid. The
    // lanes of a vector are in memory order.
    let f: [i32; 256] = unsafe { core::mem::transmute(v) };
    for (out, x) in out.iter_mut().zip(f) {
        *out = Elem::new(x as u32);
    }
}

/// `multiply` of the portable code on eight values.
///
/// A 64-bit product exists for every other lane only, so the odd lanes move down first.
#[inline]
#[target_feature(enable = "avx2")]
fn multiply(a: __m256i, b: Factor) -> __m256i {
    let q = _mm256_set1_epi32(Q);
    let high = |a, zeta, zeta_qinv| {
        let t = _mm256_mul_epi32(a, zeta_qinv);
        _mm256_sub_epi64(_mm256_mul_epi32(a, zeta), _mm256_mul_epi32(t, q))
    };

    let even = high(a, b.zeta, b.zeta_qinv);
    let odd = high(
        _mm256_srli_epi64::<32>(a),
        _mm256_srli_epi64::<32>(b.zeta),
        _mm256_srli_epi64::<32>(b.zeta_qinv),
    );
    _mm256_blend_epi32::<0b1010_1010>(_mm256_srli_epi64::<32>(even), odd)
}

/// `reduce` of the portable code on eight values.
#[inline]
#[target_feature(enable = "avx2")]
fn reduce(a: __m256i) -> __m256i {
    let t = _mm256_srai_epi32::<23>(_mm256_add_epi32(a, _mm256_set1_epi32(1 << 22)));
    let tq = _mm256_sub_epi32(
        _mm256_add_epi32(_mm256_slli_epi32::<23>(t), t),
        _mm256_slli_epi32::<13>(t),
    );
    _mm256_sub_epi32(a, tq)
}

/// `(a + b * zeta, a - b * zeta)`. Values grow by less than `q`.
#[inline]
#[target_feature(enable = "avx2")]
fn butterfly(a: __m256i, b: __m256i, zeta: Factor) -> (__m256i, __m256i) {
    let t = multiply(b, zeta);
    (_mm256_add_epi32(a, t), _mm256_sub_epi32(a, t))
}

/// `(a + b, (a - b) * zeta)`. The sum at most doubles, and the product is in `(-q, q)`.
#[inline]
#[target_feature(enable = "avx2")]
fn inverse_butterfly(a: __m256i, b: __m256i, zeta: Factor) -> (__m256i, __m256i) {
    (
        _mm256_add_epi32(a, b),
        multiply(_mm256_sub_epi32(a, b), zeta),
    )
}

/// Swaps the high half of `a` with the low half of `b`. Its own inverse.
#[inline]
#[target_feature(enable = "avx2")]
fn swap_halves(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    (
        _mm256_permute2x128_si256::<0x20>(a, b),
        _mm256_permute2x128_si256::<0x31>(a, b),
    )
}

/// Swaps the odd pairs of `a` with the even pairs of `b`. Its own inverse.
#[inline]
#[target_feature(enable = "avx2")]
fn swap_pairs(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    (_mm256_unpacklo_epi64(a, b), _mm256_unpackhi_epi64(a, b))
}

/// Moves the even lanes of both halves of a [`swap_pairs`] result into `a` and the odd ones
/// into `b`.
#[inline]
#[target_feature(enable = "avx2")]
fn split_lanes(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    swap_pairs(_mm256_unpacklo_epi32(a, b), _mm256_unpackhi_epi32(a, b))
}

/// Interleaves the lanes of `a` and `b` into memory order, after [`swap_halves`].
#[inline]
#[target_feature(enable = "avx2")]
fn interleave_lanes(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    (_mm256_unpacklo_epi32(a, b), _mm256_unpackhi_epi32(a, b))
}

/// The factor of block `j` of the NTT layer with `blocks` blocks.
#[inline]
#[target_feature(enable = "avx2")]
fn zeta(blocks: usize, j: usize) -> Factor {
    Factor::splat(ZETAS[blocks + j])
}

/// The factor of block `j` of the inverse NTT layer with `blocks` blocks.
#[inline]
#[target_feature(enable = "avx2")]
fn inverse_zeta(blocks: usize, j: usize) -> Factor {
    Factor::splat(-ZETAS[2 * blocks - 1 - j])
}

/// One NTT layer on eight vectors, as `4 / WIDTH` blocks of `2 * WIDTH` vectors, of which the
/// first is block `j` of the layer with `blocks` blocks.
///
/// Every butterfly is written out, because the compiler keeps a loop over the vectors in memory.
#[inline]
#[target_feature(enable = "avx2")]
fn ntt_layer<const WIDTH: usize>(x: &mut [__m256i; 8], blocks: usize, j: usize) {
    let [x0, x1, x2, x3, x4, x5, x6, x7] = *x;
    *x = match WIDTH {
        4 => {
            let zeta = zeta(blocks, j);
            let (x0, x4) = butterfly(x0, x4, zeta);
            let (x1, x5) = butterfly(x1, x5, zeta);
            let (x2, x6) = butterfly(x2, x6, zeta);
            let (x3, x7) = butterfly(x3, x7, zeta);
            [x0, x1, x2, x3, x4, x5, x6, x7]
        }
        2 => {
            let (lo, hi) = (zeta(blocks, j), zeta(blocks, j + 1));
            let (x0, x2) = butterfly(x0, x2, lo);
            let (x1, x3) = butterfly(x1, x3, lo);
            let (x4, x6) = butterfly(x4, x6, hi);
            let (x5, x7) = butterfly(x5, x7, hi);
            [x0, x1, x2, x3, x4, x5, x6, x7]
        }
        _ => {
            let (x0, x1) = butterfly(x0, x1, zeta(blocks, j));
            let (x2, x3) = butterfly(x2, x3, zeta(blocks, j + 1));
            let (x4, x5) = butterfly(x4, x5, zeta(blocks, j + 2));
            let (x6, x7) = butterfly(x6, x7, zeta(blocks, j + 3));
            [x0, x1, x2, x3, x4, x5, x6, x7]
        }
    };
}

/// The inverse of [`ntt_layer`].
#[inline]
#[target_feature(enable = "avx2")]
fn ntt_inverse_layer<const WIDTH: usize>(x: &mut [__m256i; 8], blocks: usize, j: usize) {
    let [x0, x1, x2, x3, x4, x5, x6, x7] = *x;
    *x = match WIDTH {
        4 => {
            let zeta = inverse_zeta(blocks, j);
            let (x0, x4) = inverse_butterfly(x0, x4, zeta);
            let (x1, x5) = inverse_butterfly(x1, x5, zeta);
            let (x2, x6) = inverse_butterfly(x2, x6, zeta);
            let (x3, x7) = inverse_butterfly(x3, x7, zeta);
            [x0, x1, x2, x3, x4, x5, x6, x7]
        }
        2 => {
            let (lo, hi) = (inverse_zeta(blocks, j), inverse_zeta(blocks, j + 1));
            let (x0, x2) = inverse_butterfly(x0, x2, lo);
            let (x1, x3) = inverse_butterfly(x1, x3, lo);
            let (x4, x6) = inverse_butterfly(x4, x6, hi);
            let (x5, x7) = inverse_butterfly(x5, x7, hi);
            [x0, x1, x2, x3, x4, x5, x6, x7]
        }
        _ => {
            let (x0, x1) = inverse_butterfly(x0, x1, inverse_zeta(blocks, j));
            let (x2, x3) = inverse_butterfly(x2, x3, inverse_zeta(blocks, j + 1));
            let (x4, x5) = inverse_butterfly(x4, x5, inverse_zeta(blocks, j + 2));
            let (x6, x7) = inverse_butterfly(x6, x7, inverse_zeta(blocks, j + 3));
            [x0, x1, x2, x3, x4, x5, x6, x7]
        }
    };
}

/// Algorithm 41: `NTT`.
// Each pass keeps eight vectors in registers for several layers, as the s2n-bignum routine
// does, so every coefficient is loaded and stored twice.
#[target_feature(enable = "avx2")]
pub(super) fn ntt(input: &Array<Elem, U256>, out: &mut Array<Elem, U256>) {
    let mut v = load(input);

    // Eight layers take canonical values to below `9q < 2^31`.
    for offset in 0..4 {
        let mut x: [_; 8] = core::array::from_fn(|m| v[offset + 4 * m]);
        ntt_layer::<4>(&mut x, 1, 0);
        ntt_layer::<2>(&mut x, 2, 0);
        ntt_layer::<1>(&mut x, 4, 0);
        for (m, x) in x.into_iter().enumerate() {
            v[offset + 4 * m] = x;
        }
    }

    for (j, block) in v.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut x = *block;
        ntt_layer::<2>(&mut x, 8, 2 * j);
        ntt_layer::<1>(&mut x, 16, 4 * j);

        for pair in 0..4 {
            let i = 4 * j + pair;
            let (a, b) = swap_halves(x[2 * pair], x[2 * pair + 1]);
            let (a, b) = butterfly(a, b, NTT_LEN_4.factor(i));

            let (a, b) = swap_pairs(a, b);
            let (a, b) = butterfly(a, b, NTT_LEN_2.factor(i));

            let (a, b) = split_lanes(a, b);
            let (a, b) = butterfly(a, b, NTT_LEN_1.factor(i));

            let (a, b) = interleave_lanes(a, b);
            let (a, b) = swap_halves(a, b);
            (block[2 * pair], block[2 * pair + 1]) = (reduce(a), reduce(b));
        }
    }

    store(v, out);
}

/// Algorithm 42: `NTT^-1`.
#[cfg(test)]
#[target_feature(enable = "avx2")]
pub(super) fn ntt_inverse(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    let mut out = Array::default();
    ntt_inverse_vectors(load(input), INVERSE_256, &mut out);
    out
}

/// Apply Algorithm 42 to values in `(-q, q)`, with `scale` as the final scaling, and write the
/// result to `out`.
#[inline]
#[target_feature(enable = "avx2")]
fn ntt_inverse_vectors(mut v: Vectors, scale: i32, out: &mut Array<Elem, U256>) {
    // Eight layers take values in `(-q, q)` to at most `256 (q - 1) < 2^31` in magnitude.
    for (j, block) in v.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut x = [_mm256_set1_epi32(0); 8];
        for pair in 0..4 {
            let i = 4 * j + pair;
            let (a, b) = swap_halves(block[2 * pair], block[2 * pair + 1]);
            let (a, b) = swap_pairs(a, b);
            let (a, b) = split_lanes(a, b);
            let (a, b) = inverse_butterfly(a, b, NTT_INVERSE_LEN_1.factor(i));

            let (a, b) = interleave_lanes(a, b);
            let (a, b) = swap_pairs(a, b);
            let (a, b) = inverse_butterfly(a, b, NTT_INVERSE_LEN_2.factor(i));

            let (a, b) = swap_pairs(a, b);
            let (a, b) = inverse_butterfly(a, b, NTT_INVERSE_LEN_4.factor(i));

            (x[2 * pair], x[2 * pair + 1]) = swap_halves(a, b);
        }

        ntt_inverse_layer::<1>(&mut x, 16, 4 * j);
        ntt_inverse_layer::<2>(&mut x, 8, 2 * j);
        *block = x;
    }

    let scale = Factor::splat(scale);
    for offset in 0..4 {
        let mut x: [_; 8] = core::array::from_fn(|m| v[offset + 4 * m]);
        ntt_inverse_layer::<1>(&mut x, 4, 0);
        ntt_inverse_layer::<2>(&mut x, 2, 0);
        ntt_inverse_layer::<4>(&mut x, 1, 0);
        for (m, x) in x.into_iter().enumerate() {
            v[offset + 4 * m] = multiply(x, scale);
        }
    }

    store(v, out);
}

/// Coefficients `8 * i` to `8 * i + 7`.
#[allow(unsafe_code, reason = "loads from a reference")]
#[allow(clippy::cast_possible_wrap, reason = "the value is below q")]
#[inline]
#[target_feature(enable = "avx2")]
fn coefficients(f: &NttPolynomial, i: usize) -> __m256i {
    let lanes: [i32; 8] = core::array::from_fn(|j| f.0[8 * i + j].0 as i32);
    // SAFETY: the reference is valid for eight values.
    unsafe { _mm256_loadu_si256(lanes.as_ptr().cast()) }
}

/// The products of the even lanes and of the odd lanes, at 64 bits.
#[inline]
#[target_feature(enable = "avx2")]
fn widening_multiply(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    (
        _mm256_mul_epi32(a, b),
        _mm256_mul_epi32(_mm256_srli_epi64::<32>(a), _mm256_srli_epi64::<32>(b)),
    )
}

/// `a / R mod q` in `(-q, q)` for the even and the odd lanes `a` of eight 64-bit values with
/// `|a| < 2^31 q`.
#[inline]
#[target_feature(enable = "avx2")]
fn montgomery_reduce(even: __m256i, odd: __m256i) -> __m256i {
    let q = _mm256_set1_epi32(Q);
    let qinv = _mm256_set1_epi32(QINV);
    let quotient = |a: __m256i| _mm256_sub_epi64(a, _mm256_mul_epi32(_mm256_mul_epi32(a, qinv), q));
    _mm256_blend_epi32::<0b1010_1010>(_mm256_srli_epi64::<32>(quotient(even)), quotient(odd))
}

/// Accumulate `s = sum_j a[j] * b[j]` over a row of at most 256 terms, optionally subtract
/// `c * d`, and reduce to `s / R mod q` in `(-q, q)` for R = 2^32.
#[inline]
#[target_feature(enable = "avx2")]
fn dot_minus_montgomery(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
) -> Vectors {
    let mut v: Vectors = [_mm256_setzero_si256(); 32];
    for (i, v) in v.iter_mut().enumerate() {
        let (mut even, mut odd) = (_mm256_setzero_si256(), _mm256_setzero_si256());
        for (a, b) in a.iter().zip(b) {
            let term = widening_multiply(coefficients(a, i), coefficients(b, i));
            even = _mm256_add_epi64(even, term.0);
            odd = _mm256_add_epi64(odd, term.1);
        }
        if let Some((c, d)) = minus {
            let term = widening_multiply(coefficients(c, i), coefficients(d, i));
            even = _mm256_sub_epi64(even, term.0);
            odd = _mm256_sub_epi64(odd, term.1);
        }

        *v = montgomery_reduce(even, odd);
    }
    v
}

/// FIPS 204 Algorithm 45 over a row of at most 256 terms. Accumulate
/// `sum_j a[j] * b[j]` and optionally subtract `c * d` before reduction.
#[target_feature(enable = "avx2")]
pub(super) fn dot_minus(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
) -> NttPolynomial {
    let r2 = Factor::splat(BaseField::MONTGOMERY.r2());
    let mut v = dot_minus_montgomery(a, b, minus);
    for v in &mut v {
        // For R = 2^32, reducing the sum s gives s/R mod q. Montgomery
        // multiplication by R^2 restores (s/R) * R^2 / R = s mod q.
        *v = multiply(*v, r2);
    }
    let mut out = NttPolynomial::default();
    store(v, &mut out.0);
    out
}

/// Apply Algorithm 42 to the row sum `s` of [`dot_minus`] and write the result to `out`. Its
/// final scaling restores `s` from `s / R`.
#[target_feature(enable = "avx2")]
pub(super) fn dot_minus_ntt_inverse(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
    out: &mut Array<Elem, U256>,
) {
    ntt_inverse_vectors(dot_minus_montgomery(a, b, minus), INVERSE_256_R, out);
}

#[cfg(test)]
#[allow(unsafe_code, reason = "tests")]
#[allow(clippy::cast_possible_truncation, reason = "tests")]
#[allow(clippy::cast_possible_wrap, reason = "tests")]
mod tests {
    use super::*;
    use module_lattice::montgomery::fqmul;

    fn lanes(v: __m256i) -> [i32; 8] {
        // SAFETY: both types are 32 bytes of plain data.
        unsafe { core::mem::transmute(v) }
    }

    #[target_feature(enable = "avx2")]
    fn check_multiply(inputs: impl Iterator<Item = i32>, zeta: i32) {
        let factor = Factor::splat(zeta);
        let mut inputs = inputs.peekable();
        while inputs.peek().is_some() {
            let values: [i32; 8] = core::array::from_fn(|_| inputs.next().unwrap_or(0));
            // SAFETY: the reference is valid for eight values.
            let a = unsafe { _mm256_loadu_si256(values.as_ptr().cast()) };
            for (a, r) in values.iter().zip(lanes(multiply(a, factor))) {
                assert_eq!(
                    r,
                    fqmul::<BaseField>(*a, zeta, zeta.wrapping_mul(QINV)),
                    "a = {a}"
                );
            }
        }
    }

    #[test]
    fn multiply_matches_the_portable_code() {
        if !super::super::avx2_cpuid::get() {
            return;
        }

        let bound = 256 * Q;
        let spread = (-bound..=bound).step_by(4093);
        let edges = [-bound, -Q, -1, 0, 1, Q, bound];
        for zeta in ZETAS.into_iter().chain([INVERSE_256]) {
            for zeta in [zeta, -zeta] {
                // SAFETY: the CPU supports AVX2.
                unsafe { check_multiply(spread.clone().chain(edges), zeta) };
            }
        }

        let largest = ZETAS.into_iter().max().unwrap();
        // SAFETY: the CPU supports AVX2.
        unsafe { check_multiply(-bound..=bound, largest) };
    }

    #[test]
    fn multiply_takes_each_lane_from_its_factor() {
        if !super::super::avx2_cpuid::get() {
            return;
        }

        let values: [i32; 8] = core::array::from_fn(|i| 1_000_003 * (i as i32 - 4));
        for table in [
            &NTT_LEN_4,
            &NTT_LEN_2,
            &NTT_LEN_1,
            &NTT_INVERSE_LEN_1,
            &NTT_INVERSE_LEN_2,
            &NTT_INVERSE_LEN_4,
        ] {
            for pair in 0..16 {
                // SAFETY: the CPU supports AVX2, and the reference is valid for eight values.
                let product = unsafe {
                    let a = _mm256_loadu_si256(values.as_ptr().cast());
                    lanes(multiply(a, table.factor(pair)))
                };
                for lane in 0..8 {
                    let expected = fqmul::<BaseField>(
                        values[lane],
                        table.zeta[pair][lane],
                        table.zeta_qinv[pair][lane],
                    );
                    assert_eq!(product[lane], expected);
                }
            }
        }
    }

    #[test]
    #[allow(clippy::integer_division_remainder_used, reason = "public test inputs")]
    fn ntt_inverse_of_signed_values() {
        if !super::super::avx2_cpuid::get() {
            return;
        }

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
            // SAFETY: the CPU supports AVX2, and both types are 1024 bytes of plain data.
            let expected = unsafe {
                ntt_inverse_vectors(
                    core::mem::transmute::<[i32; 256], Vectors>(input),
                    INVERSE_256,
                    &mut inverse,
                );
                ntt_inverse(&canonical)
            };
            assert_eq!(inverse, expected);
        }
    }

    #[test]
    fn reduce_matches_the_portable_code() {
        if !super::super::avx2_cpuid::get() {
            return;
        }

        let bound = 9 * Q;
        let mut a = -bound;
        while a <= bound {
            let values: [i32; 8] = core::array::from_fn(|i| (a + i as i32).min(bound));
            // SAFETY: the CPU supports AVX2, and the reference is valid for eight values.
            let reduced = unsafe { lanes(reduce(_mm256_loadu_si256(values.as_ptr().cast()))) };
            for (a, r) in values.iter().zip(reduced) {
                assert_eq!(r, <BaseField as MontgomeryField>::reduce(*a), "a = {a}");
            }
            a += 8;
        }
    }
}
