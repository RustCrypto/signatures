//! FIPS 204 Algorithms 41, 42, and 45 with AVX2 intrinsics.
//!
//! Each transform makes two passes with its vectors in registers. A factor fills a pair of lanes,
//! and the shortest layer runs inside vectors. Pointwise products accumulate in 64-bit lanes so
//! the row sum can be reduced once per coefficient.

#![allow(
    clippy::as_conversions,
    reason = "conversions between the signed and unsigned forms"
)]

use super::{BaseField, NttPolynomial};
use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_add_epi64, _mm256_blend_epi32, _mm256_castps_si256,
    _mm256_castsi256_ps, _mm256_movehdup_ps, _mm256_moveldup_ps, _mm256_mullo_epi32,
    _mm256_permute4x64_epi64, _mm256_set1_epi32, _mm256_setzero_si256, _mm256_srai_epi32,
    _mm256_srli_epi64, _mm256_sub_epi32, _mm256_sub_epi64,
};
use hybrid_array::{Array, typenum::U256};
use module_lattice::montgomery::MontgomeryField;
use module_lattice::simd::{
    MontgomeryFactor32,
    avx2::{
        self as simd, butterfly32 as butterfly, interleave_64 as swap_pairs,
        multiply_even32 as multiply_even, multiply32 as multiply, swap_halves,
        widening_multiply32 as widening_multiply,
    },
};

use core::arch::x86_64::_mm256_loadu_si256;

type Elem = crate::algebra::Elem;

const Q: i32 = BaseField::MONTGOMERY.q();

type Constant = MontgomeryFactor32<8_380_417>;
type Factor = simd::Factor32<8_380_417>;
type Factors = simd::PairedFactors32<8_380_417>;

/// `x * 2^32 mod q` in `(-q/2, q/2)`.
#[allow(clippy::cast_possible_truncation, reason = "the value is below q")]
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const fn to_montgomery(x: u64) -> i32 {
    let r = ((x << 32) % Q as u64) as i32;
    if r > (Q - 1) / 2 { r - Q } else { r }
}

/// `zeta^BitRev8(i) * 2^32 mod q`, centered, for the FIPS 204 `zeta = 1753`.
const ZETAS: [i32; 256] = *super::ZETAS.values();

/// `256^-1 mod q`, the final scaling of `NTT^-1`.
const INVERSE_256: u64 = 8_347_681;

/// The factor of the last layer of `NTT^-1` times `scale`, and `scale`, in Montgomery form.
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const fn scaling(scale: u64) -> (Constant, Constant) {
    // The last butterfly uses the negative of the first forward factor.
    let zeta = Q as u64 - module_lattice::montgomery::powers::<256>(Q as u64, 1753)[1];
    (
        Constant::from_montgomery(to_montgomery(zeta * scale % Q as u64)),
        Constant::from_montgomery(to_montgomery(scale)),
    )
}
const _: () = assert!(scaling(1).0.value() == -ZETAS[1]);

const SCALING: (Constant, Constant) = scaling(INVERSE_256);
const _: () = assert!(SCALING.1.value() == super::ZETAS.inverse_scale());

/// The same for `256^-1 * R` with `R = 2^32`, the scaling for an input of `s / R`.
#[allow(clippy::integer_division_remainder_used, reason = "constant")]
const SCALING_R: (Constant, Constant) =
    scaling(INVERSE_256 * BaseField::MONTGOMERY.r_mod_q() as u64 % Q as u64);

/// The factors of the layers of at least a vector, in the transform's order.
struct Splats {
    factors: [Constant; 32],
}

impl Splats {
    /// Takes the factors of the NTT, or their negatives for the inverse.
    const fn new(is_inverse: bool) -> Self {
        let mut out = Self {
            factors: [Constant::from_montgomery(0); 32],
        };
        let mut i = 0;
        while i < out.factors.len() {
            let zeta = if is_inverse { -ZETAS[i] } else { ZETAS[i] };
            out.factors[i] = Constant::from_montgomery(zeta);
            i += 1;
        }
        out
    }

    /// Returns factor `i` in every lane.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn factor(&self, i: usize) -> Factor {
        Factor::splat(self.factors[i])
    }
}

const NTT_SPLATS: Splats = Splats::new(false);
const NTT_INVERSE_SPLATS: Splats = Splats::new(true);

/// Factors of a layer shorter than a vector, for one vector or one pair of vectors each.
struct Lanes<const N: usize> {
    factors: [Factors; N],
}

impl<const N: usize> Lanes<N> {
    /// Takes for lane pair `l` of entry `i` the factor `per_entry * i + order[l]`
    /// places from `first`: upwards, or downwards and negated.
    const fn new(first: usize, per_entry: usize, order: [usize; 8], is_inverse: bool) -> Self {
        let mut out = Self {
            factors: [const { Factors::new([Constant::from_montgomery(0); 4]) }; N],
        };
        let mut entry = 0;
        while entry < N {
            let mut factors = [Constant::from_montgomery(0); 4];
            let mut pair = 0;
            while pair < 4 {
                assert!(order[2 * pair] == order[2 * pair + 1]);
                let offset = entry * per_entry + order[2 * pair];
                let zeta = if is_inverse {
                    -ZETAS[first - offset]
                } else {
                    ZETAS[first + offset]
                };
                factors[pair] = Constant::from_montgomery(zeta);
                pair += 1;
            }
            out.factors[entry] = Factors::new(factors);
            entry += 1;
        }
        out
    }

    /// Returns the factors of entry `i`.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn factor(&self, i: usize) -> Factor {
        self.factors[i].load()
    }
}

// The shuffles of the transforms leave the blocks of a layer in the lanes in these orders.
const NTT_LEN_4: Lanes<16> = Lanes::new(32, 2, [0, 0, 1, 1, 0, 0, 1, 1], false);
const NTT_LEN_2: Lanes<16> = Lanes::new(64, 4, [0, 0, 2, 2, 1, 1, 3, 3], false);
const NTT_LEN_1_LOW: Lanes<16> = Lanes::new(128, 8, [0, 0, 4, 4, 2, 2, 6, 6], false);
const NTT_LEN_1_HIGH: Lanes<16> = Lanes::new(128, 8, [1, 1, 5, 5, 3, 3, 7, 7], false);
const NTT_INVERSE_LEN_1: Lanes<32> = Lanes::new(255, 4, [0, 0, 1, 1, 2, 2, 3, 3], true);
const NTT_INVERSE_LEN_2: Lanes<16> = Lanes::new(127, 4, [0, 0, 2, 2, 1, 1, 3, 3], true);
const NTT_INVERSE_LEN_4: Lanes<16> = Lanes::new(63, 2, [0, 0, 1, 1, 0, 0, 1, 1], true);

/// Coefficients `8 * i` to `8 * i + 7`.
#[allow(unsafe_code, reason = "loads from a reference")]
#[allow(clippy::cast_possible_wrap, reason = "the value is below q")]
#[inline]
#[target_feature(enable = "avx2")]
fn coefficients(f: &Array<Elem, U256>, i: usize) -> __m256i {
    let lanes: [i32; 8] = core::array::from_fn(|j| f[8 * i + j].0 as i32);
    // SAFETY: the reference is valid for eight values.
    unsafe { _mm256_loadu_si256(lanes.as_ptr().cast()) }
}

/// Writes the lanes of `v` to coefficients `8 * i` to `8 * i + 7`.
#[allow(unsafe_code, reason = "reinterprets plain data")]
#[inline]
#[target_feature(enable = "avx2")]
fn write(out: &mut Array<Elem, U256>, i: usize, v: __m256i) {
    // SAFETY: both types are 32 bytes without padding, and every bit pattern is valid. The
    // lanes of a vector are in memory order.
    let lanes: [u32; 8] = unsafe { core::mem::transmute(v) };
    for (out, x) in out[8 * i..8 * i + 8].iter_mut().zip(lanes) {
        *out = Elem::new(x);
    }
}

/// Maps `(-q, q)` to `[0, q)`.
#[inline]
#[target_feature(enable = "avx2")]
fn canonical(a: __m256i) -> __m256i {
    simd::canonical32::<8_380_417>(a)
}

/// Copies the odd lanes to the even ones.
#[inline]
#[target_feature(enable = "avx2")]
fn odd_lanes(a: __m256i) -> __m256i {
    _mm256_castps_si256(_mm256_movehdup_ps(_mm256_castsi256_ps(a)))
}

/// `reduce` of the portable code on eight values.
#[inline]
#[target_feature(enable = "avx2")]
fn reduce(a: __m256i) -> __m256i {
    let t = _mm256_srai_epi32::<23>(_mm256_add_epi32(a, _mm256_set1_epi32(1 << 22)));
    _mm256_sub_epi32(a, _mm256_mullo_epi32(t, _mm256_set1_epi32(Q)))
}

/// `(a + b, (a - b) * zeta)`. The sum at most doubles.
#[inline]
#[target_feature(enable = "avx2")]
fn inverse_butterfly(a: __m256i, b: __m256i, zeta: Factor) -> (__m256i, __m256i) {
    simd::inverse_butterfly32::<8_380_417, false>(a, b, zeta)
}

/// Swaps the two middle pairs of `a`. Its own inverse.
#[inline]
#[target_feature(enable = "avx2")]
fn swap_middle(a: __m256i) -> __m256i {
    _mm256_permute4x64_epi64::<0b11_01_10_00>(a)
}

/// [`butterfly`] within each pair of lanes, of which the even one holds `a`.
#[inline]
#[target_feature(enable = "avx2")]
fn butterfly_adjacent(x: __m256i, zeta: Factor) -> __m256i {
    let t = multiply_even(odd_lanes(x), zeta);
    let a = _mm256_castps_si256(_mm256_moveldup_ps(_mm256_castsi256_ps(x)));
    // The pairs of the difference hold `(t, -t)`.
    _mm256_add_epi32(a, _mm256_sub_epi32(_mm256_srli_epi64::<32>(t), t))
}

/// [`inverse_butterfly`] within each pair of lanes, of which the even one holds `a`.
#[inline]
#[target_feature(enable = "avx2")]
fn inverse_butterfly_adjacent(x: __m256i, zeta: Factor) -> __m256i {
    let b = odd_lanes(x);
    let product = multiply_even(_mm256_sub_epi32(x, b), zeta);
    _mm256_blend_epi32::<0b1010_1010>(_mm256_add_epi32(x, b), product)
}

/// The factor of block `j` of the NTT layer with `blocks` blocks.
#[inline]
#[target_feature(enable = "avx2")]
fn zeta(blocks: usize, j: usize) -> Factor {
    NTT_SPLATS.factor(blocks + j)
}

/// The factor of block `j` of the inverse NTT layer with `blocks` blocks.
#[inline]
#[target_feature(enable = "avx2")]
fn inverse_zeta(blocks: usize, j: usize) -> Factor {
    NTT_INVERSE_SPLATS.factor(2 * blocks - 1 - j)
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

/// Runs the three shortest NTT layers on the vectors `2 i` and `2 i + 1`. Their middle pairs
/// come swapped and leave in memory order.
#[inline]
#[target_feature(enable = "avx2")]
fn ntt_short_layers(a: __m256i, b: __m256i, i: usize) -> (__m256i, __m256i) {
    let (a, b) = swap_pairs(a, b);
    let (a, b) = butterfly(a, b, NTT_LEN_4.factor(i));

    let (a, b) = swap_halves(a, b);
    let (a, b) = butterfly(a, b, NTT_LEN_2.factor(i));

    let a = butterfly_adjacent(a, NTT_LEN_1_LOW.factor(i));
    let b = butterfly_adjacent(b, NTT_LEN_1_HIGH.factor(i));
    swap_pairs(a, b)
}

/// The inverse of [`ntt_short_layers`].
#[inline]
#[target_feature(enable = "avx2")]
fn ntt_inverse_short_layers(a: __m256i, b: __m256i, i: usize) -> (__m256i, __m256i) {
    let a = inverse_butterfly_adjacent(a, NTT_INVERSE_LEN_1.factor(2 * i));
    let b = inverse_butterfly_adjacent(b, NTT_INVERSE_LEN_1.factor(2 * i + 1));

    let (a, b) = swap_pairs(a, b);
    let (a, b) = inverse_butterfly(a, b, NTT_INVERSE_LEN_2.factor(i));

    let (a, b) = swap_halves(a, b);
    let (a, b) = inverse_butterfly(a, b, NTT_INVERSE_LEN_4.factor(i));
    swap_pairs(a, b)
}

/// Algorithm 41: `NTT`.
// The first pass takes two layers on four vectors and the second six layers on eight, as the
// routine of mldsa-native does, so every coefficient is loaded and stored twice.
#[target_feature(enable = "avx2")]
pub(super) fn ntt(input: &Array<Elem, U256>, out: &mut Array<Elem, U256>) {
    // The compiler adds an instruction to every product with a factor it knows.
    let splats = core::hint::black_box(&NTT_SPLATS);
    let zetas = [splats.factor(1), splats.factor(2), splats.factor(3)];

    // Eight layers take canonical values to below `9q < 2^31`. The first pass swaps the two
    // middle pairs of every vector, and the shuffles of the short layers put them back.
    let columns: [[__m256i; 4]; 8] = core::array::from_fn(|offset| {
        let [x0, x1, x2, x3] =
            core::array::from_fn(|m| swap_middle(coefficients(input, offset + 8 * m)));
        let (x0, x2) = butterfly(x0, x2, zetas[0]);
        let (x1, x3) = butterfly(x1, x3, zetas[0]);
        let (x0, x1) = butterfly(x0, x1, zetas[1]);
        let (x2, x3) = butterfly(x2, x3, zetas[2]);
        [x0, x1, x2, x3]
    });

    for j in 0..4 {
        let mut x: [_; 8] = core::array::from_fn(|offset| columns[offset][j]);
        ntt_layer::<4>(&mut x, 4, j);
        ntt_layer::<2>(&mut x, 8, 2 * j);
        ntt_layer::<1>(&mut x, 16, 4 * j);

        let [x0, x1, x2, x3, x4, x5, x6, x7] = x;
        let (x0, x1) = ntt_short_layers(x0, x1, 4 * j);
        let (x2, x3) = ntt_short_layers(x2, x3, 4 * j + 1);
        let (x4, x5) = ntt_short_layers(x4, x5, 4 * j + 2);
        let (x6, x7) = ntt_short_layers(x6, x7, 4 * j + 3);
        for (m, x) in [x0, x1, x2, x3, x4, x5, x6, x7].into_iter().enumerate() {
            write(out, 8 * j + m, canonical(reduce(x)));
        }
    }
}

/// Algorithm 42: `NTT^-1`.
#[target_feature(enable = "avx2")]
pub(super) fn ntt_inverse(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    let mut out = Array::default();
    ntt_inverse_vectors(|i| coefficients(input, i), SCALING, &mut out);
    out
}

/// Apply Algorithm 42 to the 32 vectors of `octet`, values in `(-q, q)`, and write the result to
/// `out`. `scaling` holds the factors of the last layer for the final scaling wanted.
// The scaling is folded into the last layer, as in mldsa-native: its product half takes a
// scaled factor, and only its sum half is multiplied once more.
#[inline]
#[target_feature(enable = "avx2")]
fn ntt_inverse_vectors(
    octet: impl Fn(usize) -> __m256i,
    scaling: (Constant, Constant),
    out: &mut Array<Elem, U256>,
) {
    // Eight layers take values in `(-q, q)` to at most `256 (q - 1) < 2^31`, in the last layer,
    // whose halves both leave a product in `(-q, q)`. Middle pairs stay swapped between passes.
    let blocks: [[__m256i; 8]; 4] = core::array::from_fn(|j| {
        let (x0, x1) = ntt_inverse_short_layers(octet(8 * j), octet(8 * j + 1), 4 * j);
        let (x2, x3) = ntt_inverse_short_layers(octet(8 * j + 2), octet(8 * j + 3), 4 * j + 1);
        let (x4, x5) = ntt_inverse_short_layers(octet(8 * j + 4), octet(8 * j + 5), 4 * j + 2);
        let (x6, x7) = ntt_inverse_short_layers(octet(8 * j + 6), octet(8 * j + 7), 4 * j + 3);

        let mut x = [x0, x1, x2, x3, x4, x5, x6, x7];
        ntt_inverse_layer::<1>(&mut x, 16, 4 * j);
        ntt_inverse_layer::<2>(&mut x, 8, 2 * j);
        ntt_inverse_layer::<4>(&mut x, 4, j);
        x
    });

    // The compiler adds an instruction to every product with a factor it knows.
    let splats = core::hint::black_box(&NTT_INVERSE_SPLATS);
    let zetas = [splats.factor(3), splats.factor(2)];
    let scaling = core::hint::black_box(scaling);
    let (last, scale) = (Factor::splat(scaling.0), Factor::splat(scaling.1));
    for offset in 0..8 {
        let [x0, x1, x2, x3] = core::array::from_fn(|m| swap_middle(blocks[m][offset]));
        let (x0, x1) = inverse_butterfly(x0, x1, zetas[0]);
        let (x2, x3) = inverse_butterfly(x2, x3, zetas[1]);
        let (x0, x2) = inverse_butterfly(x0, x2, last);
        let (x1, x3) = inverse_butterfly(x1, x3, last);
        let (x0, x1) = (multiply(x0, scale), multiply(x1, scale));
        for (m, x) in [x0, x1, x2, x3].into_iter().enumerate() {
            write(out, offset + 8 * m, canonical(x));
        }
    }
}

/// `a / R mod q` in `(-q, q)` for the even and the odd lanes `a` of eight 64-bit values with
/// `|a| < 2^31 q`.
#[inline]
#[target_feature(enable = "avx2")]
fn montgomery_reduce(even: __m256i, odd: __m256i) -> __m256i {
    simd::montgomery_reduce32::<8_380_417>(even, odd)
}

/// Accumulate `s = sum_j a[j] * b[j]` over a row of at most 256 terms for coefficients `8 * i`
/// to `8 * i + 7`, optionally subtract `c * d`, and reduce to `s / R mod q` in `(-q, q)` for
/// R = 2^32.
#[inline]
#[target_feature(enable = "avx2")]
fn dot_minus_montgomery(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
    i: usize,
) -> __m256i {
    let (mut even, mut odd) = (_mm256_setzero_si256(), _mm256_setzero_si256());
    for (a, b) in a.iter().zip(b) {
        let term = widening_multiply(coefficients(&a.0, i), coefficients(&b.0, i));
        even = _mm256_add_epi64(even, term.0);
        odd = _mm256_add_epi64(odd, term.1);
    }
    if let Some((c, d)) = minus {
        let term = widening_multiply(coefficients(&c.0, i), coefficients(&d.0, i));
        even = _mm256_sub_epi64(even, term.0);
        odd = _mm256_sub_epi64(odd, term.1);
    }
    montgomery_reduce(even, odd)
}

/// FIPS 204 Algorithm 45 over a row of at most 256 terms. Accumulate
/// `sum_j a[j] * b[j]` and optionally subtract `c * d` before reduction.
#[target_feature(enable = "avx2")]
pub(super) fn dot_minus(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
) -> NttPolynomial {
    let r2 = Factor::splat(const { Constant::from_montgomery(BaseField::MONTGOMERY.r2()) });
    let mut out = NttPolynomial::default();
    for i in 0..32 {
        // For R = 2^32, reducing the sum s gives s/R mod q. Montgomery
        // multiplication by R^2 restores (s/R) * R^2 / R = s mod q.
        let sum = multiply(dot_minus_montgomery(a, b, minus, i), r2);
        write(&mut out.0, i, canonical(sum));
    }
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
    let mut sums = [_mm256_setzero_si256(); 32];
    for (i, sum) in sums.iter_mut().enumerate() {
        *sum = dot_minus_montgomery(a, b, minus, i);
    }
    ntt_inverse_vectors(|i| sums[i], SCALING_R, out);
}

#[cfg(test)]
#[allow(unsafe_code, reason = "tests")]
#[allow(clippy::cast_possible_truncation, reason = "tests")]
#[allow(clippy::cast_possible_wrap, reason = "tests")]
mod tests {
    use super::*;
    use module_lattice::montgomery::{MontgomeryField, fqmul};

    fn lanes(v: __m256i) -> [i32; 8] {
        // SAFETY: both types are 32 bytes of plain data.
        unsafe { core::mem::transmute(v) }
    }

    #[target_feature(enable = "avx2")]
    fn check_multiply(inputs: impl Iterator<Item = i32>, zeta: i32) {
        let factor = Factor::splat(Constant::from_montgomery(zeta));
        let mut inputs = inputs.peekable();
        while inputs.peek().is_some() {
            let values: [i32; 8] = core::array::from_fn(|_| inputs.next().unwrap_or(0));
            // SAFETY: the reference is valid for eight values.
            let a = unsafe { _mm256_loadu_si256(values.as_ptr().cast()) };
            for (a, r) in values.iter().zip(lanes(multiply(a, factor))) {
                assert_eq!(
                    r,
                    fqmul::<BaseField>(*a, zeta, BaseField::MONTGOMERY.qinv_multiple(zeta)),
                    "a = {a}"
                );
            }
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "exhaustive scan; run cargo test -p ml-dsa --release multiply_matches_the_portable_code"
    )]
    fn multiply_matches_the_portable_code() {
        if !super::super::avx2_cpuid::get() {
            return;
        }

        let bound = 256 * Q;
        let spread = (-bound..=bound).step_by(4093);
        let edges = [-bound, -Q, -1, 0, 1, Q, bound];
        let scalings = [SCALING.0, SCALING.1, SCALING_R.0, SCALING_R.1].map(Constant::value);
        for zeta in ZETAS.into_iter().chain(scalings) {
            for zeta in [zeta, -zeta] {
                // SAFETY: the CPU supports AVX2.
                unsafe { check_multiply(spread.clone().chain(edges), zeta) };
            }
        }

        let largest = ZETAS.into_iter().max().expect("256 factors");
        // SAFETY: the CPU supports AVX2.
        unsafe { check_multiply(-bound..=bound, largest) };
    }

    #[target_feature(enable = "avx2")]
    fn check_lanes<const N: usize>(table: &Lanes<N>) {
        let values: [i32; 8] = core::array::from_fn(|i| 1_000_003 * (i as i32 - 4));
        // SAFETY: the reference is valid for eight values.
        let a = unsafe { _mm256_loadu_si256(values.as_ptr().cast()) };
        for entry in 0..N {
            let product = lanes(multiply(a, table.factor(entry)));
            for lane in 0..8 {
                assert_eq!(
                    table.factors[entry].values()[lane],
                    table.factors[entry].values()[lane & !1]
                );
                let expected = fqmul::<BaseField>(
                    values[lane],
                    table.factors[entry].values()[lane],
                    table.factors[entry].qinv_multiples()[lane],
                );
                assert_eq!(product[lane], expected);
            }
        }
    }

    #[test]
    fn multiply_takes_each_lane_from_its_factor() {
        if !super::super::avx2_cpuid::get() {
            return;
        }

        // SAFETY: the CPU supports AVX2.
        unsafe {
            check_lanes(&NTT_LEN_4);
            check_lanes(&NTT_LEN_2);
            check_lanes(&NTT_LEN_1_LOW);
            check_lanes(&NTT_LEN_1_HIGH);
            check_lanes(&NTT_INVERSE_LEN_1);
            check_lanes(&NTT_INVERSE_LEN_2);
            check_lanes(&NTT_INVERSE_LEN_4);
        }
    }

    #[target_feature(enable = "avx2")]
    fn check_adjacent<const N: usize>(table: &Lanes<N>, is_inverse: bool) {
        let bound = if is_inverse { 128 * Q } else { 8 * Q };
        let values: [i32; 8] = [bound, -bound, -bound, bound, 0, 1, -1_000_003, 5 * Q - 7];
        // SAFETY: the reference is valid for eight values.
        let x = unsafe { _mm256_loadu_si256(values.as_ptr().cast()) };
        for entry in 0..N {
            let zeta = |lane: usize| {
                (
                    table.factors[entry].values()[lane],
                    table.factors[entry].qinv_multiples()[lane],
                )
            };
            let out = if is_inverse {
                lanes(inverse_butterfly_adjacent(x, table.factor(entry)))
            } else {
                lanes(butterfly_adjacent(x, table.factor(entry)))
            };
            for pair in 0..4 {
                let (a, b) = (values[2 * pair], values[2 * pair + 1]);
                let (zeta, zeta_qinv) = zeta(2 * pair);
                let expected = if is_inverse {
                    (
                        a.wrapping_add(b),
                        fqmul::<BaseField>(a.wrapping_sub(b), zeta, zeta_qinv),
                    )
                } else {
                    let t = fqmul::<BaseField>(b, zeta, zeta_qinv);
                    (a + t, a - t)
                };
                assert_eq!((out[2 * pair], out[2 * pair + 1]), expected);
            }
        }
    }

    #[test]
    fn adjacent_butterflies_match_the_portable_code() {
        if !super::super::avx2_cpuid::get() {
            return;
        }

        // SAFETY: the CPU supports AVX2.
        unsafe {
            check_adjacent(&NTT_LEN_1_LOW, false);
            check_adjacent(&NTT_LEN_1_HIGH, false);
            check_adjacent(&NTT_INVERSE_LEN_1, true);
        }
    }

    #[test]
    fn canonical_maps_both_ends() {
        if !super::super::avx2_cpuid::get() {
            return;
        }

        let values: [i32; 8] = [1 - Q, -(Q >> 1), -2, -1, 0, 1, Q >> 1, Q - 1];
        // SAFETY: the CPU supports AVX2, and the reference is valid for eight values.
        let mapped = unsafe { lanes(canonical(_mm256_loadu_si256(values.as_ptr().cast()))) };
        for (a, r) in values.iter().zip(mapped) {
            assert_eq!(r, a.rem_euclid(Q), "a = {a}");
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
            let mut inverse = Array::from_fn(|i| Elem::new(i as u32));
            // SAFETY: the CPU supports AVX2, and each reference is valid for eight values.
            let expected = unsafe {
                ntt_inverse_vectors(
                    |i| _mm256_loadu_si256(input[8 * i..8 * i + 8].as_ptr().cast()),
                    SCALING,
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
