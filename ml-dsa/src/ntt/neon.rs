//! Algorithms 41 and 42 with NEON intrinsics.
//!
//! Twiddle factors are plain residues, and a product with one takes three instructions
//! (Becker, Hwang, Kannwischer, Yang and Yang, "Neon NTT", ePrint 2021/986).

#![allow(
    clippy::as_conversions,
    reason = "conversions between the signed and unsigned forms"
)]

use crate::algebra::{BaseField, Elem};
use core::arch::aarch64::{
    int32x4_t, vaddq_s32, vandq_s32, vdupq_n_s32, vld1q_s32, vmlsq_s32, vmulq_s32, vqrdmulhq_s32,
    vreinterpretq_s32_s64, vreinterpretq_s64_s32, vrshrq_n_s32, vshrq_n_s32, vsubq_s32, vtrn1q_s32,
    vtrn1q_s64, vtrn2q_s32, vtrn2q_s64, vuzp1q_s32, vuzp2q_s32, vzip1q_s32, vzip2q_s32,
};
use hybrid_array::{Array, typenum::U256};
use module_lattice::Field;

const Q: i32 = BaseField::Q.cast_signed();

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
const INVERSE_256: Factor = Factor::new(8_347_681);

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

/// Maps `(-q, q)` to `[0, q)`.
#[allow(unsafe_code, reason = "reinterprets plain data")]
#[allow(clippy::cast_sign_loss, reason = "the values are in [0, q)")]
#[inline]
#[target_feature(enable = "neon")]
fn store(mut v: Vectors) -> Array<Elem, U256> {
    for x in &mut v {
        *x = vaddq_s32(*x, vandq_s32(vshrq_n_s32::<31>(*x), vdupq_n_s32(Q)));
    }
    // SAFETY: both types are 1024 bytes without padding, and every bit pattern is valid. On a
    // little-endian target the lanes of a vector are in memory order.
    let f: [i32; 256] = unsafe { core::mem::transmute(v) };
    Array::from_fn(|i| Elem::new(f[i] as u32))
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
pub(super) fn ntt(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    // SAFETY: this module is compiled only with NEON in the target features.
    unsafe { ntt_neon(input) }
}

// Each pass keeps eight vectors in registers for several layers, as the s2n-bignum routine
// does, so every coefficient is loaded and stored twice.
#[target_feature(enable = "neon")]
fn ntt_neon(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    let mut v = load(input);

    // Eight layers take canonical values to below `9q < 2^31`.
    for offset in 0..8 {
        let mut x: [_; 8] = core::array::from_fn(|m| v[offset + 8 * m]);
        ntt_layers(&mut x, 1, 0);
        for (m, x) in x.into_iter().enumerate() {
            v[offset + 8 * m] = x;
        }
    }

    for (j, block) in v.chunks_exact_mut(8).enumerate() {
        let mut x: [_; 8] = core::array::from_fn(|m| block[m]);
        ntt_layers(&mut x, 8, j);

        for (pair, out) in x.chunks_exact(2).zip(block.chunks_exact_mut(2)).enumerate() {
            let (i, (pair, out)) = (4 * j + pair, out);
            let (a, b) = swap_halves(pair[0], pair[1]);
            let zeta = (lanes(&NTT_LEN_2.plain[i]), lanes(&NTT_LEN_2.twisted[i]));
            let (a, b) = butterfly(a, b, zeta.0, zeta.1);

            let (a, b) = (vtrn1q_s32(a, b), vtrn2q_s32(a, b));
            let zeta = (lanes(&NTT_LEN_1.plain[i]), lanes(&NTT_LEN_1.twisted[i]));
            let (a, b) = butterfly(a, b, zeta.0, zeta.1);

            out[0] = reduce(vzip1q_s32(a, b));
            out[1] = reduce(vzip2q_s32(a, b));
        }
    }

    store(v)
}

/// Algorithm 42: `NTT^-1`.
#[allow(unsafe_code, reason = "NEON is part of the target")]
pub(super) fn ntt_inverse(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    // SAFETY: this module is compiled only with NEON in the target features.
    unsafe { ntt_inverse_neon(input) }
}

#[target_feature(enable = "neon")]
fn ntt_inverse_neon(input: &Array<Elem, U256>) -> Array<Elem, U256> {
    let mut v = load(input);

    // Eight layers take canonical values to at most `256 (q - 1) < 2^31`.
    for (j, block) in v.chunks_exact_mut(8).enumerate() {
        let mut x = [vdupq_n_s32(0); 8];
        for (pair, (input, out)) in block.chunks_exact(2).zip(x.chunks_exact_mut(2)).enumerate() {
            let i = 4 * j + pair;
            let (a, b) = (
                vuzp1q_s32(input[0], input[1]),
                vuzp2q_s32(input[0], input[1]),
            );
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

        ntt_inverse_layers(&mut x, 8, j);
        block.copy_from_slice(&x);
    }

    let scale = (
        vdupq_n_s32(INVERSE_256.plain),
        vdupq_n_s32(INVERSE_256.twisted),
    );
    for offset in 0..8 {
        let mut x: [_; 8] = core::array::from_fn(|m| v[offset + 8 * m]);
        ntt_inverse_layers(&mut x, 1, 0);
        for (m, x) in x.into_iter().enumerate() {
            v[offset + 8 * m] = multiply(x, scale.0, scale.1);
        }
    }

    store(v)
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
