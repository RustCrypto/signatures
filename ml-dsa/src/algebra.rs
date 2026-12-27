#[cfg(test)]
use crate::ntt::dot_minus;
use crate::ntt::dot_minus_ntt_inverse;
#[cfg(test)]
use core::ops::Mul;
#[cfg(test)]
use ctutils::CtEq;
use ctutils::{CtGt, CtLt, CtSelect};
use hybrid_array::{
    Array, ArraySize,
    typenum::{Shleft, U1, U13, Unsigned},
};
use module_lattice::{
    Field, MaybeBox, Truncate,
    montgomery::{self, Lane},
};

module_lattice::define_field!(BaseField, u32, u64, u128, 8_380_417);

pub(crate) type Int = <BaseField as Field>::Int;

pub(crate) type Elem = module_lattice::Elem<BaseField>;
pub(crate) type Polynomial = module_lattice::Polynomial<BaseField>;
pub(crate) type Vector<K> = module_lattice::Vector<BaseField, K>;
pub(crate) type NttPolynomial = module_lattice::NttPolynomial<BaseField>;
pub(crate) type NttVector<K> = module_lattice::NttVector<BaseField, K>;

/// Private matrix storage which offloads each row before constructing the next one.
/// Without `alloc`, `MaybeBox` keeps the rows inline.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct NttMatrix<K: ArraySize, L: ArraySize>(
    pub(crate) Array<MaybeBox<NttVector<L>>, K>,
);

impl<K: ArraySize, L: ArraySize> NttMatrix<K, L> {
    pub(crate) fn from_fn(mut f: impl FnMut(usize) -> NttVector<L>) -> Self {
        Self(Array::from_fn(|i| MaybeBox::new(f(i))))
    }
}

#[cfg(test)]
impl<K: ArraySize, L: ArraySize> Mul<&NttVector<L>> for &NttMatrix<K, L> {
    type Output = NttVector<K>;

    fn mul(self, rhs: &NttVector<L>) -> Self::Output {
        NttVector::new(
            self.0
                .iter()
                .map(|row| dot_minus(&row.0, &rhs.0, None))
                .collect(),
        )
    }
}

impl<K: ArraySize, L: ArraySize> NttMatrix<K, L> {
    /// Compute `NTT^-1(self * v)`.
    pub(crate) fn mul_ntt_inverse(&self, v: &NttVector<L>) -> Vector<K> {
        let mut out = Vector::<K>::default();
        for (out, row) in out.0.iter_mut().zip(self.0.iter()) {
            dot_minus_ntt_inverse(&row.0, &v.0, None, out);
        }
        out
    }

    /// Compute `self[i] * v - c * t`. AVX2 folds the subtraction into the row sum.
    #[cfg(test)]
    pub(crate) fn mul_sub_row(
        &self,
        i: usize,
        v: &NttVector<L>,
        c: &NttPolynomial,
        t: &NttPolynomial,
    ) -> NttPolynomial {
        dot_minus(&self.0[i].0, &v.0, Some((c, t)))
    }

    /// Compute `NTT^-1(self[i] * v - c * t)` into `out`.
    pub(crate) fn mul_sub_row_ntt_inverse(
        &self,
        i: usize,
        v: &NttVector<L>,
        c: &NttPolynomial,
        t: &NttPolynomial,
        out: &mut Polynomial,
    ) {
        dot_minus_ntt_inverse(&self.0[i].0, &v.0, Some((c, t)), out);
    }

    /// Compute `self * v - c * t` one row at a time.
    #[cfg(test)]
    pub(crate) fn mul_sub(
        &self,
        v: &NttVector<L>,
        c: &NttPolynomial,
        t: &NttVector<K>,
    ) -> NttVector<K> {
        NttVector::new(Array::from_fn(|i| self.mul_sub_row(i, v, c, &t.0[i])))
    }
}

/// Quotient and remainder of a canonical coefficient by a nonzero public modulus.
fn div_rem<M: Unsigned>(x: u32) -> (u32, u32) {
    const SHIFT: u32 = BaseField::Q.ilog2() + 1;
    let m = M::U32;
    if m.is_power_of_two() {
        return (x >> m.trailing_zeros(), x & (m - 1));
    }

    // With x < 2^SHIFT, rounding the reciprocal down underestimates x/m
    // by less than one. Both factors fit in signed 32-bit lanes. The lane
    // computes the exact product without a long multiply on Cortex-M3.
    #[allow(
        clippy::integer_division_remainder_used,
        reason = "compile-time constant"
    )]
    let reciprocal = const { (1u32 << SHIFT) / M::U32 };
    let product = <i32 as Lane>::widening_mul(x.cast_signed(), reciprocal.cast_signed());
    let quotient: u32 = Truncate::truncate(product.cast_unsigned() >> SHIFT);
    let remainder = x - montgomery::wrapping_mul_u32(quotient, m);
    let correct = !remainder.ct_lt(&m);
    (
        quotient + u32::from(correct.to_u8()),
        correct.select_u32(remainder, remainder.wrapping_sub(m)),
    )
}

const TWO_GAMMA2_44: u32 = 190_464;
const TWO_GAMMA2_65_87: u32 = 523_776;

const _: () = assert!(TWO_GAMMA2_44 * 44 == BaseField::Q - 1);
const _: () = assert!(TWO_GAMMA2_65_87 * 16 == BaseField::Q - 1);
// `high_bits_array` stays below 2^31.
const _: () = assert!(((BaseField::Q - 1 + 127) >> 7) * 11_275 + (1 << 23) < 1 << 31);

/// Algorithm 37 `HighBits` per coefficient, with the FIPS 204 reference rounding: 32-bit
/// multiplies, no division. The wrap mask goes through a barrier so LLVM cannot branch on it.
#[inline(always)]
pub(crate) fn high_bits_array_inline<TwoGamma2: Unsigned>(x: &[Elem; 256]) -> [u32; 256] {
    const { assert!(TwoGamma2::U32 == TWO_GAMMA2_44 || TwoGamma2::U32 == TWO_GAMMA2_65_87) };
    let mut r1: [u32; 256] = core::array::from_fn(|i| {
        let a1 = (x[i].0 + 127) >> 7;
        if TwoGamma2::U32 == TWO_GAMMA2_44 {
            (montgomery::wrapping_mul_u32(a1, 11_275) + (1 << 23)) >> 24
        } else {
            (montgomery::wrapping_mul_u32(a1, 1025) + (1 << 21)) >> 22
        }
    });
    if TwoGamma2::U32 == TWO_GAMMA2_44 {
        let mut wrap: [u32; 256] = core::array::from_fn(|i| {
            (43u32.wrapping_sub(r1[i]).cast_signed() >> 31).cast_unsigned()
        });
        core::hint::black_box(&mut wrap);
        for (r, w) in r1.iter_mut().zip(wrap) {
            *r ^= w & *r;
        }
    } else {
        // r1 = 16 wraps to 0.
        for r in &mut r1 {
            *r &= 15;
        }
    }
    r1
}

/// [`high_bits_array_inline`], out of line to keep its arrays off the caller's stack.
#[inline(never)]
pub(crate) fn high_bits_array<TwoGamma2: Unsigned>(x: &[Elem; 256]) -> [u32; 256] {
    high_bits_array_inline::<TwoGamma2>(x)
}

/// Algorithm 36 `Decompose` per coefficient, with `r0` canonical. Where `r1` wrapped to 0,
/// `r0 = r` is already the canonical form of `r - q`.
#[inline(always)]
pub(crate) fn decompose_array_inline<TwoGamma2: Unsigned>(
    x: &[Elem; 256],
) -> ([u32; 256], [u32; 256]) {
    let r1 = high_bits_array_inline::<TwoGamma2>(x);
    // `r - r1 * 2 * gamma2`, plus `q` when negative.
    let mut r0: [u32; 256] = core::array::from_fn(|i| {
        x[i].0
            .wrapping_sub(montgomery::wrapping_mul_u32(r1[i], TwoGamma2::U32))
    });
    let mut negative: [u32; 256] =
        core::array::from_fn(|i| (r0[i].cast_signed() >> 31).cast_unsigned());
    core::hint::black_box(&mut negative);
    for (r, n) in r0.iter_mut().zip(negative) {
        *r = r.wrapping_add(n & BaseField::Q);
    }
    (r1, r0)
}

/// [`decompose_array_inline`], out of line.
#[inline(never)]
#[cfg(test)]
pub(crate) fn decompose_array<TwoGamma2: Unsigned>(x: &[Elem; 256]) -> ([u32; 256], [u32; 256]) {
    decompose_array_inline::<TwoGamma2>(x)
}

/// Largest `|x mod+- q|` in a chunk. The mask barriers discourage LLVM from
/// introducing branches on coefficients during the reduction.
#[inline(never)]
#[cfg(test)]
fn infinity_norm_chunk(x: &[Elem; 32]) -> u32 {
    let half = BaseField::Q >> 1;
    // All ones where x stands for x - q.
    let mut upper: [u32; 32] =
        core::array::from_fn(|i| (half.wrapping_sub(x[i].0).cast_signed() >> 31).cast_unsigned());
    core::hint::black_box(&mut upper);
    let mut v: [u32; 32] =
        core::array::from_fn(|i| x[i].0 ^ ((x[i].0 ^ (BaseField::Q - x[i].0)) & upper[i]));

    let mut len = 16;
    while len > 0 {
        // All ones where v[i] < v[i + len]. Values are below 2^22.
        let mut less = [0u32; 16];
        for i in 0..len {
            less[i] = (v[i].wrapping_sub(v[i + len]).cast_signed() >> 31).cast_unsigned();
        }
        core::hint::black_box(&mut less);
        for i in 0..len {
            v[i] ^= (v[i] ^ v[i + len]) & less[i];
        }
        len >>= 1;
    }
    v[0]
}

#[cfg(test)]
fn ct_max(a: u32, b: u32) -> u32 {
    u32::ct_select(&b, &a, a.ct_gt(&b))
}

/// Returns a value with the top bit set if a coefficient of `x` has magnitude at least `bound`.
#[inline(never)]
fn norm_reaches_array(x: &[Elem; 256], bound: u32) -> u32 {
    // A coefficient in `[bound, q - bound]` stands for such a value, and there both
    // differences are negative.
    let upper = BaseField::Q - bound + 1;
    let mut reached = [0u32; 256];
    for (reached, x) in reached.iter_mut().zip(x) {
        *reached = (bound - 1).wrapping_sub(x.0) & x.0.wrapping_sub(upper);
    }
    core::hint::black_box(&mut reached);
    reached.iter().fold(0, |any, x| any | x)
}

/// Returns whether the infinity norm of `v` is at least `bound`, for a `bound` from 1 to
/// `(q + 1) / 2`.
pub(crate) fn norm_reaches<K: ArraySize>(v: &Vector<K>, bound: u32) -> bool {
    let mut reached = 0;
    for p in v.0.iter() {
        reached |= norm_reaches_array(p.0.as_ref(), bound);
    }
    reached >> 31 == 1
}

/// Vectorizable infinity-norm check for public values (such as `Signature::decode`).
///
/// Leaves the constant-time signer path (`norm_reaches`) untouched.
#[inline]
pub(crate) fn norm_reaches_public<K: ArraySize>(v: &Vector<K>, bound: u32) -> bool {
    let upper = BaseField::Q - bound + 1;
    let bound_m1 = bound - 1;
    for p in v.0.iter() {
        let mut reached = 0u32;
        for x in p.0.iter() {
            reached |= bound_m1.wrapping_sub(x.0) & x.0.wrapping_sub(upper);
        }
        if reached >> 31 != 0 {
            return true;
        }
    }
    false
}

/// Computes Algorithm 35 `Power2Round` per coefficient, as `(r1, r0)` with `r0` canonical.
#[inline(never)]
fn power2round_array(x: &[Elem; 256]) -> ([u32; 256], [u32; 256]) {
    const D: u32 = 13;
    // The rounding of the reference implementation leaves `r0` in `(-2^12, 2^12]`.
    let mut r1 = [0u32; 256];
    let mut r0 = [0u32; 256];
    for ((r1, r0), x) in r1.iter_mut().zip(&mut r0).zip(x) {
        *r1 = (x.0 + (1 << (D - 1)) - 1) >> D;
        *r0 = x.0.wrapping_sub(*r1 << D);
    }
    let mut negative = r0.map(|r| (r.cast_signed() >> 31).cast_unsigned());
    core::hint::black_box(&mut negative);
    for (r, n) in r0.iter_mut().zip(negative) {
        *r = r.wrapping_add(n & BaseField::Q);
    }
    (r1, r0)
}

/// Adds `q` to each coefficient of `x` that stands for a negative value: `[-q, q)` to `[0, q)`.
fn add_q_if_negative(x: &mut [Elem; 256]) {
    let mut negative = [0u32; 256];
    for (negative, x) in negative.iter_mut().zip(x.iter()) {
        *negative = (x.0.cast_signed() >> 31).cast_unsigned();
    }
    core::hint::black_box(&mut negative);
    for (x, negative) in x.iter_mut().zip(&negative) {
        *x = Elem::new(x.0.wrapping_add(negative & BaseField::Q));
    }
}

/// Adds `b` to `a` per coefficient.
#[inline(never)]
fn add_assign_coefficients(a: &mut [Elem; 256], b: &[Elem; 256]) {
    // `a + b - q` is in `[-q, q)`. `a` holds it in two's complement until the last step.
    for (a, b) in a.iter_mut().zip(b) {
        *a = Elem::new((a.0 + b.0).wrapping_sub(BaseField::Q));
    }
    add_q_if_negative(a);
}

/// Subtracts `b` from `a` per coefficient.
#[inline(never)]
fn sub_assign_coefficients(a: &mut [Elem; 256], b: &[Elem; 256]) {
    for (a, b) in a.iter_mut().zip(b) {
        *a = Elem::new(a.0.wrapping_sub(b.0));
    }
    add_q_if_negative(a);
}

/// Replaces `a` with `c - a` per coefficient, for `c < q`.
#[inline(never)]
fn sub_from_coefficients(c: u32, a: &mut [Elem; 256]) {
    for a in a.iter_mut() {
        *a = Elem::new(c.wrapping_sub(a.0));
    }
    add_q_if_negative(a);
}

/// Adds `b` to `a` per coefficient.
pub(crate) fn add_assign<K: ArraySize>(a: &mut Vector<K>, b: &Vector<K>) {
    for (a, b) in a.0.iter_mut().zip(b.0.iter()) {
        add_assign_coefficients(a.0.as_mut(), b.0.as_ref());
    }
}

/// Subtracts `b` from `a` per coefficient.
pub(crate) fn sub_assign<K: ArraySize>(a: &mut Vector<K>, b: &Vector<K>) {
    for (a, b) in a.0.iter_mut().zip(b.0.iter()) {
        sub_assign_coefficients(a.0.as_mut(), b.0.as_ref());
    }
}

/// Replaces `a` with `c - a` per coefficient, for `c < q`.
pub(crate) fn sub_from(c: u32, a: &mut Polynomial) {
    sub_from_coefficients(c, a.0.as_mut());
}

/// Replaces `a` with `2^13 a` per coefficient, for coefficients below `2^10`.
pub(crate) fn shift_left_13<K: ArraySize>(a: &mut Vector<K>) {
    for a in a.0.iter_mut() {
        for a in a.0.iter_mut() {
            *a = Elem::new(a.0 << 13);
        }
    }
}

/// Replaces `r` with its low bits and writes its high bits to `r1`, per coefficient
/// (Algorithm 36 `Decompose`).
pub(crate) fn decompose<K: ArraySize, TwoGamma2: Unsigned>(r1: &mut Vector<K>, r: &mut Vector<K>) {
    for (r1, r) in r1.0.iter_mut().zip(r.0.iter_mut()) {
        decompose_coefficients::<TwoGamma2>(r1.0.as_mut(), r.0.as_mut());
    }
}

/// Replaces `r` with its low bits and writes its high bits to `r1`.
#[inline(never)]
fn decompose_coefficients<TwoGamma2: Unsigned>(r1: &mut [Elem; 256], r: &mut [Elem; 256]) {
    let high = high_bits_array::<TwoGamma2>(r);
    // `r - r1 * 2 * gamma2`, plus `q` when negative. Where `r1` wrapped to 0, `r0 = r` is
    // already the canonical form of `r - q`.
    for ((r, r1), high) in r.iter_mut().zip(r1.iter_mut()).zip(&high) {
        *r = Elem::new(r.0.wrapping_sub(montgomery::wrapping_mul_u32(*high, TwoGamma2::U32)));
        *r1 = Elem::new(*high);
    }
    add_q_if_negative(r);
}

#[cfg(test)]
pub(crate) trait Decompose {
    fn decompose<TwoGamma2: Unsigned>(self) -> (Elem, Elem);
}

#[cfg(test)]
impl Decompose for Elem {
    // Algorithm 36 Decompose
    //
    // This implementation uses constant-time division to avoid timing side-channels.
    // The original algorithm used hardware division which has variable timing based
    // on operand values, potentially leaking secret information during signing.
    fn decompose<TwoGamma2: Unsigned>(self) -> (Elem, Elem) {
        let r_plus = self.clone();
        let r0 = r_plus.mod_plus_minus::<TwoGamma2>();

        let diff = r_plus - r0;
        let is_edge = diff.0.ct_eq(&(BaseField::Q - 1));

        // Compute both branches unconditionally
        let edge = (Elem::new(0), r0 - Elem::new(1));
        let r1 = Elem::new(div_rem::<TwoGamma2>(diff.0).0);
        let normal = (r1, r0);

        let r1_out = Elem::new(u32::ct_select(&normal.0.0, &edge.0.0, is_edge));
        let r0_out = Elem::new(u32::ct_select(&normal.1.0, &edge.1.0, is_edge));
        (r1_out, r0_out)
    }
}

#[allow(clippy::module_name_repetitions)] // I can't think of a better name
pub(crate) trait AlgebraExt: Sized {
    fn mod_plus_minus<M: Unsigned>(&self) -> Self;
    #[cfg(test)]
    fn infinity_norm(&self) -> Int;
    fn power2round(&self) -> (Self, Self);
    #[cfg(test)]
    fn high_bits<TwoGamma2: Unsigned>(&self) -> Self;
    #[cfg(test)]
    fn low_bits<TwoGamma2: Unsigned>(&self) -> Self;
}

impl AlgebraExt for Elem {
    fn mod_plus_minus<M: Unsigned>(&self) -> Self {
        let raw_mod = Elem::new(div_rem::<M>(self.0).1);
        let in_lower_half = !raw_mod.0.ct_gt(&(M::U32 >> 1));
        Elem::new(u32::ct_select(
            &(raw_mod - Elem::new(M::U32)).0,
            &raw_mod.0,
            in_lower_half,
        ))
    }

    // FIPS 204 defines the infinity norm differently for signed vs. unsigned integers:
    //
    // * For w in Z, |w|_\infinity = |w|, the absolute value of w
    // * For w in Z_q, |W|_infinity = |w mod^\pm q|
    //
    // Note that these two definitions are equivalent if |w| < q/2.  This property holds for all of
    // the signed integers used in this crate, so we can safely use the unsigned version.  However,
    // since mod_plus_minus is also unsigned, we need to unwrap the "negative" values.
    #[cfg(test)]
    fn infinity_norm(&self) -> u32 {
        let in_lower_half = !self.0.ct_gt(&(BaseField::Q >> 1));
        u32::ct_select(&(BaseField::Q - self.0), &self.0, in_lower_half)
    }

    // Algorithm 35 Power2Round
    //
    // In the specification, this function maps to signed integers rather than modular integers.
    // To avoid the need for a whole separate type for signed integer polynomials, we represent
    // these values using integers mod Q.  This is safe because Q is much larger than 2^13, so
    // there's no risk of overlap between positive numbers (x) and negative numbers (Q-x).
    fn power2round(&self) -> (Self, Self) {
        type D = U13;
        type Pow2D = Shleft<U1, D>;

        let r_plus = self.clone();
        let r0 = r_plus.mod_plus_minus::<Pow2D>();
        let r1 = Elem::new((r_plus - r0).0 >> D::USIZE);

        (r1, r0)
    }

    // Algorithm 37 HighBits
    #[cfg(test)]
    fn high_bits<TwoGamma2: Unsigned>(&self) -> Self {
        self.decompose::<TwoGamma2>().0
    }

    // Algorithm 38 LowBits
    #[cfg(test)]
    fn low_bits<TwoGamma2: Unsigned>(&self) -> Self {
        self.decompose::<TwoGamma2>().1
    }
}

impl AlgebraExt for Polynomial {
    fn mod_plus_minus<M: Unsigned>(&self) -> Self {
        Self(self.0.iter().map(AlgebraExt::mod_plus_minus::<M>).collect())
    }

    #[cfg(test)]
    fn infinity_norm(&self) -> u32 {
        // Reduce the 256 coefficients in eight chunks to bound stack usage.
        let (chunks, _) = self.0.as_chunks::<32>();
        chunks.iter().map(infinity_norm_chunk).fold(0, ct_max)
    }

    fn power2round(&self) -> (Self, Self) {
        let (r1, r0) = power2round_array(self.0.as_ref());
        (
            Self(r1.map(Elem::new).into()),
            Self(r0.map(Elem::new).into()),
        )
    }

    #[cfg(test)]
    fn high_bits<TwoGamma2: Unsigned>(&self) -> Self {
        let r1 = high_bits_array::<TwoGamma2>(self.0.as_ref());
        Self(Array::from_fn(|i| Elem::new(r1[i])))
    }

    #[cfg(test)]
    fn low_bits<TwoGamma2: Unsigned>(&self) -> Self {
        let (_, r0) = decompose_array::<TwoGamma2>(self.0.as_ref());
        Self(Array::from_fn(|i| Elem::new(r0[i])))
    }
}

impl<K: ArraySize> AlgebraExt for Vector<K> {
    fn mod_plus_minus<M: Unsigned>(&self) -> Self {
        Self(self.0.iter().map(AlgebraExt::mod_plus_minus::<M>).collect())
    }

    #[cfg(test)]
    fn infinity_norm(&self) -> u32 {
        self.0.iter().map(AlgebraExt::infinity_norm).fold(0, ct_max)
    }

    fn power2round(&self) -> (Self, Self) {
        let mut r1 = Self::default();
        let mut r0 = Self::default();

        for (i, x) in self.0.iter().enumerate() {
            (r1.0[i], r0.0[i]) = x.power2round();
        }

        (r1, r0)
    }

    #[cfg(test)]
    fn high_bits<TwoGamma2: Unsigned>(&self) -> Self {
        Self(
            self.0
                .iter()
                .map(AlgebraExt::high_bits::<TwoGamma2>)
                .collect(),
        )
    }

    #[cfg(test)]
    fn low_bits<TwoGamma2: Unsigned>(&self) -> Self {
        Self(
            self.0
                .iter()
                .map(AlgebraExt::low_bits::<TwoGamma2>)
                .collect(),
        )
    }
}

#[cfg(test)]
#[allow(clippy::integer_division_remainder_used, reason = "tests")]
pub(crate) mod test {
    use super::*;

    use crate::{MlDsa44, MlDsa65, ParameterSet, param::SpecQ};

    #[test]
    fn decompose_arrays_match_scalar() {
        fn check<TwoGamma2: Unsigned>() {
            let mut next = 0u32;
            while next < BaseField::Q {
                let x: [Elem; 256] = core::array::from_fn(|_| {
                    let v = next.min(BaseField::Q - 1);
                    next += 1;
                    Elem::new(v)
                });
                let high = high_bits_array::<TwoGamma2>(&x);
                let (r1, r0) = decompose_array::<TwoGamma2>(&x);
                for i in 0..256 {
                    let (e1, e0) = x[i].decompose::<TwoGamma2>();
                    assert_eq!(high[i], e1.0, "high bits of {}", x[i].0);
                    assert_eq!(r1[i], e1.0, "r1 of {}", x[i].0);
                    assert_eq!(r0[i], e0.0, "r0 of {}", x[i].0);
                }
            }
        }
        check::<<MlDsa44 as ParameterSet>::TwoGamma2>();
        check::<<MlDsa65 as ParameterSet>::TwoGamma2>();
    }

    /// Against the scalar norm, with one planted maximum written as `n` or `q - n`.
    #[test]
    fn polynomial_infinity_norm_matches_scalar() {
        let q = BaseField::Q;
        let half = (q - 1) / 2;
        let mut state = 0x6e6f_726d_u64;
        let mut below = move |bound: u32| {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut x = state;
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            u32::try_from((x ^ (x >> 31)) % u64::from(bound)).expect("below bound")
        };
        for round in 0..4096 {
            let norm = match below(4) {
                0 => half,
                1 => below(4),
                _ => below(half + 1),
            };
            let position = usize::try_from(below(256)).expect("index");
            let signed = |n: u32, negative: bool| if negative && n != 0 { q - n } else { n };
            let planted = signed(norm, below(2) == 1);
            let p = Polynomial::new(Array::from_fn(|i| {
                if i == position {
                    Elem::new(planted)
                } else {
                    let n = below(norm + 1);
                    Elem::new(signed(n, below(2) == 1))
                }
            }));
            let expected = p.0.iter().map(AlgebraExt::infinity_norm).fold(0, u32::max);
            assert_eq!(expected, norm, "round {round}: reference");
            assert_eq!(
                p.infinity_norm(),
                expected,
                "round {round}: planted {planted}"
            );
        }
    }

    type Mod = <MlDsa65 as ParameterSet>::TwoGamma2;
    const MOD: u32 = Mod::U32;
    const MOD_ELEM: Elem = Elem::new(MOD);

    #[test]
    fn mul_sub_matches_separate_products() {
        use hybrid_array::typenum::{U5, U6};

        // Coefficients over the whole field, the largest included.
        let mut state = 0x6d6c_2d64_7361_u64;
        let mut poly = || {
            NttPolynomial::new(Array::from_fn(|i| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                let x = u32::try_from(state >> 33).expect("31 bits") % BaseField::Q;
                Elem::new(if i % 64 == 0 { BaseField::Q - 1 } else { x })
            }))
        };
        let mut vector5 = || NttVector::<U5>::new(Array::from_fn(|_| poly()));
        let a = NttMatrix::<U6, U5>::from_fn(|_| vector5());
        let v = vector5();
        let c = poly();
        let t = NttVector::<U6>::new(Array::from_fn(|_| poly()));

        assert_eq!(a.mul_sub(&v, &c, &t), &(&a * &v) - &(&c * &t));
    }

    #[test]
    fn mod_plus_minus() {
        for x in 0..MOD {
            // BaseField::Q {
            let x = Elem::new(x);
            let x0 = x.mod_plus_minus::<Mod>();

            // Outputs from mod+- should be in the half-open interval (-gamma2, gamma2]
            let positive_bound = x0.0 <= MOD / 2;
            let negative_bound = x0.0 > BaseField::Q - MOD / 2;
            assert!(positive_bound || negative_bound);

            // The output should be equivalent to the input, mod 2 * gamma2.  We add 2 * gamma2
            // before comparing so that both values are "positive", avoiding interactions between
            // the mod-Q and mod-M operations.
            let xn = x + MOD_ELEM;
            let x0n = x0 + MOD_ELEM;
            assert_eq!(xn.0 % MOD, x0n.0 % MOD);
        }
    }

    #[test]
    fn decompose() {
        for x in 0..MOD {
            let x = Elem::new(x);
            let (x1, x0) = x.decompose::<Mod>();

            // The low-order output from decompose() is a mod+- output, optionally minus one.  So
            // they should be in the closed interval [-gamma2, gamma2].
            let positive_bound = x0.0 <= MOD / 2;
            let negative_bound = x0.0 >= BaseField::Q - MOD / 2;
            assert!(positive_bound || negative_bound);

            // The low-order and high-order outputs should combine to form the input.
            let xx = (MOD * x1.0 + x0.0) % BaseField::Q;
            assert_eq!(xx, x.0);
        }
    }

    #[test]
    fn div_rem_all_coefficients() {
        use crate::{MlDsa44, param::SpecQ};

        fn check<M: Unsigned>() {
            for x in 0..BaseField::Q {
                assert_eq!(div_rem::<M>(x), (x / M::U32, x % M::U32));
            }
        }

        check::<Shleft<U1, U13>>();
        check::<<MlDsa44 as ParameterSet>::TwoGamma2>();
        check::<Mod>(); // ML-DSA-65 and ML-DSA-87
        check::<SpecQ>();
    }

    #[test]
    fn decompose_edge_case() {
        let q_minus_1 = Elem::new(BaseField::Q - 1);
        let (r1, r0) = q_minus_1.decompose::<Mod>();
        let reconstructed = (MOD * r1.0 + r0.0) % BaseField::Q;
        assert_eq!(reconstructed, q_minus_1.0);
    }

    #[test]
    fn high_low_bits_consistency() {
        for x in [0, 1, MOD / 2, MOD - 1, MOD, MOD + 1, BaseField::Q - 1] {
            let elem = Elem::new(x);
            let (decomp_high, decomp_low) = elem.decompose::<Mod>();
            assert_eq!(elem.high_bits::<Mod>(), decomp_high);
            assert_eq!(elem.low_bits::<Mod>(), decomp_low);
        }
    }

    const Q: i64 = 8_380_417;

    pub(crate) fn add<K: ArraySize>(a: &Vector<K>, b: &Vector<K>) -> Vector<K> {
        let mut out = a.clone();
        add_assign(&mut out, b);
        out
    }

    pub(crate) fn sub<K: ArraySize>(a: &Vector<K>, b: &Vector<K>) -> Vector<K> {
        let mut out = a.clone();
        sub_assign(&mut out, b);
        out
    }

    fn elem(x: i64) -> Elem {
        Elem::new(u32::try_from(x.rem_euclid(Q)).unwrap())
    }

    #[test]
    fn polynomial_infinity_norm_matches_fips204_for_every_field_element() {
        let q = i64::from(BaseField::Q);
        for x in 0..BaseField::Q {
            let position = usize::try_from(x % 256).unwrap();
            let p = Polynomial::new(Array::from_fn(|i| {
                if i == position {
                    Elem::new(x)
                } else {
                    Elem::new(0)
                }
            }));
            let expected = spec_mod_plus_minus(i64::from(x), q).abs();
            assert_eq!(i64::from(p.infinity_norm()), expected, "x = {x}");
        }
    }

    fn spec_mod_plus_minus(x: i64, m: i64) -> i64 {
        let r = x.rem_euclid(m);
        if r > m / 2 { r - m } else { r }
    }

    pub(crate) fn spec_decompose(r: i64, two_gamma2: i64) -> (i64, i64) {
        let r0 = spec_mod_plus_minus(r, two_gamma2);
        if r - r0 == Q - 1 {
            (0, r0 - 1)
        } else {
            ((r - r0) / two_gamma2, r0)
        }
    }

    fn mod_plus_minus_matches_fips204<M: Unsigned>() {
        for x in 0..Q {
            let expected = elem(spec_mod_plus_minus(x, M::I64));
            assert_eq!(elem(x).mod_plus_minus::<M>(), expected, "x = {x}");
        }
    }

    #[test]
    fn mod_plus_minus_matches_fips204_for_every_field_element() {
        mod_plus_minus_matches_fips204::<<MlDsa44 as ParameterSet>::TwoGamma2>();
        mod_plus_minus_matches_fips204::<<MlDsa65 as ParameterSet>::TwoGamma2>();
        mod_plus_minus_matches_fips204::<Shleft<U1, U13>>();
    }

    #[test]
    fn mod_plus_minus_by_q_keeps_every_field_element() {
        for x in 0..Q {
            assert_eq!(elem(x).mod_plus_minus::<SpecQ>(), elem(x), "x = {x}");
        }
    }

    fn decompose_matches_fips204<M: Unsigned>() {
        for x in 0..Q {
            let (r1, r0) = spec_decompose(x, M::I64);
            assert_eq!(elem(x).decompose::<M>(), (elem(r1), elem(r0)), "x = {x}");
        }
    }

    #[test]
    fn decompose_matches_fips204_for_every_field_element() {
        decompose_matches_fips204::<<MlDsa44 as ParameterSet>::TwoGamma2>();
        decompose_matches_fips204::<<MlDsa65 as ParameterSet>::TwoGamma2>();
    }

    #[test]
    fn power2round_matches_fips204_for_every_field_element() {
        for x in 0..Q {
            let r0 = spec_mod_plus_minus(x, 1 << 13);
            let expected = (elem((x - r0) >> 13), elem(r0));
            assert_eq!(elem(x).power2round(), expected, "x = {x}");
        }
    }

    #[test]
    fn polynomial_power2round_matches_fips204_for_every_field_element() {
        let mut next = 0;
        while next < Q {
            let p = Polynomial::new(Array::from_fn(|_| {
                let x = next.min(Q - 1);
                next += 1;
                elem(x)
            }));
            let (r1, r0) = p.power2round();
            for ((x, r1), r0) in p.0.iter().zip(r1.0.iter()).zip(r0.0.iter()) {
                let x = i64::from(x.0);
                let expected = spec_mod_plus_minus(x, 1 << 13);
                assert_eq!(
                    (*r1, *r0),
                    (elem((x - expected) >> 13), elem(expected)),
                    "x = {x}"
                );
            }
        }
    }

    #[test]
    fn sums_match_the_field_operators_for_every_field_element() {
        let partners: [fn(i64) -> i64; 5] = [|_| 0, |_| Q - 1, |x| x, |x| Q - 1 - x, |x| Q - x];
        let mut next = 0;
        while next < Q {
            let a = Polynomial::new(Array::from_fn(|_| {
                let x = next.min(Q - 1);
                next += 1;
                elem(x)
            }));
            for partner in partners {
                let b = Polynomial::new(a.0.iter().map(|x| elem(partner(x.0.into()))).collect());
                let a = Vector::<U1>::new(Array::from([a.clone()]));
                let b = Vector::<U1>::new(Array::from([b]));
                assert_eq!(add(&a, &b), &a + &b);
                assert_eq!(sub(&a, &b), &a - &b);
            }
        }
    }

    #[test]
    fn norm_reaches_matches_the_infinity_norm_for_every_field_element() {
        let half = BaseField::Q.div_ceil(2);
        let bounds = [
            1,
            2,
            78,
            261_692,
            (1 << 17) - 78,
            (1 << 19) - 196,
            261_888,
            half - 1,
            half,
        ];
        let mut next = 0;
        while next < Q {
            let p = Polynomial::new(Array::from_fn(|_| {
                let x = next.min(Q - 1);
                next += 1;
                elem(x)
            }));
            for bound in bounds {
                for (j, x) in p.0.iter().enumerate() {
                    let single =
                        Polynomial::new(Array::from_fn(|i| if i == j { *x } else { Elem::new(0) }));
                    let v = Vector::<U1>::new(Array::from([single]));
                    assert_eq!(
                        norm_reaches(&v, bound),
                        x.infinity_norm() >= bound,
                        "x = {}, bound = {bound}",
                        x.0
                    );
                }
            }
        }
    }

    #[test]
    fn mask_helpers_match_the_field_operators_for_every_field_element() {
        let constants = [0, 1, 2, 4, 1 << 12, 1 << 17, 1 << 19, BaseField::Q - 1];
        let mut next = 0;
        while next < Q {
            let a = Polynomial::new(Array::from_fn(|_| {
                let x = next.min(Q - 1);
                next += 1;
                elem(x)
            }));
            for c in constants {
                let expected = Polynomial::new(a.0.iter().map(|x| Elem::new(c) - *x).collect());
                let mut actual = a.clone();
                sub_from(c, &mut actual);
                assert_eq!(actual, expected, "c = {c}");
            }
        }
    }

    #[test]
    fn shift_left_13_matches_the_field_product() {
        let a = Polynomial::new(Array::from_fn(|i| {
            Elem::new(u32::try_from(i).unwrap() * 4 + 3)
        }));
        let v = Vector::<U1>::new(Array::from([a]));
        assert!(v.0.iter().flat_map(|p| p.0.iter()).any(|x| x.0 == 1023));
        let mut shifted = v.clone();
        shift_left_13(&mut shifted);
        assert_eq!(shifted, Elem::new(1 << 13) * &v);
    }
}
