//! FIPS 204 Algorithm 45 with sums in 64 bits, for 64-bit targets.
//!
//! 32-bit targets keep the pointwise products, because a long multiply takes operand-dependent
//! time on Cortex-M3.

use super::{BaseField, NttPolynomial};
use module_lattice::{Field, Truncate};

type Elem = crate::algebra::Elem;

/// Most terms of [`dot_minus`]. With the offset of a `minus`, the sum is below
/// `16 q^2 < 16 * 2^46 = 2^50`, the bound of [`reduce`].
pub(super) const TERMS: usize = 15;

/// Accumulate `sum_j a[j] * b[j]`, less `c * d` for a `minus` of `(c, d)`, in 64 bits and reduce
/// once per coefficient, for at most [`TERMS`] terms.
pub(super) fn dot_minus(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
) -> NttPolynomial {
    // An offset of q^2 = 0 mod q keeps the sum nonnegative, since c * d <= (q - 1)^2.
    let q = u64::from(BaseField::Q);
    let mut sums = [if minus.is_some() { q * q } else { 0 }; 256];
    for (a, b) in a.iter().zip(b) {
        for ((sum, a), b) in sums.iter_mut().zip(&a.0).zip(&b.0) {
            *sum += u64::from(a.0) * u64::from(b.0);
        }
    }
    if let Some((c, d)) = minus {
        for ((sum, c), d) in sums.iter_mut().zip(&c.0).zip(&d.0) {
            *sum -= u64::from(c.0) * u64::from(d.0);
        }
    }
    NttPolynomial::new(reduce(&sums).map(Elem::new).into())
}

/// Reduce each `x < 2^50` to `x mod q`.
fn reduce(x: &[u64; 256]) -> [u32; 256] {
    const MASK: u32 = (1 << 23) - 1;
    // `2^23 mod q` and `2^46 mod q`.
    const R23: u32 = (1 << 13) - 1;
    const R46: u32 = 49_145;

    // The limbs of 23 bits are combined in 32 bits, where every target multiplies in vectors.
    let mut out = [0u32; 256];
    for (out, x) in out.iter_mut().zip(x) {
        let low: u32 = Truncate::truncate(*x);
        let middle: u32 = Truncate::truncate(*x >> 23);
        let high: u32 = Truncate::truncate(*x >> 46);
        let (low, middle) = (low & MASK, middle & MASK);

        // `middle * 2^23 = middle * 2^13 - middle mod q`, and the bits of `middle * 2^13` from
        // 23 on fold once more. With `high < 2^4` the sum is below
        // `2^23 + 2^23 + 2^26 + 2^20 + 2^23 < 2^27`, and it is at least `middle` before the
        // subtraction.
        let sum = low + ((middle & 1023) << 13) + (middle >> 10) * R23 + high * R46 + BaseField::Q
            - middle;
        // Below `2^23 + 2^4 * 2^13 < 2q`.
        let sum = (sum >> 23) * R23 + (sum & MASK);
        *out = sum.wrapping_sub(BaseField::Q);
    }
    // The sign mask goes through a barrier so LLVM cannot branch on it.
    let mut negative: [u32; 256] =
        core::array::from_fn(|i| (out[i].cast_signed() >> 31).cast_unsigned());
    core::hint::black_box(&mut negative);
    for (x, n) in out.iter_mut().zip(negative) {
        *x = x.wrapping_add(n & BaseField::Q);
    }
    out
}

#[cfg(test)]
#[allow(clippy::as_conversions, reason = "tests")]
#[allow(clippy::integer_division_remainder_used, reason = "public test inputs")]
mod tests {
    use super::*;

    #[test]
    fn reduce_matches_the_remainder() {
        const QL: u64 = BaseField::Q as u64;
        const BOUND: u64 = 1 << 50;
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let random = core::iter::repeat_with(move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % BOUND
        });
        let edges = [0, 1, QL - 1, QL, QL + 1, 2 * QL - 1, 2 * QL, BOUND - 1];
        let near_folds = (23..50).flat_map(|k| [(1 << k) - 1, 1 << k, (1 << k) + 1]);
        let sums = (0..=TERMS as u64).map(|n| n * (QL - 1) * (QL - 1) + QL * QL);
        let mut inputs = edges
            .into_iter()
            .chain(near_folds)
            .chain(sums)
            .chain(random.take(1 << 16))
            .peekable();
        while inputs.peek().is_some() {
            let x: [u64; 256] = core::array::from_fn(|_| inputs.next().unwrap_or(0));
            for (x, r) in x.iter().zip(reduce(&x)) {
                assert!(*x < BOUND);
                assert_eq!(u64::from(r), x % QL, "x = {x}");
            }
        }
    }
}
