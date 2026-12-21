//! The fully split NTT for ML-DSA (FIPS 204, Algorithms 41, 42, and 45).
//!
//! The field contains a primitive 512th root of unity, so all 256 factors
//! of `X^256 + 1` are linear. Each transformed product therefore consists
//! of 256 independent field products. The row operations below accumulate
//! those products before transforming back to the polynomial ring.

use crate::algebra::{BaseField, NttPolynomial, Polynomial};
use core::slice;
use module_lattice::{
    Field, FullySplitNtt, MultiplyNtt,
    montgomery::{self, MontgomeryField, Params},
};

#[cfg(any(
    test,
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))
))]
use module_lattice::montgomery::Zetas;

// TODO: remove `target_feature = "sse2"` after the compiler is improved, see:
// https://github.com/rust-lang/rust/issues/160301
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[path = "avx2.rs"]
mod avx2;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
cpufeatures::new!(avx2_cpuid, "avx2");

/// Whether the CPU supports AVX2.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub(crate) fn has_avx2() -> bool {
    avx2_cpuid::get()
}

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
#[path = "neon.rs"]
mod neon;

#[cfg(all(
    target_pointer_width = "64",
    any(
        test,
        not(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))
    )
))]
#[path = "wide.rs"]
mod wide;

/// `sum_j a[j] * b[j]`, less `c * d` for a `minus` of `(c, d)`, with pointwise products.
#[cfg(any(
    test,
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))
))]
fn dot_minus_portable(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
) -> NttPolynomial {
    #[cfg(target_pointer_width = "64")]
    if a.len() == b.len() && a.len() <= wide::TERMS {
        return wide::dot_minus(a, b, minus);
    }

    let sum = montgomery::pointwise_multiply_accumulate(a, b);
    match minus {
        Some((c, d)) => {
            &sum - &montgomery::pointwise_multiply_accumulate(
                slice::from_ref(c),
                slice::from_ref(d),
            )
        }
        None => sum,
    }
}

/// Assert the row bound of [`dot_minus`].
fn assert_row_bound(a: &[NttPolynomial], b: &[NttPolynomial]) {
    assert_eq!(a.len(), b.len(), "operands must have the same length");

    // Each product lies in [0, (q - 1)^2]. Subtracting one gives a sum in
    // [-(q - 1)^2, n(q - 1)^2] for n = a.len(). The portable limit ensures
    // n(q - 1) < 2^31, so both extremes fit the AVX2 and NEON bound
    // |sum| < 2^31 q.
    assert!(
        a.len() <= montgomery::pointwise_max_terms::<BaseField>(),
        "too many terms"
    );
}

/// Sum the pointwise products of two rows as in FIPS 204, Algorithm 45.
///
/// If `minus` is `Some((c, d))`, subtract the product `c * d` from the sum.
///
/// # Panics
///
/// Panics if the rows have different lengths or more than 256 terms.
#[must_use]
pub(crate) fn dot_minus(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
) -> NttPolynomial {
    assert_row_bound(a, b);

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if avx2_cpuid::get() {
        #[allow(unsafe_code)]
        // SAFETY: AVX2 support was detected above.
        return unsafe { avx2::dot_minus(a, b, minus) };
    }

    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))]
    return neon::dot_minus(a, b, minus);

    #[cfg(not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )))]
    dot_minus_portable(a, b, minus)
}

/// Compute the inverse NTT of [`dot_minus`] into `out` (FIPS 204, Algorithm 42).
///
/// AVX2 and NEON fold the Montgomery factor of the sum into the final
/// scaling of the inverse transform.
///
/// # Panics
///
/// Panics if the rows have different lengths or more than 256 terms.
pub(crate) fn dot_minus_ntt_inverse(
    a: &[NttPolynomial],
    b: &[NttPolynomial],
    minus: Option<(&NttPolynomial, &NttPolynomial)>,
    out: &mut Polynomial,
) {
    assert_row_bound(a, b);

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if avx2_cpuid::get() {
        #[allow(unsafe_code)]
        // SAFETY: AVX2 support was detected above.
        unsafe {
            avx2::dot_minus_ntt_inverse(a, b, minus, &mut out.0);
        }
        return;
    }

    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))]
    neon::dot_minus_ntt_inverse(a, b, minus, &mut out.0);

    #[cfg(not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )))]
    {
        *out = Polynomial::new(montgomery::ntt_inverse(
            &dot_minus_portable(a, b, minus).0,
            &ZETAS,
        ));
    }
}

impl MontgomeryField for BaseField {
    type Lane = i32;
    const MONTGOMERY: Params<i32> = Params::<i32>::new(Self::Q);

    // The kernels supply |a| < 9q. Since q = 2^23 - 8191, subtracting
    // round(a / 2^23) * q leaves magnitude at most 2^22 + 9 * 8191 < q.
    fn reduce(a: i32) -> i32 {
        let t = (a + (1 << 22)) >> 23;
        a - montgomery::wrapping_mul_u32(t.cast_unsigned(), Self::Q).cast_signed()
    }
}

// FIPS 204 uses zeta = 1753 and all eight butterfly layers.
#[cfg(any(
    test,
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))
))]
const ZETAS: Zetas<i32, 256> = Zetas::<i32, 256>::new(BaseField::MONTGOMERY, 1753);

impl module_lattice::ntt::NttField for BaseField {
    // FIPS 204 Algorithm 41
    #[inline]
    fn forward(f: &Polynomial) -> NttPolynomial {
        let mut out = NttPolynomial::default();
        Self::forward_into(f, &mut out);
        out
    }

    fn forward_into(f: &Polynomial, out: &mut NttPolynomial) {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if avx2_cpuid::get() {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was detected above.
            unsafe {
                avx2::ntt(&f.0, &mut out.0);
            }
            return;
        }

        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        neon::ntt(&f.0, &mut out.0);

        #[cfg(not(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )))]
        {
            *out = NttPolynomial::new(montgomery::ntt(&f.0, &ZETAS));
        }
    }

    // FIPS 204 Algorithm 42
    fn inverse(f: &NttPolynomial) -> Polynomial {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if avx2_cpuid::get() {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was detected above.
            return Polynomial::new(unsafe { avx2::ntt_inverse(&f.0) });
        }

        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        return Polynomial::new(neon::ntt_inverse(&f.0));

        #[cfg(not(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )))]
        Polynomial::new(montgomery::ntt_inverse(&f.0, &ZETAS))
    }
}

// ML-DSA uses all 256 linear factors of X^256 + 1 modulo q.
impl FullySplitNtt for BaseField {}

impl MultiplyNtt for BaseField {
    // Algorithm 45 MultiplyNTT
    fn multiply_ntt(lhs: &NttPolynomial, rhs: &NttPolynomial) -> NttPolynomial {
        dot_minus(slice::from_ref(lhs), slice::from_ref(rhs), None)
    }
}

#[cfg(test)]
#[allow(clippy::as_conversions)]
#[allow(clippy::cast_possible_truncation)]
#[allow(clippy::integer_division_remainder_used, reason = "public test inputs")]
mod test {
    extern crate alloc;

    use super::*;
    use crate::ntt::{Ntt, NttInverse};
    use hybrid_array::Array;
    type Elem = crate::algebra::Elem;

    fn row_sum_ntt_inverse(
        a: &[NttPolynomial],
        b: &[NttPolynomial],
        minus: Option<(&NttPolynomial, &NttPolynomial)>,
    ) -> Polynomial {
        let mut out = Polynomial::new(Array::from_fn(|i| Elem::new(i as u32)));
        dot_minus_ntt_inverse(a, b, minus, &mut out);
        out
    }

    #[test]
    fn dot_minus_matches_portable() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            Elem::new(u32::try_from(state >> 40).expect("24 bits") % BaseField::Q)
        };
        let f: [NttPolynomial; 16] = core::array::from_fn(|i| {
            NttPolynomial::new(Array::from_fn(|_| {
                if i < 4 {
                    Elem::new(BaseField::Q - 1)
                } else {
                    random()
                }
            }))
        });
        for start in 0..8 {
            for len in 0..8 {
                let (a, b) = (&f[start..start + len], &f[start + 1..start + 1 + len]);
                for minus in [None, Some((&f[start + 7], &f[start + 8]))] {
                    assert_eq!(dot_minus(a, b, minus), dot_minus_portable(a, b, minus));
                    assert_eq!(
                        row_sum_ntt_inverse(a, b, minus),
                        dot_minus_portable(a, b, minus).ntt_inverse()
                    );
                }
            }
        }
    }

    #[test]
    fn dot_minus_at_term_limit() {
        // Each lane accumulates the largest product, (q - 1)^2 = 1 mod q.
        // Reuse one heap-backed row to keep 256 KiB off the test stack.
        let splat = |x| NttPolynomial::new(Array([Elem::new(x); 256]));
        let row = alloc::vec![splat(BaseField::Q - 1); 256];
        let minus = Some((&row[0], &row[0]));

        // The empty row with subtraction reaches the most negative accumulator.
        for dot in [dot_minus, dot_minus_portable] {
            assert_eq!(dot(&row, &row, None), splat(256));
            assert_eq!(dot(&row, &row, minus), splat(255));
            assert_eq!(dot(&[], &[], minus), row[0]);
        }
        let dot = row_sum_ntt_inverse;
        assert_eq!(dot(&row, &row, None), splat(256).ntt_inverse());
        assert_eq!(dot(&row, &row, minus), splat(255).ntt_inverse());
        assert_eq!(dot(&[], &[], minus), row[0].ntt_inverse());
    }

    #[test]
    fn dot_minus_portable_matches_pointwise_products() {
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            Elem::new(u32::try_from(state >> 40).expect("24 bits") % BaseField::Q)
        };
        let splat = |x| NttPolynomial::new(Array([Elem::new(x); 256]));
        let largest = splat(BaseField::Q - 1);
        let f: [NttPolynomial; 20] = core::array::from_fn(|i| {
            if i < 2 {
                splat(0)
            } else {
                NttPolynomial::new(Array::from_fn(|_| random()))
            }
        });
        let extremes: [NttPolynomial; 17] = core::array::from_fn(|_| largest.clone());
        for len in 0..=17 {
            let rows = [
                (&extremes[..len], &extremes[..len]),
                (&f[2..2 + len], &f[3..3 + len]),
            ];
            for (a, b) in rows {
                let sum = montgomery::pointwise_multiply_accumulate(a, b);
                assert_eq!(dot_minus_portable(a, b, None), sum);
                for (c, d) in [(&largest, &largest), (&f[0], &largest), (&f[18], &f[19])] {
                    let product = montgomery::pointwise_multiply_accumulate(
                        slice::from_ref(c),
                        slice::from_ref(d),
                    );
                    assert_eq!(dot_minus_portable(a, b, Some((c, d))), &sum - &product);
                }
            }
        }
    }

    #[test]
    #[should_panic(expected = "too many terms")]
    fn dot_minus_rejects_one_term_past_limit() {
        let row = alloc::vec![NttPolynomial::default(); 257];
        let _ = dot_minus(&row, &row, None);
    }

    #[test]
    #[should_panic(expected = "too many terms")]
    fn dot_minus_ntt_inverse_rejects_one_term_past_limit() {
        let row = alloc::vec![NttPolynomial::default(); 257];
        let _ = row_sum_ntt_inverse(&row, &row, None);
    }

    #[test]
    fn ntt_matches_the_kernel() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            Elem::new((state % BaseField::QL) as u32)
        };
        let extremes = [
            Array::from_fn(|_| Elem::new(0)),
            Array::from_fn(|_| Elem::new(BaseField::Q - 1)),
        ];
        let inputs = extremes
            .into_iter()
            .chain((0..64).map(|_| Array::from_fn(|_| random())));
        for input in inputs {
            assert_eq!(
                Polynomial::new(input).ntt().0,
                montgomery::ntt(&input, &ZETAS)
            );
            assert_eq!(
                NttPolynomial::new(input).ntt_inverse().0,
                montgomery::ntt_inverse(&input, &ZETAS)
            );
        }
    }
}
