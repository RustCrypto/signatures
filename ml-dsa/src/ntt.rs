use crate::algebra::{BaseField, NttPolynomial, NttVector, Polynomial, Vector};
use core::slice;
use module_lattice::{
    ArraySize, Field, FullySplitNtt, MultiplyNtt,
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
#[path = "ntt/avx2.rs"]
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
#[path = "ntt/neon.rs"]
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
#[path = "ntt/wide.rs"]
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

/// `sum_j a[j] * b[j]`, less `c * d` for a `minus` of `(c, d)`: FIPS 204 Algorithm 45 over a
/// row.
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

/// Compute `NTT^-1` of [`dot_minus`] into `out`: FIPS 204 Algorithm 42 over the row sum. AVX2
/// and NEON leave the Montgomery factor of the sum to the scaling of `NTT^-1`.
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

/// Compute `NTT^-1(c * v[i])` for each polynomial of `v`.
pub(crate) fn mul_ntt_inverse<K: ArraySize>(c: &NttPolynomial, v: &NttVector<K>) -> Vector<K> {
    let mut out = Vector::<K>::default();
    for (out, x) in out.0.iter_mut().zip(v.0.iter()) {
        dot_minus_ntt_inverse(slice::from_ref(c), slice::from_ref(x), None, out);
    }
    out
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

pub(crate) trait Ntt {
    type Output;
    fn ntt(&self) -> Self::Output;
}

/// Compute FIPS 204 Algorithm 41 of `f` into `out`.
fn ntt_into(f: &Polynomial, out: &mut NttPolynomial) {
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

impl Ntt for Polynomial {
    type Output = NttPolynomial;

    // FIPS 204 Algorithm 41
    fn ntt(&self) -> Self::Output {
        let mut out = NttPolynomial::default();
        ntt_into(self, &mut out);
        out
    }
}

impl<K: ArraySize> Ntt for Vector<K> {
    type Output = NttVector<K>;

    fn ntt(&self) -> Self::Output {
        let mut out = NttVector::<K>::default();
        for (out, f) in out.0.iter_mut().zip(self.0.iter()) {
            ntt_into(f, out);
        }
        out
    }
}

#[cfg(test)]
#[allow(clippy::module_name_repetitions)]
pub(crate) trait NttInverse {
    type Output;
    fn ntt_inverse(&self) -> Self::Output;
}

#[cfg(test)]
impl NttInverse for NttPolynomial {
    type Output = Polynomial;

    // FIPS 204 Algorithm 42
    fn ntt_inverse(&self) -> Self::Output {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if avx2_cpuid::get() {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was detected above.
            return Polynomial::new(unsafe { avx2::ntt_inverse(&self.0) });
        }

        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        return Polynomial::new(neon::ntt_inverse(&self.0));

        #[cfg(not(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )))]
        Polynomial::new(montgomery::ntt_inverse(&self.0, &ZETAS))
    }
}

#[cfg(test)]
impl<K: ArraySize> NttInverse for NttVector<K> {
    type Output = Vector<K>;

    fn ntt_inverse(&self) -> Self::Output {
        Vector::new(self.0.iter().map(NttPolynomial::ntt_inverse).collect())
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
    use hybrid_array::{
        Array,
        typenum::{U2, U3},
    };

    use crate::algebra::*;

    // Multiplication in R_q, modulo X^256 + 1
    fn poly_mul(lhs: &Polynomial, rhs: &Polynomial) -> Polynomial {
        let mut out = Polynomial::default();
        for (i, x) in lhs.0.iter().enumerate() {
            for (j, y) in rhs.0.iter().enumerate() {
                let (sign, index) = if i + j < 256 {
                    (Elem::new(1), i + j)
                } else {
                    (Elem::new(BaseField::Q - 1), i + j - 256)
                };

                out.0[index] = out.0[index] + (sign * *x * *y);
            }
        }
        out
    }

    fn row_sum_ntt_inverse(
        a: &[NttPolynomial],
        b: &[NttPolynomial],
        minus: Option<(&NttPolynomial, &NttPolynomial)>,
    ) -> Polynomial {
        let mut out = Polynomial::new(Array::from_fn(|i| Elem::new(i as Int)));
        dot_minus_ntt_inverse(a, b, minus, &mut out);
        out
    }

    // A polynomial with only a scalar component, to make simple test cases
    fn const_ntt(x: Int) -> NttPolynomial {
        let mut p = Polynomial::default();
        p.0[0] = Elem::new(x);
        p.ntt()
    }

    #[test]
    fn ntt() {
        let f = Polynomial::new(Array::from_fn(|i| Elem::new(i as Int)));
        let g = Polynomial::new(Array::from_fn(|i| Elem::new((2 * i) as Int)));
        let f_hat = f.ntt();
        let g_hat = g.ntt();

        // Verify that NTT and NTT^-1 are actually inverses
        let f_unhat = f_hat.ntt_inverse();
        assert_eq!(f, f_unhat);

        // Verify that NTT is a homomorphism with regard to addition
        let fg = &f + &g;
        let f_hat_g_hat = &f_hat + &g_hat;
        let fg_unhat = f_hat_g_hat.ntt_inverse();
        assert_eq!(fg, fg_unhat);

        // Verify that NTT is a homomorphism with regard to multiplication
        let fg = poly_mul(&f, &g);
        let f_hat_g_hat = &f_hat * &g_hat;
        let fg_unhat = f_hat_g_hat.ntt_inverse();
        assert_eq!(fg, fg_unhat);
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
        const QL: u64 = BaseField::Q as u64;
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            Elem::new((state % QL) as Int)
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

    #[test]
    fn ntt_vector() {
        // Verify vector addition
        let v1: NttVector<U3> = NttVector::new(Array([const_ntt(1), const_ntt(1), const_ntt(1)]));
        let v2: NttVector<U3> = NttVector::new(Array([const_ntt(2), const_ntt(2), const_ntt(2)]));
        let v3: NttVector<U3> = NttVector::new(Array([const_ntt(3), const_ntt(3), const_ntt(3)]));
        assert_eq!((&v1 + &v2), v3);

        // Verify dot product
        assert_eq!((&v1 * &v2), const_ntt(6));
        assert_eq!((&v1 * &v3), const_ntt(9));
        assert_eq!((&v2 * &v3), const_ntt(18));
    }

    #[test]
    fn ntt_matrix() {
        // Verify matrix multiplication by a vector
        let rows = [
            NttVector::new(Array([const_ntt(1), const_ntt(2)])),
            NttVector::new(Array([const_ntt(3), const_ntt(4)])),
            NttVector::new(Array([const_ntt(5), const_ntt(6)])),
        ];
        let a: NttMatrix<U3, U2> = NttMatrix::from_fn(|i| rows[i].clone());
        let v_in: NttVector<U2> = NttVector::new(Array([const_ntt(1), const_ntt(2)]));
        let v_out: NttVector<U3> =
            NttVector::new(Array([const_ntt(5), const_ntt(11), const_ntt(17)]));
        assert_eq!(&a * &v_in, v_out);
    }

    #[test]
    fn ntt_inverse_of_products() {
        let rows = [
            NttVector::new(Array([const_ntt(1), const_ntt(BaseField::Q - 1)])),
            NttVector::new(Array([const_ntt(3), const_ntt(4)])),
            NttVector::new(Array([const_ntt(5), const_ntt(6)])),
        ];
        let a: NttMatrix<U3, U2> = NttMatrix::from_fn(|i| rows[i].clone());
        let v: NttVector<U2> = NttVector::new(Array([const_ntt(7), const_ntt(BaseField::Q - 2)]));
        let c = const_ntt(BaseField::Q - 3);
        let t: NttVector<U3> = NttVector::new(Array([const_ntt(9), const_ntt(10), const_ntt(11)]));

        assert_eq!(a.mul_ntt_inverse(&v), (&a * &v).ntt_inverse());
        assert_eq!(mul_ntt_inverse(&c, &t), (&c * &t).ntt_inverse());
        for i in 0..3 {
            let mut row = Polynomial::new(Array::from_fn(|j| Elem::new(j as Int)));
            a.mul_sub_row_ntt_inverse(i, &v, &c, &t.0[i], &mut row);
            assert_eq!(row, a.mul_sub_row(i, &v, &c, &t.0[i]).ntt_inverse());
        }
    }
}
