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

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
#[path = "ntt/neon.rs"]
mod neon;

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

impl Ntt for Polynomial {
    type Output = NttPolynomial;

    // FIPS 204 Algorithm 41
    fn ntt(&self) -> Self::Output {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if avx2_cpuid::get() {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was detected above.
            return NttPolynomial::new(unsafe { avx2::ntt(&self.0) });
        }

        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        return NttPolynomial::new(neon::ntt(&self.0));

        #[cfg(not(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )))]
        NttPolynomial::new(montgomery::ntt(&self.0, &ZETAS))
    }
}

impl<K: ArraySize> Ntt for Vector<K> {
    type Output = NttVector<K>;

    fn ntt(&self) -> Self::Output {
        NttVector::new(self.0.iter().map(Polynomial::ntt).collect())
    }
}

#[allow(clippy::module_name_repetitions)]
pub(crate) trait NttInverse {
    type Output;
    fn ntt_inverse(&self) -> Self::Output;
}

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
        montgomery::pointwise_multiply_accumulate(slice::from_ref(lhs), slice::from_ref(rhs))
    }
}

#[cfg(test)]
#[allow(clippy::as_conversions)]
#[allow(clippy::cast_possible_truncation)]
mod test {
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
}
