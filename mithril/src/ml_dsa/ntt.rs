//! ML-DSA's number-theoretic transform (FIPS 204, Algorithms 41, 42, and 45).
//!
//! In the field modulo q = 8,380,417, the element 1753 has order 512.
//! Its odd powers are the 256 distinct roots of X^256 + 1. Evaluating at
//! those roots turns polynomial multiplication into 256 field products.

use crate::ml_dsa::algebra::{BaseField, NttMatrix, NttPolynomial, NttVector, Polynomial};
use hybrid_array::{Array, ArraySize};
pub use module_lattice::ntt::{Ntt, NttInverse};
use module_lattice::{
    montgomery::{self, MontgomeryField, Params, Zetas},
    ntt::NttField,
    Field, FullySplitNtt, MultiplyNtt,
};

impl MontgomeryField for BaseField {
    type Lane = i32;
    const MONTGOMERY: Params<i32> = Params::<i32>::new(Self::Q);

    // The transform supplies |a| < 9q. Round a / 2^23 to the nearest
    // integer t. Since q = 2^23 - 8191 and |t| <= 9, the remainder satisfies
    // |a - t*q| <= 2^22 + 9*8191 < q, as required before canonicalization.
    fn reduce(a: i32) -> i32 {
        let t = (a + (1 << 22)) >> 23;
        a - montgomery::wrapping_mul_u32(t.cast_unsigned(), Self::Q).cast_signed()
    }
}

// The shared table puts the powers of 1753 in the bit-reversed order
// of FIPS 204, Appendix B, and includes the inverse transform's scale.
const ZETAS: Zetas<i32, 256> = Zetas::<i32, 256>::new(BaseField::MONTGOMERY, 1753);

impl NttField for BaseField {
    fn forward(f: &Polynomial) -> NttPolynomial {
        NttPolynomial::new(montgomery::ntt(&f.0, &ZETAS))
    }

    fn inverse(f: &NttPolynomial) -> Polynomial {
        Polynomial::new(montgomery::ntt_inverse(&f.0, &ZETAS))
    }
}

impl FullySplitNtt for BaseField {}

impl MultiplyNtt for BaseField {
    fn multiply_ntt(lhs: &NttPolynomial, rhs: &NttPolynomial) -> NttPolynomial {
        lhs.pointwise_mul(rhs)
    }
}

/// Multiply a K by L matrix by a vector in the transform domain.
///
/// Each output coordinate is the sum of L pointwise products. ML-DSA
/// uses at most seven terms per row, well within the shared accumulator's
/// limit of floor((2^31 - 1) / (q - 1)) = 256. Accumulating a whole row
/// lets the kernel convert back from Montgomery form just once per sum.
pub(crate) fn mat_vec<K: ArraySize, L: ArraySize>(
    matrix: &NttMatrix<K, L>,
    vector: &NttVector<L>,
) -> NttVector<K> {
    NttVector::new(Array::from_fn(|i| {
        montgomery::pointwise_multiply_accumulate(&matrix.0[i].0, &vector.0)
    }))
}

#[cfg(test)]
#[allow(clippy::as_conversions)]
#[allow(clippy::cast_possible_truncation)]
mod test {
    use super::*;
    use hybrid_array::{
        typenum::{U2, U3},
        Array,
    };

    use crate::ml_dsa::algebra::*;

    // Check the transform against independent schoolbook multiplication.
    // Reducing modulo X^256 + 1 negates each term crossing degree 256.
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

    #[test]
    fn ntt_of_x() {
        // A round trip alone would accept a consistent permutation of the
        // coordinates. Evaluating X must return each root in FIPS 204 order.
        // Coordinate i holds 1753^(2*BitRev8(i) + 1) mod q.
        let mut x = Polynomial::default();
        x.0[1] = Elem::new(1);
        let roots = x.ntt();

        let zeta = Elem::new(1753);
        let mut root = zeta;
        for i in 0..=u8::MAX {
            assert_eq!(roots.0[usize::from(i.reverse_bits())], root);
            root = root * (zeta * zeta);
        }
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
        let a: NttMatrix<U3, U2> = NttMatrix::new(Array([
            NttVector::new(Array([const_ntt(1), const_ntt(2)])),
            NttVector::new(Array([const_ntt(3), const_ntt(4)])),
            NttVector::new(Array([const_ntt(5), const_ntt(6)])),
        ]));
        let v_in: NttVector<U2> = NttVector::new(Array([const_ntt(1), const_ntt(2)]));
        let v_out: NttVector<U3> =
            NttVector::new(Array([const_ntt(5), const_ntt(11), const_ntt(17)]));
        assert_eq!(&a * &v_in, v_out);
        assert_eq!(mat_vec(&a, &v_in), v_out);
    }
}
