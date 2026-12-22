//! ML-DSA vector operations on the fully split NTT.

use crate::algebra::{BaseField, NttPolynomial, NttVector, Vector};
use core::slice;
pub(crate) use module_lattice::ntt::Ntt;
use module_lattice::{ArraySize, ntt::NttField};

#[path = "ntt/kernel.rs"]
mod kernel;

#[cfg(test)]
pub(crate) use kernel::dot_minus;
pub(crate) use kernel::dot_minus_ntt_inverse;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub(crate) use kernel::has_avx2;
#[cfg(test)]
pub(crate) use module_lattice::ntt::NttInverse;

/// Compute `NTT(v[i])` for each polynomial of `v` into `out`.
#[inline]
pub(crate) fn ntt_into<K: ArraySize>(v: &Vector<K>, out: &mut NttVector<K>) {
    for (out, x) in out.0.iter_mut().zip(v.0.iter()) {
        BaseField::forward_into(x, out);
    }
}

/// Compute `NTT^-1(c * v[i])` for each polynomial of `v` into `out`.
#[inline]
pub(crate) fn mul_ntt_inverse<K: ArraySize>(
    c: &NttPolynomial,
    v: &NttVector<K>,
    out: &mut Vector<K>,
) {
    for (out, x) in out.0.iter_mut().zip(v.0.iter()) {
        dot_minus_ntt_inverse(slice::from_ref(c), slice::from_ref(x), None, out);
    }
}

#[cfg(test)]
#[allow(clippy::as_conversions)]
#[allow(clippy::cast_possible_truncation)]
mod test {
    use super::*;
    use crate::algebra::*;
    use hybrid_array::{
        Array,
        typenum::{U2, U3},
    };
    use module_lattice::Field;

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
        let mut ct = Vector::default();
        mul_ntt_inverse(&c, &t, &mut ct);
        assert_eq!(ct, (&c * &t).ntt_inverse());
        for i in 0..3 {
            let mut row = Polynomial::new(Array::from_fn(|j| Elem::new(j as Int)));
            a.mul_sub_row_ntt_inverse(i, &v, &c, &t.0[i], &mut row);
            assert_eq!(row, a.mul_sub_row(i, &v, &c, &t.0[i]).ntt_inverse());
        }
    }
}
