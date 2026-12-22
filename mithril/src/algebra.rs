//! Coefficient operations needed before ML-DSA signature assembly.

use hybrid_array::{typenum::Unsigned, Array, ArraySize};
use module_lattice::montgomery;
pub(crate) use module_lattice::Field;

module_lattice::define_field!(BaseField, u32, u64, u128, 8_380_417);

/// Integer type for field elements.
pub(crate) type Int = <BaseField as Field>::Int;

/// Field element type.
pub(crate) type Elem = module_lattice::Elem<BaseField>;
/// Polynomial type in R_q.
pub(crate) type Polynomial = module_lattice::Polynomial<BaseField>;
/// Vector of polynomials.
pub(crate) type Vector<K> = module_lattice::Vector<BaseField, K>;
/// NTT polynomial type in T_q.
pub(crate) type NttPolynomial = module_lattice::NttPolynomial<BaseField>;
/// Vector of NTT polynomials.
pub(crate) type NttVector<K> = module_lattice::NttVector<BaseField, K>;
/// Matrix of NTT polynomials.
pub(crate) type NttMatrix<K, L> = module_lattice::NttMatrix<BaseField, K, L>;

/// Add two coefficient-domain vectors in place. For canonical inputs,
/// each sum lies in `[0, 2q)`, so the shared addition routine can reduce
/// all 256 coefficients together before the next addition.
pub(crate) fn add_assign<K: ArraySize>(sum: &mut Vector<K>, term: &Vector<K>) {
    for (acc, poly) in sum.0.iter_mut().zip(&term.0) {
        acc.0 = montgomery::add(&acc.0, &poly.0);
    }
}

/// Copy canonical coefficients between field markers for the same ring.
///
/// ML-DSA's public parameter methods infer their own field marker. Both
/// sides use module-lattice vectors of 256 coefficients, so only the
/// marker changes. The compiler checks the two moduli at instantiation.
/// This operation is only for coefficient vectors, never NTT coordinates.
#[inline]
pub(crate) fn copy_coefficients<F, G, K>(
    v: &module_lattice::Vector<F, K>,
) -> module_lattice::Vector<G, K>
where
    F: Field<Int = u32>,
    G: Field<Int = u32>,
    K: ArraySize,
{
    const { assert!(F::Q == G::Q) }
    module_lattice::Vector::new(Array::from_fn(|i| {
        module_lattice::Polynomial::new(Array::from_fn(|j| {
            module_lattice::Elem::new(v.0[i].0[j].0)
        }))
    }))
}

/// FIPS 204, Algorithm 35, Power2Round. Only the high part goes into
/// the group public key. Adding 2^(d-1) - 1 before shifting by d = 13
/// rounds ties down, leaving the discarded part in (-4096, 4096].
pub(crate) fn public_key_high_bits<K: ArraySize>(t: &Vector<K>) -> Vector<K> {
    Vector::new(Array::from_fn(|i| {
        Polynomial::new(Array::from_fn(|j| Elem::new((t.0[i].0[j].0 + 4095) >> 13)))
    }))
}

/// FIPS 204, Algorithms 36 and 37. For a canonical coefficient x, the
/// nearest multiple of alpha = 2*gamma2 has index (x + gamma2 - 1)/alpha
/// with ties rounded down. The last multiple q - 1 wraps to index zero.
#[inline]
pub(crate) fn high_bits<TwoGamma2: Unsigned>(x: Elem) -> Elem {
    let alpha = TwoGamma2::U32;
    let high = (x.0 + (alpha / 2 - 1)) / alpha;
    let m = (BaseField::Q - 1) / alpha;
    Elem::new(if high == m { 0 } else { high })
}

/// Largest absolute value after centering each residue modulo q.
pub(crate) fn infinity_norm<K: ArraySize>(v: &Vector<K>) -> u32 {
    v.0.iter()
        .flat_map(|poly| poly.0.iter())
        .map(|x| x.0.min(BaseField::Q - x.0))
        .max()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MlDsa44, MlDsa65, MlDsaParams};

    #[test]
    fn rounding_boundaries() {
        fn check<P: MlDsaParams>() {
            let gamma = P::Gamma2::U32;
            let m = (BaseField::Q - 1) / (2 * gamma);
            let high = |x| high_bits::<P::TwoGamma2>(Elem::new(x)).0;
            for i in 0..m {
                let tie = (2 * i + 1) * gamma;
                assert_eq!(high(tie), i);
                assert_eq!(high(tie + 1), (i + 1) % m);
            }
            assert_eq!(high(BaseField::Q - 1), 0);
        }

        // ML-DSA-65 and ML-DSA-87 share the same rounding interval.
        check::<MlDsa44>();
        check::<MlDsa65>();
    }
}
