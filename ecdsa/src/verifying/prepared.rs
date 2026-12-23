//! Fixed-base combs for repeated verification with the same public key.

use super::{
    DigestAlgorithm, EcdsaCurve, PrehashVerifier, Result, Signature, Verifier, VerifyingKey, hazmat,
};
use alloc::{vec, vec::Vec};
use digest::Digest;
use elliptic_curve::{
    AffinePoint, CurveArithmetic, ProjectivePoint, Scalar,
    bigint::BitOps,
    ff::PrimeField,
    group::{Curve, Group},
};

const TEETH: u32 = 8;
// At most nine doublings, with one lookup per table per column.
const MAX_COLUMNS: u32 = 9;
const SIZE: usize = 1 << TEETH;

impl<C: EcdsaCurve + CurveArithmetic> VerifyingKey<C> {
    /// Precompute tables for repeated verification of public messages with this key.
    ///
    /// Trades setup time and heap space for fewer doublings per signature.
    /// Stores 3072 affine points for P-384 and 4096 for P-521.
    /// Table accesses depend on the message digest and signature.
    ///
    /// # Panics
    ///
    /// Panics if the precomputed tables are too large for the target address space.
    pub fn prepare(&self) -> impl Verifier<Signature<C>> + PrehashVerifier<Signature<C>> + use<C>
    where
        C: DigestAlgorithm,
    {
        let rows = Scalar::<C>::NUM_BITS.div_ceil(MAX_COLUMNS * TEETH);
        let columns = Scalar::<C>::NUM_BITS.div_ceil(rows * TEETH);
        let points_per_base = usize::try_from(rows).expect("too many comb rows") * SIZE;
        let mut tables = vec![AffinePoint::<C>::default(); 2 * points_per_base];
        let bases = [
            ProjectivePoint::<C>::generator(),
            (*self.inner.as_affine()).into(),
        ];
        let mut sums = vec![ProjectivePoint::<C>::identity(); SIZE];
        for (mut point, half) in bases
            .into_iter()
            .zip(tables.chunks_exact_mut(points_per_base))
        {
            for table in half.chunks_exact_mut(SIZE) {
                // Each tooth advances by 2^columns. Store all subset sums.
                for tooth in 0..TEETH {
                    let offset = 1 << tooth;
                    for i in 0..offset {
                        sums[offset + i] = sums[i] + point;
                    }
                    for _ in 0..columns {
                        point = point.double();
                    }
                }
                ProjectivePoint::<C>::batch_normalize(&sums, table);
            }
        }
        Prepared::<C> { tables, columns }
    }
}

struct Prepared<C: CurveArithmetic> {
    tables: Vec<AffinePoint<C>>,
    columns: u32,
}

impl<C: EcdsaCurve + CurveArithmetic> PrehashVerifier<Signature<C>> for Prepared<C> {
    fn verify_prehash(&self, prehash: &[u8], signature: &Signature<C>) -> Result<()> {
        hazmat::verify_with::<C>(prehash, signature, |a, b| {
            let scalars: [C::Uint; 2] = [a.into(), b.into()];
            let mut sum = ProjectivePoint::<C>::identity();
            for col in (0..self.columns).rev() {
                sum = sum.double();
                for (scalar, tables) in scalars
                    .iter()
                    .zip(self.tables.chunks_exact(self.tables.len().div_ceil(2)))
                {
                    let mut bit = col;
                    for table in tables.chunks_exact(SIZE) {
                        let mut index = 0;
                        for tooth in 0..TEETH {
                            if bit < Scalar::<C>::NUM_BITS && scalar.bit_vartime(bit) {
                                index |= 1 << tooth;
                            }
                            bit += self.columns;
                        }
                        if index != 0 {
                            sum += table[index];
                        }
                    }
                }
            }
            sum
        })
    }
}

impl<C: CurveArithmetic + DigestAlgorithm> Verifier<Signature<C>> for Prepared<C> {
    fn verify(&self, msg: &[u8], signature: &Signature<C>) -> Result<()> {
        self.verify_prehash(&C::Digest::digest(msg), signature)
    }
}
