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

/// Storage for the generator and public key tables of a prepared verifier.
///
/// Smaller tables use less heap space but require more work per signature.
/// The fractions refer to the number of stored affine points.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VerificationTableSize {
    /// 3072 points on P-384 and 4096 on P-521.
    Full,
    /// 1536 points on P-384 and 2048 on P-521.
    Half,
    /// 768 points on P-384 and 1024 on P-521.
    Quarter,
    /// 384 points on P-384 and 512 on P-521.
    #[default]
    Eighth,
    /// 192 points on P-384 and 256 on P-521.
    Sixteenth,
    /// 96 points on P-384 and 128 on P-521.
    ThirtySecond,
    /// 48 points on P-384 and 64 on P-521.
    SixtyFourth,
}

impl VerificationTableSize {
    fn layout(self, bits: u32) -> (u32, u32) {
        // The full layout uses eight teeth and at most nine columns.
        let mut teeth = 8;
        let mut rows = bits.div_ceil(9 * teeth);
        let halvings = match self {
            Self::Full => 0,
            Self::Half => 1,
            Self::Quarter => 2,
            Self::Eighth => 3,
            Self::Sixteenth => 4,
            Self::ThirtySecond => 5,
            Self::SixtyFourth => 6,
        };
        // Each base stores rows * 2^teeth points. Prefer fewer rows
        // to cover more bits per lookup. Keep two rows when possible to
        // avoid a long chain of doublings.
        for _ in 0..halvings {
            if rows > 2 && rows & 1 == 0 {
                rows >>= 1;
            } else {
                teeth -= 1;
            }
        }
        (rows, teeth)
    }
}

impl<C: EcdsaCurve + CurveArithmetic> VerifyingKey<C> {
    /// Precompute tables for repeated verification of public messages with this key.
    ///
    /// Trades setup time and heap space for fewer doublings per signature.
    /// Uses [one-eighth tables](VerificationTableSize::Eighth). For other sizes,
    /// see [`Self::prepare_with_size`].
    /// Table accesses depend on the message digest and signature.
    ///
    /// # Panics
    ///
    /// Panics if the precomputed tables are too large for the target address space.
    pub fn prepare(&self) -> impl Verifier<Signature<C>> + PrehashVerifier<Signature<C>> + use<C>
    where
        C: DigestAlgorithm,
    {
        self.prepare_with_size(VerificationTableSize::default())
    }

    /// Prepare this key with the selected table size for repeated verification.
    ///
    /// Table accesses depend on the public message digest and signature.
    ///
    /// # Panics
    ///
    /// Panics if the precomputed tables are too large for the target address space.
    pub fn prepare_with_size(
        &self,
        size: VerificationTableSize,
    ) -> impl Verifier<Signature<C>> + PrehashVerifier<Signature<C>> + use<C>
    where
        C: DigestAlgorithm,
    {
        let (rows, teeth) = size.layout(Scalar::<C>::NUM_BITS);
        let columns = Scalar::<C>::NUM_BITS.div_ceil(rows * teeth);
        let table_len = 1 << teeth;
        let points_per_base = usize::try_from(rows).expect("too many comb rows") * table_len;
        let mut tables = vec![AffinePoint::<C>::default(); 2 * points_per_base];
        let bases = [
            ProjectivePoint::<C>::generator(),
            (*self.inner.as_affine()).into(),
        ];
        let mut sums = vec![ProjectivePoint::<C>::identity(); table_len];
        for (mut point, half) in bases
            .into_iter()
            .zip(tables.chunks_exact_mut(points_per_base))
        {
            for table in half.chunks_exact_mut(table_len) {
                // Each tooth advances by 2^columns. Store all subset sums.
                for tooth in 0..teeth {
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
        Prepared::<C> {
            tables,
            columns,
            teeth,
        }
    }
}

struct Prepared<C: CurveArithmetic> {
    tables: Vec<AffinePoint<C>>,
    columns: u32,
    teeth: u32,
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
                    for table in tables.chunks_exact(1 << self.teeth) {
                        let mut index = 0;
                        for tooth in 0..self.teeth {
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

#[cfg(test)]
mod tests {
    use super::VerificationTableSize::{self, *};

    #[test]
    fn default_table_size() {
        assert_eq!(VerificationTableSize::default(), Eighth);
    }

    #[test]
    fn table_point_counts() {
        for (bits, full_points) in [(384, 3072), (521, 4096)] {
            for (shift, size) in [
                Full,
                Half,
                Quarter,
                Eighth,
                Sixteenth,
                ThirtySecond,
                SixtyFourth,
            ]
            .into_iter()
            .enumerate()
            {
                let (rows, teeth) = size.layout(bits);
                assert_eq!(2 * rows * (1 << teeth), full_points >> shift);
            }
        }
    }
}
