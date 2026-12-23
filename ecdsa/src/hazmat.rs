//! Low-level ECDSA primitives.
//!
//! <div class="warning">
//! <b>Security️ Warning: Hazardous Materials!</b>
//!
//! YOU PROBABLY DON'T WANT TO USE THESE!
//!
//! These primitives are easy-to-misuse low-level interfaces.
//!
//! If you are an end user / non-expert in cryptography, do not use these!
//! Failure to use them correctly can lead to catastrophic failures including
//! FULL PRIVATE KEY RECOVERY!
//! </div>

use crate::{EcdsaCurve, Error, RecoveryId, Result, Signature};
use elliptic_curve::{
    CurveArithmetic, FieldBytes, NonZeroScalar, ProjectivePoint, Scalar,
    bigint::Encoding,
    ff::PrimeField,
    group::{Curve as _, Group},
    ops::{Invert, MulByGeneratorVartime, Reduce},
    point::AffineCoordinates,
    scalar::IsHigh,
};

use core::ops::ShrAssign;

#[cfg(feature = "digest")]
use digest::{Digest, block_api::BlockSizeUser};

/// Sign a prehashed message digest using the provided secret scalar and
/// ephemeral scalar, returning an ECDSA signature.
///
/// Accepts the following arguments:
///
/// - `d`: signing key. MUST BE UNIFORMLY RANDOM!!!
/// - `k`: ephemeral scalar value. MUST BE UNIFORMLY RANDOM!!!
/// - `z`: message digest to sign. MUST BE OUTPUT OF A CRYPTOGRAPHICALLY SECURE DIGEST ALGORITHM!
///
/// # Low-S Normalization
///
/// This function will apply low-S normalization if `<C as EcdsaCurve>::NORMALIZE_S` is true.
///
/// # Returns
///
/// ECDSA [`Signature`] and a [`RecoveryId`] which can be used to recover the verifying key for a
/// given signature.
///
/// # Errors
///
/// This will return an error if a zero-scalar was generated. It can be tried again with a
/// different `k`.
#[allow(non_snake_case)]
pub fn sign_prehashed<C>(
    d: &NonZeroScalar<C>,
    k: &NonZeroScalar<C>,
    z: &[u8],
) -> Result<(Signature<C>, RecoveryId)>
where
    C: EcdsaCurve + CurveArithmetic,
{
    // Reduce message hash into an element of the scalar field for `C`.
    let z = bits2scalar::<C>(z);

    // Compute scalar inversion of 𝑘.
    let k_inv = k.invert();

    // Compute 𝑹 = 𝑘×𝑮.
    let R = ProjectivePoint::<C>::mul_by_generator(k).to_affine();

    // Lift x-coordinate of 𝑹 (element of base field) into a serialized big
    // integer, then reduce it into an element of the scalar field.
    let r = bytes2scalar::<C>(&R.x());

    // Compute 𝒔 as a signature over 𝒓 and 𝒛.
    let s = *k_inv * (z + (r * d.as_ref()));

    // NOTE: `Signature::from_scalars` checks that both `r` and `s` are non-zero.
    let mut signature = Signature::from_scalars(r, s)?;

    // Compute recovery ID.
    let x_is_reduced = r.to_repr() != R.x();
    let y_is_odd = R.y_is_odd();
    let mut recovery_id = RecoveryId::new(y_is_odd.into(), x_is_reduced);

    // Apply low-S normalization if the curve is configured for it
    if C::NORMALIZE_S {
        recovery_id.0 ^= s.is_high().unwrap_u8();
        signature = signature.normalize_s();
    }

    Ok((signature, recovery_id))
}

/// Try to sign the given message digest deterministically using the method
/// described in [RFC6979] for computing ECDSA ephemeral scalar `k`.
///
/// Accepts the following parameters:
/// - `d`: signing key. MUST BE UNIFORMLY RANDOM!!!
/// - `z`: message digest to be signed, i.e. `H(m)`. Does not have to be reduced in advance.
/// - `ad`: optional additional data, e.g. added entropy from an RNG
///
/// [RFC6979]: https://datatracker.ietf.org/doc/html/rfc6979
pub fn sign_prehashed_rfc6979<C, D>(
    d: &NonZeroScalar<C>,
    z: &[u8],
    ad: &[u8],
) -> (Signature<C>, RecoveryId)
where
    C: EcdsaCurve + CurveArithmetic,
    D: Digest + BlockSizeUser,
{
    let order = C::ORDER;
    let mut kgen = rfc6979::KGenerator::<D, C::Uint>::new(&d.to_repr(), z, ad, &order);

    loop {
        let mut k_bytes = FieldBytes::<C>::default();
        kgen.fill_next_k(&mut k_bytes);

        if let Some(k) = NonZeroScalar::<C>::from_repr(k_bytes).into_option() {
            if let Ok(ret) = sign_prehashed(d, &k, z) {
                return ret;
            }
        }
    }
}

/// Verify the prehashed message against the provided ECDSA signature.
///
/// Accepts the following arguments:
///
/// - `q`: public key with which to verify the signature.
/// - `z`: message digest to verify. MUST BE OUTPUT OF A CRYPTOGRAPHICALLY SECURE DIGEST ALGORITHM!
/// - `signature`: purported signature to verify against the key and message.
///
/// # Errors
/// Returns [`Error`] if the signature failed to verify.
pub fn verify_prehashed<C>(q: &ProjectivePoint<C>, z: &[u8], signature: &Signature<C>) -> Result<()>
where
    C: EcdsaCurve + CurveArithmetic,
{
    verify_with::<C>(z, signature, |u1, u2| {
        ProjectivePoint::<C>::mul_by_generator_and_mul_add_vartime(&u1, &u2, q)
    })
}

pub(crate) fn verify_with<C: EcdsaCurve + CurveArithmetic>(
    z: &[u8],
    signature: &Signature<C>,
    lincomb: impl FnOnce(Scalar<C>, Scalar<C>) -> ProjectivePoint<C>,
) -> Result<()> {
    let (r, s) = signature.split_scalars();

    if C::NORMALIZE_S && s.is_high().into() {
        return Err(Error::new());
    }

    let z = bits2scalar::<C>(z);
    let s_inv = *s.invert_vartime();
    let u1 = z * s_inv;
    let u2 = *r * s_inv;
    let x = lincomb(u1, u2).to_affine().x();

    if *r == bytes2scalar::<C>(&x) {
        Ok(())
    } else {
        Err(Error::new())
    }
}

/// Convert a message digest into a `Scalar` for the given curve using the `bits2int` conversion
/// from FIPS 186-5 / SEC1: when the digest is longer than the bit length of `n` (curve order),
/// only its leftmost bits are used. The result is then reduced mod `n`.
pub(crate) fn bits2scalar<C: EcdsaCurve + CurveArithmetic>(bytes: &[u8]) -> Scalar<C> {
    let uint = bits2uint::<C::Uint>(bytes, Scalar::<C>::NUM_BITS);
    <Scalar<C> as Reduce<C::Uint>>::reduce(&uint)
}

/// Interpret the leftmost `n_bits` bits of `bytes` as a big endian integer.
fn bits2uint<U: Encoding + ShrAssign<usize>>(bytes: &[u8], n_bits: u32) -> U {
    let n_bytes = usize::try_from(n_bits.div_ceil(8)).expect("overflow");
    let bytes = &bytes[..bytes.len().min(n_bytes)];
    let mut uint = U::from_be_slice_truncated(bytes, n_bits.next_multiple_of(8));

    // Drop the excess low bits when `n_bits` is not a multiple of 8 (e.g. P-521)
    if bytes.len() == n_bytes {
        uint >>= usize::try_from(n_bits.next_multiple_of(8) - n_bits).expect("overflow");
    }

    uint
}

/// Convert the provided bytestring into a `Scalar` for the given curve, interpreting it as big
/// endian, zero-padding or truncating it to the bit length of `n` (curve order) if necessary,
/// and then reducing it mod `n`.
pub(crate) fn bytes2scalar<C: EcdsaCurve + CurveArithmetic>(mut bytes: &[u8]) -> Scalar<C> {
    // Compute number of bytes in `n` (curve order)
    let n_bits = Scalar::<C>::NUM_BITS;
    let n_bytes = usize::try_from(n_bits.div_ceil(8)).expect("overflow");
    if bytes.len() > n_bytes {
        bytes = &bytes[..n_bytes];
    }

    <Scalar<C> as Reduce<C::Uint>>::reduce(&C::Uint::from_be_slice_truncated(bytes, n_bits))
}

#[cfg(test)]
mod tests {
    use super::bits2uint;
    use elliptic_curve::bigint::{U256, U576};

    #[test]
    fn bits2uint_uses_leftmost_bits() {
        // 66 bytes are 528 bits, so only the leftmost 521 bits are kept
        let mut bytes = [0u8; 66];
        bytes[0] = 0x80;
        bytes[65] = 0x7f;
        assert_eq!(bits2uint::<U576>(&bytes, 521), U576::ONE.shl_vartime(520));

        let bytes = [0xff; 70];
        assert_eq!(
            bits2uint::<U576>(&bytes, 521),
            U576::ONE.shl_vartime(521).wrapping_sub(&U576::ONE)
        );

        // Shorter inputs are used as is
        let bytes = [0xff; 64];
        assert_eq!(
            bits2uint::<U576>(&bytes, 521),
            U576::ONE.shl_vartime(512).wrapping_sub(&U576::ONE)
        );
    }

    #[test]
    fn bits2uint_byte_aligned_order() {
        let mut bytes = [0u8; 40];
        bytes[31] = 1;
        bytes[32] = 0xff;
        assert_eq!(bits2uint::<U256>(&bytes, 256), U256::ONE);
    }
}
