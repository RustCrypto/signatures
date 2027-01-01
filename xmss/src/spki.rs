//! SPKI encoding and decoding for the RFC and NIST XMSS schemes.

use crate::{
    nist::{Nist, Sha256_192},
    rfc::Rfc,
};
use hbss::spki::{
    AlgorithmIdentifier, AssociatedAlgorithmIdentifier,
    der::asn1::{AnyRef, BitStringRef},
};
use hbss::{Spki, winternitz};
use sha2::{
    Sha256, Sha512,
    digest::{
        OutputSizeUser, XofFixedWrapper,
        const_oid::AssociatedOid,
        consts::{U24, U32, U64},
        typenum::Unsigned,
    },
};

#[cfg(feature = "alloc")]
use hbss::spki::der::{self, Length, Writer};

impl<Hash: OutputSizeUser, H, O: Unsigned> AssociatedAlgorithmIdentifier for Rfc<Hash, H, O> {
    type Params = AnyRef<'static>;

    const ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier {
        oid: Self::OID,
        parameters: None,
    };
}

impl<Hash: OutputSizeUser, H, O> AssociatedAlgorithmIdentifier for Nist<Hash, H, O>
where
    Rfc<Hash, H, O>: AssociatedAlgorithmIdentifier,
{
    type Params = <Rfc<Hash, H, O> as AssociatedAlgorithmIdentifier>::Params;

    const ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> =
        Rfc::<Hash, H, O>::ALGORITHM_IDENTIFIER;
}

// RFC 8391, Appendices B.1 and C.1 (parameter identifiers).
const fn parameter_id(height: u64, order: u64, xmss_base: u32, xmssmt_base: u32) -> u32 {
    match (height, order) {
        (10, 0) => xmss_base + 1,
        (16, 0) => xmss_base + 2,
        (20, 0) => xmss_base + 3,
        (10, 1) => xmssmt_base + 1,
        (5, 3) => xmssmt_base + 2,
        (20, 1) => xmssmt_base + 3,
        (10, 3) => xmssmt_base + 4,
        (5, 7) => xmssmt_base + 5,
        (20, 2) => xmssmt_base + 6,
        (10, 5) => xmssmt_base + 7,
        (5, 11) => xmssmt_base + 8,
        #[allow(clippy::panic)] // Only for compile-time errors.
        _ => panic!("unsupported XMSS parameter set for SPKI"),
    }
}

macro_rules! impl_spki {
    ($scheme:ident, $hash:ty, $xmss_base:expr, $xmssmt_base:expr) => {
        impl<H: Unsigned, O: Unsigned> Spki for $scheme<$hash, H, O>
        where
            Self: winternitz::Scheme<Inner = $hash, IvSize = <$hash as OutputSizeUser>::OutputSize>,
        {
            #[cfg(feature = "alloc")]
            // RFC 8391, Sections 4.1.7 and 4.2.2 (public-key size).
            fn key_len(_key: &crate::VerifyingKey<Self>) -> Length {
                Length::new(4 + 2 * <$hash as OutputSizeUser>::OutputSize::U32)
            }

            #[cfg(feature = "alloc")]
            // RFC 8391, Sections 4.1.7 and 4.2.2 (public-key serialization).
            fn encode_key(
                key: &crate::VerifyingKey<Self>,
                writer: &mut impl Writer,
            ) -> der::Result<()> {
                let identifier = const { parameter_id(H::U64, O::U64, $xmss_base, $xmssmt_base) };
                writer.write(&identifier.to_be_bytes())?;
                writer.write(&key.root)?;
                writer.write(&key.seed)
            }

            // RFC 8391, Sections 4.1.7 and 4.2.2 (public-key parsing).
            fn decode_key(key: BitStringRef<'_>) -> Option<crate::VerifyingKey<Self>> {
                let expected = const { parameter_id(H::U64, O::U64, $xmss_base, $xmssmt_base) };
                let bytes = key.as_bytes()?;
                let (identifier, bytes) = bytes.split_at_checked(4)?;
                if identifier != expected.to_be_bytes() {
                    return None;
                }
                let (root, seed) =
                    bytes.split_at_checked(<$hash as OutputSizeUser>::OutputSize::USIZE)?;
                Some(crate::VerifyingKey {
                    root: root.try_into().ok()?,
                    seed: seed.try_into().ok()?,
                })
            }
        }
    };
}

impl_spki!(Rfc, Sha256, 0, 0);
impl_spki!(Rfc, Sha512, 3, 8);
impl_spki!(Rfc, XofFixedWrapper<shake::Shake128, U32>, 6, 16);
impl_spki!(Rfc, XofFixedWrapper<shake::Shake256, U64>, 9, 24);

// SP 800-208, Section 5 and Appendix B (additional parameter identifiers).
impl_spki!(Nist, Sha256, 0, 0);
impl_spki!(Nist, Sha256_192, 12, 32);
impl_spki!(Nist, XofFixedWrapper<shake::Shake256, U32>, 15, 40);
impl_spki!(Nist, XofFixedWrapper<shake::Shake256, U24>, 18, 48);

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::{AssociatedAlgorithmIdentifier, Spki};
    use crate::{VerifyingKey, nist::XmssMtSha2_20_4_192, rfc::XmssSha2_10_256};
    use hbss::{
        Element,
        spki::{DecodePublicKey, EncodePublicKey},
    };
    use sha2::digest::common::Iv;

    fn spki_roundtrip<S: Spki + AssociatedAlgorithmIdentifier>() {
        let mut root = Element::<S>::default();
        root.fill(0x42);
        let mut seed = Iv::<S>::default();
        seed.fill(0x24);
        let key = VerifyingKey::<S> { root, seed };
        let encoded = key.to_public_key_der().expect("encode SPKI");
        let decoded =
            VerifyingKey::<S>::from_public_key_der(encoded.as_bytes()).expect("decode SPKI");
        assert_eq!(decoded, key);
    }

    #[test]
    fn rfc_public_key_roundtrip() {
        spki_roundtrip::<XmssSha2_10_256>();
    }

    #[test]
    fn nist_public_key_roundtrip() {
        spki_roundtrip::<XmssMtSha2_20_4_192>();
    }
}
