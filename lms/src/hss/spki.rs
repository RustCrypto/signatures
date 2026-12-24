//! SPKI encoding for HSS public keys.

use super::{Hss, Hypertree};
use crate::{TypeCode, lms::LmsParameters};
use digest::{OutputSizeUser, common::IvSizeUser, typenum::Unsigned};
use hbss::spki::{
    AlgorithmIdentifier, AssociatedAlgorithmIdentifier, ObjectIdentifier,
    der::{
        self, Length, Writer,
        asn1::{AnyRef, BitStringRef},
    },
};
use hbss::{Spki, VerifyingKey};

impl<S> AssociatedAlgorithmIdentifier for Hss<S>
where
    Self: Hypertree,
{
    type Params = AnyRef<'static>;

    const ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = AlgorithmIdentifier {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.3.17"),
        parameters: None,
    };
}

impl<S> Spki for Hss<S>
where
    Self: Hypertree,
{
    fn key_len(_: &VerifyingKey<Self>) -> Length {
        Length::new(12 + Self::IvSize::U32 + <Self::Inner as OutputSizeUser>::OutputSize::U32)
    }

    // RFC 8554, Sections 5.3 and 6.1. RFC 9802 places these bytes directly in the BIT STRING.
    fn encode_key(key: &VerifyingKey<Self>, writer: &mut impl Writer) -> der::Result<()> {
        writer.write(&(Self::N + 1).to_be_bytes())?;
        writer.write(&<Self as Hypertree>::Root::TYPECODE.to_be_bytes())?;
        writer.write(&<<Self as Hypertree>::Root as LmsParameters>::Ots::TYPECODE.to_be_bytes())?;
        writer.write(&key.seed)?;
        writer.write(&key.root)
    }

    fn decode_key(key: BitStringRef<'_>) -> Option<VerifyingKey<Self>> {
        let bytes = key
            .as_bytes()?
            .strip_prefix(&(Self::N + 1).to_be_bytes())?
            .strip_prefix(&<Self as Hypertree>::Root::TYPECODE.to_be_bytes())?
            .strip_prefix(
                &<<Self as Hypertree>::Root as LmsParameters>::Ots::TYPECODE.to_be_bytes(),
            )?;
        let (seed, root) = bytes.split_at_checked(Self::iv_size())?;
        Some(VerifyingKey {
            seed: seed.try_into().ok()?,
            root: root.try_into().ok()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Hss, VerifyingKey};
    use crate::lms::{LmsSha256M24H5, LmsShakeM32H5};
    use hbss::spki::{DecodePublicKey, EncodePublicKey};

    #[test]
    fn public_key_round_trip() {
        type Tree = Hss<(LmsSha256M24H5<4>, LmsShakeM32H5<2>)>;
        let key = VerifyingKey::<Tree> {
            seed: [0x11; 16].into(),
            root: [0x22; 24].into(),
        };

        let der = key.to_public_key_der().unwrap();
        assert_eq!(
            VerifyingKey::<Tree>::from_public_key_der(der.as_bytes()).unwrap(),
            key
        );
    }
}
