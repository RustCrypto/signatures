// Repeat the module's `spki` gate on public items so rustdoc shows their feature requirements.

#[cfg(feature = "alloc")]
extern crate alloc;

use crate::VerifyingKey;
use digest::{
    OutputSizeUser,
    common::{InnerUser, IvSizeUser},
};

use spki::{
    AlgorithmIdentifier, AssociatedAlgorithmIdentifier, Error as KeyError, Result as KeyResult,
    SubjectPublicKeyInfoRef,
    der::{self, EncodeValue, Tagged, Writer, asn1::BitStringRef},
};

#[cfg(feature = "alloc")]
use {
    alloc::vec,
    spki::{
        Document, EncodePublicKey,
        der::{Encode, FixedTag, Header, Length, SliceWriter, Tag},
    },
};

/// SPKI encoding and decoding for hash-based verifying keys.
///
/// Implement this trait for scheme implementations that support SPKI. This automatically provides
/// `spki` support for the corresponding `VerifyingKey` type.
#[cfg(feature = "spki")]
pub trait Spki: InnerUser<Inner: OutputSizeUser> + IvSizeUser + Sized {
    /// Returns the byte length of the scheme-specific public key encoding.
    #[cfg(feature = "alloc")]
    fn key_len(key: &VerifyingKey<Self>) -> Length;

    /// Writes the scheme-specific public key encoding used by SPKI.
    ///
    /// # Errors
    ///
    /// Returns an error if the writer fails.
    #[cfg(feature = "alloc")]
    fn encode_key(key: &VerifyingKey<Self>, writer: &mut impl Writer) -> der::Result<()>;

    /// Decodes a scheme-specific public key bit string, returning `None` for malformed input.
    fn decode_key(key: BitStringRef<'_>) -> Option<VerifyingKey<Self>>;
}

#[cfg(feature = "spki")]
impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser + AssociatedAlgorithmIdentifier>
    AssociatedAlgorithmIdentifier for VerifyingKey<S>
{
    type Params = S::Params;

    const ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> = S::ALGORITHM_IDENTIFIER;
}

#[cfg(feature = "spki")]
impl<S: Spki + AssociatedAlgorithmIdentifier> TryFrom<SubjectPublicKeyInfoRef<'_>>
    for VerifyingKey<S>
{
    type Error = KeyError;

    fn try_from(info: SubjectPublicKeyInfoRef<'_>) -> KeyResult<Self> {
        struct ParameterWriter<'a>(&'a [u8]);

        impl Writer for ParameterWriter<'_> {
            fn write(&mut self, bytes: &[u8]) -> der::Result<()> {
                self.0 = self.0.strip_prefix(bytes).ok_or(der::ErrorKind::Failed)?;
                Ok(())
            }
        }

        let expected = S::ALGORITHM_IDENTIFIER;
        info.algorithm.assert_algorithm_oid(expected.oid)?;
        match (expected.parameters, info.algorithm.parameters) {
            (None, None) => {}
            (Some(expected), Some(actual)) if expected.tag() == actual.tag() => {
                let mut writer = ParameterWriter(actual.value());
                expected
                    .encode_value(&mut writer)
                    .map_err(|_| KeyError::KeyMalformed)?;
                if !writer.0.is_empty() {
                    return Err(KeyError::KeyMalformed);
                }
            }
            _ => return Err(KeyError::KeyMalformed),
        }

        S::decode_key(info.subject_public_key).ok_or(KeyError::KeyMalformed)
    }
}

#[cfg(all(feature = "spki", feature = "alloc"))]
impl<S: Spki> FixedTag for VerifyingKey<S> {
    const TAG: Tag = Tag::BitString;
}

#[cfg(all(feature = "spki", feature = "alloc"))]
impl<S: Spki> EncodeValue for VerifyingKey<S> {
    fn value_len(&self) -> der::Result<Length> {
        S::key_len(self) + Length::ONE
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        writer.write_byte(0)?;
        S::encode_key(self, writer)
    }
}

#[cfg(all(feature = "spki", feature = "alloc"))]
impl<S: Spki + AssociatedAlgorithmIdentifier> EncodePublicKey for VerifyingKey<S> {
    fn to_public_key_der(&self) -> KeyResult<Document> {
        let algorithm = Self::ALGORITHM_IDENTIFIER;
        let algorithm_len = algorithm.value_len()?;
        let value_len = (algorithm_len.for_tlv(Tag::Sequence)? + self.encoded_len()?)?;
        let mut bytes = vec![0; usize::try_from(value_len.for_tlv(Tag::Sequence)?)?];
        let mut writer = SliceWriter::new(&mut bytes);
        Header::new(Tag::Sequence, value_len).encode(&mut writer)?;
        Header::new(Tag::Sequence, algorithm_len).encode(&mut writer)?;
        algorithm.encode_value(&mut writer)?;
        self.encode(&mut writer)?;
        let written = writer.finish()?.len();
        bytes.truncate(written);
        Ok(Document::try_from(bytes)?)
    }
}
