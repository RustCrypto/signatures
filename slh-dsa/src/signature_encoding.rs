use crate::ParameterSet;
use crate::{
    Shake128s,
    fors::ForsSignature,
    hashes::{
        Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f, Shake192f,
        Shake192s, Shake256f, Shake256s,
    },
    hypertree::HypertreeSig,
};
use ::signature::{Error, SignatureEncoding};
use hybrid_array::{
    Array, ArraySize,
    sizes::{U7856, U16224, U17088, U29792, U35664, U49856},
};
use typenum::Unsigned;

#[cfg(feature = "pkcs8")]
use pkcs8::{AlgorithmIdentifierRef, der::AnyRef, spki::AssociatedAlgorithmIdentifier};

#[cfg(all(feature = "pkcs8", feature = "alloc"))]
use pkcs8::{
    der::{self, asn1::BitString},
    spki::SignatureBitStringEncoding,
};

/// One N-byte node of an encoded signature.
type Node<P> = Array<u8, <P as crate::hashes::HashSuite>::N>;

#[derive(Debug, Clone)]
/// An SLH-DSA signature for a given parameter set, held in its encoded form
///
/// This is a `P::SigLen`-byte stack value. Verification reads the signature's
/// components in place, so no other copy of it is made.
///
/// There are no invariants maintained by this struct - every byte is part of a hash value.
/// A `&Signature` can be borrowed straight from a `&[u8]` or `&Array` of the encoded bytes
/// with [`TryFrom`]/[`From`], without copying them.
#[repr(transparent)]
pub struct Signature<P: ParameterSet> {
    bytes: Array<u8, P::SigLen>,
}

impl<P: ParameterSet> PartialEq for Signature<P> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl<P: ParameterSet> Eq for Signature<P> {}

impl<P: ParameterSet> Signature<P> {
    /// A signature with every byte zero, to be filled in by the signer.
    pub(crate) fn zeroed() -> Self {
        Self {
            bytes: Array::default(),
        }
    }

    /// The signature as N-byte nodes: the randomizer, the FORS signature, then
    /// the hypertree signature. Every part of an SLH-DSA signature is a whole
    /// number of nodes, so nothing is left over.
    pub(crate) fn nodes(&self) -> &[Array<u8, P::N>] {
        Array::slice_as_chunks(&self.bytes).0
    }

    /// Mutable view of [`Self::nodes`].
    pub(crate) fn nodes_mut(&mut self) -> &mut [Array<u8, P::N>] {
        Array::slice_as_chunks_mut(&mut self.bytes).0
    }

    /// Splits [`Self::nodes`] into the randomizer, FORS and hypertree parts.
    pub(crate) fn parts(&self) -> (&Node<P>, &[Node<P>], &[Node<P>]) {
        let (randomizer, rest) = self.nodes().split_first().expect("non-empty signature");
        let (fors, ht) = rest.split_at(ForsSignature::<P>::NODES);
        debug_assert_eq!(ht.len(), HypertreeSig::<P>::NODES);
        (randomizer, fors, ht)
    }

    #[cfg(feature = "alloc")]
    /// Serialize the signature to a `Vec<u8>` of length `P::SigLen`.
    pub fn to_vec(&self) -> alloc::vec::Vec<u8> {
        self.bytes.to_vec()
    }

    /// Serialize the signature to a new stack-allocated array
    /// This copies the signature
    pub fn to_bytes(&self) -> Array<u8, P::SigLen> {
        self.bytes.clone()
    }
}

impl<P: ParameterSet> AsRef<[u8]> for Signature<P> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl<P: ParameterSet> core::hash::Hash for Signature<P> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl<P: ParameterSet> TryFrom<&[u8]> for Signature<P> {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let bytes = Array::try_from(bytes).map_err(|_| Error::new())?; // TODO: Real error
        Ok(Self { bytes })
    }
}

impl<'a, P: ParameterSet> TryFrom<&'a [u8]> for &'a Signature<P> {
    type Error = Error;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let bytes = <&Array<u8, P::SigLen>>::try_from(bytes).map_err(|_| Error::new())?; // TODO: Real error
        Ok(bytes.into())
    }
}

impl<'a, P: ParameterSet> From<&'a Array<u8, P::SigLen>> for &'a Signature<P> {
    fn from(bytes: &'a Array<u8, P::SigLen>) -> Self {
        // SAFETY: `Signature<P>` is `repr(transparent)` over its only field, an
        // `Array<u8, P::SigLen>`, so the two have the same size, alignment and
        // layout, and every byte pattern is a valid signature.
        unsafe { &*core::ptr::from_ref(bytes).cast::<Signature<P>>() }
    }
}

#[cfg(feature = "alloc")]
impl<P: ParameterSet> From<&Signature<P>> for alloc::vec::Vec<u8> {
    fn from(sig: &Signature<P>) -> alloc::vec::Vec<u8> {
        sig.to_vec()
    }
}

/// A trait specifying the length of a serialized signature for a given parameter set
pub trait SignatureLen {
    /// The length of the signature in bytes
    type SigLen: ArraySize;
}

impl<P: ParameterSet> SignatureEncoding for Signature<P> {
    type Repr = Array<u8, P::SigLen>;

    fn encoded_len(&self) -> usize {
        P::SigLen::USIZE
    }
}

#[cfg(all(feature = "pkcs8", feature = "alloc"))]
impl<P: ParameterSet> SignatureBitStringEncoding for Signature<P> {
    fn to_bitstring(&self) -> der::Result<BitString> {
        BitString::new(0, self.to_vec())
    }
}

#[cfg(feature = "pkcs8")]
impl<P: ParameterSet> AssociatedAlgorithmIdentifier for Signature<P> {
    type Params = AnyRef<'static>;

    const ALGORITHM_IDENTIFIER: AlgorithmIdentifierRef<'static> = AlgorithmIdentifierRef {
        oid: P::ALGORITHM_OID,
        parameters: None,
    };
}

impl<P: ParameterSet> From<Signature<P>> for Array<u8, P::SigLen> {
    fn from(sig: Signature<P>) -> Array<u8, P::SigLen> {
        sig.bytes
    }
}

impl<P: ParameterSet> From<Array<u8, P::SigLen>> for Signature<P> {
    fn from(bytes: Array<u8, P::SigLen>) -> Signature<P> {
        Self { bytes }
    }
}

impl<P: ParameterSet> From<&Array<u8, P::SigLen>> for Signature<P> {
    fn from(bytes: &Array<u8, P::SigLen>) -> Signature<P> {
        Self {
            bytes: bytes.clone(),
        }
    }
}

impl SignatureLen for Shake128s {
    type SigLen = U7856;
}

impl SignatureLen for Shake128f {
    type SigLen = U17088;
}

impl SignatureLen for Shake192s {
    type SigLen = U16224;
}

impl SignatureLen for Shake192f {
    type SigLen = U35664;
}

impl SignatureLen for Shake256s {
    type SigLen = U29792;
}

impl SignatureLen for Shake256f {
    type SigLen = U49856;
}

impl SignatureLen for Sha2_128s {
    type SigLen = U7856;
}

impl SignatureLen for Sha2_128f {
    type SigLen = U17088;
}

impl SignatureLen for Sha2_192s {
    type SigLen = U16224;
}

impl SignatureLen for Sha2_192f {
    type SigLen = U35664;
}

impl SignatureLen for Sha2_256s {
    type SigLen = U29792;
}

impl SignatureLen for Sha2_256f {
    type SigLen = U49856;
}

#[cfg(test)]
mod tests {
    use crate::{
        ParameterSet, SigningKey, VerifyingKey, hashes::*, signature_encoding::Signature,
        util::macros::test_parameter_sets,
    };
    use hybrid_array::Array;
    use signature::{SignatureEncoding, Signer, Verifier};

    fn test_serialize_deserialize<P: ParameterSet>() {
        let mut rng = rand::rng();
        let sk = SigningKey::<P>::new(&mut rng);
        let msg = b"Hello, world!";
        let sig = sk.try_sign(msg).unwrap();
        let sig_bytes = sig.to_bytes();
        assert_eq!(
            sig.encoded_len(),
            sig_bytes.len(),
            "sig.encoded_len() should equal encoded byte length"
        );
        let sig2 = Signature::<P>::try_from(sig_bytes.as_slice()).unwrap();
        assert_eq!(sig, sig2);
    }

    test_parameter_sets!(test_serialize_deserialize);

    fn test_borrow_from_bytes<P: ParameterSet>() {
        let mut rng = rand::rng();
        let sk = SigningKey::<P>::new(&mut rng);
        let msg = b"Hello, world!";
        let sig = sk.try_sign(msg).unwrap();
        let sig_bytes = sig.to_bytes();

        let borrowed = <&Signature<P>>::try_from(sig_bytes.as_slice()).unwrap();
        assert_eq!(borrowed, &sig);
        assert_eq!(borrowed.as_ref().as_ptr(), sig_bytes.as_ptr(), "no copy");
        let vk: &VerifyingKey<P> = sk.as_ref();
        assert!(vk.verify(msg, borrowed).is_ok());

        let from_array: &Signature<P> = (&sig_bytes).into();
        assert_eq!(from_array, &sig);

        assert!(<&Signature<P>>::try_from(&sig_bytes[1..]).is_err());
    }

    test_parameter_sets!(test_borrow_from_bytes);

    #[cfg(feature = "alloc")]
    fn test_serialize_deserialize_vec<P: ParameterSet>() {
        let mut rng = rand::rng();
        let sk = SigningKey::<P>::new(&mut rng);
        let msg = b"Hello, world!";
        let sig = sk.try_sign(msg).unwrap();
        let sig_vec: alloc::vec::Vec<u8> = (&sig).into();
        assert_eq!(
            sig.encoded_len(),
            sig_vec.len(),
            "sig.encoded_len() should equal encoded byte length"
        );
        let sig2 = Signature::<P>::try_from(sig_vec.as_slice()).unwrap();
        assert_eq!(sig, sig2);
    }

    #[cfg(feature = "alloc")]
    test_parameter_sets!(test_serialize_deserialize_vec);

    #[test]
    fn test_deserialize_fail_on_incorrect_length() {
        let mut rng = rand::rng();
        let sk = SigningKey::<Shake128f>::new(&mut rng);
        let msg = b"Hello, world!";
        let sig = sk.try_sign(msg).unwrap();
        let sig_bytes: Array<u8, _> = sig.into();
        // Modify the signature bytes to an incorrect length
        let incorrect_sig_bytes = &sig_bytes[..sig_bytes.len() - 1];
        assert!(
            Signature::<Shake128f>::try_from(incorrect_sig_bytes).is_err(),
            "Deserialization should fail on incorrect length"
        );
    }
}
