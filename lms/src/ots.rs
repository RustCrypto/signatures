//! Leighton-Micali one-time signatures (LM-OTS).

use core::{
    fmt::Debug,
    marker::PhantomData,
    ops::{Add, Div, Mul},
};
use digest::{
    Digest, Output,
    array::ArraySize,
    common::{Generate, InnerUser, Iv, IvSizeUser},
    consts::{U1, U2, U4, U8, U12, U16, U30, U255},
    typenum::{Log2, Logarithm2, Prod, Quot, Sum, Unsigned},
};
pub use hbss::VerifyingKey;
use hbss::{Element, winternitz};
use signature::{Error, MultipartVerifier, SignatureEncoding, Verifier, rand_core::TryCryptoRng};
use zerocopy::{
    ByteEq, ByteHash, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, big_endian,
};

use crate::{Sha256_192, Shake256_192, Shake256_256, TypeCode};

const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;

/// Generic LM-OTS scheme with digest `D` and `W` bits per digit (1, 2, 4, or 8).
///
/// The digest output size determines the lengths of keys, randomizers, and chain
/// elements, and the number of chains in a signature.
///
/// It is recommended to use a standardized scheme which are available through type aliases, such as
/// [`LmOtsSha256N32W4`].
#[derive(Clone, Debug)]
pub struct LmOts<D, const W: u8> {
    identifier: [u8; 16],
    /// LMS leaf number q.
    pub address: u32,
    digest: PhantomData<D>,
}

impl<D, const W: u8> From<&[u8; 16]> for LmOts<D, W> {
    fn from(identifier: &[u8; 16]) -> Self {
        Self {
            identifier: *identifier,
            address: 0,
            digest: PhantomData,
        }
    }
}

impl<D, const W: u8> InnerUser for LmOts<D, W> {
    type Inner = D;
}

impl<D, const W: u8> IvSizeUser for LmOts<D, W> {
    type IvSize = U16;
}

impl<D: Digest, const W: u8> LmOts<D, W> {
    /// Starts a digest for I || u32str(index) || u16str(domain).
    pub(super) fn addressed_digest(&self, index: u32, domain: u16) -> D {
        let mut address = [0; 22];
        address[..16].copy_from_slice(&self.identifier);
        address[16..20].copy_from_slice(&index.to_be_bytes());
        address[20..].copy_from_slice(&domain.to_be_bytes());
        let mut digest = D::new();
        digest.update(address);
        digest
    }

    /// Hashes one chain step, or expands a secret element when `hash_index = 255`.
    fn digest(&self, chain_index: u16, hash_index: u8, value: &Output<D>) -> Output<D> {
        let mut address = [0; 23];
        address[..16].copy_from_slice(&self.identifier);
        address[16..20].copy_from_slice(&self.address.to_be_bytes());
        address[20..22].copy_from_slice(&chain_index.to_be_bytes());
        address[22] = hash_index;
        let mut digest = D::new();
        digest.update(address);
        digest.update(value);
        digest.finalize()
    }
}

/// Computes the LM-OTS message digest Q from I, q, D_MESG, C, and the message.
pub(crate) fn message_digest<D: Digest>(
    identifier: &[u8],
    index: u32,
    randomizer: &Output<D>,
    message: &[&[u8]],
) -> Output<D> {
    let mut digest = D::new();
    digest.update(identifier);
    digest.update(index.to_be_bytes());
    digest.update(D_MESG.to_be_bytes());
    digest.update(randomizer);
    for part in message {
        digest.update(part);
    }
    digest.finalize()
}

macro_rules! impl_scheme {
    ($width:ty, $digits_per_byte:ty, $checksum_factor:ty) => {
        impl<D: Digest> winternitz::Scheme for LmOts<D, { <$width>::U8 }>
        where
            D::OutputSize: Mul<$digits_per_byte>
                + Mul<$checksum_factor, Output: Logarithm2<Output: Div<$width>>>,
            Prod<D::OutputSize, $digits_per_byte>: Add<
                    Quot<Log2<Prod<D::OutputSize, $checksum_factor>>, $width>,
                    Output: Add<U1, Output: ArraySize>,
                >,
        {
            const W: u8 = <$width>::U8;
            // u = n * (8 / w), max_checksum = n * (8 / w) * (2^w - 1).
            // p = u + floor(log2(max_checksum) / w) + 1 (RFC 8554, Appendix B).
            type SignatureLength = Sum<
                Sum<
                    Prod<D::OutputSize, $digits_per_byte>,
                    Quot<Log2<Prod<D::OutputSize, $checksum_factor>>, $width>,
                >,
                U1,
            >;

            fn from_seed(identifier: &Iv<Self>) -> Self {
                Self::from(identifier.as_ref())
            }

            fn chain(
                &self,
                chain_index: u16,
                hash_index: u8,
                element: &Element<Self>,
            ) -> Element<Self> {
                self.digest(chain_index, hash_index, element)
            }

            #[allow(clippy::integer_division_remainder_used)]
            fn encode(message: &Element<Self>) -> impl Iterator<Item = u8> {
                let checksum_digits =
                    Self::SignatureLength::USIZE - D::OutputSize::USIZE * (8 / <$width>::USIZE);
                winternitz::encode_with_checksum::<{ <$width>::U8 }>(message, checksum_digits)
            }

            fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self> {
                let mut digest = self.addressed_digest(self.address, D_PBLC);
                for element in elements {
                    digest.update(element);
                }
                digest.finalize()
            }

            fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>> {
                (0..Self::SignatureLength::U16)
                    .map(move |chain_index| self.digest(chain_index, 0xff, key))
            }
        }
    };
}

// Arguments: w, 8 / w, (8 / w) * (2^w - 1).
impl_scheme!(U1, U8, U8);
impl_scheme!(U2, U4, U12);
impl_scheme!(U4, U2, U30);
impl_scheme!(U8, U1, U255);

macro_rules! impl_typecode {
    ($digest:ty, $first_typecode:literal) => {
        impl<const W: u8> TypeCode for LmOts<$digest, W> {
            const TYPECODE: u32 = $first_typecode
                + match W {
                    1 => 0,
                    2 => 1,
                    4 => 2,
                    8 => 3,
                    _ => panic!("Invalid W parameter"),
                };
        }
    };
}

impl_typecode!(sha2::Sha256, 0x01);
impl_typecode!(Sha256_192, 0x05);
impl_typecode!(Shake256_256, 0x09);
impl_typecode!(Shake256_192, 0x0d);

/// LMOTS_SHA256_N32_W1.
pub type LmOtsSha256N32W1 = LmOts<sha2::Sha256, 1>;
/// LMOTS_SHA256_N32_W2.
pub type LmOtsSha256N32W2 = LmOts<sha2::Sha256, 2>;
/// LMOTS_SHA256_N32_W4.
pub type LmOtsSha256N32W4 = LmOts<sha2::Sha256, 4>;
/// LMOTS_SHA256_N32_W8.
pub type LmOtsSha256N32W8 = LmOts<sha2::Sha256, 8>;

/// LMOTS_SHA256_N24_W1.
pub type LmOtsSha256N24W1 = LmOts<Sha256_192, 1>;
/// LMOTS_SHA256_N24_W2.
pub type LmOtsSha256N24W2 = LmOts<Sha256_192, 2>;
/// LMOTS_SHA256_N24_W4.
pub type LmOtsSha256N24W4 = LmOts<Sha256_192, 4>;
/// LMOTS_SHA256_N24_W8.
pub type LmOtsSha256N24W8 = LmOts<Sha256_192, 8>;

/// LMOTS_SHAKE_N32_W1.
pub type LmOtsShakeN32W1 = LmOts<Shake256_256, 1>;
/// LMOTS_SHAKE_N32_W2.
pub type LmOtsShakeN32W2 = LmOts<Shake256_256, 2>;
/// LMOTS_SHAKE_N32_W4.
pub type LmOtsShakeN32W4 = LmOts<Shake256_256, 4>;
/// LMOTS_SHAKE_N32_W8.
pub type LmOtsShakeN32W8 = LmOts<Shake256_256, 8>;

/// LMOTS_SHAKE_N24_W1.
pub type LmOtsShakeN24W1 = LmOts<Shake256_192, 1>;
/// LMOTS_SHAKE_N24_W2.
pub type LmOtsShakeN24W2 = LmOts<Shake256_192, 2>;
/// LMOTS_SHAKE_N24_W4.
pub type LmOtsShakeN24W4 = LmOts<Shake256_192, 4>;
/// LMOTS_SHAKE_N24_W8.
pub type LmOtsShakeN24W8 = LmOts<Shake256_192, 8>;

/// An LM-OTS signature in RFC 8554.
#[repr(C)]
#[derive(Immutable, FromBytes, IntoBytes, Unaligned, KnownLayout, ByteEq, ByteHash)]
pub struct Signature<S: winternitz::Scheme> {
    /// The LM-OTS typecode.
    pub typecode: big_endian::U32,
    /// The LM-OTS randomizer C.
    pub randomizer: Element<S>,
    /// The LM-OTS chain elements Y.
    pub signature: winternitz::Signature<S>,
}

impl<S: winternitz::Scheme> Debug for Signature<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signature")
            .field("typecode", &self.typecode.get())
            .field("randomizer", &self.randomizer)
            .field("signature", &self.signature)
            .finish()
    }
}

impl<S: winternitz::Scheme> Clone for Signature<S> {
    fn clone(&self) -> Self {
        Self {
            typecode: self.typecode,
            randomizer: self.randomizer.clone(),
            signature: self.signature.clone(),
        }
    }
}

impl<S: winternitz::Scheme> Copy for Signature<S>
where
    Element<S>: Copy,
    winternitz::Signature<S>: Copy,
{
}

impl<S: winternitz::Scheme> AsRef<[u8]> for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<'a, S: winternitz::Scheme> TryFrom<&'a [u8]> for Signature<S>
where
    Self: FromBytes,
{
    type Error = zerocopy::SizeError<&'a [u8], Self>;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        Self::read_from_bytes(bytes)
    }
}

impl<S: winternitz::Scheme> SignatureEncoding for Signature<S>
where
    Self: Copy + FromBytes + IntoBytes + Immutable + 'static,
{
    type Repr = Self;

    fn to_bytes(&self) -> Self::Repr {
        *self
    }

    fn encoded_len(&self) -> usize {
        size_of::<Self>()
    }
}

/// A standalone LM-OTS signing key with address zero.
///
/// Use a fresh secret seed and identifier for each key. Rebuilding a key
/// from the same inputs would let you reuse a one-time key.
#[derive(zeroize::ZeroizeOnDrop)]
pub struct SigningKey<S: winternitz::Scheme> {
    /// The private key element.
    pub priavte_key: Element<S>,
    /// The verifying key derived from the private key and seed.
    #[zeroize(skip)]
    pub verifying_key: VerifyingKey<S>,
}

impl<S: winternitz::Scheme> Debug for SigningKey<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("verifying_key", &self.verifying_key)
            .finish_non_exhaustive()
    }
}

impl<S: winternitz::Scheme> SigningKey<S> {
    /// Creates a key from a uniformly random secret seed and public identifier.
    pub fn new(priavte_key: Element<S>, public_seed: impl Into<Iv<S>>) -> Self {
        let public_seed = public_seed.into();
        let scheme = S::from_seed(&public_seed);
        let root = scheme.verifying_key(&priavte_key);
        Self {
            priavte_key,
            verifying_key: VerifyingKey {
                seed: public_seed,
                root,
            },
        }
    }
}

impl<S: winternitz::Scheme> Generate for SigningKey<S> {
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let private_seed = Element::<S>::try_generate_from_rng(rng)?;
        let identifier = Iv::<S>::try_generate_from_rng(rng)?;
        Ok(Self::new(private_seed, identifier))
    }
}

impl<S: winternitz::Scheme + TypeCode> SigningKey<S> {
    /// Consumes the key and signs a message with a fresh randomizer.
    ///
    /// The key is not consumed if the RNG fails.
    ///
    /// # Errors
    ///
    /// If the RNG fails, returns the RNG error and the key.
    pub fn sign<R: TryCryptoRng + ?Sized>(
        self,
        rng: &mut R,
        message: &[u8],
    ) -> Result<Signature<S>, (R::Error, Self)> {
        let mut randomizer = Element::<S>::default();
        if let Err(error) = rng.try_fill_bytes(&mut randomizer) {
            return Err((error, self));
        }
        let scheme = S::from_seed(&self.verifying_key.seed);
        let digest =
            message_digest::<S::Inner>(&self.verifying_key.seed, 0, &randomizer, &[message]);
        let signature = scheme.sign(&self.priavte_key, &digest);
        Ok(Signature {
            typecode: S::TYPECODE.into(),
            randomizer,
            signature,
        })
    }
}

impl<S: winternitz::Scheme + TypeCode> MultipartVerifier<Signature<S>> for VerifyingKey<S> {
    fn multipart_verify(&self, msg: &[&[u8]], signature: &Signature<S>) -> Result<(), Error> {
        if signature.typecode.get() != S::TYPECODE {
            return Err(Error::new());
        }
        let scheme = S::from_seed(&self.seed);
        let digest = message_digest::<S::Inner>(&self.seed, 0, &signature.randomizer, msg);
        if scheme.verifying_key_from_signature(&digest, &signature.signature) != self.root {
            return Err(Error::new());
        }
        Ok(())
    }
}

impl<S: winternitz::Scheme + TypeCode> Verifier<Signature<S>> for VerifyingKey<S> {
    fn verify(&self, msg: &[u8], signature: &Signature<S>) -> Result<(), Error> {
        self.multipart_verify(&[msg], signature)
    }
}

#[cfg(test)]
mod tests {
    use self::helpers::{SignatureVector, check, patterned_bytes};
    use super::{LmOts, message_digest};
    use crate::test_support::bytes_from_hex;
    use digest::{consts::U16, typenum::Unsigned};
    use hbss::{
        Element,
        winternitz::{self, Scheme as _},
    };
    use sha2::Sha256;

    use std::vec::Vec;

    struct TestVector {
        identifier: [u8; 16],
        address: u32,
        randomizer: [u8; 32],
        message: &'static [u8],
        first_secret: &'static str,
        last_secret: &'static str,
        expected: SignatureVector<32>,
    }

    // Generated independently with Python hashlib. Each instance has two vectors:
    // patterned inputs and zero inputs, except W=4, whose second vector is the
    // published RFC 8554 Appendix F, Test Case 2 (top-level LM-OTS signature).
    const SHA256_W1: [TestVector; 2] = [
        TestVector {
            identifier: patterned_bytes(1, 0),
            address: 19088743,
            randomizer: patterned_bytes(3, 37),
            message: b"LM-OTS test message",
            first_secret: "00a25cdd2f146fb33926aee4f2af964c248966d3f2f15ec3db649649f9c784e6",
            last_secret: "3bd83e89041b03e6ccd8216aef9ad8078bbaba503e6d678d5b90f3d19ef5fd67",
            expected: SignatureVector {
                private_key: patterned_bytes(73, 19),
                message: bytes_from_hex(
                    "6231777f1ba0321846498ab0dd3ab1d216e29694db870846a1087fad01f2a2f3",
                ),
                signature_hash: "40f9bea1ec1c448ba86184e8ec1e0d354c2816915c2bba39efef15592abf8106",
                public_key: "930420908c6b6484a5ae6b361471ab547f9f8543f4e195850d9ee5df48be782e",
            },
        },
        TestVector {
            identifier: patterned_bytes(0, 0),
            address: 0,
            randomizer: patterned_bytes(0, 0),
            message: b"",
            first_secret: "83c272799301bd680149468f931037183a881ece73ac4c165a034226decdf712",
            last_secret: "4d3c16c92aa6273b92a8b108989f3ddd23ac80f028ad64cd0439bb5cd951cd37",
            expected: SignatureVector {
                private_key: patterned_bytes(0, 0),
                message: bytes_from_hex(
                    "6280e1a08bd6fd945496905e346759da56b3abe210d0d9a926462c300e5baf67",
                ),
                signature_hash: "430a398a29b90db7fcc59185f364983bf5243afc5fc2dc5c8df693fd0d00df6a",
                public_key: "df8762df7b251bd81bd7a98ab1dfb7c9e260316aad2a103d7742a9ca685a56f0",
            },
        },
    ];

    const SHA256_W2: [TestVector; 2] = [
        TestVector {
            identifier: patterned_bytes(1, 0),
            address: 19088743,
            randomizer: patterned_bytes(3, 37),
            message: b"LM-OTS test message",
            first_secret: "00a25cdd2f146fb33926aee4f2af964c248966d3f2f15ec3db649649f9c784e6",
            last_secret: "942825cb900a1f6364d627ad66230b2a589d9a389e40502fc994febd4d3a4544",
            expected: SignatureVector {
                private_key: patterned_bytes(73, 19),
                message: bytes_from_hex(
                    "6231777f1ba0321846498ab0dd3ab1d216e29694db870846a1087fad01f2a2f3",
                ),
                signature_hash: "70ef3e75012728504a5c2d5cf31ef76dd7bf8c2fc38b58b3b7329b7ae320f7d6",
                public_key: "864f926b88b00cc6eda6a7f8df14d90995b05b9d29973abe39572935a0408a7f",
            },
        },
        TestVector {
            identifier: patterned_bytes(0, 0),
            address: 0,
            randomizer: patterned_bytes(0, 0),
            message: b"",
            first_secret: "83c272799301bd680149468f931037183a881ece73ac4c165a034226decdf712",
            last_secret: "855c9712ff45bb0c095506b56c625eb2b5392496969a820ca5fb9b6c606d2887",
            expected: SignatureVector {
                private_key: patterned_bytes(0, 0),
                message: bytes_from_hex(
                    "6280e1a08bd6fd945496905e346759da56b3abe210d0d9a926462c300e5baf67",
                ),
                signature_hash: "67d3b6ea8f2228bf3c2c60e99b080057d3688f5ceb698130fac5a56f172db680",
                public_key: "2c28b9a02449e0b5ecbd09e395168c0304e17a34412a7228713965156200391f",
            },
        },
    ];

    const SHA256_W4: [TestVector; 2] = [
        TestVector {
            identifier: patterned_bytes(1, 0),
            address: 19088743,
            randomizer: patterned_bytes(3, 37),
            message: b"LM-OTS test message",
            first_secret: "00a25cdd2f146fb33926aee4f2af964c248966d3f2f15ec3db649649f9c784e6",
            last_secret: "dcbab7932e0b4e1fe1cdcdbaabea2c3c30ad992be4c68eec88562531994263fe",
            expected: SignatureVector {
                private_key: patterned_bytes(73, 19),
                message: bytes_from_hex(
                    "6231777f1ba0321846498ab0dd3ab1d216e29694db870846a1087fad01f2a2f3",
                ),
                signature_hash: "454a205e4093dfa533c19493eedb4dbc039065083fdd78fb1930067e04fa1c5a",
                public_key: "5b08bf0acec7fd740bd60c37d5f6b5c5d33cdd88cb3275fa2ccd9fb47039e98c",
            },
        },
        TestVector {
            identifier: bytes_from_hex("d08fabd4a2091ff0a8cb4ed834e74534"),
            address: 3,
            randomizer: bytes_from_hex(
                "3d46bee8660f8f215d3f96408a7a64cf1c4da02b63a55f62c666ef5707a914ce",
            ),
            message: &bytes_from_hex::<56>(
                "0000000500000004215f83b7ccb9acbcd08db97b0d04dc2ba1cd035833e0e90059603f26e07ad2aad152338e7a5e5984bcd5f7bb4eba40b7",
            ),
            first_secret: "e62465a0680552573fd1dee2fa3fef45f9c1c543dde626fe728bd0963fdc5a56",
            last_secret: "69a391d7004b274ec3fbe24feea8ee9615c2b5b26783370497c81f0378f8b619",
            expected: SignatureVector {
                private_key: bytes_from_hex(
                    "558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439",
                ),
                message: bytes_from_hex(
                    "86aaba2943104a7223c7be465692f55477d1586d37c4c0250a04fedb0c9e8ef1",
                ),
                signature_hash: "a870be7db67d44a32f39c71c58bd3c03a843c13faad1750e442a95c74ef66c03",
                public_key: "a81150e45a64456bc42a11c4598b4e59f4a0c9f8f2b46a0c3984385a6d99029e",
            },
        },
    ];

    const SHA256_W8: [TestVector; 2] = [
        TestVector {
            identifier: patterned_bytes(1, 0),
            address: 19088743,
            randomizer: patterned_bytes(3, 37),
            message: b"LM-OTS test message",
            first_secret: "00a25cdd2f146fb33926aee4f2af964c248966d3f2f15ec3db649649f9c784e6",
            last_secret: "1f1f8c192221acfb1894d262c1d932d52e0288acc3a73eeca07a8172a059abb6",
            expected: SignatureVector {
                private_key: patterned_bytes(73, 19),
                message: bytes_from_hex(
                    "6231777f1ba0321846498ab0dd3ab1d216e29694db870846a1087fad01f2a2f3",
                ),
                signature_hash: "c31eb91ad18b1b7e7315b656828b58215f80ef38f3bc2d1cb9d21931bce0ef48",
                public_key: "3cd8ecae3d399247037075f2ef4cf3d1acecaf05b8c57c35e32771645aff9492",
            },
        },
        TestVector {
            identifier: patterned_bytes(0, 0),
            address: 0,
            randomizer: patterned_bytes(0, 0),
            message: b"",
            first_secret: "83c272799301bd680149468f931037183a881ece73ac4c165a034226decdf712",
            last_secret: "4cdc8732f28544d5dd6c3cfc252c2e0061d275ca36ccdf6875b323af10702420",
            expected: SignatureVector {
                private_key: patterned_bytes(0, 0),
                message: bytes_from_hex(
                    "6280e1a08bd6fd945496905e346759da56b3abe210d0d9a926462c300e5baf67",
                ),
                signature_hash: "586ddcf68cbd083924642094883db07daa691819a6dba703a89f2fcc813c6503",
                public_key: "30caeb690254345f3f470a706314ff8687e36b97c6f35c68981bcc876df420b3",
            },
        },
    ];

    #[test]
    fn sha256_w1() {
        for vector in &SHA256_W1 {
            let mut scheme = LmOts::<Sha256, 1>::from_seed((&vector.identifier).into());
            scheme.address = vector.address;
            test_vector(scheme, vector);
        }
    }

    #[test]
    fn sha256_w2() {
        for vector in &SHA256_W2 {
            let mut scheme = LmOts::<Sha256, 2>::from_seed((&vector.identifier).into());
            scheme.address = vector.address;
            test_vector(scheme, vector);
        }
    }

    #[test]
    fn sha256_w4() {
        for vector in &SHA256_W4 {
            let mut scheme = LmOts::<Sha256, 4>::from_seed((&vector.identifier).into());
            scheme.address = vector.address;
            test_vector(scheme, vector);
        }
    }

    #[test]
    fn sha256_w8() {
        for vector in &SHA256_W8 {
            let mut scheme = LmOts::<Sha256, 8>::from_seed((&vector.identifier).into());
            scheme.address = vector.address;
            test_vector(scheme, vector);
        }
    }

    fn test_vector<const W: u8>(mut scheme: LmOts<Sha256, W>, vector: &TestVector)
    where
        LmOts<Sha256, W>: winternitz::Scheme<Inner = Sha256, IvSize = U16>,
    {
        let len = <LmOts<Sha256, W> as winternitz::Scheme>::SignatureLength::USIZE;
        check::<LmOts<Sha256, W>, 32>(&scheme, &vector.expected, len);
        let private_key = Element::<LmOts<Sha256, W>>::from(vector.expected.private_key);
        let randomizer = Element::<LmOts<Sha256, W>>::from(vector.randomizer);
        let message = message_digest::<Sha256>(
            &vector.identifier,
            scheme.address,
            &randomizer,
            &[vector.message],
        );
        assert_eq!(message.as_slice(), vector.expected.message);
        let starts: Vec<_> = scheme.generate(&private_key).collect();
        assert_eq!(
            starts[0].as_slice(),
            bytes_from_hex::<32>(vector.first_secret)
        );
        assert_eq!(
            starts[len - 1].as_slice(),
            bytes_from_hex::<32>(vector.last_secret)
        );
        let public_key =
            Element::<LmOts<Sha256, W>>::from(bytes_from_hex::<32>(vector.expected.public_key));
        let signature = scheme.sign(&private_key, &message);
        let changed_message = message_digest::<Sha256>(
            &vector.identifier,
            scheme.address,
            &randomizer,
            &[b"LM-OTS changed message"],
        );
        assert_ne!(
            scheme.verifying_key_from_signature(&changed_message, &signature),
            public_key
        );
        let mut changed_randomizer = randomizer;
        changed_randomizer[0] ^= 1;
        let changed_message = message_digest::<Sha256>(
            &vector.identifier,
            scheme.address,
            &changed_randomizer,
            &[vector.message],
        );
        assert_ne!(
            scheme.verifying_key_from_signature(&changed_message, &signature),
            public_key
        );

        scheme.address ^= 1;
        assert_ne!(
            scheme.verifying_key_from_signature(&message, &signature),
            public_key
        );
        scheme.address ^= 1;
        let mut changed_identifier = vector.identifier;
        changed_identifier[0] ^= 1;
        let mut changed_scheme = LmOts::<Sha256, W>::from_seed((&changed_identifier).into());
        changed_scheme.address = scheme.address;
        assert_ne!(
            changed_scheme.verifying_key_from_signature(&message, &signature),
            public_key
        );
    }

    mod generic {
        use super::helpers::{SignatureVector, check, patterned_bytes};
        use crate::ots::{LmOts, message_digest};
        use crate::test_support::bytes_from_hex;
        use digest::{
            Digest, Output,
            consts::{U16, U24},
        };
        use hbss::{
            TruncateWrapper,
            winternitz::{self, Scheme as _},
        };

        // Reference values generated independently with Python hashlib, including
        // checksum digit extraction from the left-aligned two-byte checksum.
        fn check_digest<D: Digest + Clone, const N: usize, const W: u8>(
            len: usize,
            expected_digest: &str,
            signature_hash: &'static str,
            public_key: &'static str,
        ) where
            LmOts<D, W>: winternitz::Scheme<Inner = D, IvSize = U16>,
            Output<D>: From<[u8; N]>,
        {
            let identifier = patterned_bytes(1, 0);
            let mut scheme = LmOts::<D, W>::from_seed((&identifier).into());
            scheme.address = 0x01234567;
            let message = message_digest::<D>(
                &identifier,
                scheme.address,
                &patterned_bytes::<N>(3, 37).into(),
                &[b"LM-OTS ", b"test message"],
            );
            assert_eq!(message.as_slice(), bytes_from_hex::<N>(expected_digest));
            let vector = SignatureVector {
                private_key: patterned_bytes::<N>(73, 19),
                message: bytes_from_hex::<N>(expected_digest),
                signature_hash,
                public_key,
            };
            check::<LmOts<D, W>, N>(&scheme, &vector, len);
        }

        #[test]
        fn sha256_192() {
            check_digest::<TruncateWrapper<sha2::Sha256, U24>, 24, 1>(
                200,
                "24b8eee50a1b6e6113f4d4cd07bb9aa37ae0db81fdbd3538",
                "fe61ac371eac3c5db1bb8a473991e615e7149d935cd50ddb6dacb19d95a5bf52",
                "be056b02538043d986b0c637d0ec30788730fd87fe6773fe",
            );
            check_digest::<TruncateWrapper<sha2::Sha256, U24>, 24, 2>(
                101,
                "24b8eee50a1b6e6113f4d4cd07bb9aa37ae0db81fdbd3538",
                "42be525712105f3535acf5d0d4946f0f2f90d9f7b5b22b7e0df2f3f60c9a83a1",
                "d3daa90ac4da39f3cc71b4ac5077a4f1830194be8106e03b",
            );
            check_digest::<TruncateWrapper<sha2::Sha256, U24>, 24, 4>(
                51,
                "24b8eee50a1b6e6113f4d4cd07bb9aa37ae0db81fdbd3538",
                "b38fc1e1d60d7db258e3028796ab684af51d54c5ebad69467a9dd539cd76031a",
                "245272fe194a3165c4baa74f15b5b62cdcd8450f32ace830",
            );
            check_digest::<TruncateWrapper<sha2::Sha256, U24>, 24, 8>(
                26,
                "24b8eee50a1b6e6113f4d4cd07bb9aa37ae0db81fdbd3538",
                "02884574ee33cb639656e63e1e0352313f8976d589d89a6b256b0a28affd5105",
                "5cdc43dd343cf7f159f9acbfaee9152debd08a697759d29a",
            );
        }

        #[test]
        fn sha512() {
            check_digest::<sha2::Sha512, 64, 1>(
                522,
                "6baaf9952fdb2974b84c5b31a050de969e4f679799438172aff4ac010a6a74b63573611fd6df6b43851df783ec0560d1f9dc1c89a6aea4ada0f53a027437489a",
                "1d642562a8919f9934bed8d22184152c69102c9e4f862ba28c5303d389110c0d",
                "187b10491dcf3418f75e990f68fec4721455dd96e7cbe3822f9f5e198789e5118c86294175f1e0249e992181810823d3149953a0ef6e014f234983e0c96ca8ed",
            );
            check_digest::<sha2::Sha512, 64, 2>(
                261,
                "6baaf9952fdb2974b84c5b31a050de969e4f679799438172aff4ac010a6a74b63573611fd6df6b43851df783ec0560d1f9dc1c89a6aea4ada0f53a027437489a",
                "99e55b685f7b38dacc52ee5f9ff9970eb6cbb6553405a5f47d52062fbd2bf3ff",
                "63fb3e4c6b20749000338e7c299b0764cf06c79531e59a3482cb0d5168c982236b6ae12666ab9087dcb49dbdca7ef5fbe11703b1e17b20baae5f73355058f549",
            );
            check_digest::<sha2::Sha512, 64, 4>(
                131,
                "6baaf9952fdb2974b84c5b31a050de969e4f679799438172aff4ac010a6a74b63573611fd6df6b43851df783ec0560d1f9dc1c89a6aea4ada0f53a027437489a",
                "05372b8c39d2cba559ac4f308d418a6c15952937053b31d8171c0bffd189d8f0",
                "564d3a24c419a313b54a513076a4eca19041fa0602518dd2598c792c72d1ed45a9ea19853132de0d5082a94f246685171637d225bd19b12dd794499a28f7d1ed",
            );
            check_digest::<sha2::Sha512, 64, 8>(
                66,
                "6baaf9952fdb2974b84c5b31a050de969e4f679799438172aff4ac010a6a74b63573611fd6df6b43851df783ec0560d1f9dc1c89a6aea4ada0f53a027437489a",
                "44e1d5301c1760cecb654b3add9beed0098973df0e19706edfe06ddb76460eb5",
                "3932c8498b057ba127c6689eec551db18a1d127a00c5488e58cab7898ca49d22601244faac4c821bacd27db29a603aefc5013854c0069ab0290114b145321ecf",
            );
        }

        #[test]
        fn sha512_256() {
            check_digest::<sha2::Sha512_256, 32, 4>(
                67,
                "8cd036a4f22cc7300f2d0b2a0f30edcd52dd6f15130ef363d21298a6f22c862a",
                "e04842509dc135186136e62166dd5f872000836cf73f5221c0eb4b77fe39476f",
                "86d5d7607f6cedc4805b1bcd5bae224407b11f9fdd793aee5526c27537d86c5f",
            );
        }
    }

    mod helpers {
        use crate::test_support::bytes_from_hex;
        use digest::{Digest, typenum::Unsigned};
        use hbss::{
            Element,
            winternitz::{self, Signature},
        };
        use std::{format, string::String, vec::Vec};

        pub(crate) struct SignatureVector<const N: usize> {
            pub private_key: [u8; N],
            pub message: [u8; N],
            pub signature_hash: &'static str,
            pub public_key: &'static str,
        }

        pub(crate) const fn patterned_bytes<const N: usize>(multiplier: u8, addend: u8) -> [u8; N] {
            let mut result = [0; N];
            let mut i = 0;
            while i < N {
                result[i] = (i as u8).wrapping_mul(multiplier).wrapping_add(addend);
                i += 1;
            }
            result
        }

        pub(crate) fn check<S, const N: usize>(scheme: &S, vector: &SignatureVector<N>, len: usize)
        where
            S: winternitz::Scheme,
            Element<S>: From<[u8; N]>,
        {
            let private_key = Element::<S>::from(vector.private_key);
            let message = Element::<S>::from(vector.message);
            let public_key = Element::<S>::from(bytes_from_hex::<N>(vector.public_key));

            assert_eq!(scheme.generate(&private_key).count(), len);
            let signature: Signature<S> = scheme.sign(&private_key, &message);
            assert_eq!(signature.len(), len);
            let mut digest = sha2::Sha256::new();
            for element in &signature {
                digest.update(element);
            }
            assert_eq!(
                digest.finalize().as_slice(),
                bytes_from_hex::<32>(vector.signature_hash)
            );
            assert_eq!(scheme.verifying_key(&private_key), public_key);
            assert_eq!(
                scheme.verifying_key_from_signature(&message, &signature),
                public_key
            );

            let mut changed_message = message.clone();
            changed_message[0] ^= 0x80;
            assert_ne!(
                scheme.verifying_key_from_signature(&changed_message, &signature),
                public_key
            );
            for index in [0, len - 1] {
                let mut changed_signature = signature.clone();
                changed_signature[index][0] ^= 1;
                assert_ne!(
                    scheme.verifying_key_from_signature(&message, &changed_signature),
                    public_key
                );
            }
            assert!(Signature::<S>::try_from_iter(signature[..len - 1].iter().cloned()).is_err());

            // Check coefficient order and checksum alignment for the vector and both
            // checksum extremes. These are encoding checks, not additional signatures.
            for message in [
                message,
                Element::<S>::from([0; N]),
                Element::<S>::from([0xff; N]),
            ] {
                let bits_per_digit = usize::from(S::W);
                let bit_string: String = message.iter().map(|byte| format!("{byte:08b}")).collect();
                let expected: Vec<_> = bit_string
                    .as_bytes()
                    .chunks(bits_per_digit)
                    .map(|bits| bits.iter().fold(0u8, |value, bit| value * 2 + (bit - b'0')))
                    .collect();
                assert_eq!(len, S::SignatureLength::USIZE);
                let checksum_digits = len - expected.len();
                let mut digits = S::encode(&message);
                for &digit in &expected {
                    assert_eq!(digits.next(), Some(digit));
                }
                let radix = 1u32 << S::W;
                let checksum: u32 = expected
                    .iter()
                    .map(|digit| radix - 1 - u32::from(*digit))
                    .sum();
                let mut decoded_checksum = 0;
                for _ in 0..checksum_digits {
                    decoded_checksum = decoded_checksum * radix + u32::from(digits.next().unwrap());
                }
                assert_eq!(decoded_checksum, checksum);
                assert_eq!(digits.next(), None);
                assert_eq!(digits.next(), None);
            }
        }
    }
}
