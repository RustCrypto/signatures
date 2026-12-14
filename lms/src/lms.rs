//! Leighton-Micali signatures (LMS).

use crate::{
    Sha256_192, Shake256_192, Shake256_256, TypeCode,
    ots::{self, LmOts},
};
use core::{
    cmp::Ordering,
    fmt::Debug,
    hash::{Hash, Hasher},
    marker::PhantomData,
};
use digest::{
    Digest,
    array::{Array, ArraySize},
    common::{Generate, InnerUser, Iv, IvSizeUser},
    consts::{U0, U5, U10, U15, U16, U20, U25, U32},
    typenum::{IsLessOrEqual, NonZero, True, Unsigned},
};
pub use hbss::VerifyingKey;
use hbss::{
    Element,
    merkle::{self, CacheCompatible, TraversalCache, root_from_signature},
    winternitz,
};
use signature::{
    Error, KeypairRef, MultipartVerifier, RandomizedMultipartSignerMut, RandomizedSignerMut,
    SignatureEncoding, Verifier, rand_core::TryCryptoRng,
};
use zerocopy::{
    ByteEq, ByteHash, FromBytes, Immutable, IntoBytes, KnownLayout, SizeError, Unaligned,
    big_endian,
};

const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;

/// LMS using digest `D`, tree height `H`, and `W` bits per LM-OTS digit.
///
/// Heights must be less than 32 so that node addresses fit in `u32`;
/// `W` is 1, 2, 4, or 8. The same digest is used for LM-OTS and tree nodes.
/// RFC 8554 and RFC 9858 define typecodes at heights 5, 10, 15, 20, and 25.
/// Other parameters can be used through [`winternitz::Scheme`] and [`merkle::Scheme`].
#[derive(Clone, Debug)]
pub struct Lms<D, H, const W: u8> {
    ots: LmOts<D, W>,
    height: PhantomData<H>,
}

impl<D, H: Unsigned, const W: u8> From<&[u8; 16]> for Lms<D, H, W> {
    fn from(identifier: &[u8; 16]) -> Self {
        const { assert!(H::USIZE < 32, "LMS node addresses must fit in u32") };
        Self {
            ots: LmOts::from(identifier),
            height: PhantomData,
        }
    }
}

impl<D, H, const W: u8> InnerUser for Lms<D, H, W> {
    type Inner = D;
}

impl<D, H, const W: u8> IvSizeUser for Lms<D, H, W> {
    type IvSize = U16;
}

impl<D: Digest, H: Unsigned, const W: u8> winternitz::Scheme for Lms<D, H, W>
where
    LmOts<D, W>: winternitz::Scheme<Inner = D>,
{
    type SignatureLength = <LmOts<D, W> as winternitz::Scheme>::SignatureLength;
    const W: u8 = W;

    fn from_seed(identifier: &Iv<Self>) -> Self {
        Self::from(identifier.as_ref())
    }

    fn chain(&self, chain_index: u16, hash_index: u8, element: &Element<Self>) -> Element<Self> {
        self.ots.chain(chain_index, hash_index, element)
    }

    fn encode(message: &Element<Self>) -> impl Iterator<Item = u8> {
        LmOts::<D, W>::encode(message)
    }

    fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self> {
        // RFC 8554, Section 5.3: hash the LM-OTS public key into an LMS leaf.
        let key = self.ots.compress(elements);
        let address = (1u32 << H::U32) + self.ots.address;
        let mut digest = self.ots.addressed_digest(address, D_LEAF);
        digest.update(key);
        digest.finalize()
    }

    fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>> {
        self.ots.generate(key)
    }
}

impl<D: Digest, H, const W: u8> merkle::Scheme for Lms<D, H, W>
where
    LmOts<D, W>: winternitz::Scheme<Inner = D>,
    H: ArraySize + NonZero + IsLessOrEqual<U32, Output = True>,
{
    type Height = H;
    type Order = U0;

    fn layer(&mut self, _: u8) {}

    fn leaf(&mut self, leaf: u32) {
        self.ots.address = leaf;
    }

    fn base_tree_index(&mut self, _: u64) {}

    #[allow(clippy::integer_division_remainder_used)]
    fn parent(
        &self,
        height: u8,
        index: u32,
        node: &Element<Self>,
        sibling: &Element<Self>,
    ) -> (Element<Self>, u32) {
        // The cache uses zero-based indices within each tree level; RFC 8554
        // numbers nodes from the root (1), with leaves starting at 2^h.
        let parent = index / 2;
        let address = (1u32 << (H::U32 - u32::from(height) - 1)) + parent;
        let mut digest = self.ots.addressed_digest(address, D_INTR);
        let (left, right) = if index % 2 == 0 {
            (node, sibling)
        } else {
            (sibling, node)
        };
        digest.update(left);
        digest.update(right);
        (digest.finalize(), parent)
    }
}

macro_rules! impl_parameters {
    ($digest:ty, $name:literal, $first_typecode:literal) => {
        impl<H: Unsigned, const W: u8> TypeCode for Lms<$digest, H, W> {
            const TYPECODE: u32 = $first_typecode
                + match H::U32 {
                    5 => 0,
                    10 => 1,
                    15 => 2,
                    20 => 3,
                    25 => 4,
                    _ => panic!("Invalid height"),
                };
        }

        impl<H: Unsigned, const W: u8> LmsParameters for Lms<$digest, H, W>
        where
            LmOts<$digest, W>: winternitz::Scheme<Inner = $digest>,
        {
            type Ots = LmOts<$digest, W>;
        }

        impl<H: Unsigned, const W: u8> digest::common::AlgorithmName for Lms<$digest, H, W> {
            fn write_alg_name(f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!($name, "_H{}"), H::U32)
            }
        }
    };
}

impl_parameters!(sha2::Sha256, "LMS_SHA256_M32", 0x05);
impl_parameters!(Sha256_192, "LMS_SHA256_M24", 0x0a);
impl_parameters!(Shake256_256, "LMS_SHAKE_M32", 0x0f);
impl_parameters!(Shake256_192, "LMS_SHAKE_M24", 0x14);

/// LMS_SHA256_M32_H5 with `W` bits per LM-OTS digit.
pub type LmsSha256M32H5<const W: u8 = 4> = Lms<sha2::Sha256, U5, W>;
/// LMS_SHA256_M32_H10 with `W` bits per LM-OTS digit.
pub type LmsSha256M32H10<const W: u8 = 4> = Lms<sha2::Sha256, U10, W>;
/// LMS_SHA256_M32_H15 with `W` bits per LM-OTS digit.
pub type LmsSha256M32H15<const W: u8 = 4> = Lms<sha2::Sha256, U15, W>;
/// LMS_SHA256_M32_H20 with `W` bits per LM-OTS digit.
pub type LmsSha256M32H20<const W: u8 = 4> = Lms<sha2::Sha256, U20, W>;
/// LMS_SHA256_M32_H25 with `W` bits per LM-OTS digit.
pub type LmsSha256M32H25<const W: u8 = 4> = Lms<sha2::Sha256, U25, W>;

/// LMS_SHA256_M24_H5 with `W` bits per LM-OTS digit.
pub type LmsSha256M24H5<const W: u8 = 4> = Lms<Sha256_192, U5, W>;
/// LMS_SHA256_M24_H10 with `W` bits per LM-OTS digit.
pub type LmsSha256M24H10<const W: u8 = 4> = Lms<Sha256_192, U10, W>;
/// LMS_SHA256_M24_H15 with `W` bits per LM-OTS digit.
pub type LmsSha256M24H15<const W: u8 = 4> = Lms<Sha256_192, U15, W>;
/// LMS_SHA256_M24_H20 with `W` bits per LM-OTS digit.
pub type LmsSha256M24H20<const W: u8 = 4> = Lms<Sha256_192, U20, W>;
/// LMS_SHA256_M24_H25 with `W` bits per LM-OTS digit.
pub type LmsSha256M24H25<const W: u8 = 4> = Lms<Sha256_192, U25, W>;

/// LMS_SHAKE_M32_H5 with `W` bits per LM-OTS digit.
pub type LmsShakeM32H5<const W: u8 = 4> = Lms<Shake256_256, U5, W>;
/// LMS_SHAKE_M32_H10 with `W` bits per LM-OTS digit.
pub type LmsShakeM32H10<const W: u8 = 4> = Lms<Shake256_256, U10, W>;
/// LMS_SHAKE_M32_H15 with `W` bits per LM-OTS digit.
pub type LmsShakeM32H15<const W: u8 = 4> = Lms<Shake256_256, U15, W>;
/// LMS_SHAKE_M32_H20 with `W` bits per LM-OTS digit.
pub type LmsShakeM32H20<const W: u8 = 4> = Lms<Shake256_256, U20, W>;
/// LMS_SHAKE_M32_H25 with `W` bits per LM-OTS digit.
pub type LmsShakeM32H25<const W: u8 = 4> = Lms<Shake256_256, U25, W>;

/// LMS_SHAKE_M24_H5 with `W` bits per LM-OTS digit.
pub type LmsShakeM24H5<const W: u8 = 4> = Lms<Shake256_192, U5, W>;
/// LMS_SHAKE_M24_H10 with `W` bits per LM-OTS digit.
pub type LmsShakeM24H10<const W: u8 = 4> = Lms<Shake256_192, U10, W>;
/// LMS_SHAKE_M24_H15 with `W` bits per LM-OTS digit.
pub type LmsShakeM24H15<const W: u8 = 4> = Lms<Shake256_192, U15, W>;
/// LMS_SHAKE_M24_H20 with `W` bits per LM-OTS digit.
pub type LmsShakeM24H20<const W: u8 = 4> = Lms<Shake256_192, U20, W>;
/// LMS_SHAKE_M24_H25 with `W` bits per LM-OTS digit.
pub type LmsShakeM24H25<const W: u8 = 4> = Lms<Shake256_192, U25, W>;

/// LMS parameters.
pub trait LmsParameters: winternitz::Scheme + TypeCode {
    /// The one-time signature scheme used for the tree's leaves.
    type Ots: winternitz::Scheme<Inner = Self::Inner, SignatureLength = Self::SignatureLength>
        + TypeCode;
}

/// An LMS signature encoded in the RFC 8554, Section 5.4 wire format.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, IntoBytes, ByteEq, ByteHash)]
pub struct Signature<S: merkle::Scheme + LmsParameters> {
    /// The index of the leaf that signed the message.
    pub index: big_endian::U32,
    /// The LM-OTS signature of the message.
    pub ots_signature: ots::Signature<S::Ots>,
    /// The typecode of the LMS scheme used to sign the message.
    pub typecode: big_endian::U32,
    /// The path from the signing leaf to the root, starting at the leaf.
    pub authentication_path: Array<Element<S>, S::Height>,
}

impl<S: merkle::Scheme + LmsParameters> Clone for Signature<S> {
    fn clone(&self) -> Self {
        Self {
            index: self.index,
            ots_signature: self.ots_signature.clone(),
            typecode: self.typecode,
            authentication_path: self.authentication_path.clone(),
        }
    }
}

impl<S: merkle::Scheme + LmsParameters> Copy for Signature<S>
where
    ots::Signature<S::Ots>: Copy,
    Array<Element<S>, S::Height>: Copy,
{
}

impl<S: merkle::Scheme + LmsParameters> Debug for Signature<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signature")
            .field("index", &self.index.get())
            .field("randomizer", &self.ots_signature.randomizer)
            .field("signature", &self.ots_signature.signature)
            .field("authentication_path", &self.authentication_path)
            .finish()
    }
}

impl<S: merkle::Scheme + LmsParameters> PartialOrd for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<S: merkle::Scheme + LmsParameters> Ord for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl<S: merkle::Scheme + LmsParameters> AsRef<[u8]> for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<'a, S: merkle::Scheme + LmsParameters> TryFrom<&'a [u8]> for Signature<S>
where
    Self: FromBytes,
{
    type Error = SizeError<&'a [u8], Self>;

    /// Reads the signature bytes. Verification checks the typecodes and index.
    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        Self::read_from_bytes(bytes)
    }
}

impl<S: merkle::Scheme + LmsParameters> SignatureEncoding for Signature<S>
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

/// A stateful LMS signing key.
///
/// Cloning a key duplicates its signing state. Never use both copies to sign.
#[derive(zeroize::ZeroizeOnDrop)]
pub struct SigningKey<S: merkle::Scheme<Height: CacheCompatible>> {
    /// The secret seed used to derive all LM-OTS private keys.
    pub private_seed: Element<S>,
    /// The corresponding LMS verifying key.
    #[zeroize(skip)]
    pub verifying_key: VerifyingKey<S>,
    #[zeroize(skip)]
    index: u32,
    #[zeroize(skip)]
    storage: TraversalCache<S>,
}

impl<S: merkle::Scheme<Height: CacheCompatible>> SigningKey<S> {
    /// Initializes a signing key and its traversal cache at `initial_index`.
    ///
    /// For a fresh key, use index zero and a uniformly random private seed and public identifier.
    /// When restoring a key, use the next unused index for those inputs. An index outside the
    /// tree's capacity produces an exhausted key.
    pub fn new(private_seed: Element<S>, seed: impl Into<Iv<S>>, initial_index: u32) -> Self {
        let seed = seed.into();
        let mut scheme = S::from_seed(&seed);
        scheme.layer(0);
        let (storage, root) = TraversalCache::initialize(&mut scheme, &private_seed, initial_index);
        Self {
            private_seed,
            verifying_key: VerifyingKey { root, seed },
            index: initial_index,
            storage,
        }
    }

    pub(super) fn is_exhausted(&self) -> bool {
        u64::from(self.index) >= (1u64 << S::Height::USIZE)
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Debug for SigningKey<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("index", &self.index)
            .field("verifying_key", &self.verifying_key)
            .finish_non_exhaustive()
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Generate for SigningKey<S> {
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let private_seed = Element::<S>::try_generate_from_rng(rng)?;
        let identifier = Iv::<S>::try_generate_from_rng(rng)?;
        Ok(Self::new(private_seed, identifier, 0))
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> PartialEq for SigningKey<S> {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index
            && self.private_seed == other.private_seed
            && self.verifying_key == other.verifying_key
            && self.storage == other.storage
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Eq for SigningKey<S> {}

impl<S: merkle::Scheme<Height: CacheCompatible>> PartialOrd for SigningKey<S> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.cmp(other).into()
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Ord for SigningKey<S> {
    fn cmp(&self, other: &Self) -> Ordering {
        (
            &self.index,
            &self.private_seed,
            &self.verifying_key,
            &self.storage,
        )
            .cmp(&(
                &other.index,
                &other.private_seed,
                &other.verifying_key,
                &other.storage,
            ))
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Hash for SigningKey<S> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.index.hash(state);
        self.private_seed.hash(state);
        self.verifying_key.hash(state);
        self.storage.hash(state);
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Clone for SigningKey<S> {
    fn clone(&self) -> Self {
        Self {
            private_seed: self.private_seed.clone(),
            verifying_key: self.verifying_key.clone(),
            index: self.index,
            storage: self.storage.clone(),
        }
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> KeypairRef for SigningKey<S> {
    type VerifyingKey = VerifyingKey<S>;
}

impl<S: merkle::Scheme<Height: CacheCompatible>> AsRef<VerifyingKey<S>> for SigningKey<S> {
    fn as_ref(&self) -> &VerifyingKey<S> {
        &self.verifying_key
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible> + LmsParameters> RandomizedSignerMut<Signature<S>>
    for SigningKey<S>
{
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        message: &[u8],
    ) -> Result<Signature<S>, Error> {
        self.try_multipart_sign_with_rng(rng, &[message])
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible> + LmsParameters>
    RandomizedMultipartSignerMut<Signature<S>> for SigningKey<S>
{
    fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        message: &[&[u8]],
    ) -> Result<Signature<S>, Error> {
        let index = self.index;
        if self.is_exhausted() {
            return Err(Error::new());
        }
        let mut randomizer = Element::<S>::default();
        rng.try_fill_bytes(&mut randomizer)
            .map_err(|_| Error::new())?;

        // Consume the one-time key before performing any signing operations.
        let mut scheme = S::from_seed(&self.verifying_key.seed);
        scheme.layer(0);
        let authentication_path = self
            .storage
            .authentication_path(&mut scheme, &self.private_seed, index)
            .ok_or_else(Error::new)?;
        self.index += 1;
        Ok(sign_lms(
            &mut scheme,
            &self.private_seed,
            &self.verifying_key.seed,
            index,
            authentication_path,
            randomizer,
            message,
        ))
    }
}

pub(super) fn sign_lms<S: merkle::Scheme + LmsParameters>(
    scheme: &mut S,
    private_seed: &Element<S>,
    identifier: &Iv<S>,
    index: u32,
    authentication_path: Array<Element<S>, S::Height>,
    randomizer: Element<S>,
    message: &[&[u8]],
) -> Signature<S> {
    scheme.leaf(index);
    let digest = ots::message_digest::<S::Inner>(identifier, index, &randomizer, message);
    let signature = scheme.sign(private_seed, &digest);
    Signature {
        index: index.into(),
        ots_signature: ots::Signature {
            typecode: S::Ots::TYPECODE.into(),
            randomizer,
            signature,
        },
        typecode: S::TYPECODE.into(),
        authentication_path,
    }
}

impl<S: merkle::Scheme + LmsParameters> MultipartVerifier<Signature<S>> for VerifyingKey<S> {
    fn multipart_verify(&self, message: &[&[u8]], signature: &Signature<S>) -> Result<(), Error> {
        let index = signature.index.get();
        if signature.typecode.get() != S::TYPECODE
            || signature.ots_signature.typecode.get() != S::Ots::TYPECODE
            || u64::from(index) >= (1u64 << S::Height::USIZE)
        {
            return Err(Error::new());
        }
        let digest = ots::message_digest::<S::Inner>(
            &self.seed,
            index,
            &signature.ots_signature.randomizer,
            message,
        );
        let signatures = core::iter::once((
            &signature.ots_signature.signature,
            signature.authentication_path.as_slice(),
        ));
        let root = root_from_signature::<S>(&self.seed, 0, index, &digest, signatures);
        (root == self.root).then_some(()).ok_or_else(Error::new)
    }
}

impl<S: merkle::Scheme + LmsParameters> Verifier<Signature<S>> for VerifyingKey<S> {
    fn verify(&self, message: &[u8], signature: &Signature<S>) -> Result<(), Error> {
        self.multipart_verify(&[message], signature)
    }
}

#[cfg(test)]
mod tests {
    use super::{LmsSha256M32H5, LmsSha256M32H10, Signature, SigningKey};
    use crate::{
        hss::tests::{CASE2_PUBLIC_KEY, CASE2_SIGNATURE},
        test_support::{TestRng, bytes_from_hex},
    };
    use signature::{RandomizedSignerMut, Verifier};
    use zerocopy::{FromBytes, IntoBytes};

    #[test]
    fn rfc8554_case2_top_level_signature() {
        type Scheme = LmsSha256M32H10<4>;
        const SIGNATURE_LEN: usize = size_of::<Signature<Scheme>>();
        let (expected, remaining) = CASE2_SIGNATURE[4..].split_at(SIGNATURE_LEN);
        let expected = Signature::<Scheme>::ref_from_bytes(expected).unwrap();
        let child_public_key = &remaining[..56];
        let private_seed =
            bytes_from_hex("558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439");
        let identifier: [u8; 16] = CASE2_PUBLIC_KEY[12..28].try_into().unwrap();
        let mut key =
            SigningKey::<Scheme>::new(private_seed.into(), identifier, expected.index.get());
        assert_eq!(key.verifying_key.root.as_slice(), &CASE2_PUBLIC_KEY[28..]);

        let mut rng = TestRng::new(&expected.ots_signature.randomizer);
        let actual = key.try_sign_with_rng(&mut rng, child_public_key).unwrap();
        assert_eq!(actual.as_bytes(), expected.as_bytes());
        key.verifying_key.verify(child_public_key, &actual).unwrap();
    }

    #[test]
    fn exhaustion() {
        type Scheme = LmsSha256M32H5<4>;
        let mut key = SigningKey::<Scheme>::new([1; 32].into(), [2; 16], 0);
        let mut rng = TestRng::new(&[0xa5]);
        let message = b"LMS exhaustion test";

        for index in 0..32 {
            let signature = key.try_sign_with_rng(&mut rng, message).unwrap();
            assert_eq!(signature.index.get(), index);
            key.verifying_key.verify(message, &signature).unwrap();
        }

        let requested = rng.requested;
        assert!(key.try_sign_with_rng(&mut rng, message).is_err());
        let mut exhausted = SigningKey::<Scheme>::new([1; 32].into(), [2; 16], u32::MAX);
        assert!(exhausted.try_sign_with_rng(&mut rng, message).is_err());
        assert_eq!(rng.requested, requested);
    }
}
