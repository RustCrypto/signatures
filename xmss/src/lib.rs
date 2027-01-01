#![no_std]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg"
)]

pub mod nist;
pub mod rfc;

#[cfg(feature = "spki")]
mod spki;

use crate::{
    nist::Nist,
    rfc::{Rfc, message_digest, prefix_len},
};
use core::{
    cmp::Ordering,
    fmt::Debug,
    hash::{Hash, Hasher},
};
use hbss::{
    Element,
    merkle::{self, CacheCompatible, TraversalCache, root_and_path, root_from_signature},
    winternitz,
};
use sha2::digest::{
    Digest, OutputSizeUser, XofFixedWrapper,
    array::{Array, ArraySize, typenum::Unsigned},
    common::{AlgorithmName, Iv},
    consts::{U24, U32, U64},
};
use signature::{Error, KeypairRef, MultipartVerifier, SignatureEncoding, SignerMut, Verifier};
#[cfg(feature = "rand_core")]
use signature::{RandomizedMultipartSignerMut, RandomizedSignerMut, rand_core::TryCryptoRng};
use zerocopy::{ByteEq, ByteHash, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

pub use hbss::VerifyingKey;

macro_rules! impl_algorithm_name {
    ($scheme:ident, $hash:ty, $family:literal) => {
        impl<H: Unsigned, O: Unsigned> AlgorithmName for $scheme<$hash, H, O> {
            // RFC 8391, Sections 5.3 and 5.4; SP 800-208, Section 5 (parameter-set names).
            fn write_alg_name(f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                let bits = <$hash as OutputSizeUser>::OutputSize::USIZE * 8;
                if O::USIZE == 0 {
                    write!(f, concat!("XMSS-", $family, "_{}_{}"), H::USIZE, bits)
                } else {
                    let layers = O::USIZE + 1;
                    write!(
                        f,
                        concat!("XMSSMT-", $family, "_{}/{}_{}"),
                        H::USIZE * layers,
                        layers,
                        bits,
                    )
                }
            }
        }
    };
}

impl_algorithm_name!(Rfc, sha2::Sha256, "SHA2");
impl_algorithm_name!(Rfc, sha2::Sha512, "SHA2");
impl_algorithm_name!(Rfc, XofFixedWrapper<shake::Shake128, U32>, "SHAKE");
impl_algorithm_name!(Rfc, XofFixedWrapper<shake::Shake256, U64>, "SHAKE");

impl_algorithm_name!(Nist, sha2::Sha256, "SHA2");
impl_algorithm_name!(Nist, nist::Sha256_192, "SHA2");
impl_algorithm_name!(Nist, XofFixedWrapper<shake::Shake256, U32>, "SHAKE256");
impl_algorithm_name!(Nist, XofFixedWrapper<shake::Shake256, U24>, "SHAKE256");

/// Index encoding size for an XMSS signature.
pub trait IndexSize {
    /// Number of bytes in the encoded index.
    type Size: ArraySize;
}

/// The WOTS+ signature and authentication path for one XMSS tree.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, IntoBytes)]
pub struct TreeSignature<S: merkle::Scheme> {
    /// The WOTS+ signature for the selected leaf.
    pub wots: winternitz::Signature<S>,
    /// The sibling nodes along the path from the selected leaf to the root.
    pub authentication_path: Array<Element<S>, S::Height>,
}

impl<S: merkle::Scheme> Clone for TreeSignature<S> {
    fn clone(&self) -> Self {
        Self {
            wots: self.wots.clone(),
            authentication_path: self.authentication_path.clone(),
        }
    }
}

impl<S: merkle::Scheme> Copy for TreeSignature<S>
where
    winternitz::Signature<S>: Copy,
    Array<Element<S>, S::Height>: Copy,
{
}

impl<S: merkle::Scheme> Debug for TreeSignature<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TreeSignature")
            .field("wots", &self.wots)
            .field("authentication_path", &self.authentication_path)
            .finish()
    }
}

impl<S: merkle::Scheme> PartialEq for TreeSignature<S> {
    fn eq(&self, other: &Self) -> bool {
        self.wots == other.wots && self.authentication_path == other.authentication_path
    }
}

impl<S: merkle::Scheme> Eq for TreeSignature<S> {}

impl<S: merkle::Scheme> PartialOrd for TreeSignature<S> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<S: merkle::Scheme> Ord for TreeSignature<S> {
    fn cmp(&self, other: &Self) -> Ordering {
        (&self.wots, &self.authentication_path).cmp(&(&other.wots, &other.authentication_path))
    }
}

impl<S: merkle::Scheme> Hash for TreeSignature<S> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.wots.hash(state);
        self.authentication_path.hash(state);
    }
}

/// XMSS(^MT) signature.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, IntoBytes, ByteEq, ByteHash)]
pub struct Signature<S: merkle::Scheme + IndexSize> {
    /// The index of the key that produced this signature, in big-endian order.
    pub index: Array<u8, S::Size>,
    /// The signature randomizer.
    pub randomizer: Element<S>,
    /// The bottom tree's signature over the message digest.
    pub bottom: TreeSignature<S>,
    /// Signatures over the preceding tree roots, from the next layer to the top.
    pub upper: Array<TreeSignature<S>, S::Order>,
}

impl<S: merkle::Scheme + IndexSize> Signature<S> {
    /// Returns the index of the key that produced this signature.
    pub fn index(&self) -> u64 {
        let mut index_bytes = [0; 8];
        let start = index_bytes.len() - self.index.len();
        index_bytes[start..].copy_from_slice(&self.index);
        u64::from_be_bytes(index_bytes)
    }
}

impl<S: merkle::Scheme + IndexSize> Clone for Signature<S> {
    fn clone(&self) -> Self {
        Self {
            index: self.index.clone(),
            randomizer: self.randomizer.clone(),
            bottom: self.bottom.clone(),
            upper: self.upper.clone(),
        }
    }
}

impl<S: merkle::Scheme + IndexSize> Copy for Signature<S>
where
    Array<u8, S::Size>: Copy,
    Element<S>: Copy,
    TreeSignature<S>: Copy,
    Array<TreeSignature<S>, S::Order>: Copy,
{
}

impl<S: merkle::Scheme + IndexSize> Debug for Signature<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signature")
            .field("index", &self.index())
            .field("randomizer", &self.randomizer)
            .field("bottom", &self.bottom)
            .field("upper", &self.upper)
            .finish()
    }
}

impl<S: merkle::Scheme + IndexSize> PartialOrd for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<S: merkle::Scheme + IndexSize> Ord for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl<S: merkle::Scheme + IndexSize> AsRef<[u8]> for Signature<S>
where
    Self: IntoBytes + Immutable,
{
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<S: merkle::Scheme + IndexSize> TryFrom<&[u8]> for Signature<S>
where
    Self: FromBytes,
{
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::read_from_bytes(bytes).map_err(|_| Error::new())
    }
}

impl<S: merkle::Scheme + IndexSize> SignatureEncoding for Signature<S>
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

/// Signing key.
#[derive(zeroize::ZeroizeOnDrop)]
pub struct SigningKey<S: merkle::Scheme<Height: CacheCompatible>> {
    /// The private seed.
    ///
    /// This is the secret key used to generate all one-time-signatures.
    pub private_seed: Element<S>,
    /// The private seed used for [`randomizer`](Signature::randomizer) generation.
    pub prf_seed: Element<S>,
    /// The verifying key corresponding to this signing key.
    #[zeroize(skip)]
    pub verifying_key: VerifyingKey<S>,
    /// The next signature index, or `None` when all one-time keys have been consumed.
    #[zeroize(skip)]
    index: Option<u64>,
    /// The cache used for faster signing.
    #[zeroize(skip)]
    storage: TraversalCache<S>,
    /// The signatures for the upper layers of the tree, used for multi-tree signatures.
    #[zeroize(skip)]
    upper_signatures: Array<TreeSignature<S>, S::Order>,
}

impl<S: merkle::Scheme<Height: CacheCompatible>> SigningKey<S> {
    /// Initializes the signing key at `initial_index`.
    ///
    /// Use zero for a fresh key, or the next unused index when restoring a key. An index
    /// outside the scheme's capacity produces an exhausted key.
    pub fn new(
        private_seed: Element<S>,
        prf_seed: Element<S>,
        seed: Iv<S>,
        initial_index: u64,
    ) -> Self {
        let height = S::Height::U64 * (S::Order::U64 + 1);
        let index = (u128::from(initial_index) < (1u128 << height)).then_some(initial_index);
        let address = index.unwrap_or_default();
        let mut scheme = S::from_seed(&seed);
        scheme.base_tree_index(address >> S::Height::U32);
        scheme.layer(0);
        let leaf = Self::leaf_at(address, 0);
        let (storage, mut root) = TraversalCache::initialize(&mut scheme, &private_seed, leaf);
        let upper_signatures = Array::from_fn(|layer| {
            #[allow(
                clippy::cast_possible_truncation,
                reason = "The cast never truncates because the layer number is at most Order, which is at most 64."
            )]
            let layer = (layer + 1) as u8;
            scheme.layer(layer);
            let leaf = Self::leaf_at(address, layer);
            scheme.leaf(leaf);
            let wots = scheme.sign(&private_seed, &root);
            let (parent_root, authentication_path) =
                root_and_path(&mut scheme, &private_seed, leaf);
            root = parent_root;
            TreeSignature {
                wots,
                authentication_path,
            }
        });
        Self {
            index,
            private_seed,
            prf_seed,
            verifying_key: VerifyingKey { root, seed },
            storage,
            upper_signatures,
        }
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "The cast never truncates because the mask keeps only Height bits and Height is at most 32."
    )]
    fn leaf_at(index: u64, layer: u8) -> u32 {
        let mask = (1u64 << S::Height::USIZE) - 1;
        (index
            .checked_shr(u32::from(layer) * S::Height::U32)
            .unwrap_or(0)
            & mask) as u32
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

impl<S: merkle::Scheme<Height: CacheCompatible>> PartialEq for SigningKey<S> {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index
            && self.private_seed == other.private_seed
            && self.prf_seed == other.prf_seed
            && self.verifying_key == other.verifying_key
            && self.storage == other.storage
            && self.upper_signatures == other.upper_signatures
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
            &self.prf_seed,
            &self.verifying_key,
            &self.storage,
            &self.upper_signatures,
        )
            .cmp(&(
                &other.index,
                &other.private_seed,
                &other.prf_seed,
                &other.verifying_key,
                &other.storage,
                &other.upper_signatures,
            ))
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Hash for SigningKey<S> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.index.hash(state);
        self.private_seed.hash(state);
        self.prf_seed.hash(state);
        self.verifying_key.hash(state);
        self.storage.hash(state);
        self.upper_signatures.hash(state);
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible>> Clone for SigningKey<S> {
    fn clone(&self) -> Self {
        Self {
            index: self.index,
            private_seed: self.private_seed.clone(),
            prf_seed: self.prf_seed.clone(),
            verifying_key: self.verifying_key.clone(),
            storage: self.storage.clone(),
            upper_signatures: self.upper_signatures.clone(),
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

impl<S: merkle::Scheme<Height: CacheCompatible> + IndexSize> SigningKey<S> {
    /// Signs a multipart message and advances the signing index.
    ///
    /// # Errors
    /// Returns an error if the signing key is exhausted.
    pub fn try_multipart_sign(&mut self, msg: &[&[u8]]) -> Result<Signature<S>, Error> {
        let index = self.index.ok_or_else(Error::new)?;
        let mut digest = S::Inner::new();
        let mut prefix = Element::<S>::default();
        let n = prefix.len();
        prefix[n - 1] = 3;
        digest.update(&prefix[n - prefix_len(n)..]);
        digest.update(&self.prf_seed);
        // The PRF input is the index encoded as 32 big-endian bytes.
        digest.update([0; 24]);
        digest.update(index.to_be_bytes());
        self.sign_with_randomizer(msg, index, digest.finalize())
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "The cast never truncates because the layer number is at most Order, which is at most 64."
    )]
    fn sign_with_randomizer(
        &mut self,
        msg: &[&[u8]],
        index: u64,
        randomizer: Element<S>,
    ) -> Result<Signature<S>, Error> {
        let height = S::Height::U64 * (S::Order::U64 + 1);
        self.index = index
            .checked_add(1)
            .filter(|next| u128::from(*next) < (1u128 << height));

        let mut scheme = S::from_seed(&self.verifying_key.seed);
        scheme.base_tree_index(index >> S::Height::U32);
        scheme.layer(0);
        let leaf = Self::leaf_at(index, 0);
        if leaf == 0 && index != 0 {
            let (storage, mut root) =
                TraversalCache::initialize(&mut scheme, &self.private_seed, 0);
            self.storage = storage;
            for (layer, signature) in self.upper_signatures.iter_mut().enumerate() {
                let layer = (layer + 1) as u8;
                scheme.layer(layer);
                let leaf = Self::leaf_at(index, layer);
                scheme.leaf(leaf);
                let wots = scheme.sign(&self.private_seed, &root);
                let (parent_root, authentication_path) =
                    root_and_path(&mut scheme, &self.private_seed, leaf);
                *signature = TreeSignature {
                    wots,
                    authentication_path,
                };
                root = parent_root;
                if leaf != 0 {
                    break;
                }
            }
            // Select the bottom tree for authentication-path generation.
            scheme.layer(0);
        }
        let authentication_path = self
            .storage
            .authentication_path(&mut scheme, &self.private_seed, leaf)
            .ok_or_else(Error::new)?;
        scheme.leaf(leaf);
        let message = message_digest::<S::Inner>(index, &randomizer, &self.verifying_key.root, msg);
        let wots = scheme.sign(&self.private_seed, &message);
        let mut encoded_index = Array::<u8, S::Size>::default();
        let index_bytes = index.to_be_bytes();
        let start = index_bytes.len() - encoded_index.len();
        encoded_index.copy_from_slice(&index_bytes[start..]);
        Ok(Signature {
            index: encoded_index,
            randomizer,
            bottom: TreeSignature {
                wots,
                authentication_path,
            },
            upper: self.upper_signatures.clone(),
        })
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible> + IndexSize> SignerMut<Signature<S>>
    for SigningKey<S>
{
    fn try_sign(&mut self, msg: &[u8]) -> Result<Signature<S>, Error> {
        self.try_multipart_sign(&[msg])
    }
}

#[cfg(feature = "rand_core")]
impl<S: merkle::Scheme<Height: CacheCompatible>> common::Generate for SigningKey<S> {
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let private_seed = Element::<S>::try_generate_from_rng(rng)?;
        let prf_seed = Element::<S>::try_generate_from_rng(rng)?;
        let public_seed = Iv::<S>::try_generate_from_rng(rng)?;
        Ok(Self::new(private_seed, prf_seed, public_seed, 0))
    }
}

#[cfg(feature = "rand_core")]
impl<S: merkle::Scheme<Height: CacheCompatible> + IndexSize> RandomizedSignerMut<Signature<S>>
    for SigningKey<S>
{
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature<S>, Error> {
        self.try_multipart_sign_with_rng(rng, &[msg])
    }
}

#[cfg(feature = "rand_core")]
impl<S: merkle::Scheme<Height: CacheCompatible> + IndexSize>
    RandomizedMultipartSignerMut<Signature<S>> for SigningKey<S>
{
    fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        msg: &[&[u8]],
    ) -> Result<Signature<S>, Error> {
        let index = self.index.ok_or_else(Error::new)?;
        let mut randomizer = Element::<S>::default();
        rng.try_fill_bytes(&mut randomizer)
            .map_err(|_| Error::new())?;
        self.sign_with_randomizer(msg, index, randomizer)
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible> + IndexSize> MultipartVerifier<Signature<S>>
    for VerifyingKey<S>
{
    fn multipart_verify(&self, msg: &[&[u8]], signature: &Signature<S>) -> Result<(), Error> {
        let index = signature.index();
        let height = S::Height::U64 * (S::Order::U64 + 1);
        if u128::from(index) >= (1u128 << height) {
            return Err(Error::new());
        }

        let message = message_digest::<S::Inner>(index, &signature.randomizer, &self.root, msg);
        let signatures = (0..1 + signature.upper.len()).map(|layer| {
            let tree = if layer == 0 {
                &signature.bottom
            } else {
                &signature.upper[layer - 1]
            };
            (&tree.wots, tree.authentication_path.as_slice())
        });
        let tree = index >> S::Height::U32;
        let leaf = SigningKey::<S>::leaf_at(index, 0);
        let root = root_from_signature::<S>(&self.seed, tree, leaf, &message, signatures);
        (root == self.root).then_some(()).ok_or_else(Error::new)
    }
}

impl<S: merkle::Scheme<Height: CacheCompatible> + IndexSize> Verifier<Signature<S>>
    for VerifyingKey<S>
{
    fn verify(&self, msg: &[u8], signature: &Signature<S>) -> Result<(), Error> {
        self.multipart_verify(&[msg], signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nist::Sha256_192;
    use sha2::{
        Sha256,
        digest::consts::{U0, U1, U2, U5},
    };

    fn signing_key<S: merkle::Scheme<Height: CacheCompatible>>(
        initial_index: u64,
    ) -> SigningKey<S> {
        let mut secret = Element::<S>::default();
        secret.fill(0x42);
        let mut prf_seed = Element::<S>::default();
        prf_seed.fill(0x19);
        let mut seed = Iv::<S>::default();
        seed.fill(0x24);
        SigningKey::new(secret, prf_seed, seed, initial_index)
    }

    fn exhaustion<S: merkle::Scheme<Height: CacheCompatible> + IndexSize>() {
        let mut key = signing_key::<S>(0);
        let capacity = 1u64 << (S::Height::U32 * (S::Order::U32 + 1));
        let message = b"test message";
        for index in 0..capacity {
            let signature = key.try_sign(message).expect("sign with remaining leaf");
            assert_eq!(signature.index(), index);
            key.verifying_key
                .verify(message, &signature)
                .expect("verify signature");
        }
        assert!(key.try_sign(message).is_err());
        assert!(signing_key::<S>(capacity).try_sign(message).is_err());
    }

    pub(super) const fn hex<const N: usize>(encoded: &str) -> [u8; N] {
        match const_hex::const_decode_to_array(encoded.as_bytes()) {
            Ok(bytes) => bytes,
            Err(_) => panic!("invalid reference vector hex"),
        }
    }

    // Complete public keys (root || PUB_SEED) and detached signatures generated and
    // verified with XMSS/xmss-reference commit 171ccbd26f098542a67eb5d2b128281c80bd71a6:
    // https://github.com/XMSS/xmss-reference/tree/171ccbd26f098542a67eb5d2b128281c80bd71a6
    // The test seeds are SK_SEED = [0x42; n], SK_PRF = [0x19; n], and PUB_SEED = [0x24; n].
    // The single-tree vectors use index zero. The multi-tree vectors use index 1029, written
    // into the C reference's secret key after xmssmt_core_seed_keypair. This selects bottom
    // tree 1, leaf 5, in both 20/2 parameter sets. The multi-tree vectors were signed and verified
    // with xmssmt_core_sign and xmssmt_core_sign_open.
    // These are generated reference outputs, not vectors published in the standards.
    pub(super) fn reference_vector<S>(
        initial_index: u64,
        expected_public_key: &[u8],
        expected_signature: &[u8],
    ) where
        S: merkle::Scheme<Height: CacheCompatible> + IndexSize,
        Signature<S>: SignatureEncoding<Repr = Signature<S>> + AsRef<[u8]>,
        for<'a> Signature<S>: TryFrom<&'a [u8], Error = Error>,
    {
        const MESSAGE: &[u8] = b"XMSS reference vector";

        let mut key = signing_key::<S>(initial_index);
        let n = Element::<S>::default().len();
        assert_eq!(key.verifying_key.root.as_slice(), &expected_public_key[..n]);
        assert_eq!(key.verifying_key.seed.as_slice(), &expected_public_key[n..]);
        let signature =
            Signature::<S>::try_from(expected_signature).expect("decode reference signature");
        assert_eq!(signature.index(), initial_index);
        key.verifying_key
            .verify(MESSAGE, &signature)
            .expect("verify C reference signature");
        assert!(
            key.verifying_key
                .verify(b"YMSS reference vector", &signature)
                .is_err()
        );
        let actual = key.try_sign(MESSAGE).expect("sign reference message");
        assert_eq!(actual.to_bytes().as_ref(), expected_signature);
    }

    #[test]
    fn rfc_xmss_exhaustion() {
        exhaustion::<Rfc<Sha256, U5, U0>>();
    }

    #[test]
    fn rfc_xmssmt_exhaustion() {
        exhaustion::<Rfc<Sha256, U2, U1>>();
    }

    #[test]
    fn nist_xmss_exhaustion() {
        exhaustion::<Nist<Sha256_192, U5, U0>>();
    }

    #[test]
    fn nist_xmssmt_exhaustion() {
        exhaustion::<Nist<Sha256_192, U2, U1>>();
    }
}
