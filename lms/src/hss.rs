//! Hierarchical signatures built from one to eight LMS trees.

use crate::{
    TypeCode,
    lms::{self, LmsParameters},
};
use core::{fmt, marker::PhantomData};
use digest::{
    common::{InnerUser, Iv, IvSizeUser},
    typenum::Unsigned,
};
use hbss::{
    Element, VerifyingKey,
    merkle::{self, CacheCompatible, root_and_path},
};
use signature::{
    Error, MultipartVerifier, RandomizedMultipartSignerMut, RandomizedSignerMut, Verifier,
    rand_core::TryCryptoRng,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, big_endian};
use zeroize::ZeroizeOnDrop;

#[cfg(feature = "spki")]
mod spki;

/// HSS parameters with the LMS schemes in a tuple ordered from root to leaf.
#[derive(Debug)]
pub struct Hss<S>(PhantomData<S>);

mod sealed {
    pub trait Sealed {}
}

/// The LMS schemes in an HSS hierarchy, ordered from root to leaf.
///
/// This trait is sealed and implemented for [`Hss`] tuples of one to eight LMS schemes.
pub trait Hypertree: sealed::Sealed {
    /// Number of signed child public keys (`Nspk` in RFC 8554).
    const N: u32;
    /// The top LMS scheme, whose key verifies the first signature.
    type Root: merkle::Scheme + LmsParameters;
    /// The bottom LMS scheme, which signs the message.
    type Leaf: merkle::Scheme + LmsParameters;
    /// The [`Hss`] parameters above `Leaf`, or `()` for a single-level hierarchy.
    type Trunk;
    /// A tuple of private signing keys above `Leaf`, ordered from root to leaf.
    type UpperSigningKeys: Clone + ZeroizeOnDrop;
    /// The cached sequence of signatures over child public keys, in root-to-leaf order.
    type SignedPublicKeys: Clone;

    /// Authenticates the child public keys and returns the key that signed the message.
    ///
    /// # Errors
    /// Returns an error if any child public key or its signature is invalid.
    fn verify_signed_public_keys(
        root: VerifyingKey<Self::Root>,
        signed_public_keys: &Self::SignedPublicKeys,
    ) -> Result<VerifyingKey<Self::Leaf>, Error>;

    /// Whether an upper key can authenticate a replacement tree.
    fn can_replace_leaf(upper: &Self::UpperSigningKeys) -> bool;

    /// Signs a replacement leaf key, renewing any exhausted ancestor keys.
    ///
    /// # Errors
    /// Returns an error if the hierarchy is exhausted or the RNG fails.
    fn replace_leaf(
        upper: Self::UpperSigningKeys,
        signed_public_keys: &Self::SignedPublicKeys,
        leaf: &VerifyingKey<Self::Leaf>,
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> Result<(Self::UpperSigningKeys, Self::SignedPublicKeys), Error>;
}

impl<S> InnerUser for Hss<S>
where
    Self: Hypertree,
{
    type Inner = <<Self as Hypertree>::Root as InnerUser>::Inner;
}

impl<S> IvSizeUser for Hss<S>
where
    Self: Hypertree,
{
    type IvSize = <<Self as Hypertree>::Root as IvSizeUser>::IvSize;
}

macro_rules! impl_hypertree {
    ($leaf:ident) => {
        impl<$leaf> sealed::Sealed for Hss<($leaf,)> {}

        impl<$leaf: merkle::Scheme + LmsParameters> Hypertree for Hss<($leaf,)> {
            const N: u32 = 0;
            type Root = $leaf;
            type Leaf = $leaf;
            type Trunk = ();
            type UpperSigningKeys = ();
            type SignedPublicKeys = ();

            fn verify_signed_public_keys(
                root: VerifyingKey<Self::Root>,
                _: &Self::SignedPublicKeys,
            ) -> Result<VerifyingKey<Self::Leaf>, Error> {
                Ok(root)
            }

            fn can_replace_leaf(_: &Self::UpperSigningKeys) -> bool {
                false
            }

            fn replace_leaf(
                _: Self::UpperSigningKeys,
                _: &Self::SignedPublicKeys,
                _: &VerifyingKey<Self::Leaf>,
                _: &mut (impl TryCryptoRng + ?Sized),
            ) -> Result<(Self::UpperSigningKeys, Self::SignedPublicKeys), Error> {
                Err(Error::new())
            }
        }
    };
    ($root:ident; $leaf:ident) => {
        impl_hypertree!(@branch $root; []; $root; $leaf);
    };
    ($root:ident $root_key:ident $(, $ancestor:ident $key:ident)*; $parent:ident; $leaf:ident) => {
        impl_hypertree!(@branch $root; [$root $root_key, $($ancestor $key,)*]; $parent; $leaf);
    };
    (@branch $root:ident; [$($ancestor:ident $key:ident,)*]; $parent:ident; $leaf:ident) => {
        impl<$($ancestor,)* $parent, $leaf> sealed::Sealed for Hss<($($ancestor,)* $parent, $leaf)> {}

        impl<$($ancestor,)* $parent, $leaf> Hypertree for Hss<($($ancestor,)* $parent, $leaf)>
        where
            $($ancestor: merkle::Scheme + LmsParameters,)*
            $parent: merkle::Scheme + LmsParameters,
            $leaf: merkle::Scheme + LmsParameters,
            Hss<($($ancestor,)* $parent,)>: Hypertree<
                Root = $root,
                Leaf = $parent,
                UpperSigningKeys = ($(UpperSigningKey<$ancestor>,)*),
            >,
        {
            const N: u32 = 1 + <Self::Trunk as Hypertree>::N;
            type Root = $root;
            type Leaf = $leaf;
            type Trunk = Hss<($($ancestor,)* $parent,)>;
            type UpperSigningKeys = ($(UpperSigningKey<$ancestor>,)* UpperSigningKey<$parent>,);
            type SignedPublicKeys = SignatureLink<Self::Trunk, $leaf>;

            fn verify_signed_public_keys(
                root: VerifyingKey<Self::Root>,
                signed_public_keys: &Self::SignedPublicKeys,
            ) -> Result<VerifyingKey<Self::Leaf>, Error> {
                signed_public_keys.verify_chain(root)
            }

            fn can_replace_leaf(upper: &Self::UpperSigningKeys) -> bool {
                let ($($key,)* parent,) = upper;
                parent.has_unused_leaves() $(|| $key.has_unused_leaves())*
            }

            fn replace_leaf(
                upper: Self::UpperSigningKeys,
                signed_public_keys: &Self::SignedPublicKeys,
                leaf: &VerifyingKey<Self::Leaf>,
                rng: &mut (impl TryCryptoRng + ?Sized),
            ) -> Result<(Self::UpperSigningKeys, Self::SignedPublicKeys), Error> {
                let ($($key,)* mut parent,) = upper;
                let trunk = ($($key,)*);
                let replace_parent = !parent.has_unused_leaves();
                if replace_parent {
                    parent = UpperSigningKey::generate(rng)?;
                }
                let (signature, parent_key) = parent.sign_child(leaf, rng)?;
                let (trunk, previous) = if replace_parent {
                    Self::Trunk::replace_leaf(trunk, &signed_public_keys.previous, &parent_key, rng)?
                } else {
                    (trunk, signed_public_keys.previous.clone())
                };
                let ($($key,)*) = trunk;
                Ok((
                    ($($key,)* parent,),
                    SignatureLink {
                        previous,
                        signature,
                        lms_typecode: $leaf::TYPECODE.into(),
                        lmots_typecode: <$leaf as LmsParameters>::Ots::TYPECODE.into(),
                        identifier: leaf.seed.clone(),
                        root: leaf.root.clone(),
                    },
                ))
            }
        }
    };
}

impl_hypertree!(S1);
impl_hypertree!(S1; S2);
impl_hypertree!(S1 key1; S2; S3);
impl_hypertree!(S1 key1, S2 key2; S3; S4);
impl_hypertree!(S1 key1, S2 key2, S3 key3; S4; S5);
impl_hypertree!(S1 key1, S2 key2, S3 key3, S4 key4; S5; S6);
impl_hypertree!(S1 key1, S2 key2, S3 key3, S4 key4, S5 key5; S6; S7);
impl_hypertree!(S1 key1, S2 key2, S3 key3, S4 key4, S5 key5, S6 key6; S7; S8);

/// The signing state for the active HSS branch.
#[derive(Debug, ZeroizeOnDrop)]
pub struct SigningKey<H: Hypertree<Leaf: merkle::Scheme<Height: CacheCompatible>>> {
    /// Upper LMS keys used to sign replacement child trees.
    pub upper_signing_keys: H::UpperSigningKeys,
    /// The signed child public keys for the active branch.
    #[zeroize(skip)]
    pub signed_public_keys: H::SignedPublicKeys,
    /// The bottom LMS key, including its signing index and traversal cache.
    pub message_signing_key: lms::SigningKey<H::Leaf>,
}

impl<H: Hypertree<Leaf: merkle::Scheme<Height: CacheCompatible>>> RandomizedSignerMut<Signature<H>>
    for SigningKey<H>
{
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        message: &[u8],
    ) -> Result<Signature<H>, Error> {
        self.try_multipart_sign_with_rng(rng, &[message])
    }
}

impl<H: Hypertree<Leaf: merkle::Scheme<Height: CacheCompatible>>>
    RandomizedMultipartSignerMut<Signature<H>> for SigningKey<H>
{
    fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        message: &[&[u8]],
    ) -> Result<Signature<H>, Error> {
        if !self.message_signing_key.is_exhausted() {
            let signature = self
                .message_signing_key
                .try_multipart_sign_with_rng(rng, message)?;
            return Ok(Signature {
                n: H::N.into(),
                signed_public_keys: self.signed_public_keys.clone(),
                signature,
            });
        }
        if !H::can_replace_leaf(&self.upper_signing_keys) {
            return Err(Error::new());
        }

        // Commit the replacement branch only after every randomized signing operation succeeds.
        let material = UpperSigningKey::<H::Leaf>::generate(rng)?;
        let mut leaf = lms::SigningKey::new(
            material.private_seed.clone(),
            material.identifier.clone(),
            0,
        );
        let (upper, signed_public_keys) = H::replace_leaf(
            self.upper_signing_keys.clone(),
            &self.signed_public_keys,
            &leaf.verifying_key,
            rng,
        )?;
        let signature = leaf.try_multipart_sign_with_rng(rng, message)?;
        self.upper_signing_keys = upper;
        self.signed_public_keys = signed_public_keys.clone();
        self.message_signing_key = leaf;
        Ok(Signature {
            n: H::N.into(),
            signed_public_keys,
            signature,
        })
    }
}

/// Private signing state for one upper-level LMS tree.
///
/// Cloning duplicates the signing state. Use only one copy for signing.
#[derive(ZeroizeOnDrop)]
pub struct UpperSigningKey<S: merkle::Scheme + LmsParameters> {
    /// Secret seed used to derive this tree's LM-OTS private keys.
    pub private_seed: Element<S>,
    /// Public identifier of this tree.
    #[zeroize(skip)]
    pub identifier: Iv<S>,
    /// Index of the next unused LM-OTS leaf.
    #[zeroize(skip)]
    pub next_leaf: u32,
}

impl<S: merkle::Scheme + LmsParameters> Clone for UpperSigningKey<S> {
    fn clone(&self) -> Self {
        Self {
            private_seed: self.private_seed.clone(),
            identifier: self.identifier.clone(),
            next_leaf: self.next_leaf,
        }
    }
}

impl<S: merkle::Scheme + LmsParameters> fmt::Debug for UpperSigningKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpperSigningKey")
            .field("identifier", &self.identifier)
            .field("next_leaf", &self.next_leaf)
            .finish_non_exhaustive()
    }
}

impl<S: merkle::Scheme + LmsParameters> UpperSigningKey<S> {
    fn generate(rng: &mut (impl TryCryptoRng + ?Sized)) -> Result<Self, Error> {
        let mut key = Self {
            private_seed: Element::<S>::default(),
            identifier: Iv::<S>::default(),
            next_leaf: 0,
        };
        rng.try_fill_bytes(&mut key.private_seed)
            .map_err(|_| Error::new())?;
        rng.try_fill_bytes(&mut key.identifier)
            .map_err(|_| Error::new())?;
        Ok(key)
    }

    fn has_unused_leaves(&self) -> bool {
        u64::from(self.next_leaf) < (1u64 << S::Height::USIZE)
    }
}

impl<S: merkle::Scheme + LmsParameters> UpperSigningKey<S> {
    fn sign_child<Child: merkle::Scheme + LmsParameters>(
        &mut self,
        child: &VerifyingKey<Child>,
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> Result<(lms::Signature<S>, VerifyingKey<S>), Error> {
        let mut randomizer = Element::<S>::default();
        rng.try_fill_bytes(&mut randomizer)
            .map_err(|_| Error::new())?;
        let index = self.next_leaf;
        let mut scheme = S::from_seed(&self.identifier);
        scheme.layer(0);
        let (root, path) = root_and_path(&mut scheme, &self.private_seed, index);
        self.next_leaf += 1;
        let lms_typecode = Child::TYPECODE.to_be_bytes();
        let lmots_typecode = Child::Ots::TYPECODE.to_be_bytes();
        let public_key: [&[u8]; 4] = [
            &lms_typecode,
            &lmots_typecode,
            child.seed.as_slice(),
            child.root.as_slice(),
        ];
        let signature = lms::sign_lms(
            &mut scheme,
            &self.private_seed,
            &self.identifier,
            index,
            path,
            randomizer,
            &public_key,
        );
        Ok((
            signature,
            VerifyingKey {
                seed: self.identifier.clone(),
                root,
            },
        ))
    }
}

/// An HSS signature containing the child keys and their LMS signatures.
#[repr(C)]
#[derive(Debug, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
pub struct Signature<H: Hypertree> {
    /// Number of signed child public keys.
    pub n: big_endian::U32,
    /// Upper-level signatures and signed child public keys.
    pub signed_public_keys: H::SignedPublicKeys,
    /// The bottom LMS signature over the message.
    pub signature: lms::Signature<H::Leaf>,
}

/// The signed public keys above a level, followed by the signed key for that level.
#[repr(C)]
#[derive(Debug, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
pub struct SignatureLink<Parent: Hypertree, Child: merkle::Scheme + LmsParameters> {
    /// The signed public keys from the root through the parent level.
    pub previous: Parent::SignedPublicKeys,
    /// The parent LMS signature over the child public key fields below.
    pub signature: lms::Signature<Parent::Leaf>,
    /// Child LMS algorithm typecode.
    pub lms_typecode: big_endian::U32,
    /// Child LM-OTS algorithm typecode.
    pub lmots_typecode: big_endian::U32,
    /// Child tree identifier.
    pub identifier: Iv<Child>,
    /// Child tree root.
    pub root: Element<Child>,
}

impl<Parent: Hypertree, Child: merkle::Scheme + LmsParameters> Clone
    for SignatureLink<Parent, Child>
{
    fn clone(&self) -> Self {
        Self {
            previous: self.previous.clone(),
            signature: self.signature.clone(),
            lms_typecode: self.lms_typecode,
            lmots_typecode: self.lmots_typecode,
            identifier: self.identifier.clone(),
            root: self.root.clone(),
        }
    }
}

impl<Parent: Hypertree, Child: merkle::Scheme + LmsParameters> SignatureLink<Parent, Child> {
    fn verify_chain(&self, root: VerifyingKey<Parent::Root>) -> Result<VerifyingKey<Child>, Error> {
        if self.lms_typecode.get() != Child::TYPECODE
            || self.lmots_typecode.get() != Child::Ots::TYPECODE
        {
            return Err(Error::new());
        }

        let parent = Parent::verify_signed_public_keys(root, &self.previous)?;
        // The parent signs the raw LMS public key in RFC 8554, Section 5.3.
        let child_key = [
            self.lms_typecode.as_bytes(),
            self.lmots_typecode.as_bytes(),
            self.identifier.as_slice(),
            self.root.as_slice(),
        ];
        parent.multipart_verify(&child_key, &self.signature)?;
        Ok(VerifyingKey {
            seed: self.identifier.clone(),
            root: self.root.clone(),
        })
    }
}

impl<S> MultipartVerifier<Signature<Hss<S>>> for VerifyingKey<Hss<S>>
where
    Hss<S>: Hypertree,
{
    fn multipart_verify(
        &self,
        message: &[&[u8]],
        signature: &Signature<Hss<S>>,
    ) -> Result<(), Error> {
        if signature.n.get() != Hss::<S>::N {
            return Err(Error::new());
        }

        let root = VerifyingKey {
            seed: self.seed.clone(),
            root: self.root.clone(),
        };
        let leaf = Hss::<S>::verify_signed_public_keys(root, &signature.signed_public_keys)?;
        leaf.multipart_verify(message, &signature.signature)
    }
}

impl<S> Verifier<Signature<Hss<S>>> for VerifyingKey<Hss<S>>
where
    Hss<S>: Hypertree,
{
    fn verify(&self, message: &[u8], signature: &Signature<Hss<S>>) -> Result<(), Error> {
        self.multipart_verify(&[message], signature)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{
        Hss, Hypertree, Signature, SignatureLink, SigningKey, UpperSigningKey, VerifyingKey,
    };
    use crate::{
        TypeCode,
        lms::{self, LmsParameters, LmsSha256M32H5, LmsSha256M32H10},
        test_support::{TestRng, bytes_from_hex},
    };
    use signature::{RandomizedSignerMut, Verifier};
    use zerocopy::FromBytes;

    #[test]
    fn rfc8554_case1() {
        type Schemes = (LmsSha256M32H5<8>, LmsSha256M32H5<8>);
        verify_rfc8554::<Schemes>(&CASE1_PUBLIC_KEY, &CASE1_MESSAGE, &CASE1_SIGNATURE);
    }

    #[test]
    fn rfc8554_case2() {
        type Schemes = (LmsSha256M32H10<4>, LmsSha256M32H5<8>);
        verify_rfc8554::<Schemes>(&CASE2_PUBLIC_KEY, &CASE2_MESSAGE, &CASE2_SIGNATURE);
    }

    fn verify_rfc8554<S>(public_key: &[u8; 60], message: &[u8], signature: &[u8])
    where
        Hss<S>: Hypertree,
        Signature<Hss<S>>: FromBytes + zerocopy::KnownLayout + zerocopy::Immutable,
    {
        type Root<S> = <Hss<S> as Hypertree>::Root;
        assert_eq!(public_key[..4], (Hss::<S>::N + 1).to_be_bytes());
        assert_eq!(public_key[4..8], Root::<S>::TYPECODE.to_be_bytes());
        assert_eq!(
            public_key[8..12],
            <Root<S> as LmsParameters>::Ots::TYPECODE.to_be_bytes()
        );
        let key = VerifyingKey::<Hss<S>> {
            seed: public_key[12..28].try_into().unwrap(),
            root: public_key[28..].try_into().unwrap(),
        };
        let signature = Signature::<Hss<S>>::ref_from_bytes(signature).unwrap();
        key.verify(message, signature).unwrap();
    }

    #[test]
    fn exhaustion_after_rollover() {
        type Scheme = LmsSha256M32H5<4>;
        type Tree = Hss<(Scheme, Scheme)>;

        let mut rng = TestRng::new(&[0xa5]);
        let mut upper = UpperSigningKey::<Scheme> {
            private_seed: [1; 32].into(),
            identifier: [2; 16].into(),
            next_leaf: 30,
        };
        let bottom = lms::SigningKey::<Scheme>::new([3; 32].into(), [4; 16], 31);
        let (signature, top_key) = upper.sign_child(&bottom.verifying_key, &mut rng).unwrap();
        let verifying_key = VerifyingKey::<Tree> {
            seed: top_key.seed,
            root: top_key.root,
        };
        let mut key = SigningKey::<Tree> {
            upper_signing_keys: (upper,),
            signed_public_keys: SignatureLink {
                previous: (),
                signature,
                lms_typecode: Scheme::TYPECODE.into(),
                lmots_typecode: <Scheme as LmsParameters>::Ots::TYPECODE.into(),
                identifier: bottom.verifying_key.seed,
                root: bottom.verifying_key.root,
            },
            message_signing_key: bottom,
        };
        let message = b"HSS exhaustion test";

        let last = key.try_sign_with_rng(&mut rng, message).unwrap();
        assert_eq!(last.signed_public_keys.signature.index.get(), 30);
        assert_eq!(last.signature.index.get(), 31);
        verifying_key.verify(message, &last).unwrap();

        for index in 0..32 {
            let signature = key.try_sign_with_rng(&mut rng, message).unwrap();
            assert_eq!(signature.signed_public_keys.signature.index.get(), 31);
            assert_eq!(signature.signature.index.get(), index);
            verifying_key.verify(message, &signature).unwrap();
        }

        let requested = rng.requested;
        assert!(key.try_sign_with_rng(&mut rng, message).is_err());
        assert_eq!(rng.requested, requested);
    }

    // RFC 8554 Appendix F test vectors in wire order.
    const CASE1_PUBLIC_KEY: [u8; 60] = bytes_from_hex(concat!(
        "00000002000000050000000461a5d57d37f5e46bfb7520806b07a1b850650e3b",
        "31fe4a773ea29a07f09cf2ea30e579f0df58ef8e298da0434cb2b878",
    ));

    const CASE1_MESSAGE: [u8; 162] = bytes_from_hex(concat!(
        "54686520706f77657273206e6f742064656c65676174656420746f2074686520",
        "556e69746564205374617465732062792074686520436f6e737469747574696f",
        "6e2c206e6f722070726f6869626974656420627920697420746f207468652053",
        "74617465732c2061726520726573657276656420746f20746865205374617465",
        "7320726573706563746976656c792c206f7220746f207468652070656f706c65",
        "2e0a",
    ));

    const CASE1_SIGNATURE: [u8; 2644] = bytes_from_hex(concat!(
        "000000010000000500000004d32b56671d7eb98833c49b433c272586bc4a1c8a",
        "8970528ffa04b966f9426eb9965a25bfd37f196b9073f3d4a232feb69128ec45",
        "146f86292f9dff9610a7bf95a64c7f60f6261a62043f86c70324b7707f5b4a8a",
        "6e19c114c7be866d488778a0e05fd5c6509a6e61d559cf1a77a970de927d60c7",
        "0d3de31a7fa0100994e162a2582e8ff1b10cd99d4e8e413ef469559f7d7ed12c",
        "838342f9b9c96b83a4943d1681d84b15357ff48ca579f19f5e71f18466f2bbef",
        "4bf660c2518eb20de2f66e3b14784269d7d876f5d35d3fbfc7039a462c716bb9",
        "f6891a7f41ad133e9e1f6d9560b960e7777c52f060492f2d7c660e1471e07e72",
        "655562035abc9a701b473ecbc3943c6b9c4f2405a3cb8bf8a691ca51d3f6ad2f",
        "428bab6f3a30f55dd9625563f0a75ee390e385e3ae0b906961ecf41ae073a059",
        "0c2eb6204f44831c26dd768c35b167b28ce8dc988a3748255230cef99ebf14e7",
        "30632f27414489808afab1d1e783ed04516de012498682212b07810579b25036",
        "5941bcc98142da13609e9768aaf65de7620dabec29eb82a17fde35af15ad238c",
        "73f81bdb8dec2fc0e7f932701099762b37f43c4a3c20010a3d72e2f606be108d",
        "310e639f09ce7286800d9ef8a1a40281cc5a7ea98d2adc7c7400c2fe5a101552",
        "df4e3cccfd0cbf2ddf5dc6779cbbc68fee0c3efe4ec22b83a2caa3e48e0809a0",
        "a750b73ccdcf3c79e6580c154f8a58f7f24335eec5c5eb5e0cf01dcf44394240",
        "95fceb077f66ded5bec73b27c5b9f64a2a9af2f07c05e99e5cf80f00252e39db",
        "32f6c19674f190c9fbc506d826857713afd2ca6bb85cd8c107347552f30575a5",
        "417816ab4db3f603f2df56fbc413e7d0acd8bdd81352b2471fc1bc4f1ef296fe",
        "a1220403466b1afe78b94f7ecf7cc62fb92be14f18c2192384ebceaf8801afdf",
        "947f698ce9c6ceb696ed70e9e87b0144417e8d7baf25eb5f70f09f016fc925b4",
        "db048ab8d8cb2a661ce3b57ada67571f5dd546fc22cb1f97e0ebd1a65926b123",
        "4fd04f171cf469c76b884cf3115cce6f792cc84e36da58960c5f1d760f32c12f",
        "aef477e94c92eb75625b6a371efc72d60ca5e908b3a7dd69fef0249150e3eebd",
        "fed39cbdc3ce9704882a2072c75e13527b7a581a556168783dc1e97545e31865",
        "ddc46b3c957835da252bb7328d3ee2062445dfb85ef8c35f8e1f3371af34023c",
        "ef626e0af1e0bc017351aae2ab8f5c612ead0b729a1d059d02bfe18efa971b73",
        "00e882360a93b025ff97e9e0eec0f3f3f13039a17f88b0cf808f488431606cb1",
        "3f9241f40f44e537d302c64a4f1f4ab949b9feefadcb71ab50ef27d6d6ca8510",
        "f150c85fb525bf25703df7209b6066f09c37280d59128d2f0f637c7d7d7fad4e",
        "d1c1ea04e628d221e3d8db77b7c878c9411cafc5071a34a00f4cf07738912753",
        "dfce48f07576f0d4f94f42c6d76f7ce973e9367095ba7e9a3649b7f461d9f9ac",
        "1332a4d1044c96aefee67676401b64457c54d65fef6500c59cdfb69af7b6dddf",
        "cb0f086278dd8ad0686078dfb0f3f79cd893d314168648499898fbc0ced5f95b",
        "74e8ff14d735cdea968bee7400000005d8b8112f9200a5e50c4a262165bd342c",
        "d800b8496810bc716277435ac376728d129ac6eda839a6f357b5a04387c5ce97",
        "382a78f2a4372917eefcbf93f63bb59112f5dbe400bd49e4501e859f885bf073",
        "6e90a509b30a26bfac8c17b5991c157eb5971115aa39efd8d564a6b90282c316",
        "8af2d30ef89d51bf14654510a12b8a144cca1848cf7da59cc2b3d9d0692dd2a2",
        "0ba3863480e25b1b85ee860c62bf51360000000500000004d2f14ff6346af964",
        "569f7d6cb880a1b66c5004917da6eafe4d9ef6c6407b3db0e5485b122d9ebe15",
        "cda93cfec582d7ab0000000a000000040703c491e7558b35011ece3592eaa5da",
        "4d918786771233e8353bc4f62323185c95cae05b899e35dffd71705470620998",
        "8ebfdf6e37960bb5c38d7657e8bffeef9bc042da4b4525650485c66d0ce19b31",
        "7587c6ba4bffcc428e25d08931e72dfb6a120c5612344258b85efdb7db1db9e1",
        "865a73caf96557eb39ed3e3f426933ac9eeddb03a1d2374af7bf771855774562",
        "37f9de2d60113c23f846df26fa942008a698994c0827d90e86d43e0df7f4bfcd",
        "b09b86a373b98288b7094ad81a0185ac100e4f2c5fc38c003c1ab6fea479eb2f",
        "5ebe48f584d7159b8ada03586e65ad9c969f6aecbfe44cf356888a7b15a3ff07",
        "4f771760b26f9c04884ee1faa329fbf4e61af23aee7fa5d4d9a5dfcf43c4c26c",
        "e8aea2ce8a2990d7ba7b57108b47dabfbeadb2b25b3cacc1ac0cef346cbb90fb",
        "044beee4fac2603a442bdf7e507243b7319c9944b1586e899d431c7f91bcccc8",
        "690dbf59b28386b2315f3d36ef2eaa3cf30b2b51f48b71b003dfb08249484201",
        "043f65f5a3ef6bbd61ddfee81aca9ce60081262a00000480dcbc9a3da6fbef5c",
        "1c0a55e48a0e729f9184fcb1407c31529db268f6fe50032a363c9801306837fa",
        "fabdf957fd97eafc80dbd165e435d0e2dfd836a28b354023924b6fb7e48bc0b3",
        "ed95eea64c2d402f4d734c8dc26f3ac591825daef01eae3c38e3328d00a77dc6",
        "57034f287ccb0f0e1c9a7cbdc828f627205e4737b84b58376551d44c12c3c215",
        "c812a0970789c83de51d6ad787271963327f0a5fbb6b5907dec02c9a90934af5",
        "a1c63b72c82653605d1dcce51596b3c2b45696689f2eb382007497557692caac",
        "4d57b5de9f5569bc2ad0137fd47fb47e664fcb6db4971f5b3e07aceda9ac130e",
        "9f38182de994cff192ec0e82fd6d4cb7f3fe00812589b7a7ce51544045643301",
        "6b84a59bec6619a1c6c0b37dd1450ed4f2d8b584410ceda8025f5d2d8dd0d217",
        "6fc1cf2cc06fa8c82bed4d944e71339ece780fd025bd41ec34ebff9d4270a322",
        "4e019fcb444474d482fd2dbe75efb20389cc10cd600abb54c47ede93e08c114e",
        "db04117d714dc1d525e11bed8756192f929d15462b939ff3f52f2252da2ed64d",
        "8fae88818b1efa2c7b08c8794fb1b214aa233db3162833141ea4383f1a6f120b",
        "e1db82ce3630b3429114463157a64e91234d475e2f79cbf05e4db6a9407d72c6",
        "bff7d1198b5c4d6aad2831db61274993715a0182c7dc8089e32c8531deed4f74",
        "31c07c02195eba2ef91efb5613c37af7ae0c066babc69369700e1dd26eddc0d2",
        "16c781d56e4ce47e3303fa73007ff7b949ef23be2aa4dbf25206fe45c20dd888",
        "395b2526391a724996a44156beac808212858792bf8e74cba49dee5e8812e019",
        "da87454bff9e847ed83db07af313743082f880a278f682c2bd0ad6887cb59f65",
        "2e155987d61bbf6a88d36ee93b6072e6656d9ccbaae3d655852e38deb3a2dcf8",
        "058dc9fb6f2ab3d3b3539eb77b248a661091d05eb6e2f297774fe6053598457c",
        "c61908318de4b826f0fc86d4bb117d33e865aa805009cc2918d9c2f840c4da43",
        "a703ad9f5b5806163d7161696b5a0adc00000005d5c0d1bebb06048ed6fe2ef2",
        "c6cef305b3ed633941ebc8b3bec9738754cddd60e1920ada52f43d055b5031ce",
        "e6192520d6a5115514851ce7fd448d4a39fae2ab2335b525f484e9b40d6a4a96",
        "9394843bdcf6d14c48e8015e08ab92662c05c6e9f90b65a7a6201689999f32bf",
        "d368e5e3ec9cb70ac7b8399003f175c40885081a09ab3034911fe125631051df",
        "0408b3946b0bde790911e8978ba07dd56c73e7ee",
    ));

    pub(crate) const CASE2_PUBLIC_KEY: [u8; 60] = bytes_from_hex(concat!(
        "000000020000000600000003d08fabd4a2091ff0a8cb4ed834e7453432a58885",
        "cd9ba0431235466bff9651c6c92124404d45fa53cf161c28f1ad5a8e",
    ));

    const CASE2_MESSAGE: [u8; 131] = bytes_from_hex(concat!(
        "54686520656e756d65726174696f6e20696e2074686520436f6e737469747574",
        "696f6e2c206f66206365727461696e207269676874732c207368616c6c206e6f",
        "7420626520636f6e73747275656420746f2064656e79206f7220646973706172",
        "616765206f74686572732072657461696e6564206279207468652070656f706c",
        "652e0a",
    ));

    pub(crate) const CASE2_SIGNATURE: [u8; 3860] = bytes_from_hex(concat!(
        "0000000100000003000000033d46bee8660f8f215d3f96408a7a64cf1c4da02b",
        "63a55f62c666ef5707a914ce0674e8cb7a55f0c48d484f31f3aa4af9719a74f2",
        "2cf823b94431d01c926e2a76bb71226d279700ec81c9e95fb11a0d10d065279a",
        "5796e265ae17737c44eb8c594508e126a9a7870bf4360820bdeb9a01d9693779",
        "e416828e75bddd7d8c70d50a0ac8ba39810909d445f44cb5bb58de737e60cb43",
        "45302786ef2c6b14af212ca19edeaa3bfcfe8baa6621ce88480df2371dd37add",
        "732c9de4ea2ce0dffa53c92649a18d39a50788f4652987f226a1d48168205df6",
        "ae7c58e049a25d4907edc1aa90da8aa5e5f7671773e941d8055360215c6b60dd",
        "35463cf2240a9c06d694e9cb54e7b1e1bf494d0d1a28c0d31acc75161f4f485d",
        "fd3cb9578e836ec2dc722f37ed30872e07f2b8bd0374eb57d22c614e09150f6c",
        "0d8774a39a6e168211035dc52988ab46eaca9ec597fb18b4936e66ef2f0df26e",
        "8d1e34da28cbb3af752313720c7b345434f72d65314328bbb030d0f0f6d5e47b",
        "28ea91008fb11b05017705a8be3b2adb83c60a54f9d1d1b2f476f9e393eb5695",
        "203d2ba6ad815e6a111ea293dcc21033f9453d49c8e5a6387f588b1ea4f70621",
        "7c151e05f55a6eb7997be09d56a326a32f9cba1fbe1c07bb49fa04cecf9df1a1",
        "b815483c75d7a27cc88ad1b1238e5ea986b53e087045723ce16187eda22e33b2",
        "c70709e53251025abde8939645fc8c0693e97763928f00b2e3c75af3942d8dda",
        "ee81b59a6f1f67efda0ef81d11873b59137f67800b35e81b01563d187c4a1575",
        "a1acb92d087b517a8833383f05d357ef4678de0c57ff9f1b2da61dfde5d88318",
        "bcdde4d9061cc75c2de3cd4740dd7739ca3ef66f1930026f47d9ebaa713b0717",
        "6f76f953e1c2e7f8f271a6ca375dbfb83d719b1635a7d8a13891957944b1c29b",
        "b101913e166e11bd5f34186fa6c0a555c9026b256a6860f4866bd6d0b5bf9062",
        "7086c6149133f8282ce6c9b3622442443d5eca959d6c14ca8389d12c4068b503",
        "e4e3c39b635bea245d9d05a2558f249c9661c0427d2e489ca5b5dde220a90333",
        "f4862aec793223c781997da98266c12c50ea28b2c438e7a379eb106eca0c7fd6",
        "006e9bf612f3ea0a454ba3bdb76e8027992e60de01e9094fddeb3349883914fb",
        "17a9621ab929d970d101e45f8278c14b032bcab02bd15692d21b6c5c204abbf0",
        "77d465553bd6eda645e6c3065d33b10d518a61e15ed0f092c32226281a29c8a0",
        "f50cde0a8c66236e29c2f310a375cebda1dc6bb9a1a01dae6c7aba8ebedc6371",
        "a7d52aacb955f83bd6e4f84d2949dcc198fb77c7e5cdf6040b0f84faf82808bf",
        "985577f0a2acf2ec7ed7c0b0ae8a270e951743ff23e0b2dd12e9c3c828fb5598",
        "a22461af94d568f29240ba2820c4591f71c088f96e095dd98beae456579ebbba",
        "36f6d9ca2613d1c26eee4d8c73217ac5962b5f3147b492e8831597fd89b64aa7",
        "fde82e1974d2f6779504dc21435eb3109350756b9fdabe1c6f368081bd40b27e",
        "bcb9819a75d7df8bb07bb05db1bab705a4b7e37125186339464ad8faaa4f052c",
        "c1272919fde3e025bb64aa8e0eb1fcbfcc25acb5f718ce4f7c2182fb393a1814",
        "b0e942490e52d3bca817b2b26e90d4c9b0cc38608a6cef5eb153af0858acc867",
        "c9922aed43bb67d7b33acc519313d28d41a5c6fe6cf3595dd5ee63f0a4c4065a",
        "083590b275788bee7ad875a7f88dd73720708c6c6c0ecf1f43bbaadae6f20855",
        "7fdc07bd4ed91f88ce4c0de842761c70c186bfdafafc444834bd3418be4253a7",
        "1eaf41d718753ad07754ca3effd5960b0336981795721426803599ed5b2b7516",
        "920efcbe32ada4bcf6c73bd29e3fa152d9adeca36020fdeeee1b739521d3ea8c",
        "0da497003df1513897b0f54794a873670b8d93bcca2ae47e64424b7423e1f078",
        "d9554bb5232cc6de8aae9b83fa5b9510beb39ccf4b4e1d9c0f19d5e17f58e5b8",
        "705d9a6837a7d9bf99cd13387af256a8491671f1f2f22af253bcff54b673199b",
        "db7d05d81064ef05f80f0153d0be7919684b23da8d42ff3effdb7ca0985033f3",
        "89181f47659138003d712b5ec0a614d31cc7487f52de8664916af79c98456b2c",
        "94a8038083db55391e3475862250274a1de2584fec975fb09536792cfbfcf619",
        "2856cc76eb5b13dc4709e2f7301ddff26ec1b23de2d188c999166c74e1e14bbc",
        "15f457cf4e471ae13dcbdd9c50f4d646fc6278e8fe7eb6cb5c94100fa8701873",
        "80b777ed19d7868fd8ca7ceb7fa7d5cc861c5bdac98e7495eb0a2ceec1924ae9",
        "79f44c5390ebedddc65d6ec11287d978b8df064219bc5679f7d7b264a76ff272",
        "b2ac9f2f7cfc9fdcfb6a51428240027afd9d52a79b647c90c2709e060ed70f87",
        "299dd798d68f4fadd3da6c51d839f851f98f67840b964ebe73f8cec41572538e",
        "c6bc131034ca2894eb736b3bda93d9f5f6fa6f6c0f03ce43362b8414940355fb",
        "54d3dfdd03633ae108f3de3ebc85a3ff51efeea3bc2cf27e1658f1789ee612c8",
        "3d0f5fd56f7cd071930e2946beeecaa04dccea9f97786001475e0294bc2852f6",
        "2eb5d39bb9fbeef75916efe44a662ecae37ede27e9d6eadfdeb8f8b2b2dbccbf",
        "96fa6dbaf7321fb0e701f4d429c2f4dcd153a2742574126e5eaccc77686acf6e",
        "3ee48f423766e0fc466810a905ff5453ec99897b56bc55dd49b991142f65043f",
        "2d744eeb935ba7f4ef23cf80cc5a8a335d3619d781e7454826df720eec82e060",
        "34c44699b5f0c44a8787752e057fa3419b5bb0e25d30981e41cb1361322dba8f",
        "69931cf42fad3f3bce6ded5b8bfc3d20a2148861b2afc14562ddd27f12897abf",
        "0685288dcc5c4982f826026846a24bf77e383c7aacab1ab692b29ed8c018a65f",
        "3dc2b87ff619a633c41b4fadb1c78725c1f8f922f6009787b1964247df0136b1",
        "bc614ab575c59a16d089917bd4a8b6f04d95c581279a139be09fcf6e98a470a0",
        "bceca191fce476f9370021cbc05518a7efd35d89d8577c990a5e19961ba16203",
        "c959c91829ba7497cffcbb4b294546454fa5388a23a22e805a5ca35f95659884",
        "8bda678615fec28afd5da61a00000006b326493313053ced3876db9d23714818",
        "1b7173bc7d042cefb4dbe94d2e58cd21a769db4657a103279ba8ef3a629ca84e",
        "e836172a9c50e51f45581741cf8083150b491cb4ecbbabec128e7c81a46e62a6",
        "7b57640a0a78be1cbf7dd9d419a10cd8686d16621a80816bfdb5bdc56211d72c",
        "a70b81f1117d129529a7570cf79cf52a7028a48538ecdd3b38d3d5d62d262465",
        "95c4fb73a525a5ed2c30524ebb1d8cc82e0c19bc4977c6898ff95fd3d310b0ba",
        "e71696cef93c6a552456bf96e9d075e383bb7543c675842bafbfc7cdb88483b3",
        "276c29d4f0a341c2d406e40d4653b7e4d045851acf6a0a0ea9c710b805cced46",
        "35ee8c107362f0fc8d80c14d0ac49c516703d26d14752f34c1c0d2c4247581c1",
        "8c2cf4de48e9ce949be7c888e9caebe4a415e291fd107d21dc1f084b11582082",
        "49f28f4f7c7e931ba7b3bd0d824a45700000000500000004215f83b7ccb9acbc",
        "d08db97b0d04dc2ba1cd035833e0e90059603f26e07ad2aad152338e7a5e5984",
        "bcd5f7bb4eba40b700000004000000040eb1ed54a2460d512388cad533138d24",
        "0534e97b1e82d33bd927d201dfc24ebb11b3649023696f85150b189e50c00e98",
        "850ac343a77b3638319c347d7310269d3b7714fa406b8c35b021d54d4fdada7b",
        "9ce5d4ba5b06719e72aaf58c5aae7aca057aa0e2e74e7dcfd17a0823429db629",
        "65b7d563c57b4cec942cc865e29c1dad83cac8b4d61aacc457f336e6a10b6632",
        "3f5887bf3523dfcadee158503bfaa89dc6bf59daa82afd2b5ebb2a9ca6572a60",
        "67cee7c327e9039b3b6ea6a1edc7fdc3df927aade10c1c9f2d5ff446450d2a39",
        "98d0f9f6202b5e07c3f97d2458c69d3c8190643978d7a7f4d64e97e3f1c4a08a",
        "7c5bc03fd55682c017e2907eab07e5bb2f190143475a6043d5e6d5263471f4ee",
        "cf6e2575fbc6ff37edfa249d6cda1a09f797fd5a3cd53a066700f45863f04b6c",
        "8a58cfd341241e002d0d2c0217472bf18b636ae547c1771368d9f317835c9b0e",
        "f430b3df4034f6af00d0da44f4af7800bc7a5cf8a5abdb12dc718b559b74cab9",
        "090e33cc58a955300981c420c4da8ffd67df540890a062fe40dba8b2c1c548ce",
        "d22473219c534911d48ccaabfb71bc71862f4a24ebd376d288fd4e6fb06ed870",
        "5787c5fedc813cd2697e5b1aac1ced45767b14ce88409eaebb601a93559aae89",
        "3e143d1c395bc326da821d79a9ed41dcfbe549147f71c092f4f3ac522b5cc572",
        "90706650487bae9bb5671ecc9ccc2ce51ead87ac01985268521222fb9057df7e",
        "d41810b5ef0d4f7cc67368c90f573b1ac2ce956c365ed38e893ce7b2fae15d36",
        "85a3df2fa3d4cc098fa57dd60d2c9754a8ade980ad0f93f6787075c3f680a2ba",
        "1936a8c61d1af52ab7e21f416be09d2a8d64c3d3d8582968c2839902229f85ae",
        "e297e717c094c8df4a23bb5db658dd377bf0f4ff3ffd8fba5e383a48574802ed",
        "545bbe7a6b4753533353d73706067640135a7ce517279cd683039747d218647c",
        "86e097b0daa2872d54b8f3e5085987629547b830d8118161b65079fe7bc59a99",
        "e9c3c7380e3e70b7138fe5d9be2551502b698d09ae193972f27d40f38dea264a",
        "0126e637d74ae4c92a6249fa103436d3eb0d4029ac712bfc7a5eacbdd7518d6d",
        "4fe903a5ae65527cd65bb0d4e9925ca24fd7214dc617c150544e423f450c99ce",
        "51ac8005d33acd74f1bed3b17b7266a4a3bb86da7eba80b101e15cb79de9a207",
        "852cf91249ef480619ff2af8cabca83125d1faa94cbb0a03a906f683b3f47a97",
        "c871fd513e510a7a25f283b196075778496152a91c2bf9da76ebe089f4654877",
        "f2d586ae7149c406e663eadeb2b5c7e82429b9e8cb4834c83464f079995332e4",
        "b3c8f5a72bb4b8c6f74b0d45dc6c1f79952c0b7420df525e37c15377b5f09843",
        "19c3993921e5ccd97e097592064530d33de3afad5733cbe7703c5296263f7734",
        "2efbf5a04755b0b3c997c4328463e84caa2de3ffdcd297baaaacd7ae646e44b5",
        "c0f16044df38fabd296a47b3a838a913982fb2e370c078edb042c84db34ce36b",
        "46ccb76460a690cc86c302457dd1cde197ec8075e82b393d542075134e2a17ee",
        "70a5e187075d03ae3c853cff60729ba4000000054de1f6965bdabc676c5a4dc7",
        "c35f97f82cb0e31c68d04f1dad96314ff09e6b3de96aeee300d1f68bf1bca9fc",
        "58e4032336cd819aaf578744e50d1357a0e4286704d341aa0a337b19fe4bc43c",
        "2e79964d4f351089f2e0e41c7c43ae0d49e7f404b0f75be80ea3af098c975242",
        "0a8ac0ea2bbb1f4eeba05238aef0d8ce63f0c6e5e4041d95398a6f7f3e0ee97c",
        "c1591849d4ed236338b147abde9f51ef9fd4e1c1",
    ));
}
