#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg"
)]

#[cfg(test)]
extern crate std;

use core::{
    cmp::Ordering,
    fmt::Debug,
    hash::{Hash, Hasher},
};
use digest::{
    Digest, FixedOutput, HashMarker, Output, OutputSizeUser, Update,
    array::ArraySize,
    common::{InnerUser, Iv, IvSizeUser},
    typenum::{IsLessOrEqual, True},
};

#[cfg(feature = "spki")]
mod spki_impl;
#[cfg(feature = "spki")]
pub use spki_impl::Spki;
#[cfg(feature = "spki")]
pub use spki;

pub mod merkle;
pub mod winternitz;

/// A fixed-size hash value produced by a scheme's digest.
pub type Element<S> = Output<<S as InnerUser>::Inner>;

/// A hash-based signature verifying key.
#[repr(C)]
pub struct VerifyingKey<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> {
    /// The public seed from which all digests are derived.
    pub seed: Iv<S>,
    /// The root hash.
    pub root: Output<S::Inner>,
}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> Clone for VerifyingKey<S> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            seed: self.seed.clone(),
        }
    }
}

impl<S> Copy for VerifyingKey<S>
where
    S: InnerUser<Inner: OutputSizeUser> + IvSizeUser,
    Iv<S>: Copy,
    Output<S::Inner>: Copy,
{
}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> Debug for VerifyingKey<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("root", &self.root)
            .field("seed", &self.seed)
            .finish()
    }
}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> PartialEq for VerifyingKey<S> {
    fn eq(&self, other: &Self) -> bool {
        self.root == other.root && self.seed == other.seed
    }
}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> Eq for VerifyingKey<S> {}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> PartialOrd for VerifyingKey<S> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> Ord for VerifyingKey<S> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.root
            .cmp(&other.root)
            .then_with(|| self.seed.cmp(&other.seed))
    }
}

impl<S: InnerUser<Inner: OutputSizeUser> + IvSizeUser> Hash for VerifyingKey<S> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.root.hash(state);
        self.seed.hash(state);
    }
}

/// Digest wrapper which truncates the output of `D` to `S` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TruncateWrapper<D, S> {
    digest: D,
    size: core::marker::PhantomData<S>,
}

impl<D: Digest, S> Default for TruncateWrapper<D, S> {
    fn default() -> Self {
        Self {
            digest: D::new(),
            size: core::marker::PhantomData,
        }
    }
}

impl<D: Digest, S> HashMarker for TruncateWrapper<D, S> {}

impl<D: Digest, S> Update for TruncateWrapper<D, S> {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.digest, data);
    }
}

impl<D, S> OutputSizeUser for TruncateWrapper<D, S>
where
    D: Digest,
    S: ArraySize + IsLessOrEqual<D::OutputSize, Output = True>,
{
    type OutputSize = S;
}

impl<D, S> FixedOutput for TruncateWrapper<D, S>
where
    D: Digest,
    S: ArraySize + IsLessOrEqual<D::OutputSize, Output = True>,
{
    fn finalize_into(self, out: &mut Output<Self>) {
        let full_output = self.digest.finalize();
        let output_size = out.len();
        out.copy_from_slice(&full_output[..output_size]);
    }
}
