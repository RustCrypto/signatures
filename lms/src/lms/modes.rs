//! LMS modes
use crate::ots::modes::LmsOtsMode;
use crate::sha256_192::Sha256_192;
use crate::types::Typecode;
use digest::Digest;
use hybrid_array::ArraySize;
use std::ops::Add;
use std::{
    marker::PhantomData,
    ops::{Shl, Sub},
};
use typenum::{Add1, Shleft, Sub1, U1, U5, U10, U15, U20, U25, bit::B1};

/// The basic trait that must be implemented for any valid LMS mode
///
/// The LMS mode and its LM-OTS mode must use the same hash function
/// (SP 800-208 Section 4), so an LMS mode cannot be paired with an LM-OTS mode
/// that uses a different one:
///
/// ```
/// use lms_signature::lms::{LmsMode, LmsSha256M24H5};
/// use lms_signature::ots::LmsOtsSha256N24W8;
/// fn is_lms_mode<M: LmsMode>() {}
/// is_lms_mode::<LmsSha256M24H5<LmsOtsSha256N24W8>>();
/// ```
///
/// ```compile_fail
/// use lms_signature::lms::{LmsMode, LmsSha256M24H5};
/// use lms_signature::ots::LmsOtsSha256N32W8;
/// fn is_lms_mode<M: LmsMode>() {}
/// is_lms_mode::<LmsSha256M24H5<LmsOtsSha256N32W8>>();
/// ```
pub trait LmsMode: Typecode + Clone {
    /// The underlying hash function
    type Hasher: Digest;
    /// The underlying LM-OTS mode
    type OtsMode: LmsOtsMode<Hasher = Self::Hasher>;
    /// Length of the internal Merkle tree, computed as `2^(h+1)-1`
    type TreeLen: ArraySize;
    /// `h` as a type
    type HLen: ArraySize;
    /// The length of the hash function output as a type
    const M: usize;
    /// `h` as a [usize]
    const H: usize;
    /// The number of leaves as a [u32], computed as `2^h`
    const LEAVES: u32; // precomputed
    /// `TreeLen` as a [u32], `2^(h+1)-1`
    const TREE_NODES: u32; // precomputed
}

#[derive(Debug)]
pub struct LmsModeInternal<
    OtsMode: LmsOtsMode,
    Hasher: Digest,
    HLen: ArraySize,
    const M: usize,
    const H: usize,
    const TC: u32,
> {
    _ots_mode: PhantomData<OtsMode>,
    _hasher: PhantomData<Hasher>,
    _h_len: PhantomData<HLen>,
}

impl<
    OtsMode: LmsOtsMode,
    Hasher: Digest,
    TreeLen: ArraySize,
    const M: usize,
    const H: usize,
    const TC: u32,
> Clone for LmsModeInternal<OtsMode, Hasher, TreeLen, M, H, TC>
{
    fn clone(&self) -> Self {
        *self
    }
}

impl<
    OtsMode: LmsOtsMode,
    Hasher: Digest,
    TreeLen: ArraySize,
    const M: usize,
    const H: usize,
    const TC: u32,
> Copy for LmsModeInternal<OtsMode, Hasher, TreeLen, M, H, TC>
{
}

impl<
    OtsMode: LmsOtsMode<Hasher = Hasher>,
    Hasher: Digest,
    HLen: ArraySize,
    const M: usize,
    const H: usize,
    const TC: u32,
> LmsMode for LmsModeInternal<OtsMode, Hasher, HLen, M, H, TC>
where
    HLen: Add<typenum::B1>,
    U1: Shl<<HLen as Add<B1>>::Output>,
    Shleft<U1, <HLen as Add<B1>>::Output>: Sub<B1>,
    Sub1<Shleft<U1, <HLen as Add<B1>>::Output>>: ArraySize,
{
    type OtsMode = OtsMode;
    type Hasher = Hasher;
    type TreeLen = Sub1<Shleft<U1, Add1<HLen>>>;
    type HLen = HLen;
    const M: usize = M;
    const H: usize = H;
    const LEAVES: u32 = 1 << H; // precomputed as 2 to the H power
    const TREE_NODES: u32 = (1 << (H + 1)) - 1; // 2^(H+1)-1
}

impl<
    Hasher: Digest,
    OtsMode: LmsOtsMode,
    TreeLen: ArraySize,
    const M: usize,
    const H: usize,
    const TC: u32,
> Typecode for LmsModeInternal<OtsMode, Hasher, TreeLen, M, H, TC>
{
    const TYPECODE: u32 = TC;
}

/// LMS_SHA256_M32_H5
pub type LmsSha256M32H5<OtsMode> = LmsModeInternal<OtsMode, sha2::Sha256, U5, 32, 5, 5>;
/// LMS_SHA256_M32_H10
pub type LmsSha256M32H10<OtsMode> = LmsModeInternal<OtsMode, sha2::Sha256, U10, 32, 10, 6>;
/// LMS_SHA256_M32_H15
pub type LmsSha256M32H15<OtsMode> = LmsModeInternal<OtsMode, sha2::Sha256, U15, 32, 15, 7>;
/// LMS_SHA256_M32_H20
pub type LmsSha256M32H20<OtsMode> = LmsModeInternal<OtsMode, sha2::Sha256, U20, 32, 20, 8>;
/// LMS_SHA256_M32_H25
pub type LmsSha256M32H25<OtsMode> = LmsModeInternal<OtsMode, sha2::Sha256, U25, 32, 25, 9>;
/// LMS_SHA256_M24_H5 (RFC 9858 Table 2)
pub type LmsSha256M24H5<OtsMode> = LmsModeInternal<OtsMode, Sha256_192, U5, 24, 5, 10>;
/// LMS_SHA256_M24_H10 (RFC 9858 Table 2)
pub type LmsSha256M24H10<OtsMode> = LmsModeInternal<OtsMode, Sha256_192, U10, 24, 10, 11>;
