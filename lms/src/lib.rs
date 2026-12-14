#![no_std]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg"
)]

#[cfg(test)]
extern crate std;

use digest::{
    XofFixedWrapper,
    consts::{U24, U32},
};

pub mod hss;
pub mod lms;
pub mod ots;

type Sha256_192 = hbss::TruncateWrapper<sha2::Sha256, U24>;
type Shake256_256 = XofFixedWrapper<shake::Shake256, U32>;
type Shake256_192 = XofFixedWrapper<shake::Shake256, U24>;

#[cfg(test)]
mod test_support;

/// Algorithms with a typecode assigned by RFC 8554 or RFC 9858.
pub trait TypeCode {
    /// The algorithm's assigned typecode.
    const TYPECODE: u32;
}
