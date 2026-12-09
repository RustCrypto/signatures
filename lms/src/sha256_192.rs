//! SHA-256/192, the truncated SHA-256 used by the SP 800-208 and RFC 9858
//! `LMS_SHA256_M24_*` and `LMOTS_SHA256_N24_*` parameter sets.

use digest::{Digest, FixedOutput, HashMarker, Output, OutputSizeUser, Update};
use sha2::Sha256;
use typenum::U24;

/// SHA-256/192: the first 192 bits of SHA-256 output, using the standard
/// SHA-256 initial value ([RFC 9858 Section 2.1]; truncation as in FIPS 180-4 Section 7).
///
/// This is not SHA-224, which uses a different initial value. It is only
/// meant for the LMS and LM-OTS modes in this crate and is not re-exported.
///
/// [RFC 9858 Section 2.1]: https://www.rfc-editor.org/rfc/rfc9858#section-2.1
#[allow(non_camel_case_types)]
#[derive(Clone, Debug, Default)]
pub struct Sha256_192(Sha256);

impl HashMarker for Sha256_192 {}

impl OutputSizeUser for Sha256_192 {
    type OutputSize = U24;
}

impl Update for Sha256_192 {
    fn update(&mut self, data: &[u8]) {
        Update::update(&mut self.0, data);
    }
}

impl FixedOutput for Sha256_192 {
    fn finalize_into(self, out: &mut Output<Self>) {
        out.copy_from_slice(&self.0.finalize()[..24]);
    }
}

#[cfg(test)]
mod tests {
    use super::Sha256_192;
    use digest::Digest;
    use hex_literal::hex;

    // RFC 9858 Section 2.1
    #[test]
    fn test_abc() {
        assert_eq!(
            Sha256_192::digest(b"abc").as_slice(),
            hex!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9c")
        );
    }
}
