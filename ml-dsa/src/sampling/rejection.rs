//! ML-DSA coefficient sampling from a caller-supplied byte string.
//!
//! [FIPS 204], Algorithms 14 and 30, read a little-endian 23-bit candidate
//! from each group of three bytes and retain candidates below 8,380,417.
//! AVX2 and NEON compact several accepted candidates at once. The scalar
//! tail preserves candidate order and handles the final input and output
//! fragments. Callers choose their byte source and its domain separation.
//! ML-DSA supplies SHAKE128 output and requests more bytes if fewer than
//! 256 coefficients have been accepted.
//!
//! [FIPS 204]: https://doi.org/10.6028/NIST.FIPS.204

use crate::{
    algebra::{BaseField, Elem},
    param::Eta,
};
use module_lattice::Field;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[path = "rejection/avx2.rs"]
mod avx2;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
cpufeatures::new!(avx2_cpuid, "avx2", "popcnt");

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
#[path = "rejection/neon.rs"]
mod neon;

/// Append accepted candidates from `bytes` to `coeffs[n..]`, returning the
/// total accepted count, including the original `n` coefficients
/// (FIPS 204, Algorithm 30, steps 5-11).
///
/// Each complete three-byte group supplies one candidate. Its high bit is
/// discarded, and the remaining 23 bits are accepted exactly when below
/// the ML-DSA modulus. Accepted coefficients retain their input order.
/// Trailing groups of one or two bytes are ignored.
///
/// Slots before `n` remain unchanged. If the returned count is `m`, the newly
/// accepted coefficients in `coeffs[n..m]` are canonical field elements.
/// Slots at or past `m` are scratch storage and may contain rejected candidates
/// greater than or equal to the modulus. Overwrite or reduce these values before
/// using them in field arithmetic or coefficient encoding. The scratch tail can
/// be passed unchanged to another call with `n = m`.
///
/// # Panics
///
/// Panics if `n` exceeds 256.
#[must_use]
#[allow(
    unused_mut,
    reason = "SIMD backends update the accepted count when enabled"
)]
pub(super) fn rej_ntt_coeffs(coeffs: &mut [Elem; 256], mut n: usize, bytes: &[u8]) -> usize {
    assert!(n <= coeffs.len(), "coefficient count exceeds output length");

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let bytes = if avx2_cpuid::get() {
        #[allow(unsafe_code)]
        // SAFETY: AVX2 and POPCNT support was detected above.
        let (new_n, consumed) = unsafe { avx2::rej_ntt_coeffs(coeffs, n, bytes) };
        n = new_n;
        &bytes[consumed..]
    } else {
        bytes
    };

    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))]
    let bytes = {
        let (new_n, consumed) = neon::rej_ntt_coeffs(coeffs, n, bytes);
        n = new_n;
        &bytes[consumed..]
    };

    rej_ntt_coeffs_portable(coeffs, n, bytes)
}

/// Append the coefficients of leading four-byte groups of `bytes` to
/// `coeffs[n..]` where a SIMD backend is available, returning the new count
/// and the number of bytes consumed (FIPS 204, Algorithm 31, steps 4-16).
///
/// The caller completes the filter from `bytes[consumed..]`. Slots at or past
/// the returned count may contain rejected candidates.
#[allow(unused_variables, reason = "only SIMD backends read the input")]
pub(super) fn rej_bounded_coeffs_simd(
    coeffs: &mut [Elem; 256],
    n: usize,
    bytes: &[u8],
    eta: Eta,
) -> (usize, usize) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if n <= coeffs.len() && avx2_cpuid::get() {
        #[allow(unsafe_code)]
        // SAFETY: AVX2 and POPCNT support was detected above.
        return unsafe { avx2::rej_bounded_coeffs(coeffs, n, bytes, eta) };
    }

    (n, 0)
}

/// Complete the filter with individual three-byte candidates.
#[allow(
    clippy::chunks_exact_to_as_chunks,
    reason = "Keep the scalar tail's existing code generation during this extraction"
)]
#[inline]
fn rej_ntt_coeffs_portable(coeffs: &mut [Elem; 256], mut n: usize, bytes: &[u8]) -> usize {
    // Store each candidate and advance only when it lies below q. The
    // SIMD paths have consumed whole three-byte groups, so the remaining
    // input starts at exactly the next candidate. A rejected value remains
    // scratch storage outside the returned prefix, not a field operand.
    let mut chunks = bytes.chunks_exact(3);
    while n < coeffs.len() {
        let Some(chunk) = chunks.next() else {
            return n;
        };
        let z = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], 0]) & 0x7f_ffff;
        coeffs[n] = Elem::new(z);
        n += usize::from(z < BaseField::Q);
    }

    n
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Direct implementation of FIPS 204 Algorithms 14 and 30.
    fn reference(coeffs: &mut [Elem; 256], mut n: usize, bytes: &[u8]) -> usize {
        for chunk in bytes.as_chunks::<3>().0 {
            if n == 256 {
                break;
            }
            let z = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], 0]) & 0x7f_ffff;
            if z < BaseField::Q {
                coeffs[n] = Elem::new(z);
                n += 1;
            }
        }
        n
    }

    fn check(bytes: &[u8], start: usize) {
        let mut expected = [Elem::new(42); 256];
        let expected_n = reference(&mut expected, start, bytes);
        for filter in [rej_ntt_coeffs, rej_ntt_coeffs_portable] {
            let mut coeffs = [Elem::new(42); 256];
            let n = filter(&mut coeffs, start, bytes);
            assert_eq!(n, expected_n, "len = {}, start = {start}", bytes.len());
            assert_eq!(
                coeffs[..n],
                expected[..n],
                "len = {}, start = {start}",
                bytes.len()
            );
        }
    }

    #[test]
    fn from_every_count() {
        // A deterministic byte fixture needs no XOF dependency. Downstream
        // ML-DSA tests separately check the complete SHAKE sampling pipeline.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let random: [u8; 840] = core::array::from_fn(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        });
        let mut rejected_heavy = random;
        for chunk in rejected_heavy.as_chunks_mut::<3>().0.iter_mut().step_by(2) {
            chunk[2] |= 0x7f;
            chunk[1] |= 0xe0;
        }
        let all_rejected = [0xffu8; 840];
        let all_accepted = [0x00u8; 840];

        for bytes in [
            &random[..],
            &rejected_heavy[..],
            &all_rejected[..],
            &all_accepted[..],
            &random[..168],
            &random[..3],
        ] {
            for start in 0..=256 {
                check(bytes, start);
            }
        }
    }

    #[test]
    fn from_every_mask() {
        for mask in 0u8..=u8::MAX {
            // Distinct accepted values make their order observable. The
            // high input bit must be discarded before testing the modulus.
            let mut bytes = [0u8; 32];
            for (lane, chunk) in (0..8).zip(bytes.as_chunks_mut::<3>().0) {
                let z = if mask & (1 << lane) != 0 {
                    BaseField::Q - 1 - lane
                } else {
                    BaseField::Q
                };
                chunk.copy_from_slice(&(z | (1 << 23)).to_le_bytes()[..3]);
            }

            // AVX2 loads 32 bytes and consumes 24. NEON loads 16 and
            // consumes 12. These lengths test both SIMD load boundaries
            // and leave one- or two-byte fragments for the scalar tail.
            bytes[24] = 1;
            bytes[27] = 2;
            for start in 0..=256 {
                for len in [27, 28, 31, 32] {
                    check(&bytes[..len], start);
                }
            }
        }
    }

    #[test]
    fn short_inputs_and_output_tails() {
        let mut bytes = [0u8; 64];
        for (i, chunk) in (0u32..).zip(bytes.as_chunks_mut::<3>().0) {
            let z = if i & 1 == 0 { i } else { BaseField::Q };
            chunk.copy_from_slice(&z.to_le_bytes()[..3]);
        }
        for start in [0, 248, 249, 252, 253, 255, 256] {
            for len in 0..=bytes.len() {
                check(&bytes[..len], start);
            }
        }
    }

    #[test]
    #[should_panic(expected = "coefficient count exceeds output length")]
    fn rejects_invalid_start() {
        let _ = rej_ntt_coeffs(&mut [Elem::new(0); 256], 257, &[]);
    }
}
