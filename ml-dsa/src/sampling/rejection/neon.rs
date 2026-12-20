//! Algorithm 14 `CoeffFromThreeBytes` over a SHAKE128 buffer with NEON intrinsics.
//!
//! Four candidates are compared with `q` at once and the accepted ones are moved to the front
//! of the vector through a table, as the AVX2 path does with eight.

use super::{BaseField, Elem};
use core::arch::aarch64::{
    vaddvq_u32, vandq_u32, vcltq_u32, vdupq_n_u32, vld1q_u8, vld1q_u32, vqtbl1q_u8,
    vreinterpretq_u8_u32, vreinterpretq_u32_u8, vst1q_u32,
};
use module_lattice::Field;

/// The index of no byte, for which a table lookup gives zero.
const ZERO: u8 = 0xff;

/// The bytes of each 32-bit lane, three per candidate.
const SPREAD: [u8; 16] = {
    let mut table = [ZERO; 16];
    let (mut byte, mut n) = (0, 0);
    while n < 16 {
        if n & 3 != 3 {
            table[n] = byte;
            byte += 1;
        }
        n += 1;
    }
    table
};

/// For each set of accepted lanes, the indices of their bytes in ascending order.
const COMPACT: [[u8; 16]; 16] = {
    let mut table = [[ZERO; 16]; 16];
    let mut mask = 0;
    while mask < 16 {
        let (mut byte, mut n) = (0, 0);
        while byte < 16 {
            if mask >> (byte >> 2) & 1 == 1 {
                table[mask][n] = byte;
                n += 1;
            }
            byte += 1;
        }
        mask += 1;
    }
    table
};

/// The mask bit of each lane and, 16 bits above it, a one for the count of accepted lanes.
const LANE_BITS: [u32; 4] = [0x1_0001, 0x1_0002, 0x1_0004, 0x1_0008];

/// Appends the accepted candidates of `bytes` four at a time to `coeffs[n..]` while at least
/// four coefficient slots and 16 readable bytes remain. Returns `(new_n, bytes_consumed)`.
///
/// May write zeros into `coeffs[new_n..new_n + 4]`.
#[allow(unsafe_code, reason = "NEON is part of the target")]
pub(super) fn rej_ntt_coeffs(coeffs: &mut [Elem; 256], n: usize, bytes: &[u8]) -> (usize, usize) {
    // SAFETY: this module is compiled only with NEON in the target features.
    unsafe { rej_ntt_coeffs_neon(coeffs, n, bytes) }
}

#[target_feature(enable = "neon")]
#[allow(unsafe_code, reason = "SIMD loads and stores")]
#[allow(
    clippy::as_conversions,
    reason = "a four-bit mask and a count of at most four"
)]
fn rej_ntt_coeffs_neon(coeffs: &mut [Elem; 256], mut n: usize, bytes: &[u8]) -> (usize, usize) {
    // SAFETY: `SPREAD` is 16 bytes.
    let spread = unsafe { vld1q_u8(SPREAD.as_ptr()) };
    // SAFETY: `LANE_BITS` is four 32-bit values.
    let lane_bits = unsafe { vld1q_u32(LANE_BITS.as_ptr()) };
    let low_23_bits = vdupq_n_u32(0x7f_ffff);
    let q = vdupq_n_u32(BaseField::Q);

    // A step loads 16 bytes and consumes 12, so it runs only while 16 bytes remain and leaves
    // at least four to the scalar loop.
    let mut rest = bytes;
    while n + 4 <= coeffs.len() {
        let Some(chunk) = rest.first_chunk::<16>() else {
            break;
        };
        // SAFETY: `chunk` is a reference to 16 bytes inside `bytes`.
        let raw = unsafe { vld1q_u8(chunk.as_ptr()) };
        let z = vandq_u32(vreinterpretq_u32_u8(vqtbl1q_u8(raw, spread)), low_23_bits);
        let below_q = vaddvq_u32(vandq_u32(vcltq_u32(z, q), lane_bits));

        // The candidates come from the public seed `rho`, so the accepted lanes may select a
        // table entry.
        let order = &COMPACT[below_q as usize & 0xf];
        // SAFETY: a table entry is 16 bytes.
        let order = unsafe { vld1q_u8(order.as_ptr()) };
        let front = vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(z), order));
        let mut out = [0u32; 4];
        // SAFETY: `out` holds four 32-bit lanes.
        unsafe { vst1q_u32(out.as_mut_ptr(), front) };
        // The loop condition keeps the four slots from `n` inside `coeffs`.
        for (slot, val) in coeffs[n..n + 4].iter_mut().zip(out) {
            *slot = Elem::new(val);
        }
        n += below_q as usize >> 16;
        rest = &rest[12..];
    }

    (n, bytes.len() - rest.len())
}
