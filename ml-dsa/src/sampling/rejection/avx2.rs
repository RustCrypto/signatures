//! Algorithm 14 `CoeffFromThreeBytes` over a SHAKE128 buffer with AVX2 intrinsics.
//!
//! Eight candidates are compared with `q` at once and the accepted ones are moved to the front
//! of the vector through a table, as the reference AVX2 implementation does.

use super::{BaseField, Elem};
use crate::param::Eta;
use core::arch::x86_64::{
    _mm_loadl_epi64, _mm256_add_epi32, _mm256_and_si256, _mm256_castsi256_ps, _mm256_cmpgt_epi32,
    _mm256_cvtepu8_epi32, _mm256_loadu_si256, _mm256_movemask_ps, _mm256_mullo_epi32,
    _mm256_permute4x64_epi64, _mm256_permutevar8x32_epi32, _mm256_set1_epi32, _mm256_setr_epi8,
    _mm256_setr_epi32, _mm256_shuffle_epi8, _mm256_srai_epi32, _mm256_srli_epi32,
    _mm256_srlv_epi32, _mm256_storeu_si256, _mm256_sub_epi32,
};
use module_lattice::Field;

/// For each set of accepted lanes, their indices in ascending order.
const COMPACT: [[u8; 8]; 256] = {
    let mut table = [[0; 8]; 256];
    let mut mask = 0;
    while mask < 256 {
        let (mut lane, mut n) = (0, 0);
        while lane < 8 {
            if mask >> lane & 1 == 1 {
                table[mask][n] = lane;
                n += 1;
            }
            lane += 1;
        }
        mask += 1;
    }
    table
};

/// Appends the accepted candidates of `bytes` eight at a time to `coeffs[n..]` while at least
/// eight coefficient slots and 32 readable bytes remain. Returns `(new_n, bytes_consumed)`.
///
/// May write rejected candidates into `coeffs[new_n..new_n + 8]`.
#[target_feature(enable = "avx2,popcnt")]
#[allow(unsafe_code, reason = "SIMD loads and stores")]
#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "an eight-bit mask and its bit count"
)]
pub(super) fn rej_ntt_coeffs(
    coeffs: &mut [Elem; 256],
    mut n: usize,
    bytes: &[u8],
) -> (usize, usize) {
    // Three bytes to each 32-bit lane, once the middle eight bytes are in both halves.
    let spread = _mm256_setr_epi8(
        0, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8, -1, 9, 10, 11, -1, //
        4, 5, 6, -1, 7, 8, 9, -1, 10, 11, 12, -1, 13, 14, 15, -1,
    );
    let low_23_bits = _mm256_set1_epi32(0x7f_ffff);
    let q = _mm256_set1_epi32(BaseField::Q.cast_signed());

    let mut offset = 0;
    while n + 8 <= coeffs.len() && offset + 32 <= bytes.len() {
        // SAFETY: the loop condition keeps all 32 loaded bytes inside `bytes`.
        let raw = unsafe { _mm256_loadu_si256(bytes.as_ptr().add(offset).cast()) };
        let raw = _mm256_permute4x64_epi64(raw, 0b10_01_01_00);
        let z = _mm256_and_si256(_mm256_shuffle_epi8(raw, spread), low_23_bits);
        let below_q = _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpgt_epi32(q, z)));
        let below_q = usize::from(below_q as u8);

        // SAFETY: a table entry is eight bytes.
        let order = unsafe { _mm_loadl_epi64(COMPACT[below_q].as_ptr().cast()) };
        let front = _mm256_permutevar8x32_epi32(z, _mm256_cvtepu8_epi32(order));
        let mut out = [0u32; 8];
        // SAFETY: `out` holds eight 32-bit lanes.
        unsafe { _mm256_storeu_si256(out.as_mut_ptr().cast(), front) };
        for (slot, val) in coeffs[n..n + 8].iter_mut().zip(out) {
            *slot = Elem::new(val);
        }
        n += below_q.count_ones() as usize;
        offset += 24;
    }

    (n, offset)
}

/// Appends the coefficients of the accepted half bytes of `bytes` (Algorithm 15), eight at a
/// time, to `coeffs[n..]` while at least eight coefficient slots and four bytes remain. Returns
/// `(new_n, bytes_consumed)`.
///
/// May write rejected candidates into `coeffs[new_n..new_n + 8]`. As in the portable code, only
/// which half bytes are rejected decides the memory accessed.
#[target_feature(enable = "avx2,popcnt")]
#[allow(unsafe_code, reason = "SIMD loads and stores")]
#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "an eight-bit mask and its bit count"
)]
pub(super) fn rej_bounded_coeffs(
    coeffs: &mut [Elem; 256],
    mut n: usize,
    bytes: &[u8],
    eta: Eta,
) -> (usize, usize) {
    let (bound, eta, is_reduced) = match eta {
        Eta::Two => (15, 2, true),
        Eta::Four => (9, 4, false),
    };
    let bound = _mm256_set1_epi32(bound);
    let eta = _mm256_set1_epi32(eta);
    let shifts = _mm256_setr_epi32(0, 4, 8, 12, 16, 20, 24, 28);
    let low_4_bits = _mm256_set1_epi32(0xf);
    let q = _mm256_set1_epi32(BaseField::Q.cast_signed());

    let mut offset = 0;
    let (words, _) = bytes.as_chunks::<4>();
    for word in words {
        if n + 8 > coeffs.len() {
            break;
        }
        // One half byte to each 32-bit lane.
        let word = _mm256_set1_epi32(i32::from_le_bytes(*word));
        let mut b = _mm256_and_si256(_mm256_srlv_epi32(word, shifts), low_4_bits);
        let accepted = _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpgt_epi32(bound, b)));
        let accepted = usize::from(accepted as u8);

        if is_reduced {
            // 205 / 2^10 rounds to b / 5 for b < 16.
            let fifth = _mm256_srli_epi32(_mm256_mullo_epi32(b, _mm256_set1_epi32(205)), 10);
            b = _mm256_sub_epi32(b, _mm256_mullo_epi32(fifth, _mm256_set1_epi32(5)));
        }
        // eta - b mod q
        let z = _mm256_sub_epi32(eta, b);
        let z = _mm256_add_epi32(z, _mm256_and_si256(q, _mm256_srai_epi32(z, 31)));

        // SAFETY: a table entry is eight bytes.
        let order = unsafe { _mm_loadl_epi64(COMPACT[accepted].as_ptr().cast()) };
        let front = _mm256_permutevar8x32_epi32(z, _mm256_cvtepu8_epi32(order));
        let mut out = [0u32; 8];
        // SAFETY: `out` holds eight 32-bit lanes.
        unsafe { _mm256_storeu_si256(out.as_mut_ptr().cast(), front) };
        for (slot, val) in coeffs[n..n + 8].iter_mut().zip(out) {
            *slot = Elem::new(val);
        }
        n += accepted.count_ones() as usize;
        offset += 4;
    }

    (n, offset)
}
