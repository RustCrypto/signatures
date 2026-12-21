//! Recover partial secret shares for threshold signing

use crate::ml_dsa::algebra::NttVector;
use crate::ml_dsa::{MlDsaParams, ParameterSet};
use crate::thml_dsa::{SigningError, ThresholdParams, ThresholdSigningKey};

type ShareVectors<P> = (
    NttVector<<P as ParameterSet>::L>,
    NttVector<<P as ParameterSet>::K>,
);

/// Recover partial secret for the active signer set
/// Uses hardcoded sharing patterns from Go implementation
pub fn recover_share<P: MlDsaParams>(
    sk: &ThresholdSigningKey<P>,
    active_signers: u8,
    params: &ThresholdParams,
) -> Result<ShareVectors<P>, SigningError> {
    // Base case: when the party has only one share to use
    if params.T == 1 || params.T == params.N {
        let share = sk
            .shares
            .values()
            .next()
            .ok_or(SigningError::RecoverMissingBaseShare)?;
        return Ok((share.s1_hat.clone(), share.s2_hat.clone()));
    }

    // Get hardcoded sharing pattern for this (T, N) combination
    let sharing = get_sharing_pattern(params.T, params.N)?;

    // Compute permutation to map active signers to pattern
    let perm = compute_permutation(sk.id, active_signers, params.N);

    // Find current index in the permutation
    let current_index = find_current_index(sk.id, active_signers, params.N);

    if current_index >= sharing.len() {
        return Err(SigningError::RecoverInvalidSharingIndex);
    }

    let mut s1_hat = NttVector::<P::L>::default();
    let mut s2_hat = NttVector::<P::K>::default();

    // Apply sharing pattern for current index
    for &u in &sharing[current_index] {
        // Translate the share index u to the permuted share index u_
        let u_permuted = apply_permutation(u, &perm);

        // Get the share if it exists
        if let Some(share) = sk.shares.get(&u_permuted) {
            s1_hat = &s1_hat + &share.s1_hat;
            s2_hat = &s2_hat + &share.s2_hat;
        }
    }

    Ok((s1_hat, s2_hat))
}

/// Get hardcoded sharing patterns for (T, N) combinations
/// Patterns are computed in params/recover.py (from Go implementation)
fn get_sharing_pattern(T: u8, N: u8) -> Result<Vec<Vec<u8>>, SigningError> {
    let pattern = match (T, N) {
        (2, 3) => vec![vec![3, 5], vec![6]],
        (2, 4) => vec![vec![11, 13], vec![7, 14]],
        (3, 4) => vec![vec![3, 9], vec![6, 10], vec![12, 5]],
        (2, 5) => vec![vec![27, 29, 23], vec![30, 15]],
        (3, 5) => vec![vec![25, 11, 19, 13], vec![7, 14, 22, 26], vec![28, 21]],
        (4, 5) => vec![vec![3, 9, 17], vec![6, 10, 18], vec![12, 5, 20], vec![24]],
        (2, 6) => vec![vec![61, 47, 55], vec![62, 31, 59]],
        (3, 6) => vec![
            vec![27, 23, 43, 57, 39],
            vec![51, 58, 46, 30, 54],
            vec![45, 53, 29, 15, 60],
        ],
        (4, 6) => vec![
            vec![19, 13, 35, 7, 49],
            vec![42, 26, 38, 50, 22],
            vec![52, 21, 44, 28, 37],
            vec![25, 11, 14, 56, 41],
        ],
        (5, 6) => vec![
            vec![3, 5, 33],
            vec![6, 10, 34],
            vec![12, 20, 36],
            vec![9, 24, 40],
            vec![48, 17, 18],
        ],
        _ => return Err(SigningError::UnsupportedParameters),
    };
    Ok(pattern)
}

/// Compute permutation to map active signers to pattern positions
/// Active signers go to positions [0..T), inactive to [T..N)
fn compute_permutation(_current_id: u8, active_signers: u8, N: u8) -> Vec<u8> {
    let mut perm = vec![0u8; N as usize];
    let mut i1 = 0;
    let mut i2 = active_signers.count_ones() as usize;

    for j in 0..N {
        if (active_signers & (1 << j)) != 0 {
            perm[i1] = j;
            i1 += 1;
        } else {
            perm[i2] = j;
            i2 += 1;
        }
    }

    perm
}

/// Find the current party's index in the permutation
fn find_current_index(current_id: u8, active_signers: u8, N: u8) -> usize {
    let mut index = 0;
    for j in 0..N {
        if j == current_id {
            break;
        }
        if (active_signers & (1 << j)) != 0 {
            index += 1;
        }
    }
    index
}

/// Apply permutation to a share index (bitmask)
/// Translates share index u to permuted share index u_
fn apply_permutation(u: u8, perm: &[u8]) -> u8 {
    let mut u_permuted = 0u8;
    for (i, &p) in perm.iter().enumerate() {
        if (u & (1 << i)) != 0 {
            u_permuted |= 1 << p;
        }
    }
    u_permuted
}
