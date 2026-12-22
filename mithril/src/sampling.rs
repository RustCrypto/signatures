//! FIPS 204 sampling operations needed for individual shares and commitments.

use hybrid_array::Array;
use module_lattice::{ArraySize, Truncate};

use crate::algebra::{
    BaseField, Elem, Field, Int, NttMatrix, NttPolynomial, NttVector, Polynomial, Vector,
};
use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake128, Shake256,
};

// Algorithm 13 BytesToBits
fn bit_set(z: &[u8], i: usize) -> bool {
    let bit_index = i & 0x07;
    let byte_index = i >> 3;
    z[byte_index] & (1 << bit_index) != 0
}

// Algorithm 14 CoeffFromThreeBytes
fn coeff_from_three_bytes(b: [u8; 3]) -> Option<Elem> {
    let b0: Int = b[0].into();
    let b1: Int = b[1].into();
    let b2: Int = b[2].into();

    let b2p = if b2 > 127 { b2 - 128 } else { b2 };

    let z = (b2p << 16) + (b1 << 8) + b0;
    (z < BaseField::Q).then_some(Elem::new(z))
}

// Algorithm 15 CoeffFromHalfByte
fn coeff_from_half_byte(b: u8, eta: u32) -> Option<Elem> {
    match eta {
        2 if b < 15 => {
            let b = Int::from(match b {
                b if b < 5 => b,
                b if b < 10 => b - 5,
                _ => b - 10,
            });

            if b <= 2 {
                Some(Elem::new(2 - b))
            } else {
                Some(-Elem::new(b - 2))
            }
        }
        4 if b < 9 => {
            let b = Int::from(b);
            if b <= 4 {
                Some(Elem::new(4 - b))
            } else {
                Some(-Elem::new(b - 4))
            }
        }
        _ => None,
    }
}

fn coeffs_from_byte(z: u8, eta: u32) -> (Option<Elem>, Option<Elem>) {
    (
        coeff_from_half_byte(z & 0x0F, eta),
        coeff_from_half_byte(z >> 4, eta),
    )
}

// Algorithm 29 SampleInBall
pub(crate) fn sample_in_ball(rho: &[u8], tau: usize) -> Polynomial {
    const ONE: Elem = Elem::new(1);
    const MINUS_ONE: Elem = Elem::new(BaseField::Q - 1);

    let mut c = Polynomial::default();
    let mut ctx = Shake256::default().chain(rho).finalize_xof();

    let mut s = [0u8; 8];
    ctx.read(&mut s);

    // h = bytes_to_bits(s)
    let mut j = [0u8];
    for i in (256 - tau)..256 {
        ctx.read(&mut j);
        while usize::from(j[0]) > i {
            ctx.read(&mut j);
        }

        let j = usize::from(j[0]);
        c.0[i] = c.0[j];
        c.0[j] = if bit_set(&s, i + tau - 256) {
            MINUS_ONE
        } else {
            ONE
        };
    }

    c
}

/// FIPS 204, Algorithm 30. A[row, column] uses the column byte first.
/// Read a full SHAKE128 rate block so each read covers 56 complete
/// three-byte candidates, with no partial candidate between blocks.
fn rej_ntt_poly(rho: &[u8], row: u8, column: u8) -> NttPolynomial {
    let mut reader = Shake128::default()
        .chain(rho)
        .chain([column, row])
        .finalize_xof();
    let mut a = NttPolynomial::default();
    let mut filled = 0;

    // Each accepted 23-bit integer below q contributes one NTT value.
    // Discarding the end of the last block is safe because each matrix
    // entry has its own independently seeded reader.
    loop {
        let mut block = [0u8; 168];
        reader.read(&mut block);
        for &bytes in block.as_chunks::<3>().0 {
            if let Some(x) = coeff_from_three_bytes(bytes) {
                a.0[filled] = x;
                filled += 1;
                if filled == a.0.len() {
                    return a;
                }
            }
        }
    }
}

/// FIPS 204, Algorithm 31. Each nonce selects one polynomial in a
/// subset's secret vector. Read a SHAKE256 rate block at a time, keeping
/// the original low-nibble-first order even across rejection boundaries.
fn rej_bounded_poly(rho: &[u8], eta: u32, nonce: u16) -> Polynomial {
    let mut reader = Shake256::default()
        .chain(rho)
        .chain(nonce.to_le_bytes())
        .finalize_xof();
    let mut a = Polynomial::default();
    let mut filled = 0;

    loop {
        let mut block = [0u8; 136];
        reader.read(&mut block);
        for byte in block {
            let (low, high) = coeffs_from_byte(byte, eta);
            for x in [low, high].into_iter().flatten() {
                a.0[filled] = x;
                filled += 1;
                if filled == a.0.len() {
                    return a;
                }
            }
        }
    }
}

// Algorithm 32 ExpandA
/// Expands a seed ρ into the public matrix A in NTT domain.
pub(crate) fn expand_a<K: ArraySize, L: ArraySize>(rho: &[u8]) -> NttMatrix<K, L> {
    NttMatrix::new(Array::from_fn(|r| {
        NttVector::new(Array::from_fn(|s| {
            rej_ntt_poly(rho, Truncate::truncate(r), Truncate::truncate(s))
        }))
    }))
}

/// FIPS 204, Algorithm 33, ExpandS. The two vectors use consecutive
/// nonces starting at 0 and L, respectively, for each subset's seed.
pub(crate) fn expand_s<K: ArraySize>(rho: &[u8], eta: u32, base: usize) -> Vector<K> {
    assert!(matches!(eta, 2 | 4), "unsupported ML-DSA eta");
    Vector::new(Array::from_fn(|r| {
        let r = Truncate::truncate(r + base);
        rej_bounded_poly(rho, eta, r)
    }))
}

#[cfg(test)]
#[allow(clippy::as_conversions)]
#[allow(clippy::cast_possible_truncation)]
mod test {
    use super::*;
    use hybrid_array::typenum::{U16, U256};

    fn max_abs_1(p: &Polynomial) -> bool {
        p.0.iter()
            .all(|x| x.0 == 0 || x.0 == 1 || x.0 == BaseField::Q - 1)
    }

    fn hamming_weight(p: &Polynomial) -> usize {
        p.0.iter().filter(|x| x.0 != 0).count()
    }

    // Verify that SampleInBall returns a polynomial with the following properties:
    //   a. All coefficients are from {-1, 0, 1}
    //   b. Hamming weight is exactly tau
    //
    // Use 256 different seeds for each supported weight.
    #[test]
    fn test_sample_in_ball() {
        for tau in 1..65 {
            for seed in 0_usize..256 {
                let rho = ((tau as u16) << 8) + (seed as u16);
                let p = sample_in_ball(&rho.to_be_bytes(), tau);
                assert_eq!(hamming_weight(&p), tau);
                assert!(max_abs_1(&p));
            }
        }
    }

    // RejNTTPoly accepts only canonical field elements.
    #[test]
    fn test_rej_ntt_poly() {
        let sample: Array<Array<Elem, U256>, U16> = Array::from_fn(|i| {
            let i = i as u8;
            let rho = [i; 32];
            rej_ntt_poly(&rho, i, i + 1).0
        });

        let sample = sample.as_flattened();

        let all_in_range = sample.iter().all(|x| x.0 < BaseField::Q);
        assert!(all_in_range);
    }

    #[test]
    fn test_sample_cbd() {
        let rho = [0; 32];

        // Eta = 2
        let sample = rej_bounded_poly(&rho, 2, 0).0;
        let all_in_range = sample.iter().map(|x| *x + Elem::new(2)).all(|x| x.0 < 5);
        assert!(all_in_range);

        // Eta = 4
        let sample = rej_bounded_poly(&rho, 4, 0).0;
        let all_in_range = sample.iter().map(|x| *x + Elem::new(4)).all(|x| x.0 < 9);
        assert!(all_in_range);
    }
}
