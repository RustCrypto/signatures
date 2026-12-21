use crate::ml_dsa::crypto::H;
use crate::ml_dsa::util::B64;
use crate::MlDsaParams;
use core::f64::consts::PI;
use hybrid_array::typenum::Unsigned;
use std::array::TryFromSliceError;

/// Sample a vector uniformly from the hyperball surface of given radius.
///
/// Uses SHAKE256 for randomness and Box-Muller transform for normal distribution.
/// The first `l_size * 256` components are scaled by `nu`.
///
/// Returns a `Vec<f64>` of length `(L + K) * 256` that can be directly used with
/// `FVec::from_hyperball_sample()`.
///
/// # Arguments
/// * `radius` - The radius of the hyperball
/// * `nu` - Scaling factor for the first L*N components
/// * `rhop` - 64-byte seed
/// * `nonce` - Nonce for domain separation
#[allow(
    clippy::manual_div_ceil,
    clippy::chunks_exact_to_as_chunks,
    reason = "preserve the upstream sampler during the initial import"
)]
pub fn sample_hyperball<P: MlDsaParams>(
    radius: f64,
    nu: f64,
    rhop: &B64,
    nonce: u16,
) -> Result<Vec<f64>, TryFromSliceError> {
    const N: usize = 256;

    let l_size = P::L::USIZE;
    let k_size = P::K::USIZE;

    let total_coeffs = N * (k_size + l_size);
    let num_samples = total_coeffs + 2; // +2 for Box–Muller pairing

    // SHAKE-256 setup
    let mut h = H::default()
        .absorb(b"H")
        .absorb(rhop.as_ref())
        .absorb(&nonce.to_le_bytes());

    // ( N * (k_size + l_size) + 2 ) * 8 is divisible by 16, so we can use chunks_exact
    let mut buf = vec![0u8; num_samples * 8];
    h.squeeze(&mut buf);

    let mut samples = vec![0.0f64; total_coeffs]; // N * (k_size + l_size)
    let mut sq = 0.0f64;

    // Iterate in exact 16-byte chunks (2×u64 per pair)
    for (pair_idx, chunk) in buf
        .chunks_exact(16)
        .take((total_coeffs + 1) / 2)
        .enumerate()
    {
        let (a, b) = chunk.split_at(8);

        let u1 = u64::from_le_bytes(a.try_into()?);
        let u2 = u64::from_le_bytes(b.try_into()?);

        // Convert to f64 in [0, 1)
        let to_unit = 1.0 / 2f64.powi(64);
        let mut f1 = (u1 as f64) * to_unit;
        let f2 = (u2 as f64) * to_unit;

        // Avoid log(0)
        if f1 <= 0.0 {
            f1 = f64::MIN_POSITIVE;
        }

        // Box–Muller transform
        let r = (-2.0 * f1.ln()).sqrt();
        let theta = 2.0 * PI * f2;

        let z1 = r * theta.cos();
        let z2 = r * theta.sin();

        let base = pair_idx * 2;

        if base < total_coeffs {
            // Apply nu scaling to first L*N components
            let scale = if base < N * l_size { nu } else { 1.0 };
            let v = z1 * scale;
            samples[base] = v;
            sq += v * v;
        }

        if base + 1 < total_coeffs {
            // Apply nu scaling to first L*N components
            let scale = if base + 1 < N * l_size { nu } else { 1.0 };
            let v = z2 * scale;
            samples[base + 1] = v;
            sq += v * v;
        }
    }

    // Normalize to the hyperball surface with given radius
    let factor = if sq > 0.0 { radius / sq.sqrt() } else { 0.0 };

    // Updates the samples to the hyperball surface with given radius
    for v in &mut samples {
        *v *= factor;
    }

    Ok(samples)
}

#[cfg(test)]
#[allow(clippy::as_conversions)]
#[allow(clippy::cast_possible_truncation)]
mod test {
    use super::*;
    use crate::ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
    use statrs::distribution::{ContinuousCDF, Normal};

    #[test]
    fn sample_hyperball_runs() {
        // Just test that the function runs without panicking
        let _ = sample_hyperball::<MlDsa44>(1.0, 1.0, &B64::default(), 0);
    }

    #[test]
    fn test_sample_hyperball_length() {
        const N: usize = 256;

        // Test MlDsa44: K=4, L=4
        let samples = sample_hyperball::<MlDsa44>(1.0, 1.0, &B64::default(), 0).unwrap();
        let expected_len = N * (4 + 4);
        assert_eq!(
            samples.len(),
            expected_len,
            "MlDsa44: expected {} samples, got {}",
            expected_len,
            samples.len()
        );

        // Test MlDsa65: K=5, L=5
        let samples = sample_hyperball::<MlDsa65>(1.0, 1.0, &B64::default(), 0).unwrap();
        let expected_len = N * (6 + 5);
        assert_eq!(
            samples.len(),
            expected_len,
            "MlDsa65: expected {} samples, got {}",
            expected_len,
            samples.len()
        );

        // Test MlDsa87: K=6, L=5
        let samples = sample_hyperball::<MlDsa87>(1.0, 1.0, &B64::default(), 0).unwrap();
        let expected_len = N * (8 + 7);
        assert_eq!(
            samples.len(),
            expected_len,
            "MlDsa87: expected {} samples, got {}",
            expected_len,
            samples.len()
        );
    }

    #[test]
    fn test_sample_hyperball_radius() {
        const TEST_RADIUS: f64 = 2.5;
        const TOLERANCE: f64 = 1e-10;

        let samples = sample_hyperball::<MlDsa44>(TEST_RADIUS, 1.0, &B64::default(), 0).unwrap();

        // Check that the samples lie on the hyperball surface (within tolerance)
        let squared_norm: f64 = samples.iter().map(|&x| x * x).sum();
        let actual_radius = squared_norm.sqrt();

        assert!(
            (actual_radius - TEST_RADIUS).abs() < TOLERANCE,
            "Samples should lie on hyperball of radius {}, got {}",
            TEST_RADIUS,
            actual_radius
        );
    }

    #[test]
    fn test_sample_hyperball_isotropy() {
        // Kolmogorov-Smirnov for normality over a random direction vector u
        const NUM_SAMPLES: usize = 10000;
        const N: usize = 256; // polynomial degree
        const L: usize = 4;
        const K: usize = 4;
        const DIM: usize = N * (L + K);
        const KS_ALPHA_005: f64 = 1.36; // KS test constant

        let radius = 1.0;

        // Fixed random direction u
        let mut u = vec![0.0f64; DIM];
        for (i, v) in u.iter_mut().enumerate() {
            *v = ((i * 7919 + 17) % 1000) as f64 - 500.0;
        }
        let norm = u.iter().map(|x| x * x).sum::<f64>().sqrt();
        for v in &mut u {
            *v /= norm;
        }

        // Collect projections
        let mut projections = Vec::with_capacity(NUM_SAMPLES);
        for i in 0..NUM_SAMPLES {
            let rhop = B64::from([i as u8; 64]);
            let x = sample_hyperball::<MlDsa44>(radius, 1.0, &rhop, (i % 65536) as u16).unwrap();

            // project onto u
            let dot = x.iter().zip(&u).map(|(a, b)| a * b).sum::<f64>();
            // normalize to unit variance
            projections.push(dot * (DIM as f64).sqrt() / radius);
        }

        // KS test against standard normal
        projections.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let normal = Normal::new(0.0, 1.0).unwrap();
        let n = projections.len();

        let mut d: f64 = 0.0;
        for (i, &x) in projections.iter().enumerate() {
            let emp_cdf = (i as f64 + 1.0) / n as f64;
            let model_cdf = normal.cdf(x);
            d = d.max((emp_cdf - model_cdf).abs());
            d = d.max((model_cdf - i as f64 / n as f64).abs());
        }

        let threshold = KS_ALPHA_005 / (n as f64).sqrt();
        assert!(
            d < threshold,
            "Isotropy KS test failed: D = {}, threshold = {}",
            d,
            threshold
        );
    }
}
