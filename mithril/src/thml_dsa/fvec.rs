//! FVec - Float vector type for threshold ML-DSA operations.
//!
//! This module provides a float64-based vector type used for hyperball sampling
//! and rejection sampling in the threshold signing protocol.
use crate::ml_dsa::algebra::{BaseField, Elem, Field, Vector};
use crate::MlDsaParams;
use hybrid_array::typenum::Unsigned;

const N: usize = 256;

pub struct FVec<P: MlDsaParams> {
    pub data: Vec<f64>,
    _marker: core::marker::PhantomData<P>,
}

impl<P: MlDsaParams> FVec<P> {
    pub fn new() -> Self {
        let len = N * (P::L::USIZE + P::K::USIZE);
        Self {
            data: vec![0.0; len],
            _marker: core::marker::PhantomData,
        }
    }

    /// v = w + u
    pub fn add(&mut self, w: &Self, u: &Self) {
        for i in 0..self.data.len() {
            self.data[i] = w.data[i] + u.data[i];
        }
    }

    /// v = [s1 s2] - Convert from raw coefficient arrays
    #[allow(
        clippy::wrong_self_convention,
        reason = "preserve the upstream API during the initial import"
    )]
    pub fn from_vecs(&mut self, s1: &[[u32; N]], s2: &[[u32; N]]) {
        let l_size = P::L::USIZE;
        let k_size = P::K::USIZE;
        let q = BaseField::Q as i32;

        for i in 0..(l_size + k_size) {
            for j in 0..N {
                let mut u: i32 = if i < l_size {
                    s1[i][j] as i32
                } else {
                    s2[i - l_size][j] as i32
                };

                // center mod Q
                u += q / 2;
                let t = u - q;
                u = t + ((t >> 31) & q);
                u -= q / 2;

                self.data[i * N + j] = u as f64;
            }
        }
    }

    /// Round back into raw s1, s2 arrays
    pub fn round(&self, s1: &mut [[u32; N]], s2: &mut [[u32; N]]) {
        let l_size = P::L::USIZE;
        let k_size = P::K::USIZE;
        let q = BaseField::Q as i64;

        for i in 0..(l_size + k_size) {
            for j in 0..N {
                let mut u = self.data[i * N + j].round() as i64;

                // add Q if negative
                if u < 0 {
                    u += q;
                }

                if i < l_size {
                    s1[i][j] = u as u32;
                } else {
                    s2[i - l_size][j] = u as u32;
                }
            }
        }
    }

    /// Create FVec from Vector<L> and Vector<K> (mirrors Go's FVec.From)
    pub fn from_vectors(s1: &Vector<P::L>, s2: &Vector<P::K>) -> Self {
        let l_size = P::L::USIZE;
        let k_size = P::K::USIZE;
        let q = BaseField::Q as i32;
        let mut data = vec![0.0; N * (l_size + k_size)];

        for i in 0..(l_size + k_size) {
            for j in 0..N {
                // Get coefficient from the appropriate vector
                let coeff: u32 = if i < l_size {
                    s1.0[i].0[j].0
                } else {
                    s2.0[i - l_size].0[j].0
                };

                let mut u = coeff as i32;

                // Center mod Q to [-Q/2, Q/2]
                u += q / 2;
                let t = u - q;
                u = t + ((t >> 31) & q);
                u -= q / 2;

                data[i * N + j] = u as f64;
            }
        }

        Self {
            data,
            _marker: core::marker::PhantomData,
        }
    }

    /// Round back to Vector<L> and Vector<K> (mirrors Go's FVec.Round)
    pub fn round_to_vectors(&self) -> (Vector<P::L>, Vector<P::K>) {
        let l_size = P::L::USIZE;
        let k_size = P::K::USIZE;
        let q = BaseField::Q as i64;

        let mut s1 = Vector::<P::L>::default();
        let mut s2 = Vector::<P::K>::default();

        for i in 0..(l_size + k_size) {
            for j in 0..N {
                let mut u = self.data[i * N + j].round() as i64;

                // Add Q if negative
                if u < 0 {
                    u += q;
                }

                if i < l_size {
                    s1.0[i].0[j] = Elem::new(u as u32);
                } else {
                    s2.0[i - l_size].0[j] = Elem::new(u as u32);
                }
            }
        }

        (s1, s2)
    }

    /// Create from hyperball sample output (samples is already in correct [L*N, K*N] format)
    pub fn from_hyperball_sample(samples: &[f64]) -> Self {
        let expected_len = N * (P::L::USIZE + P::K::USIZE);
        assert_eq!(
            samples.len(),
            expected_len,
            "Sample length mismatch: expected {}, got {}",
            expected_len,
            samples.len()
        );

        Self {
            data: samples.to_vec(),
            _marker: core::marker::PhantomData,
        }
    }

    /// Split into r (VecL-sized) and e (VecK-sized) float components
    pub fn split(&self) -> (Vec<f64>, Vec<f64>) {
        let l_size = P::L::USIZE * N;
        let r = self.data[..l_size].to_vec();
        let e = self.data[l_size..].to_vec();
        (r, e)
    }

    /// ||v||₂ > r  ?  (with nu-scaling on L part)
    pub fn excess(&self, r: f64, nu: f64) -> bool {
        let l_size = P::L::USIZE;
        let k_size = P::K::USIZE;

        let mut sq = 0.0;

        for i in 0..(l_size + k_size) {
            for j in 0..N {
                let val = self.data[i * N + j];
                if i < l_size {
                    sq += val * val / (nu * nu);
                } else {
                    sq += val * val;
                }
            }
        }

        sq > r * r
    }
}

impl<P: MlDsaParams> Default for FVec<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: MlDsaParams> Clone for FVec<P> {
    fn clone(&self) -> Self {
        Self {
            data: self.data.clone(),
            _marker: core::marker::PhantomData,
        }
    }
}
