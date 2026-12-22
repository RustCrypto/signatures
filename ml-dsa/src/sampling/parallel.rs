//! Algorithms 30, 31 and 34 on as many SHAKE instances as the Keccak backend permutes at once.

use super::{expand_mask_xof, rej_bounded_coeffs, rej_bounded_poly, rej_ntt_coeffs, rej_ntt_poly};
use crate::{
    algebra::Elem,
    param::{Eta, MaskSamplingSize},
};
use core::marker::PhantomData;
use hybrid_array::Array;
use keccak::{Backend, BackendClosure, Keccak, ParFn1600, ParState1600};
#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

const SHAKE128_RATE: usize = 168;
const SHAKE256_RATE: usize = 136;

/// The coefficients of a polynomial and the two bytes following the seed in its XOF input.
pub(super) type Entry<'a> = (&'a mut [Elem; 256], [u8; 2]);

type Batch<'a, B> = Array<Option<Entry<'a>>, <B as Backend>::ParSize1600>;

/// A rejection or mask sampler over an XOF of `seed || nonce`.
pub(super) trait Sampler {
    /// The XOF block size in bytes.
    const RATE: usize;

    /// Samples one polynomial from one XOF instance.
    fn sample(seed: &[u8], entry: Entry<'_>);

    /// Samples one polynomial per lane.
    ///
    /// `seed` must be shorter than `RATE - 2` bytes.
    fn sample_batch<B: Backend>(seed: &[u8], batch: &mut Batch<'_, B>);
}

/// Samples every entry, in batches where the Keccak backend permutes several states at once.
pub(super) fn sample<'a, S: Sampler>(seed: &[u8], entries: impl Iterator<Item = Entry<'a>>) {
    struct Sample<'s, S, I> {
        seed: &'s [u8],
        entries: I,
        sampler: PhantomData<S>,
    }

    impl<'a, S: Sampler, I: Iterator<Item = Entry<'a>>> BackendClosure for Sample<'_, S, I> {
        fn call_once<B: Backend>(mut self) {
            let is_batchable = self.seed.len() + 2 < S::RATE;

            loop {
                let mut batch: Batch<'_, B> = Array::from_fn(|_| self.entries.next());
                match batch.as_mut_slice() {
                    [] | [None, ..] => break,
                    [Some(_), Some(_), ..] if is_batchable => {
                        S::sample_batch::<B>(self.seed, &mut batch);
                    }
                    _ => {
                        for entry in batch.iter_mut().filter_map(Option::take) {
                            S::sample(self.seed, entry);
                        }
                    }
                }
            }
        }
    }

    Keccak::new().with_backend(Sample {
        seed,
        entries: entries.fuse(),
        sampler: PhantomData::<S>,
    });
}

/// SHAKE instances after their input, with blocks of `RATE` bytes.
struct Shake<B: Backend, const RATE: usize> {
    states: ParState1600<B>,
    permute: ParFn1600<B>,
}

impl<B: Backend, const RATE: usize> Shake<B, RATE> {
    /// Absorbs `seed || nonce` into the state of each lane. A lane without an entry absorbs a
    /// zero nonce.
    ///
    /// # Panics
    /// If `seed` is not shorter than `RATE - 2` bytes.
    fn new(seed: &[u8], batch: &Batch<'_, B>) -> Self {
        const { assert!(RATE <= 200 && RATE.is_multiple_of(8)) };
        assert!(seed.len() + 2 < RATE);

        // The instances differ only in the nonce, which follows the seed.
        let mut block = [0u8; 200];
        block[..seed.len()].copy_from_slice(seed);
        block[seed.len() + 2] = 0x1f;
        block[RATE - 1] ^= 0x80;
        #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
        let mut shared: [u64; 25] = core::array::from_fn(|i| {
            u64::from_le_bytes(core::array::from_fn(|j| block[8 * i + j]))
        });
        #[cfg(feature = "zeroize")]
        block[..].zeroize();

        let mut states: ParState1600<B> = Array::from_fn(|_| [0; 25]);
        for (state, entry) in states.iter_mut().zip(batch) {
            *state = shared;
            let nonce = entry.as_ref().map_or([0; 2], |(_, nonce)| *nonce);
            for (i, byte) in (seed.len()..).zip(nonce) {
                state[i >> 3] ^= u64::from(byte) << ((i & 7) << 3);
            }
        }
        #[cfg(feature = "zeroize")]
        shared[..].zeroize();

        Self {
            states,
            permute: B::get_par_f1600(),
        }
    }

    /// Fills each output with the next bytes of its instance.
    ///
    /// Discards the rest of the last block, so only a multiple of `RATE` bytes can be continued.
    fn squeeze<T: AsMut<[u8]>>(&mut self, outputs: &mut Array<T, B::ParSize1600>) {
        let len = outputs.iter_mut().map(|x| x.as_mut().len()).max();
        for index in 0..len.unwrap_or(0).div_ceil(RATE) {
            (self.permute)(&mut self.states);

            for (output, state) in outputs.iter_mut().zip(&self.states) {
                if let Some(block) = output.as_mut().chunks_mut(RATE).nth(index) {
                    // Whole words have a constant size, so their copies stay inline.
                    let (words, rest) = block.as_chunks_mut::<8>();
                    for (bytes, word) in words.iter_mut().zip(state) {
                        *bytes = word.to_le_bytes();
                    }
                    if let Some(word) = state.get(words.len()) {
                        rest.copy_from_slice(&word.to_le_bytes()[..rest.len()]);
                    }
                }
            }
        }
    }
}

#[cfg(feature = "zeroize")]
impl<B: Backend, const RATE: usize> Drop for Shake<B, RATE> {
    fn drop(&mut self) {
        for state in &mut self.states {
            state[..].zeroize();
        }
    }
}

/// Runs `rej` over `first` and then over further blocks until every entry has 256 coefficients.
fn sample_by_rejection<B: Backend, const RATE: usize, const FIRST: usize>(
    seed: &[u8],
    batch: &mut Batch<'_, B>,
    rej: impl Fn(&mut [Elem; 256], usize, &[u8]) -> usize,
) {
    const { assert!(FIRST.is_multiple_of(RATE)) };
    let mut xof = Shake::<B, RATE>::new(seed, batch);

    let mut first: Array<[u8; FIRST], B::ParSize1600> = Array::from_fn(|_| [0; FIRST]);
    xof.squeeze(&mut first);
    let mut counts: Array<usize, B::ParSize1600> = Array::from_fn(|lane| match &mut batch[lane] {
        Some((coeffs, _)) => rej(coeffs, 0, &first[lane]),
        None => 256,
    });

    let mut block: Array<[u8; RATE], B::ParSize1600> = Array::from_fn(|_| [0; RATE]);
    while counts.iter().any(|n| *n < 256) {
        xof.squeeze(&mut block);
        for ((entry, n), block) in batch.iter_mut().zip(&mut counts).zip(&block) {
            if let Some((coeffs, _)) = entry {
                *n = rej(coeffs, *n, block);
            }
        }
    }

    #[cfg(feature = "zeroize")]
    {
        for bytes in &mut first {
            bytes[..].zeroize();
        }
        for bytes in &mut block {
            bytes[..].zeroize();
        }
    }
}

/// Algorithm 30 `RejNTTPoly`, with the nonce `[s, r]`.
pub(super) struct RejNtt;

impl Sampler for RejNtt {
    const RATE: usize = SHAKE128_RATE;

    fn sample(seed: &[u8], (coeffs, [s, r]): Entry<'_>) {
        *coeffs = rej_ntt_poly(seed, r, s).0.into();
    }

    // The XOF input is the public seed `rho`, so the data-dependent loop does not leak secrets.
    fn sample_batch<B: Backend>(seed: &[u8], batch: &mut Batch<'_, B>) {
        sample_by_rejection::<B, SHAKE128_RATE, { 5 * SHAKE128_RATE }>(seed, batch, rej_ntt_coeffs);
    }
}

/// Algorithm 31 `RejBoundedPoly` with eta 2, with the nonce in little-endian order.
pub(super) struct RejBoundedTwo;

impl Sampler for RejBoundedTwo {
    const RATE: usize = SHAKE256_RATE;

    fn sample(seed: &[u8], (coeffs, nonce): Entry<'_>) {
        *coeffs = rej_bounded_poly(seed, Eta::Two, u16::from_le_bytes(nonce))
            .0
            .into();
    }

    fn sample_batch<B: Backend>(seed: &[u8], batch: &mut Batch<'_, B>) {
        sample_by_rejection::<B, SHAKE256_RATE, { 2 * SHAKE256_RATE }>(seed, batch, |c, n, b| {
            rej_bounded_coeffs(c, n, b, Eta::Two)
        });
    }
}

/// Algorithm 31 `RejBoundedPoly` with eta 4, with the nonce in little-endian order.
pub(super) struct RejBoundedFour;

impl Sampler for RejBoundedFour {
    const RATE: usize = SHAKE256_RATE;

    fn sample(seed: &[u8], (coeffs, nonce): Entry<'_>) {
        *coeffs = rej_bounded_poly(seed, Eta::Four, u16::from_le_bytes(nonce))
            .0
            .into();
    }

    fn sample_batch<B: Backend>(seed: &[u8], batch: &mut Batch<'_, B>) {
        sample_by_rejection::<B, SHAKE256_RATE, { 2 * SHAKE256_RATE }>(seed, batch, |c, n, b| {
            rej_bounded_coeffs(c, n, b, Eta::Four)
        });
    }
}

/// Algorithm 34 `ExpandMask` for one polynomial, with the nonce in little-endian order.
pub(super) struct Mask<Gamma1>(PhantomData<Gamma1>);

impl<Gamma1: MaskSamplingSize> Sampler for Mask<Gamma1> {
    const RATE: usize = SHAKE256_RATE;

    fn sample(seed: &[u8], (coeffs, nonce): Entry<'_>) {
        #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
        let mut v = expand_mask_xof::<Gamma1>(seed, u16::from_le_bytes(nonce));
        *coeffs = Gamma1::unpack(&v).0.into();
        #[cfg(feature = "zeroize")]
        v.as_mut_slice().zeroize();
    }

    fn sample_batch<B: Backend>(seed: &[u8], batch: &mut Batch<'_, B>) {
        let mut xof = Shake::<B, SHAKE256_RATE>::new(seed, batch);
        let mut packed: Array<Array<u8, Gamma1::SampleSize>, B::ParSize1600> = Array::default();
        xof.squeeze(&mut packed);

        for (entry, v) in batch.iter_mut().zip(&packed) {
            if let Some((coeffs, _)) = entry {
                **coeffs = Gamma1::unpack(v).0.into();
            }
        }

        #[cfg(feature = "zeroize")]
        for bytes in &mut packed {
            bytes.as_mut_slice().zeroize();
        }
    }
}

#[cfg(test)]
#[allow(clippy::as_conversions, reason = "tests")]
#[allow(clippy::cast_possible_truncation, reason = "tests")]
#[allow(clippy::integer_division_remainder_used, reason = "tests")]
mod tests {
    use super::*;
    use crate::{MlDsa44, MlDsa65, ParameterSet};
    use hybrid_array::typenum::Unsigned;

    fn seed<const N: usize>(n: u8) -> [u8; N] {
        core::array::from_fn(|i| n.wrapping_mul(31).wrapping_add(i as u8))
    }

    fn lanes_to_fill<B: Backend>(n: u8) -> usize {
        let lanes = <B::ParSize1600 as Unsigned>::USIZE;
        if n.is_multiple_of(2) {
            lanes
        } else {
            (lanes - 1).max(1)
        }
    }

    fn check_batch<B: Backend, const N: usize>(
        sample_batch: impl Fn(&[u8], &mut Batch<'_, B>),
        sample: impl Fn(&[u8], Entry<'_>),
    ) {
        for n in 0..40 {
            let seed = seed::<N>(n);
            let filled = lanes_to_fill::<B>(n);
            let nonce = |lane: usize| [n ^ 0x55, lane as u8];

            let mut outputs: Array<[Elem; 256], B::ParSize1600> =
                Array::from_fn(|_| [Elem::new(0); 256]);
            {
                let mut slots = outputs.iter_mut().enumerate();
                let mut batch = Array::from_fn(|_| {
                    let slot = slots.next().filter(|(lane, _)| *lane < filled);
                    slot.map(|(lane, coeffs)| (coeffs, nonce(lane)))
                });
                sample_batch(&seed, &mut batch);
            }

            for (lane, output) in outputs.iter().enumerate() {
                let mut expected = [Elem::new(0); 256];
                if lane < filled {
                    sample(&seed, (&mut expected, nonce(lane)));
                }
                assert_eq!(*output, expected, "n = {n}, lane = {lane}");
            }
        }
    }

    struct Batches;

    impl BackendClosure for Batches {
        fn call_once<B: Backend>(self) {
            check_batch::<B, 32>(RejNtt::sample_batch::<B>, RejNtt::sample);
            check_batch::<B, 64>(RejBoundedTwo::sample_batch::<B>, RejBoundedTwo::sample);
            check_batch::<B, 64>(RejBoundedFour::sample_batch::<B>, RejBoundedFour::sample);

            type Gamma17 = <MlDsa44 as ParameterSet>::Gamma1;
            type Gamma19 = <MlDsa65 as ParameterSet>::Gamma1;
            check_batch::<B, 64>(Mask::<Gamma17>::sample_batch::<B>, Mask::<Gamma17>::sample);
            check_batch::<B, 64>(Mask::<Gamma19>::sample_batch::<B>, Mask::<Gamma19>::sample);
        }
    }

    #[test]
    fn batches_match_single_instances() {
        Keccak::new().with_backend(Batches);
    }

    struct PartialWord;

    impl BackendClosure for PartialWord {
        fn call_once<B: Backend>(self) {
            const RATE: usize = SHAKE256_RATE;
            const LEN: usize = 2 * RATE + 13;
            let seed = seed::<32>(7);
            let batch: Batch<'_, B> = Array::from_fn(|_| None);

            let mut whole: Array<[u8; 3 * RATE], B::ParSize1600> = Array::from_fn(|_| [0; _]);
            Shake::<B, RATE>::new(&seed, &batch).squeeze(&mut whole);
            let mut partial: Array<[u8; LEN], B::ParSize1600> = Array::from_fn(|_| [0; LEN]);
            Shake::<B, RATE>::new(&seed, &batch).squeeze(&mut partial);

            for (partial, whole) in partial.iter().zip(&whole) {
                assert_eq!(partial[..], whole[..LEN]);
            }
        }
    }

    #[test]
    fn squeeze_ends_inside_a_word() {
        Keccak::new().with_backend(PartialWord);
    }

    struct ShortFirstBuffers;

    impl BackendClosure for ShortFirstBuffers {
        fn call_once<B: Backend>(self) {
            check_batch::<B, 32>(
                |seed, batch| {
                    sample_by_rejection::<B, SHAKE128_RATE, SHAKE128_RATE>(
                        seed,
                        batch,
                        rej_ntt_coeffs,
                    );
                },
                RejNtt::sample,
            );
            check_batch::<B, 64>(
                |seed, batch| {
                    sample_by_rejection::<B, SHAKE256_RATE, SHAKE256_RATE>(
                        seed,
                        batch,
                        |c, n, b| rej_bounded_coeffs(c, n, b, Eta::Four),
                    );
                },
                RejBoundedFour::sample,
            );
        }
    }

    #[test]
    fn rejection_continues_past_the_first_buffer() {
        Keccak::new().with_backend(ShortFirstBuffers);
    }

    struct Marker;

    impl Sampler for Marker {
        const RATE: usize = SHAKE256_RATE;

        fn sample(_: &[u8], (coeffs, _): Entry<'_>) {
            coeffs[0] = Elem::new(1);
        }

        fn sample_batch<B: Backend>(_: &[u8], batch: &mut Batch<'_, B>) {
            for (coeffs, _) in batch.iter_mut().flatten() {
                coeffs[0] = Elem::new(2);
            }
        }
    }

    struct Lanes(usize);

    impl BackendClosure for &mut Lanes {
        fn call_once<B: Backend>(self) {
            self.0 = <B::ParSize1600 as Unsigned>::USIZE;
        }
    }

    #[test]
    fn every_entry_is_sampled_once() {
        let mut lanes = Lanes(0);
        Keccak::new().with_backend(&mut lanes);
        let lanes = lanes.0;

        for len in 0..=9 {
            let mut polys = [[Elem::new(0); 256]; 9];
            sample::<Marker>(&[0; 64], polys[..len].iter_mut().map(|p| (p, [0, 0])));

            let leftover = if lanes == 1 {
                len
            } else {
                usize::from(len % lanes == 1)
            };
            for (i, p) in polys.iter().enumerate() {
                let expected = match i {
                    i if i >= len => 0,
                    i if i >= len - leftover => 1,
                    _ => 2,
                };
                assert_eq!(p[0].0, expected, "len = {len}, i = {i}");
            }

            let mut polys = [[Elem::new(0); 256]; 9];
            sample::<Marker>(&[0; 134], polys[..len].iter_mut().map(|p| (p, [0, 0])));
            assert!(polys[..len].iter().all(|p| p[0].0 == 1));
        }
    }
}
