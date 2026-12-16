use core::fmt::Debug;

use crate::address::{Address, WotsHash, WotsPrf};
use crate::fors::ForsParams;
use crate::hashes::{HInput, HashSuite};
use crate::hypertree::HypertreeParams;
use crate::wots::WotsParams;
use crate::xmss::XmssParams;
use crate::{ParameterSet, PkSeed, SkPrf, SkSeed};
use ::shake::Shake256;
use digest::{ExtendableOutput, Update};
use hybrid_array::typenum::consts::{U16, U30, U32};
use hybrid_array::typenum::{U24, U34, U39, U42, U47, U49};
use hybrid_array::{Array, ArraySize};
use keccak::{Backend, BackendClosure, Keccak, ParState1600, State1600};
use typenum::{U, Unsigned};

#[cfg(feature = "pkcs8")]
use const_oid::db::fips205;

/// SHAKE256 rate in 64-bit words.
const RATE: usize = 17;

/// Length of an address in 64-bit words.
const ADRS: usize = 4;

/// Reads little-endian words from `bytes`, whose length is a multiple of eight.
#[inline(always)]
#[allow(clippy::inline_always)]
fn load(bytes: &[u8], words: &mut [u64]) {
    for (word, &chunk) in words.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(chunk);
    }
}

/// Writes `words` to `bytes` in little-endian order.
#[inline(always)]
#[allow(clippy::inline_always)]
fn store(words: &[u64], bytes: &mut [u8]) {
    for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
}

/// The Keccak state that absorbs `PK.seed || ADRS || M` for an `n`-word seed and a message of
/// `msg` words, with the SHAKE256 padding in place and the address and message words still
/// zero.
///
/// `N` and the address are whole words, and the input is at most 4 * 32 = 128 bytes, so it
/// always fits in a single block.
#[inline(always)]
#[allow(clippy::inline_always)]
fn template(pk_seed: &[u64; 4], n: usize, msg: usize) -> State1600 {
    let mut state = State1600::default();
    state[..n].copy_from_slice(&pk_seed[..n]);
    state[n + ADRS + msg] = 0x1f;
    state[RATE - 1] ^= 0x80 << 56;
    state
}

/// Absorbs `PK.seed || ADRS || M1 || M2` with the SHAKE256 padding into a fresh Keccak state.
///
/// `M1` is `N` bytes and `M2` is `N` bytes or empty.
#[inline(always)]
#[allow(clippy::inline_always)]
fn absorb(pk_seed: &[u64; 4], adrs: &[u8], m1: &[u8], m2: &[u8]) -> State1600 {
    let n = m1.len() / 8;
    let msg = n + ADRS;
    let mut state = template(pk_seed, n, n + m2.len() / 8);
    load(adrs, &mut state[n..msg]);
    load(m1, &mut state[msg..msg + n]);
    load(m2, &mut state[msg + n..]);
    state
}

/// Writes the first `N` bytes of SHAKE256 output from a permuted Keccak state.
#[inline(always)]
#[allow(clippy::inline_always)]
fn squeeze<N: ArraySize>(state: &State1600, out: &mut Array<u8, N>) {
    store(&state[..N::USIZE / 8], out);
}

/// Computes the secret values of a WOTS+ key, as many at a time as the backend supports.
struct PrfChains<'a, N: ArraySize> {
    pk_seed: &'a [u64; 4],
    sk_seed: &'a [u8],
    adrs: &'a WotsPrf,
    out: &'a mut [Array<u8, N>],
}

impl<N: ArraySize> BackendClosure for PrfChains<'_, N> {
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn call_once<B: Backend>(self) {
        let par_f1600 = B::get_par_f1600();
        let mut states = ParState1600::<B>::default();
        let mut adrs = self.adrs.clone();
        let mut chain = 0u32;

        for group in self.out.chunks_mut(B::ParSize1600::USIZE) {
            for state in states.iter_mut().take(group.len()) {
                adrs.chain_adrs.set(chain);
                chain += 1;
                *state = absorb(self.pk_seed, adrs.as_ref(), self.sk_seed, &[]);
            }
            par_f1600(&mut states);
            for (state, out) in states.iter().zip(group.iter_mut()) {
                squeeze(state, out);
            }
        }
    }
}

/// Independent single-block hashes, as many at a time as the backend supports.
/// Each input is absorbed before its output slot is overwritten.
struct Many<'a, N: ArraySize, F> {
    absorb_one: F,
    out: &'a mut [Array<u8, N>],
}

impl<N: ArraySize, F: FnMut(usize, &Array<u8, N>) -> State1600> BackendClosure for Many<'_, N, F> {
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn call_once<B: Backend>(mut self) {
        let par_f1600 = B::get_par_f1600();
        let mut states = ParState1600::<B>::default();
        let mut first = 0;

        for group in self.out.chunks_mut(B::ParSize1600::USIZE) {
            for (i, (state, out)) in states.iter_mut().zip(group.iter()).enumerate() {
                *state = (self.absorb_one)(first + i, out);
            }
            par_f1600(&mut states);
            for (state, out) in states.iter().zip(group.iter_mut()) {
                squeeze(state, out);
            }
            first += group.len();
        }
    }
}

/// A WOTS+ chain being advanced in one of the parallel Keccak states.
struct Lane {
    chain: usize,
    adrs: WotsHash,
    hash: u32,
    left: u32,
}

/// Advances WOTS+ chains, as many at a time as the backend supports.
///
/// Each parallel state advances one chain by one step per permutation, and the value of a chain
/// stays in its state as words between steps. A state whose chain is finished picks up the next
/// pending chain, so chains of different lengths keep the states full.
struct Chains<'a, N: ArraySize> {
    pk_seed: &'a [u64; 4],
    adrs: &'a WotsHash,
    vals: &'a mut [Array<u8, N>],
    start: &'a [u32],
    steps: &'a [u32],
}

impl<N: ArraySize> BackendClosure for Chains<'_, N> {
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn call_once<B: Backend>(self) {
        let par_f1600 = B::get_par_f1600();
        let mut states = ParState1600::<B>::default();
        let mut lanes = Array::<Option<Lane>, B::ParSize1600>::default();
        let n = N::USIZE / 8;
        let msg = n + ADRS;
        let template = template(self.pk_seed, n, n);
        // Chains are handed out longest first, so the states finish close together instead of
        // one long chain running alone at the end. `want` is the length being handed out and
        // `next` scans for the next chain of that length.
        let mut want = self.steps.iter().copied().max().unwrap_or(0);
        let mut next = 0;

        loop {
            let mut busy = false;
            for (lane, state) in lanes.iter_mut().zip(states.iter_mut()) {
                if lane.is_none() {
                    while want > 0 {
                        while next < self.vals.len() && self.steps[next] != want {
                            next += 1;
                        }
                        if next < self.vals.len() {
                            break;
                        }
                        want -= 1;
                        next = 0;
                    }
                    if want > 0 {
                        let mut adrs = self.adrs.clone();
                        adrs.chain_adrs
                            .set(next.try_into().expect("chain index is less than 2^32"));
                        load(&self.vals[next], &mut state[..n]);
                        *lane = Some(Lane {
                            chain: next,
                            adrs,
                            hash: self.start[next],
                            left: self.steps[next],
                        });
                        next += 1;
                    }
                }
                if let Some(lane) = lane {
                    lane.adrs.hash_adrs.set(lane.hash);
                    let mut value = [0u64; 4];
                    value[..n].copy_from_slice(&state[..n]);
                    *state = template;
                    load(lane.adrs.as_ref(), &mut state[n..msg]);
                    state[msg..msg + n].copy_from_slice(&value[..n]);
                    busy = true;
                }
            }
            if !busy {
                break;
            }

            par_f1600(&mut states);

            for (slot, state) in lanes.iter_mut().zip(states.iter()) {
                if let Some(lane) = slot {
                    lane.hash += 1;
                    lane.left -= 1;
                    if lane.left == 0 {
                        squeeze(state, &mut self.vals[lane.chain]);
                        *slot = None;
                    }
                }
            }
        }
    }
}

/// Implementation of the component hash functions using SHAKE256
///
/// Follows section 11.1 of FIPS-205
#[derive(Debug, Clone)]
pub struct Shake<N, M> {
    _n: core::marker::PhantomData<N>,
    _m: core::marker::PhantomData<M>,
    /// `PK.seed` as the first `N / 8` words of a Keccak state, for the hashes that are computed
    /// directly on Keccak states.
    pk_seed: [u64; 4],
    keccak: Keccak,
}

impl<N: ArraySize, M: ArraySize> Shake<N, M> {
    /// SHAKE256 of PK.seed || ADRS || the concatenated parts, truncated to N bytes, on one Keccak
    /// state. Every part is a whole number of words, so the input is absorbed a word at a time
    /// with no buffering, which the single hashes on the verification path are dominated by.
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn direct<'p>(
        &self,
        adrs: &impl Address,
        parts: impl IntoIterator<Item = &'p [u8]>,
    ) -> Array<u8, N> {
        let n = N::USIZE / 8;
        let mut out = Array::<u8, N>::default();
        self.keccak.with_f1600(|f1600| {
            let mut state = State1600::default();
            state[..n].copy_from_slice(&self.pk_seed[..n]);
            let mut pos = n;
            let mut absorb = |state: &mut State1600, bytes: &[u8]| {
                for &chunk in bytes.as_chunks::<8>().0 {
                    state[pos] ^= u64::from_le_bytes(chunk);
                    pos += 1;
                    if pos == RATE {
                        f1600(state);
                        pos = 0;
                    }
                }
            };
            absorb(&mut state, adrs.as_ref());
            for part in parts {
                absorb(&mut state, part);
            }
            state[pos] ^= 0x1f;
            state[RATE - 1] ^= 0x80 << 56;
            f1600(&mut state);
            store(&state[..n], &mut out);
        });
        out
    }
}

impl<N: ArraySize, M: ArraySize> HashSuite for Shake<N, M>
where
    N: Debug + Clone + PartialEq + Eq,
    M: Debug + Clone + PartialEq + Eq,
{
    type N = N;
    type M = M;

    fn new_from_pk_seed(pk_seed: &PkSeed<Self::N>) -> Self {
        let mut seed = [0u64; 4];
        load(pk_seed.as_ref(), &mut seed);

        Self {
            _n: core::marker::PhantomData,
            _m: core::marker::PhantomData,
            pk_seed: seed,
            keccak: Keccak::new(),
        }
    }

    fn prf_msg(
        sk_prf: &SkPrf<Self::N>,
        opt_rand: &Array<u8, Self::N>,
        msg: &[&[impl AsRef<[u8]>]],
    ) -> Array<u8, Self::N> {
        let mut hasher = Shake256::default()
            .chain(sk_prf.as_ref())
            .chain(opt_rand.as_slice());
        msg.iter()
            .copied()
            .flatten()
            .for_each(|msg_part| hasher.update(msg_part.as_ref()));
        let mut output = Array::<u8, Self::N>::default();
        hasher.finalize_xof_into(&mut output);
        output
    }

    fn h_msg(
        rand: &Array<u8, Self::N>,
        pk_seed: &PkSeed<Self::N>,
        pk_root: &Array<u8, Self::N>,
        msg: &[&[impl AsRef<[u8]>]],
    ) -> Array<u8, Self::M> {
        let mut hasher = Shake256::default()
            .chain(rand.as_slice())
            .chain(pk_seed.as_ref())
            .chain(<Array<u8, N> as AsRef<[u8]>>::as_ref(pk_root));
        msg.iter()
            .copied()
            .flatten()
            .for_each(|msg_part| hasher.update(msg_part.as_ref()));
        let mut output = Array::<u8, Self::M>::default();
        hasher.finalize_xof_into(&mut output);
        output
    }

    fn prf_sk(&self, sk_seed: &SkSeed<Self::N>, adrs: &impl Address) -> Array<u8, Self::N> {
        self.direct(adrs, [sk_seed.as_ref()])
    }

    fn t<L: ArraySize>(
        &self,
        adrs: &impl Address,
        m: &Array<Array<u8, Self::N>, L>,
    ) -> Array<u8, Self::N> {
        self.direct(adrs, m.iter().map(Array::as_slice))
    }

    // Inlining the SHAKE state into recursive tree walks reserves space for
    // it at every level, even though only one parent is hashed at a time.
    #[inline(never)]
    fn h(
        &self,
        adrs: &impl Address,
        m1: &Array<u8, Self::N>,
        m2: &Array<u8, Self::N>,
    ) -> Array<u8, Self::N> {
        self.direct(adrs, [m1.as_slice(), m2.as_slice()])
    }

    fn f(&self, adrs: &impl Address, m: &Array<u8, Self::N>) -> Array<u8, Self::N> {
        self.direct(adrs, [m.as_slice()])
    }

    fn batch_fors_subtrees(&self) -> bool {
        // Ask the selected backend so this also works with runtime dispatch.
        struct IsParallel<'a>(&'a mut bool);

        impl BackendClosure for IsParallel<'_> {
            fn call_once<B: Backend>(self) {
                *self.0 = B::ParSize1600::USIZE > 1;
            }
        }

        let mut parallel = false;
        self.keccak.with_backend(IsParallel(&mut parallel));
        parallel
    }

    fn prf_sk_many<A: Address + Clone>(
        &self,
        sk_seed: &SkSeed<Self::N>,
        adrs: &A,
        at: impl Fn(&mut A, usize),
        out: &mut [Array<u8, Self::N>],
    ) {
        let mut adrs = adrs.clone();
        self.keccak.with_backend(Many {
            absorb_one: |i, _: &Array<u8, N>| {
                at(&mut adrs, i);
                absorb(&self.pk_seed, adrs.as_ref(), sk_seed.as_ref(), &[])
            },
            out,
        });
    }

    fn f_many<A: Address + Clone>(
        &self,
        adrs: &A,
        at: impl Fn(&mut A, usize),
        vals: &mut [Array<u8, Self::N>],
    ) {
        let mut adrs = adrs.clone();
        self.keccak.with_backend(Many {
            absorb_one: |i, node: &Array<u8, N>| {
                at(&mut adrs, i);
                absorb(&self.pk_seed, adrs.as_ref(), node, &[])
            },
            out: vals,
        });
    }

    fn h_many<'a, A: Address + Clone>(
        &self,
        adrs: &A,
        at: impl Fn(&mut A, usize) -> HInput<'a, Self::N>,
        out: &mut [Array<u8, Self::N>],
    ) {
        let mut adrs = adrs.clone();
        self.keccak.with_backend(Many {
            absorb_one: |i, node: &Array<u8, N>| {
                let (left, right) = at(&mut adrs, i).children(node);
                absorb(&self.pk_seed, adrs.as_ref(), left, right)
            },
            out,
        });
    }

    fn prf_sk_chains(
        &self,
        sk_seed: &SkSeed<Self::N>,
        adrs: &WotsPrf,
        out: &mut [Array<u8, Self::N>],
    ) {
        self.keccak.with_backend(PrfChains {
            pk_seed: &self.pk_seed,
            sk_seed: sk_seed.as_ref(),
            adrs,
            out,
        });
    }

    fn f_chains(
        &self,
        adrs: &WotsHash,
        vals: &mut [Array<u8, Self::N>],
        start: &[u32],
        steps: &[u32],
    ) {
        self.keccak.with_backend(Chains {
            pk_seed: &self.pk_seed,
            adrs,
            vals,
            start,
            steps,
        });
    }
}

// TODO: Consolidate parameters between Shake and SHA2 instances

/// SHAKE256 at L1 security with small signatures
pub type Shake128s = Shake<U16, U30>;
impl WotsParams for Shake128s {
    type WotsMsgLen = U<32>;
    type WotsSigLen = U<35>;
}
impl XmssParams for Shake128s {
    type HPrime = U<9>;
}
impl HypertreeParams for Shake128s {
    type D = U<7>;
    type H = U<63>;
}
impl ForsParams for Shake128s {
    type K = U<14>;
    type A = U<12>;
    type MD = U<{ (12 * 14usize).div_ceil(8) }>;
}
impl ParameterSet for Shake128s {
    const NAME: &'static str = "SLH-DSA-SHAKE-128s";

    #[cfg(feature = "pkcs8")]
    const ALGORITHM_OID: pkcs8::ObjectIdentifier = fips205::ID_SLH_DSA_SHAKE_128_S;
}

/// SHAKE256 at L1 security with fast signatures
pub type Shake128f = Shake<U16, U34>;
impl WotsParams for Shake128f {
    type WotsMsgLen = U<32>;
    type WotsSigLen = U<35>;
}
impl XmssParams for Shake128f {
    type HPrime = U<3>;
}
impl HypertreeParams for Shake128f {
    type D = U<22>;
    type H = U<66>;
}
impl ForsParams for Shake128f {
    type K = U<33>;
    type A = U<6>;
    type MD = U<25>;
}
impl ParameterSet for Shake128f {
    const NAME: &'static str = "SLH-DSA-SHAKE-128f";

    #[cfg(feature = "pkcs8")]
    const ALGORITHM_OID: pkcs8::ObjectIdentifier = fips205::ID_SLH_DSA_SHAKE_128_F;
}

/// SHAKE256 at L3 security with small signatures
pub type Shake192s = Shake<U24, U39>;
impl WotsParams for Shake192s {
    type WotsMsgLen = U<{ 24 * 2 }>;
    type WotsSigLen = U<{ 24 * 2 + 3 }>;
}
impl XmssParams for Shake192s {
    type HPrime = U<9>;
}
impl HypertreeParams for Shake192s {
    type D = U<7>;
    type H = U<63>;
}
impl ForsParams for Shake192s {
    type K = U<17>;
    type A = U<14>;
    type MD = U<{ (14 * 17usize).div_ceil(8) }>;
}
impl ParameterSet for Shake192s {
    const NAME: &'static str = "SLH-DSA-SHAKE-192s";

    #[cfg(feature = "pkcs8")]
    const ALGORITHM_OID: pkcs8::ObjectIdentifier = fips205::ID_SLH_DSA_SHAKE_192_S;
}

/// SHAKE256 at L3 security with fast signatures
pub type Shake192f = Shake<U24, U42>;
impl WotsParams for Shake192f {
    type WotsMsgLen = U<{ 24 * 2 }>;
    type WotsSigLen = U<{ 24 * 2 + 3 }>;
}
impl XmssParams for Shake192f {
    type HPrime = U<3>;
}
impl HypertreeParams for Shake192f {
    type D = U<22>;
    type H = U<66>;
}
impl ForsParams for Shake192f {
    type K = U<33>;
    type A = U<8>;
    type MD = U<{ (33 * 8usize).div_ceil(8) }>;
}
impl ParameterSet for Shake192f {
    const NAME: &'static str = "SLH-DSA-SHAKE-192f";

    #[cfg(feature = "pkcs8")]
    const ALGORITHM_OID: pkcs8::ObjectIdentifier = fips205::ID_SLH_DSA_SHAKE_192_F;
}

/// SHAKE256 at L5 security with small signatures
pub type Shake256s = Shake<U32, U47>;
impl WotsParams for Shake256s {
    type WotsMsgLen = U<{ 32 * 2 }>;
    type WotsSigLen = U<{ 32 * 2 + 3 }>;
}
impl XmssParams for Shake256s {
    type HPrime = U<8>;
}
impl HypertreeParams for Shake256s {
    type D = U<8>;
    type H = U<64>;
}
impl ForsParams for Shake256s {
    type K = U<22>;
    type A = U<14>;
    type MD = U<{ (14 * 22usize).div_ceil(8) }>;
}
impl ParameterSet for Shake256s {
    const NAME: &'static str = "SLH-DSA-SHAKE-256s";

    #[cfg(feature = "pkcs8")]
    const ALGORITHM_OID: pkcs8::ObjectIdentifier = fips205::ID_SLH_DSA_SHAKE_256_S;
}

/// SHAKE256 at L5 security with fast signatures
pub type Shake256f = Shake<U32, U49>;
impl WotsParams for Shake256f {
    type WotsMsgLen = U<{ 32 * 2 }>;
    type WotsSigLen = U<{ 32 * 2 + 3 }>;
}
impl XmssParams for Shake256f {
    type HPrime = U<4>;
}
impl HypertreeParams for Shake256f {
    type D = U<17>;
    type H = U<68>;
}
impl ForsParams for Shake256f {
    type K = U<35>;
    type A = U<9>;
    type MD = U<{ (35 * 9usize).div_ceil(8) }>;
}
impl ParameterSet for Shake256f {
    const NAME: &'static str = "SLH-DSA-SHAKE-256f";

    #[cfg(feature = "pkcs8")]
    const ALGORITHM_OID: pkcs8::ObjectIdentifier = fips205::ID_SLH_DSA_SHAKE_256_F;
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;
    fn prf_msg<H: HashSuite>() {
        let sk_prf = SkPrf(Array::<u8, H::N>::from_fn(|_| 0));
        let opt_rand = Array::<u8, H::N>::from_fn(|_| 1);
        let msg = [2u8; 32];

        let expected = hex!("bc5c062307df0a41aeeae19ad655f7b2");

        let result = H::prf_msg(&sk_prf, &opt_rand, &[&[msg]]);

        assert_eq!(result.as_slice(), expected);
    }

    #[test]
    fn prf_msg_16_30() {
        prf_msg::<Shake128f>();
    }
}
