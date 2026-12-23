// TODO(tarcieri): fix `hybrid-array` deprecation warnings
#![allow(deprecated)]

use core::fmt::Debug;

use crate::hashes::HashSuite;
use crate::{
    ParameterSet, address::Address, fors::ForsParams, hypertree::HypertreeParams, wots::WotsParams,
    xmss::XmssParams,
};
use crate::{PkSeed, SkPrf, SkSeed};
use digest::block_api::{Block, Buffer, EagerHash, FixedOutputCore, UpdateCore};
use digest::const_oid::AssociatedOid;
use digest::{Digest, KeyInit, Mac, Output};
use hmac::Hmac;
use hybrid_array::{Array, ArraySize};
use sha2::{Sha256, Sha512};
use typenum::{U, U16, U24, U30, U32, U34, U39, U42, U47, U49};

#[cfg(feature = "pkcs8")]
use const_oid::db::fips205;

/// Implementation of the MGF1 XOF over the concatenation of `seed`
fn mgf1<H: Digest, L: ArraySize>(seed: &[&[u8]]) -> Array<u8, L> {
    let mut result = Array::<u8, L>::default();
    result
        .chunks_mut(<H as Digest>::output_size())
        .enumerate()
        .for_each(|(counter, chunk)| {
            let counter: u32 = counter
                .try_into()
                .expect("L should be less than (2^32 * Digest::output_size) bytes");
            let mut hasher = H::new();
            for part in seed {
                hasher.update(part);
            }
            hasher.update(counter.to_be_bytes());
            let result = hasher.finalize();
            chunk.copy_from_slice(&result[..chunk.len()]);
        });
    result
}

/// Returns the block-level state of `D` after compressing `PK.seed || toByte(0, b - n)`,
/// where `b` is the block size of `D` (FIPS-205 section 11.2).
fn pk_seed_state<D: EagerHash, N: ArraySize>(pk_seed: &PkSeed<N>) -> D::Core {
    let mut block = Block::<D::Core>::default();
    block[..N::USIZE].copy_from_slice(pk_seed.as_ref());
    let mut core = D::Core::default();
    core.update_blocks(&[block]);
    core
}

/// Computes `Trunc_n(D(PK.seed || toByte(0, b - n) || ADRSc || parts...))` given `state`,
/// the output of [`pk_seed_state`].
///
/// Works on the block-level core so each call only clones the chaining value and
/// compresses the remaining blocks, without a buffered hasher.
#[inline(always)]
#[allow(clippy::inline_always)]
fn hash_from_state<'a, D: EagerHash, N: ArraySize>(
    state: &D::Core,
    adrs: &impl Address,
    parts: impl IntoIterator<Item = &'a [u8]>,
) -> Array<u8, N> {
    let mut core = state.clone();
    let mut buffer = Buffer::<D::Core>::default();
    buffer.digest_blocks(&adrs.compressed(), |blocks| core.update_blocks(blocks));
    for part in parts {
        buffer.digest_blocks(part, |blocks| core.update_blocks(blocks));
    }
    let mut out = Output::<D::Core>::default();
    core.finalize_fixed_core(&mut buffer, &mut out);
    Array::clone_from_slice(&out[..N::USIZE])
}

/// Implementation of the component hash functions using SHA2, generic over the hash
/// implementation
///
/// `F` computes `F` and `PRF`; `H` computes `H`, `T_l`, `H_msg` and `PRF_msg` (through
/// HMAC and MGF1). Follows section 11.2 of FIPS-205, where category 1 uses SHA-256 for
/// both and categories 3 and 5 use SHA-256 and SHA-512 respectively. Any other
/// [`EagerHash`] can be plugged in, e.g. a SHA-2 implementation backed by hardware. The
/// parameter sets keep the SHA2 names and OIDs, so `F` must carry the SHA-256 OID and `H`
/// the SHA-256 (category 1) or SHA-512 (categories 3 and 5) OID, which is checked at
/// compile time:
///
/// ```compile_fail,E0080
/// use slh_dsa::{Sha2, SigningKey};
/// use typenum::{U32, U49};
///
/// // SLH-DSA-SHA2-256f with SHA-256 in place of SHA-512
/// type Sha256Only = Sha2<U32, U49, sha2::Sha256, sha2::Sha256>;
/// let sk = SigningKey::<Sha256Only>::new(&mut rand::rng());
/// ```
pub struct Sha2<N, M, F: EagerHash, H: EagerHash> {
    _n: core::marker::PhantomData<N>,
    _m: core::marker::PhantomData<M>,
    /// State of `F` after `PK.seed` padded to one block.
    f_state: F::Core,
    /// State of `H` after `PK.seed` padded to one block.
    h_state: H::Core,
}

impl<N: ArraySize, M, F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> Sha2<N, M, F, H> {
    /// Fails to evaluate unless `F` is SHA-256 and `H` is the SHA2 hash for the security
    /// category of `N` (FIPS-205 section 11.2).
    const CHECK_HASHES: () = {
        assert!(
            matches!(F::OID, Sha256::OID),
            "SLH-DSA-SHA2 F must be SHA-256"
        );
        if N::USIZE == 16 {
            assert!(
                matches!(H::OID, Sha256::OID),
                "SLH-DSA-SHA2 category 1 H must be SHA-256"
            );
        } else {
            assert!(
                matches!(H::OID, Sha512::OID),
                "SLH-DSA-SHA2 categories 3 and 5 H must be SHA-512"
            );
        }
    };
}

impl<N, M, F: EagerHash, H: EagerHash> Clone for Sha2<N, M, F, H> {
    fn clone(&self) -> Self {
        Self {
            _n: core::marker::PhantomData,
            _m: core::marker::PhantomData,
            f_state: self.f_state.clone(),
            h_state: self.h_state.clone(),
        }
    }
}

impl<N, M, F: EagerHash, H: EagerHash> Debug for Sha2<N, M, F, H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha2").finish_non_exhaustive()
    }
}

impl<N: ArraySize, M: ArraySize, F, H> HashSuite for Sha2<N, M, F, H>
where
    N: Debug + PartialEq + Eq,
    M: Debug + PartialEq + Eq,
    F: EagerHash + AssociatedOid,
    H: EagerHash + AssociatedOid,
{
    type N = N;
    type M = M;

    fn new_from_pk_seed(pk_seed: &PkSeed<Self::N>) -> Self {
        let () = Self::CHECK_HASHES;
        Self {
            _n: core::marker::PhantomData,
            _m: core::marker::PhantomData,
            f_state: pk_seed_state::<F, N>(pk_seed),
            h_state: pk_seed_state::<H, N>(pk_seed),
        }
    }

    fn prf_msg(
        sk_prf: &SkPrf<Self::N>,
        opt_rand: &Array<u8, Self::N>,
        msg: &[&[impl AsRef<[u8]>]],
    ) -> Array<u8, Self::N> {
        let mut mac = Hmac::<H>::new_from_slice(sk_prf.as_ref()).unwrap();
        mac.update(opt_rand.as_slice());
        msg.iter()
            .copied()
            .flatten()
            .for_each(|msg_part| mac.update(msg_part.as_ref()));
        let result = mac.finalize().into_bytes();
        Array::clone_from_slice(&result[..Self::N::USIZE])
    }

    fn h_msg(
        rand: &Array<u8, Self::N>,
        pk_seed: &PkSeed<Self::N>,
        pk_root: &Array<u8, Self::N>,
        msg: &[&[impl AsRef<[u8]>]],
    ) -> Array<u8, Self::M> {
        let mut h = H::new();
        h.update(rand);
        h.update(pk_seed);
        h.update(pk_root);
        msg.iter()
            .copied()
            .flatten()
            .for_each(|msg_part| h.update(msg_part.as_ref()));
        let result = h.finalize();
        mgf1::<H, Self::M>(&[rand, pk_seed.as_ref(), &result])
    }

    fn prf_sk(&self, sk_seed: &SkSeed<Self::N>, adrs: &impl Address) -> Array<u8, Self::N> {
        hash_from_state::<F, N>(&self.f_state, adrs, [sk_seed.as_ref()])
    }

    fn t<L: ArraySize>(
        &self,
        adrs: &impl Address,
        m: &Array<Array<u8, Self::N>, L>,
    ) -> Array<u8, Self::N> {
        hash_from_state::<H, N>(&self.h_state, adrs, m.iter().map(Array::as_slice))
    }

    fn h(
        &self,
        adrs: &impl Address,
        m1: &Array<u8, Self::N>,
        m2: &Array<u8, Self::N>,
    ) -> Array<u8, Self::N> {
        hash_from_state::<H, N>(&self.h_state, adrs, [m1.as_slice(), m2.as_slice()])
    }

    fn f(&self, adrs: &impl Address, m: &Array<u8, Self::N>) -> Array<u8, Self::N> {
        hash_from_state::<F, N>(&self.f_state, adrs, [m.as_slice()])
    }
}

/// Component hash functions using SHA2 at Security Category 1
pub type Sha2L1<N, M> = Sha2<N, M, Sha256, Sha256>;

/// Component hash functions using SHA2 at Security Category 3 and 5
pub type Sha2L35<N, M> = Sha2<N, M, Sha256, Sha512>;

/// SHA2 at L1 security with small signatures
pub type Sha2_128s = Sha2L1<U16, U30>;
impl<D: EagerHash + AssociatedOid> WotsParams for Sha2<U16, U30, D, D> {
    type WotsMsgLen = U<32>;
    type WotsSigLen = U<35>;
}
impl<D: EagerHash + AssociatedOid> XmssParams for Sha2<U16, U30, D, D> {
    type HPrime = U<9>;
}
impl<D: EagerHash + AssociatedOid> HypertreeParams for Sha2<U16, U30, D, D> {
    type D = U<7>;
    type H = U<63>;
}
impl<D: EagerHash + AssociatedOid> ForsParams for Sha2<U16, U30, D, D> {
    type K = U<14>;
    type A = U<12>;
    type MD = U<{ (12 * 14usize).div_ceil(8) }>;
}
impl<D: EagerHash + AssociatedOid> ParameterSet for Sha2<U16, U30, D, D> {
    const NAME: &'static str = {
        let () = Self::CHECK_HASHES;
        "SLH-DSA-SHA2-128s"
    };

    #[cfg(feature = "pkcs8")]
    const ALGORITHM_OID: pkcs8::ObjectIdentifier = {
        let () = Self::CHECK_HASHES;
        fips205::ID_SLH_DSA_SHA_2_128_S
    };
}

/// SHA2 at L1 security with fast signatures
pub type Sha2_128f = Sha2L1<U16, U34>;
impl<D: EagerHash + AssociatedOid> WotsParams for Sha2<U16, U34, D, D> {
    type WotsMsgLen = U<32>;
    type WotsSigLen = U<35>;
}
impl<D: EagerHash + AssociatedOid> XmssParams for Sha2<U16, U34, D, D> {
    type HPrime = U<3>;
}
impl<D: EagerHash + AssociatedOid> HypertreeParams for Sha2<U16, U34, D, D> {
    type D = U<22>;
    type H = U<66>;
}
impl<D: EagerHash + AssociatedOid> ForsParams for Sha2<U16, U34, D, D> {
    type K = U<33>;
    type A = U<6>;
    type MD = U<25>;
}
impl<D: EagerHash + AssociatedOid> ParameterSet for Sha2<U16, U34, D, D> {
    const NAME: &'static str = {
        let () = Self::CHECK_HASHES;
        "SLH-DSA-SHA2-128f"
    };

    #[cfg(feature = "pkcs8")]
    const ALGORITHM_OID: pkcs8::ObjectIdentifier = {
        let () = Self::CHECK_HASHES;
        fips205::ID_SLH_DSA_SHA_2_128_F
    };
}

/// SHA2 at L3 security with small signatures
pub type Sha2_192s = Sha2L35<U24, U39>;
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> WotsParams
    for Sha2<U24, U39, F, H>
{
    type WotsMsgLen = U<{ 24 * 2 }>;
    type WotsSigLen = U<{ 24 * 2 + 3 }>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> XmssParams
    for Sha2<U24, U39, F, H>
{
    type HPrime = U<9>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> HypertreeParams
    for Sha2<U24, U39, F, H>
{
    type D = U<7>;
    type H = U<63>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> ForsParams
    for Sha2<U24, U39, F, H>
{
    type K = U<17>;
    type A = U<14>;
    type MD = U<{ (14 * 17usize).div_ceil(8) }>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> ParameterSet
    for Sha2<U24, U39, F, H>
{
    const NAME: &'static str = {
        let () = Self::CHECK_HASHES;
        "SLH-DSA-SHA2-192s"
    };

    #[cfg(feature = "pkcs8")]
    const ALGORITHM_OID: pkcs8::ObjectIdentifier = {
        let () = Self::CHECK_HASHES;
        fips205::ID_SLH_DSA_SHA_2_192_S
    };
}

/// SHA2 at L3 security with fast signatures
pub type Sha2_192f = Sha2L35<U24, U42>;
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> WotsParams
    for Sha2<U24, U42, F, H>
{
    type WotsMsgLen = U<{ 24 * 2 }>;
    type WotsSigLen = U<{ 24 * 2 + 3 }>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> XmssParams
    for Sha2<U24, U42, F, H>
{
    type HPrime = U<3>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> HypertreeParams
    for Sha2<U24, U42, F, H>
{
    type D = U<22>;
    type H = U<66>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> ForsParams
    for Sha2<U24, U42, F, H>
{
    type K = U<33>;
    type A = U<8>;
    type MD = U<{ (33 * 8usize).div_ceil(8) }>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> ParameterSet
    for Sha2<U24, U42, F, H>
{
    const NAME: &'static str = {
        let () = Self::CHECK_HASHES;
        "SLH-DSA-SHA2-192f"
    };

    #[cfg(feature = "pkcs8")]
    const ALGORITHM_OID: pkcs8::ObjectIdentifier = {
        let () = Self::CHECK_HASHES;
        fips205::ID_SLH_DSA_SHA_2_192_F
    };
}

/// SHA2 at L5 security with small signatures
pub type Sha2_256s = Sha2L35<U32, U47>;
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> WotsParams
    for Sha2<U32, U47, F, H>
{
    type WotsMsgLen = U<{ 32 * 2 }>;
    type WotsSigLen = U<{ 32 * 2 + 3 }>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> XmssParams
    for Sha2<U32, U47, F, H>
{
    type HPrime = U<8>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> HypertreeParams
    for Sha2<U32, U47, F, H>
{
    type D = U<8>;
    type H = U<64>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> ForsParams
    for Sha2<U32, U47, F, H>
{
    type K = U<22>;
    type A = U<14>;
    type MD = U<{ (14 * 22usize).div_ceil(8) }>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> ParameterSet
    for Sha2<U32, U47, F, H>
{
    const NAME: &'static str = {
        let () = Self::CHECK_HASHES;
        "SLH-DSA-SHA2-256s"
    };

    #[cfg(feature = "pkcs8")]
    const ALGORITHM_OID: pkcs8::ObjectIdentifier = {
        let () = Self::CHECK_HASHES;
        fips205::ID_SLH_DSA_SHA_2_256_S
    };
}

/// SHA2 at L5 security with fast signatures
pub type Sha2_256f = Sha2L35<U32, U49>;
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> WotsParams
    for Sha2<U32, U49, F, H>
{
    type WotsMsgLen = U<{ 32 * 2 }>;
    type WotsSigLen = U<{ 32 * 2 + 3 }>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> XmssParams
    for Sha2<U32, U49, F, H>
{
    type HPrime = U<4>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> HypertreeParams
    for Sha2<U32, U49, F, H>
{
    type D = U<17>;
    type H = U<68>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> ForsParams
    for Sha2<U32, U49, F, H>
{
    type K = U<35>;
    type A = U<9>;
    type MD = U<{ (35 * 9usize).div_ceil(8) }>;
}
impl<F: EagerHash + AssociatedOid, H: EagerHash + AssociatedOid> ParameterSet
    for Sha2<U32, U49, F, H>
{
    const NAME: &'static str = {
        let () = Self::CHECK_HASHES;
        "SLH-DSA-SHA2-256f"
    };

    #[cfg(feature = "pkcs8")]
    const ALGORITHM_OID: pkcs8::ObjectIdentifier = {
        let () = Self::CHECK_HASHES;
        fips205::ID_SLH_DSA_SHA_2_256_F
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningKey;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use digest::block_api::{BlockSizeUser, BufferKindUser, CtOutWrapper, Eager, OutputSizeUser};
    use digest::{HashMarker, Output};
    use sha2::block_api::Sha256VarCore;

    static COMPRESSIONS: AtomicUsize = AtomicUsize::new(0);

    type InnerCore = CtOutWrapper<Sha256VarCore, U32>;

    /// SHA-256 core that counts its compressions, standing in for a third-party implementation.
    #[derive(Clone, Default)]
    struct CountingCore(InnerCore);

    impl HashMarker for CountingCore {}

    impl BlockSizeUser for CountingCore {
        type BlockSize = <InnerCore as BlockSizeUser>::BlockSize;
    }

    impl BufferKindUser for CountingCore {
        type BufferKind = Eager;
    }

    impl OutputSizeUser for CountingCore {
        type OutputSize = U32;
    }

    impl UpdateCore for CountingCore {
        fn update_blocks(&mut self, blocks: &[Block<Self>]) {
            COMPRESSIONS.fetch_add(blocks.len(), Ordering::Relaxed);
            self.0.update_blocks(blocks);
        }
    }

    impl FixedOutputCore for CountingCore {
        fn finalize_fixed_core(&mut self, buffer: &mut Buffer<Self>, out: &mut Output<Self>) {
            COMPRESSIONS.fetch_add(1, Ordering::Relaxed);
            self.0.finalize_fixed_core(buffer, out);
        }
    }

    digest::buffer_fixed!(
        struct CountingSha256(CountingCore);
        impl: BaseFixedTraits Default Clone HashMarker;
    );

    impl AssociatedOid for CountingSha256 {
        const OID: digest::const_oid::ObjectIdentifier = Sha256::OID;
    }

    #[test]
    fn custom_sha256_matches_sha2_128f() {
        let sk_seed = [1u8; 16];
        let sk_prf = [2u8; 16];
        let pk_seed = [3u8; 16];
        let msg: &[u8] = b"custom digest";

        let expected = SigningKey::<Sha2_128f>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed)
            .slh_sign_internal(&[msg], None);

        let before = COMPRESSIONS.load(Ordering::Relaxed);
        let sk = SigningKey::<Sha2<U16, U34, CountingSha256, CountingSha256>>::slh_keygen_internal(
            &sk_seed, &sk_prf, &pk_seed,
        );
        let sig = sk.slh_sign_internal(&[msg], None);

        assert!(COMPRESSIONS.load(Ordering::Relaxed) > before);
        assert_eq!(sig.to_bytes(), expected.to_bytes());
        sk.as_ref()
            .slh_verify_internal(&[msg], &sig)
            .expect("custom digest signature verifies");
    }
}
