//! RFC 8391 implementation.
#![allow(non_camel_case_types)]

use crate::IndexSize;
use core::{
    marker::PhantomData,
    ops::{Add, Div, Mul},
};
use hbss::{Element, merkle, winternitz};
use sha2::digest::{
    Digest, Output, OutputSizeUser, XofFixedWrapper,
    array::{Array, ArraySize},
    common::{InnerUser, Iv, IvSizeUser},
    const_oid::{AssociatedOid, ObjectIdentifier},
    consts::{U0, U1, U2, U3, U4, U5, U7, U8, U10, U11, U16, U20, U32, U64},
    typenum::{
        Eq as TypeEq, IsEqual, IsLessOrEqual, IsNotEqual, Len, Length, NonZero, NotEq, Prod, Quot,
        Sum, True, Unsigned,
    },
};

/// RFC 8391 implementation with digest `Hash`, per-tree height `H`, and hypertree order `O`.
///
/// Order is zero for single-tree XMSS. An XMSS^MT scheme has `O + 1` layers.
/// See the type aliases in this module for RFC 8391 parameter sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rfc<Hash: OutputSizeUser, H, O> {
    /// The tree index at layer zero.
    pub base_tree_index: u64,
    /// The leaf index within the currently selected tree.
    pub leaf_index: u32,
    /// The current hypertree layer, numbered from zero.
    pub layer: u8,
    digest: Hash,
    parameters: PhantomData<(H, O)>,
}

pub(crate) const fn prefix_len(output_len: usize) -> usize {
    // SP 800-208's 192-bit parameter sets use four-byte domain prefixes.
    if output_len == 24 { 4 } else { output_len }
}

impl<Hash: OutputSizeUser, H, O> InnerUser for Rfc<Hash, H, O> {
    type Inner = Hash;
}

impl<Hash: OutputSizeUser, H, O> IvSizeUser for Rfc<Hash, H, O> {
    type IvSize = Hash::OutputSize;
}

impl<Hash: Digest, H, O> From<&Output<Hash>> for Rfc<Hash, H, O> {
    // RFC 8391, Section 5.1 (PRF initialization).
    fn from(seed: &Output<Hash>) -> Self {
        let mut digest = Hash::new();
        let mut prefix = Output::<Hash>::default();
        prefix[Hash::OutputSize::USIZE - 1] = 3;
        digest.update(&prefix[Hash::OutputSize::USIZE - prefix_len(Hash::OutputSize::USIZE)..]);
        digest.update(seed);
        Self {
            base_tree_index: 0,
            leaf_index: 0,
            layer: 0,
            digest,
            parameters: PhantomData,
        }
    }
}

impl<Hash: Digest + Clone, H: Unsigned, O> Rfc<Hash, H, O> {
    pub(crate) fn tree_index(&self) -> u64 {
        // At a layer above all 64 bits of the base tree index, the tree index is zero.
        self.base_tree_index
            .checked_shr(u32::from(self.layer) * H::U32)
            .unwrap_or(0)
    }

    #[inline]
    fn prf_address(&self, kind: u8, high_index: u32, low_index: u32) -> [u8; 32] {
        let mut address = [0; 32];
        address[..4].copy_from_slice(&u32::from(self.layer).to_be_bytes());
        address[4..12].copy_from_slice(&self.tree_index().to_be_bytes());
        address[15] = kind;
        // Hash tree addresses have a zero padding word instead of a leaf address.
        let leaf = if kind == 2 { 0 } else { self.leaf_index };
        address[16..20].copy_from_slice(&leaf.to_be_bytes());
        address[20..24].copy_from_slice(&high_index.to_be_bytes());
        address[24..28].copy_from_slice(&low_index.to_be_bytes());
        address
    }

    // RFC 8391, Sections 2.5 and 5.1 (addressed PRF).
    #[inline]
    fn prf_outputs<const N: usize>(
        &self,
        kind: u8,
        high_index: u32,
        low_index: u32,
        masks: [u8; N],
    ) -> [Output<Hash>; N] {
        let mut address = self.prf_address(kind, high_index, low_index);
        masks.map(|mask| {
            address[31] = mask;
            let mut digest = self.digest.clone();
            digest.update(address);
            digest.finalize()
        })
    }

    // RFC 8391, Section 4.1.4, Algorithm 7 (RAND_HASH).
    // Uses L-tree (kind 1) and hash tree (kind 2) addresses.
    fn rand_hash(
        &self,
        kind: u8,
        height: u32,
        index: u32,
        left: &Output<Hash>,
        right: &Output<Hash>,
    ) -> Output<Hash> {
        let [key, bm_0, bm_1] = self.prf_outputs(kind, height, index, [0, 1, 2]);

        let mut h = Hash::new();
        let mut index = 0;
        let mut prefix = Output::<Hash>::default();
        prefix[Hash::OutputSize::USIZE - 1] = 1;
        h.update(&prefix[Hash::OutputSize::USIZE - prefix_len(Hash::OutputSize::USIZE)..]);

        h.update(&key);
        h.update(bm_0.map(|x| {
            let byte = x ^ left[index];
            index += 1;
            byte
        }));
        index = 0;
        h.update(bm_1.map(|x| {
            let byte = x ^ right[index];
            index += 1;
            byte
        }));
        h.finalize()
    }
}

impl<Hash: Digest + Clone, H, O> merkle::Scheme for Rfc<Hash, H, O>
where
    Hash::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
    Sum<Prod<Hash::OutputSize, U2>, U3>: Len<Output: ArraySize>,
    H: ArraySize + NonZero + IsLessOrEqual<U32, Output = True>,
    O: ArraySize + Mul<H, Output: IsLessOrEqual<U64, Output = True>>,
{
    type Height = H;
    type Order = O;

    // RFC 8391, Section 2.5 (layer address).
    fn layer(&mut self, layer: u8) {
        self.layer = layer;
    }

    // RFC 8391, Sections 2.5 and 4.2.4 (OTS address selection).
    fn leaf(&mut self, leaf: u32) {
        self.leaf_index = leaf;
    }

    fn base_tree_index(&mut self, index: u64) {
        self.base_tree_index = index;
    }

    // RFC 8391, Section 4.1.10, Algorithm 13 (parent reconstruction).
    fn parent(
        &self,
        height: u8,
        index: u32,
        node: &Element<Self>,
        sibling: &Element<Self>,
    ) -> (Element<Self>, u32) {
        let (left, right) = if index.is_multiple_of(2) {
            (node, sibling)
        } else {
            (sibling, node)
        };
        let index = index / 2;
        (
            self.rand_hash(2, u32::from(height), index, left, right),
            index,
        )
    }
}

impl<Hash: Digest + Clone, H: Unsigned, O> winternitz::Scheme for Rfc<Hash, H, O>
where
    Hash::OutputSize: Mul<U2, Output: Add<U3, Output: ArraySize>>,
    Sum<Prod<Hash::OutputSize, U2>, U3>: Len<Output: ArraySize>,
{
    const W: u8 = 4;
    type SignatureLength = Sum<Prod<Hash::OutputSize, U2>, U3>;

    fn from_seed(seed: &Iv<Self>) -> Self {
        Self::from(seed)
    }

    // RFC 8391, Section 3.1.2, Algorithm 2 (single chain step).
    fn chain(&self, chain_index: u16, hash_index: u8, element: &Element<Self>) -> Element<Self> {
        let chain_index = u32::from(chain_index);
        let hash_index = u32::from(hash_index);
        let [key, bm] = self.prf_outputs(0, chain_index, hash_index, [0, 1]);
        let mut index = 0;

        let mut digest = Hash::new();
        let prefix = Output::<Hash>::default();
        digest.update(&prefix[Hash::OutputSize::USIZE - prefix_len(Hash::OutputSize::USIZE)..]);

        digest.update(&key);
        digest.update(bm.map(|x| {
            let byte = x ^ element[index];
            index += 1;
            byte
        }));
        digest.finalize()
    }

    // RFC 8391, Sections 2.6 and 3.1.5 (digits and checksum).
    fn encode(message: &Element<Self>) -> impl Iterator<Item = u8> {
        winternitz::encode_with_checksum::<4>(message, 3)
    }

    // RFC 8391, Section 4.1.5, Algorithm 8 (ltree).
    fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self> {
        let mut layers = Array::<Element<Self>, Length<Self::SignatureLength>>::default();
        let mut len = 0u32;

        for mut node in elements {
            let mut height = 0u32;
            let mut index = len;

            while index % 2 == 1 {
                node = self.rand_hash(1, height, index / 2, &layers[height as usize], &node);
                index /= 2;
                height += 1;
            }

            layers[height as usize] = node;
            len += 1;
        }

        let first_height = len.trailing_zeros() as usize;
        let mut root = Element::<Self>::default();

        for (height, layer) in layers.into_iter().enumerate().skip(first_height) {
            if len & (1 << height) != 0 {
                root = if height == first_height {
                    layer
                } else {
                    self.rand_hash(
                        1,
                        u32::try_from(height).expect("height never exceeds 8"),
                        (len >> height) / 2,
                        &layer,
                        &root,
                    )
                };
            }
        }

        root
    }

    // RFC 8391, Section 3.1.7 (WOTS+ secret-element generation).
    fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>> {
        (0..Self::SignatureLength::U32).map(move |i| {
            let mut digest = Hash::new();
            digest.update(&{
                let mut prefix = Output::<Hash>::default();
                prefix[Hash::OutputSize::USIZE - 1] = 3;
                prefix
            });
            digest.update(key);
            digest.update([0; 28]);
            digest.update(i.to_be_bytes());
            digest.finalize()
        })
    }
}

// RFC 8391, Sections 4.1.9, 4.2.4 and 5.1 (H_msg).
// Algorithms 12 and 16 hash R || root || toByte(index, n) || M.
pub(crate) fn message_digest<D: Digest>(
    index: u64,
    randomizer: &Output<D>,
    root: &Output<D>,
    message: &[&[u8]],
) -> Output<D> {
    let mut digest = D::new();
    let mut prefix = Output::<D>::default();
    let n = prefix.len();
    prefix[n - 1] = 2;
    digest.update(&prefix[n - prefix_len(n)..]);
    digest.update(randomizer);
    digest.update(root);

    let mut encoded_index = Output::<D>::default();
    let index = index.to_be_bytes();
    encoded_index[n - index.len()..].copy_from_slice(&index);
    digest.update(encoded_index);
    for part in message {
        digest.update(part);
    }
    digest.finalize()
}

impl<Hash: OutputSizeUser, H, O: Unsigned> AssociatedOid for Rfc<Hash, H, O> {
    const OID: ObjectIdentifier = if O::USIZE == 0 {
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.34")
    } else {
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.35")
    };
}

// The equality bits select the fixed XMSS width or the rounded-up XMSSMT width.
type XmssMtIndexSize<H, O> = Prod<Quot<Sum<Prod<H, Sum<O, U1>>, U7>, U8>, NotEq<O, U0>>;

impl<Hash: OutputSizeUser, H, O> IndexSize for Rfc<Hash, H, O>
where
    O: ArraySize + Add<U1> + IsEqual<U0> + IsNotEqual<U0>,
    H: ArraySize
        + Mul<
            Sum<O, U1>,
            Output: IsLessOrEqual<U64, Output = True>
                        + Add<U7, Output: Div<U8, Output: Mul<NotEq<O, U0>>>>,
        >,
    U4: Mul<TypeEq<O, U0>, Output: Add<XmssMtIndexSize<H, O>, Output: ArraySize>>,
{
    type Size = Sum<Prod<U4, TypeEq<O, U0>>, XmssMtIndexSize<H, O>>;
}

/// RFC 8391 `XMSS-SHA2_10_256` parameter set.
pub type XmssSha2_10_256 = Rfc<sha2::Sha256, U10, U0>;

/// RFC 8391 `XMSS-SHA2_16_256` parameter set.
pub type XmssSha2_16_256 = Rfc<sha2::Sha256, U16, U0>;

/// RFC 8391 `XMSS-SHA2_20_256` parameter set.
pub type XmssSha2_20_256 = Rfc<sha2::Sha256, U20, U0>;

/// RFC 8391 `XMSS-SHA2_10_512` parameter set.
pub type XmssSha2_10_512 = Rfc<sha2::Sha512, U10, U0>;

/// RFC 8391 `XMSS-SHA2_16_512` parameter set.
pub type XmssSha2_16_512 = Rfc<sha2::Sha512, U16, U0>;

/// RFC 8391 `XMSS-SHA2_20_512` parameter set.
pub type XmssSha2_20_512 = Rfc<sha2::Sha512, U20, U0>;

/// RFC 8391 `XMSS-SHAKE_10_256` parameter set.
pub type XmssShake_10_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U10, U0>;

/// RFC 8391 `XMSS-SHAKE_16_256` parameter set.
pub type XmssShake_16_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U16, U0>;

/// RFC 8391 `XMSS-SHAKE_20_256` parameter set.
pub type XmssShake_20_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U20, U0>;

/// RFC 8391 `XMSS-SHAKE_10_512` parameter set.
pub type XmssShake_10_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U10, U0>;

/// RFC 8391 `XMSS-SHAKE_16_512` parameter set.
pub type XmssShake_16_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U16, U0>;

/// RFC 8391 `XMSS-SHAKE_20_512` parameter set.
pub type XmssShake_20_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U20, U0>;

/// RFC 8391 `XMSSMT-SHA2_20/2_256` parameter set.
pub type XmssMtSha2_20_2_256 = Rfc<sha2::Sha256, U10, U1>;

/// RFC 8391 `XMSSMT-SHA2_20/4_256` parameter set.
pub type XmssMtSha2_20_4_256 = Rfc<sha2::Sha256, U5, U3>;

/// RFC 8391 `XMSSMT-SHA2_40/2_256` parameter set.
pub type XmssMtSha2_40_2_256 = Rfc<sha2::Sha256, U20, U1>;

/// RFC 8391 `XMSSMT-SHA2_40/4_256` parameter set.
pub type XmssMtSha2_40_4_256 = Rfc<sha2::Sha256, U10, U3>;

/// RFC 8391 `XMSSMT-SHA2_40/8_256` parameter set.
pub type XmssMtSha2_40_8_256 = Rfc<sha2::Sha256, U5, U7>;

/// RFC 8391 `XMSSMT-SHA2_60/3_256` parameter set.
pub type XmssMtSha2_60_3_256 = Rfc<sha2::Sha256, U20, U2>;

/// RFC 8391 `XMSSMT-SHA2_60/6_256` parameter set.
pub type XmssMtSha2_60_6_256 = Rfc<sha2::Sha256, U10, U5>;

/// RFC 8391 `XMSSMT-SHA2_60/12_256` parameter set.
pub type XmssMtSha2_60_12_256 = Rfc<sha2::Sha256, U5, U11>;

/// RFC 8391 `XMSSMT-SHA2_20/2_512` parameter set.
pub type XmssMtSha2_20_2_512 = Rfc<sha2::Sha512, U10, U1>;

/// RFC 8391 `XMSSMT-SHA2_20/4_512` parameter set.
pub type XmssMtSha2_20_4_512 = Rfc<sha2::Sha512, U5, U3>;

/// RFC 8391 `XMSSMT-SHA2_40/2_512` parameter set.
pub type XmssMtSha2_40_2_512 = Rfc<sha2::Sha512, U20, U1>;

/// RFC 8391 `XMSSMT-SHA2_40/4_512` parameter set.
pub type XmssMtSha2_40_4_512 = Rfc<sha2::Sha512, U10, U3>;

/// RFC 8391 `XMSSMT-SHA2_40/8_512` parameter set.
pub type XmssMtSha2_40_8_512 = Rfc<sha2::Sha512, U5, U7>;

/// RFC 8391 `XMSSMT-SHA2_60/3_512` parameter set.
pub type XmssMtSha2_60_3_512 = Rfc<sha2::Sha512, U20, U2>;

/// RFC 8391 `XMSSMT-SHA2_60/6_512` parameter set.
pub type XmssMtSha2_60_6_512 = Rfc<sha2::Sha512, U10, U5>;

/// RFC 8391 `XMSSMT-SHA2_60/12_512` parameter set.
pub type XmssMtSha2_60_12_512 = Rfc<sha2::Sha512, U5, U11>;

/// RFC 8391 `XMSSMT-SHAKE_20/2_256` parameter set.
pub type XmssMtShake_20_2_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U10, U1>;

/// RFC 8391 `XMSSMT-SHAKE_20/4_256` parameter set.
pub type XmssMtShake_20_4_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U5, U3>;

/// RFC 8391 `XMSSMT-SHAKE_40/2_256` parameter set.
pub type XmssMtShake_40_2_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U20, U1>;

/// RFC 8391 `XMSSMT-SHAKE_40/4_256` parameter set.
pub type XmssMtShake_40_4_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U10, U3>;

/// RFC 8391 `XMSSMT-SHAKE_40/8_256` parameter set.
pub type XmssMtShake_40_8_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U5, U7>;

/// RFC 8391 `XMSSMT-SHAKE_60/3_256` parameter set.
pub type XmssMtShake_60_3_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U20, U2>;

/// RFC 8391 `XMSSMT-SHAKE_60/6_256` parameter set.
pub type XmssMtShake_60_6_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U10, U5>;

/// RFC 8391 `XMSSMT-SHAKE_60/12_256` parameter set.
pub type XmssMtShake_60_12_256 = Rfc<XofFixedWrapper<shake::Shake128, U32>, U5, U11>;

/// RFC 8391 `XMSSMT-SHAKE_20/2_512` parameter set.
pub type XmssMtShake_20_2_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U10, U1>;

/// RFC 8391 `XMSSMT-SHAKE_20/4_512` parameter set.
pub type XmssMtShake_20_4_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U5, U3>;

/// RFC 8391 `XMSSMT-SHAKE_40/2_512` parameter set.
pub type XmssMtShake_40_2_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U20, U1>;

/// RFC 8391 `XMSSMT-SHAKE_40/4_512` parameter set.
pub type XmssMtShake_40_4_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U10, U3>;

/// RFC 8391 `XMSSMT-SHAKE_40/8_512` parameter set.
pub type XmssMtShake_40_8_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U5, U7>;

/// RFC 8391 `XMSSMT-SHAKE_60/3_512` parameter set.
pub type XmssMtShake_60_3_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U20, U2>;

/// RFC 8391 `XMSSMT-SHAKE_60/6_512` parameter set.
pub type XmssMtShake_60_6_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U10, U5>;

/// RFC 8391 `XMSSMT-SHAKE_60/12_512` parameter set.
pub type XmssMtShake_60_12_512 = Rfc<XofFixedWrapper<shake::Shake256, U64>, U5, U11>;

#[cfg(test)]
mod tests {
    use super::{XmssMtSha2_20_2_256, XmssSha2_10_256};
    use crate::tests::{hex, reference_vector};

    #[test]
    fn reference() {
        // XMSS-SHA2_10_256: expand_seed in the C reference was changed to
        // RFC 8391 Section 3.1.7: PRF(SK_SEED, toByte(i, 32)) for each chain i.
        const PUBLIC_KEY: &[u8] = &hex::<64>(concat!(
            "e68570fbe70a2c2c025dc36cb5f3fc2a6ceeb0771348619e6996694747fb5022",
            "2424242424242424242424242424242424242424242424242424242424242424",
        ));
        const SIGNATURE: &[u8] = &hex::<2500>(concat!(
            "00000000c1bdfabaaccba6cd9e2a6fed1f897c9627ff6205dbc06425f856ef97",
            "02f32abf1dc9c37e858b4724727b20a1642af09d9db4557f3fb8776844ea585c",
            "1ad08823ad92b281c912e7b568ac74a35ad202dca72511e3a75b1d15893bf782",
            "9db756b20f1259c7ae0cfd46e70a668668ce8e3b989d25cd5466b21e1b9f8e7a",
            "eb63b7c9c74a403aed85df6c99c98121cf9d8df7c5bdecf11a2b43a5771fdbd3",
            "839910dd2de1fcb5473d62bf5b8acf613fe4e8c3d7d40426d5666d75ce926179",
            "1fd29d0d080b6a0ca61bb7ab91ae2264bc11cedfdf2b32dce8fc08b908732567",
            "6fa1ee593ce0bf9220f103b9ee0ae7bbfbc1a0f3d352b8654b55972fedef89af",
            "843db897cf8689a801f48c2dce05711a3b1d3620221f5a5bcb2d91366e0c046f",
            "af2f5b8081fe8fb21cf069da8999bfca031089d62cfb9e812db79bcdf32c2dd5",
            "c6bcd164d96d88df0bd20b2669ec2c7bccf401e0c6bb5e995e85feca48806457",
            "30c2382bcf53d787e5c385eb311224a7819bfa09aea6da310b23eee8551bebf7",
            "fa131bd006e9989028f2f40970b9c793e30b838e1d2032513ab3acc8cff77242",
            "aa3d3ba80306f933ee3633655080b11724687720536a81ce9a2a7ed155b318c4",
            "5df84c919d3f55362eee95819fde75c75cc24260bf060f43facc8f6bdb9697c6",
            "6e0fe45136115123d7c50654f7813f932b0406836d8829cf69964f94c3cc90e9",
            "ed1c456c5c8e0306d4cd3c51e3eb0d7ea6f9589dc97b9ff62f7a77276cb2cac5",
            "1fea3f536ff16b42e56aa24b194c0028a84766e89518e3aedb05532f53e441cf",
            "f3bc8107a45ea43ea71cf9b9f4b27b4a1e54a3f6420fabbd7dcb0dd13769f3d7",
            "62e6f08f759a2332614dd08fedb8c2c31b265bae42c8839975cad5e10adf6868",
            "88588f97f8b2ed6d1ec2e131165d66cd2ce158e92d0f5f50e8ebb5ce9c027ca8",
            "df170b16b6c1700308b9bc8762f2039a3e3c7b1f2556a841c95ba8ad3ebdcad2",
            "d4589c1c369d62aee96c32d450616acde39c880dc67996a4999568fdb16412f7",
            "d89370306172ea23b58f1b03771c048017e3de3a7d4470daf3d7432fd6fe2ef9",
            "21653074cb4113a6ca00abb23a426d24838713c3b3c604b71761ad92070f4489",
            "6247b824f9f5e05ea2c5dda121f73a4d8b225c550154801411ab37a6cc098108",
            "95508f5279ca0876abe33ffac906a34014070fd7460bb1ea6d3643789079f776",
            "da20a74a62143236ec4ac1931994eef1a0fe1ca799f477ecf5dba1223a9b80ec",
            "3242c2dfc618657bf19ecec6e9d8423ee90567be020b1b2349ce437b95cfee24",
            "c242a3029f141cd694defde876685f142e0ecf8140520d1fa6c12e67bfac224b",
            "70984706dfb4e09456e5f1452bb407be9e836617bf738e7c7f2824c49a86a03e",
            "c5057fcf89c38793297e9b4883081ba455ae424d3ccab0c16fe170beda2e7c94",
            "deb0d65fde9188958a2de6d6a48e25e04da51aed7e1ac54898b7bcec3b11228d",
            "e5880ac6eb31017ceb0facc56f2f8ae5132bfb275694f8d7ce21ebfad3384d74",
            "a835a94ec30a9b1e13a019102df3804d33d05ba8032962a5f44ff7c901ee1b88",
            "5ed1cf1860cb3896737fcce686d72c14c2d03c67996f78a87619a43db1c15c28",
            "9905e64215059a9672f0e5998c371f7b259b5c49d5d525c04e4445ca7355b833",
            "f56e4435bbd7c3ffff90cff8ae98e4ea0cacd5b9a9d7d358d8d409dac93124ed",
            "36989b160a914de7d6823b1a3244b57df06c7b66765f801a5e0dc60315bebac7",
            "03c646d262423e592a3f2bc31e712b06760e3c1a383970db843029cd42d21936",
            "f8eb001acee6287e40fd1b05fef68a9e61d00c6d83ff9dfceacc21d348127d39",
            "84d010a8e0ba2583dcb8c1d2d21748a50d248295b9d4ab19ba86a4e7f195b3ff",
            "9e59277e1417bc79723cfbc6b8d6ed6fdc8dce83b1650b553c7dd72ce7adcfd4",
            "2deb74b7e0635aeb4b771972c73bad5a8951181a689fc09c954fe6472dc83267",
            "396188c6a61a00be7a16d943688cfd21b09c71661aea8264dc3170d853fa53aa",
            "bec8cb2c13191a49d83cc3bbf5e879a2e361da1a63a29d7a3a2a72af43edf51a",
            "0718dbf3d52c7d31de1484a03bacab503e7ae38b7c9253c189c9397fb780c093",
            "61071a4ffaddb9a69ec991b577857a72057a7cb7b41021a4b93251619c9d4b7a",
            "9535c913d2ea363a1478ba84bf9ca32cd09f435db6f1a55938928fe0e4b2d135",
            "44aee8e2f174a156c7d0ab088b46afc13c8464a1eaa4bcf9afc8c31599634e3e",
            "70db55511a400a9bc2e6a9e2ee1f5344f17528d73fabc894a2a2130885cb44a8",
            "d28bc34476bc391b35e08faa4e08f66eaf25ca7d1410eb31f100f4ebec87f8ee",
            "1402ee721990929459ae5f7bfb763d12706387516ed2fd6f1a6cc01ccff689d0",
            "52b7907802bbfa5d31cbcba82847a90ad9977d894071f595edbb6b8ac2c0a1b1",
            "85c17ff009ff750b94b632ce3d611311bb780fde869986dad6328cc0ae20671a",
            "2453368b414de39eb4300a45b0cf907d49ae59fa07130d93523789ef03260e73",
            "53e2541ddcab8e73567cf0417b0ada7e2dda3f902c5bc1927b64f1faeb871cf6",
            "3523e3a35246776f9246881dda15ddc9e66dbab6b0bec48d47e833df6520ad09",
            "7b43eea47c7aa154a8ace8fe6b71e6b4b1061d9004bf346f2bf7521f2f1c5442",
            "771c4950484b3e1c4fd6ad77b55ea9c23dae5bc5905824ade7d97ef75478a09c",
            "2166a0d0ef7644e5432421efe0281f71f1a9ae43efaa3919f897ec1b1fa6765a",
            "78d3714bb49e70e9dcfb0e5069d5458f7a97d3ca9ab5dba64693cfb5e9c4477f",
            "afa6db3924363b38f86df0b79a7b6020f7e812d59eff2c968a0e5cc7d8ff277f",
            "302d9adef930ab4085316d39050017812ab7a935222b76dc2c2cd7c7d70887d2",
            "b2dea55d69cdf9b4fd55931ca2aed432e373240aba86ae0232ae42e480aba918",
            "04b9ccc1db410fe9044126aeecdd1bd1027c11104b54e27327e618daccdef22b",
            "f2b0bc268ac7eb55a26e4884c3b9c9e6a912b23c54cb900ea8cddcae7e5b00a9",
            "1b14a980e8cf422449a5dea4ca99de1122e0f4586838b1d43a026cf86a026d8b",
            "a8354b1af8eeebe76da674f7ca0a9f883cde3f53509e7651a38b58fbc66b0f52",
            "97674f5fbba7d8b8823ea98741207341eb7fb33846ebb67976f1e8c33e769f02",
            "76ca9db37fa80c7c1ffa83fc88ad4ddc03848a6f581afe9b3cdf5f500b78d014",
            "3fc38cf19c89c6c8288b6a36ed834ec4f5f969373f57ec8910528cd8252a87d6",
            "65e979454e4f329a612a80dfbf1216b3c85a74fcee9258c4df32d2a03aa38541",
            "cbb8f7c73f9e9bf536e28e27fabca64fc3a0ae60f295801d016df48b93576b3c",
            "e543258419a99961c943e9036c270d02e6b91a5d639dbd87ba36dd94a041d796",
            "baf1a2f0ad3b50b0e7d2cf8fb8cadaf79d7cbdd42a4fbc51ea4bd3a4fea03c04",
            "12b64d58bca05c25c9069e95311680c7488842099a9d85cca5461b290c7456a4",
            "e1194aaeeb8a0477a64ad7e20d252fa589ba1cd1fde4164942b765a8630f9e3c",
            "1971b58f",
        ));
        reference_vector::<XmssSha2_10_256>(0, PUBLIC_KEY, SIGNATURE);
    }

    #[test]
    fn reference_xmssmt() {
        // The C reference uses the same RFC 8391 WOTS+ expansion as the single-tree vector above.
        const PUBLIC_KEY: &[u8] = &hex::<64>(concat!(
            "6fb82279ea8ae1490d7bf09a8f4cb5685f4873f05db070c17f36771dfa1104b2",
            "2424242424242424242424242424242424242424242424242424242424242424",
        ));
        const SIGNATURE: &[u8] = &hex::<4963>(concat!(
            "000405b8cd10a5fd8ca1576e02357b65945d803d1ad04e097f8e2990cacb55de",
            "75301533898296c30ed66514874e924ede1dd24e4458795138b003de0d70f07b",
            "9e91bbbbffd64ac8e2569ec9176d5d46fb5eed74469d93549237ba439b10c876",
            "a7ab050c53b69f0a9c11bec531fed3f66de44901b8a50d40759f78e6d5a312a9",
            "e18d685b95867c96ad07db7beeb3c8be4023f0cd84fa3b79a2e67823ea2c97de",
            "80e4d757ff58a3c9dedf6a9296c107b4b9c53db6542d5b13a6ab475e8102c376",
            "9819c4ed24b6f5278cbcf3e7be5c92bd14d86f02e2147bef66c535dc7cd4f2ef",
            "9cbba0c08cf5edde2c3f5e87c536d1367a507b0e2bdbdcb5b4201638aecd91c0",
            "6c43edb7daa81f2049c8784f6c941eeca7ccece5fdb55722c9c1e79401b781d8",
            "3b03876302f1eea0ddbe36c4c41cc4f88f01091a79c1fa1ccc30285baaab049c",
            "23e669124c79056fd350b5aac2c3aab1c91bfc881ed9d0842a88168d2c95991d",
            "249bec1981d659edae324c19f7f6245709ccc84a9f778e417509dcd385b94430",
            "fb145aa4aaed5225d685767d98564c4d6d4ea5dac8803f8e7f0018f34f3b87c9",
            "8ced8536f9c0ee95c3743069dc1ad3c6218969a181f176519f739efd7a4b2c37",
            "603908b64fb7ea6c2a7b90a2a4382da5ceb28e556cb19a0f8383b21cd94eab79",
            "dfe923908bce276cab0e23ba59a2086fedf36a0c74281b18c80a5b258ad1e364",
            "7614d68d1c8fb51a5db5d0c9bee539387019e37cf6d8a7ecb61a68ee0f659df5",
            "40985894d0f5939df9fe5354b91a26c1a24fbe5cac6275479dd6f554a685d456",
            "55dcc81ebd6a4f798e4471569a1e822fba39531f3a8d40dfacb046f31761dfec",
            "c56438f32fffc78b7c8c3d222c928cf9d4de0330075b127ece8182970665de45",
            "3c045dbc382d71af0518ec7e0812d5d24154b8e1c5831e99a55b092b8ed24aca",
            "6b6540faf0729889d6965652e5c7471d922e073c2e76145dbab5f639ac8a1213",
            "16f94998b089594319875211b11e4846b8eb9ab94fafac03da6a2fcd4a5f981b",
            "57a74bb796ff3d7f96fd859a650869e96f2726c9b03f31d0bc233bdd91db833e",
            "d8982d575253ffa74e091820448dade33d59ac08d5f0e6badc8e7d4bdd5e09ba",
            "c64239a858e7c413d10523ff2aebbdbe36607c3c34f318023b252a41a78b5c0e",
            "5900b9cf05dc25cf8129cd2063348062a89c6d1bad1264f4e21c8f9705e34d46",
            "d9cc8f6e02f5924eab37c8db994e8781f837d29e1b512e5f916e4239b98dc74e",
            "d39dd847bcdb47248ce53b74c20402ea81b6b3231dd3c81faa745198134dc443",
            "834d9ecb270c0075f146bb2c01dfdac45d67ec687023b1b807821d627cc38d56",
            "a8785d052fcec5c83304df41cafaa522de65cbddf08e235149b974c9e1d3e94d",
            "2cb594a6ae82f53e6c740b6cc7bec3f4ffc38e3af3f17c8b88344047cd273086",
            "8bb311b3f6887a45b4a744a469f8c706c4d9da8f1252c4e0743631d16085ede2",
            "6a83c72d48f263e9603f75e9ba58371d7fc6ac1872a7c3d4186c79840f9364c2",
            "5269bca32f8102d8254fa6990af72e669d76d55c93e3f2cafe338c7c02580914",
            "c56b2d54727f34ff75f9a60fa28072704503574e6271162572f31210f53b0e2f",
            "1416f551eafb4691e96f4a5fc72275a1064239e74fdad46196f910d63677cc3b",
            "c51f806fedb8869892068d846ceed5003ae713d6a6e6407e7cab6b777156d807",
            "9ef32b71a682e0cec4f8b529f35abcd599a1ae2a24f03363f11a4f47e7d97aed",
            "bedcdcf2e98755a188d0570646a24892acab72b72df4a22c9a37194e0673bb5c",
            "98e87412012697513401471416ba99381e510761e865181d072467d67cc47e34",
            "77eee56fc598a0e46674c6fddd14d9c46874723785c38cc42bbd7db261566f63",
            "5ed1da379bc59d1f3b112448c19694cbd80bf44810081a08a849d973ca8326dc",
            "98ea6ca9300a8add4eab26267d94b5062985e91f1cd8fcbe5dcb4b16a938b4b8",
            "d005bbf088c0fc14109dd7dddbbb141538a246ef22f8c67e92baf10f860e37f0",
            "3440c33cac499931b2aff0782ced53aafcdd67279f335e3bed93bf8be7475f34",
            "70d2419a2bb98924b9b64fcf56cc26e0955451ac72a0d4f9d1fbaf511ef36699",
            "dccea79432bf397364f590ee219b856d25183a83aa160440f0339ba4776bd9ea",
            "dafaeb5b77f1176b5f575a63fc86948b60cb7ef46c2a635125cd073acd7c5957",
            "54e5e0441701e2a1b796252c03b041f60c4d2dad700c3240ff8625d39e8ef44c",
            "bba63377d23cd50ff9a98da06f74ba8f6b949decfa3d7cec9d83df99f5ed58ef",
            "766d70023f04d3710c80b67d3576ae50fbf2fee84ecc734e057e392a2ddbdd3c",
            "f423d644147fc1d0073665ed5b7bbd2d2c04b1ec97b994fbade30e1ada4b65e1",
            "5d635de5f057319976e82710283613b9bf04c83cba21609add1518327e83289c",
            "3a7b9ad8e23812ed42154ca14b095fe9f5ada8510b255426fc921590cbf2b2f9",
            "685f82858c47010d66e966a2a179f3073927260d6897c1c04ad859e77f569e26",
            "4c7691d6f10a32f216ddadd5e4b7b9499fa7b7221a2574166329921a472ff0b5",
            "5d587d1351f3691614f0ad20caac4099914d304d4cdd309a70f1cf0c5dc3e94d",
            "1b564bd7ab7bf3dee2d5233f552c0aab32362630713760fcdb68c7c21d04d2ce",
            "a9a534474bf392f063a4fe250befba050603f0809626931048b0126fb9f7f853",
            "28302389264dbf2b3f19ad1da5976acc42d2ec80d3170b2cd35c3617bd6c230c",
            "ae6382a98b18bc66c463e75527e9e66dc0ca7f07131025d3b3474444eb8c905e",
            "0199b07637022049a0c3f46471bb0ba8b5c61d54c1233677aa0a4432b0776b9e",
            "42253508fb23dc50cffcd85784096549ac1e8f0d028960b6c2f410912dc5aaa0",
            "9df0c663d1ca27e95569c2fbab63ec1f99dae6823d7796440172f275846291b1",
            "cefd1650107e7bd261953f56e2bc7ed0cead4134243cfa314af2c27d67caec0a",
            "d74ecc5f52a7fcafeaafe84b2b43a8e785f509c0537674ab078af9d68f1506a7",
            "d96bb8e8e30bbe2bd25e195e28f88b7af6ce741345b691926e7efb32643c8d02",
            "1d3918570a550bbed37a10fe2ef7e4314b48bdaaef53b4ec32da2623f776d9a6",
            "027452c2effcd1a08c10e411d875f7ea022112692cd8b4d1bba5fe46155cea7b",
            "3d4282bd3eb8d98fc8436d53f6c8a82c514237d810d52f39f61960b012da74d5",
            "80434db8a2fe5986ced7f55f07f3941006dbd11eca7dda88cb9ebbab4b8382a7",
            "9217838fee43d85bc9b9e9b98c405323fe744356499c42da6e05a78d231d0624",
            "40d4a0edb0f3556b9e1411cc0a282f92841d39c2e6b7005b8c7f6fe8ffb714e9",
            "79aecd60f3ba2bd6cf50f8abcf7cb8f01cd4caf6c0750582ff37af1cc308e858",
            "702ae0155b3420ba5b73445952d0c7187966dec2d741912780aaac09b9df7351",
            "23d359ab2eb0991cd819ab61faf1f2d80188636006d46a38f4d8bf465420d01f",
            "b6b4c6f8d172a6b368e4c59ffe2e1bca6bf5fd52764860a8998c872950d2001a",
            "380ef7d412d679eadc3fc90a274140a47746f6473ee11ff1cf3c5b355b4dce71",
            "1a504cbccd347882ff961800d9896988dbeb0a8fda4022616d81814c54a95e40",
            "4b2aa2a6b8838c4405d4ad831cd5929524877460814fa26963bddd638e6c009e",
            "b64a196d1dfe63bbab39bb4f28fd9dc81532ba3d836269c771bc73bee2afa30c",
            "4c872be71745b1df481de470a02508843ac0b8abc2f6bca48154d62177fc86c1",
            "5c2bb656b2fd7881411629ba1064ecce9efef66f253fd00b56dc2ad086e342b7",
            "67e19c18801cf371f77dbf7d140fd2434c30a1ce9bbaa2c95af8f1feb062bb73",
            "0b68a8082f0c9c7075e36cc451bb56beda746752c69407fa4722b10c9df84258",
            "5e1a75fc443174d6c428f4d415d728fc49fcc8427c7097bdafd3b9abceb3b3a2",
            "0570dff6f8bf60c6a2d6c89c6736f66c5c66424fee3355a7260b2cf7147e653a",
            "94114d19c1849946f2072d33aedc57f4d1825cbc8614ec475625ce1e20249032",
            "6bc3def17ded106cca1ed00368fd8fad602c00454495079e27f722362bd27d66",
            "f2ac2f158316fcb84ef9df7b38c3b7d18cf909c75f2a7cc5784d2eb246d7c303",
            "b774b89fd69c487b23fb9507b8ffa5a3496355a1c591b4f611d2757a81421f3d",
            "3057a455a83e40621c202a8f6e922b655f49a33085c71ac11120b2c075da6863",
            "36607412bbf0ded3e12da0a6223796c26cf4ae8aceace9bc5788f5c50dab3b39",
            "c2ed8bd8a0112f1d34d15971041472e984cfd0875806a19408f9117e0c7d6993",
            "9e18705e6f54acf2e3698a520a4b369730cb393e845bca395e3d709e51a8d2bf",
            "8d7a6c28d62c89e6ce23f28c3f8e52a59381a6a974c3ad572a4af193cb60b057",
            "057119a55bf8b7d3f935d183ae814d621fa5b1637e177c824d9ead326ff665fa",
            "4f6709ab3dc027fbe743fdfc580462aa1cd1fd211bb3a0f6741db6593a4c5eeb",
            "9fffa51d7707e57d88632dc7cab8c8f520b37d6bfd7b3cf8ee54d7aaa9a29b82",
            "403e9c9bc0332ab2c05473ef69333992b2669ffc8cec24dc34063c56da78981a",
            "ca07f3a543f39a39e3a411df0a3a71471526be5af53bd9f4cee958fcdc4fc249",
            "1ee761d988fcda75dcd41bf98e991ceb73b35cb22ceced070b2003aeb9ad79fb",
            "7fc145f543ae989f43a61e4a4e670b502ea1310c20b923ffd41e589f544ebd49",
            "882fc12045234a6fdc62dca083659674cc77241f9894fea76fd458be66885b98",
            "608327e338dba115a563afff06bbfb32781e12e9e85e4f177dfd805d06b60cb5",
            "4249e246afe3750fc9ea55cccad18383d024f9ff673421cdc3c07380e56f7c00",
            "78953d24e2027c9319529101a7fa4d377795bd4b97fc95dbcb5f2a85c3ac0e3b",
            "383c7b96bde0dde82ceb2dbcc2e1244de54b69d295581615279a0e85a0d737b3",
            "43eb28f38e21e38d0eeb57fad258d406ad574ad38f9d1273a1e487c243c033fe",
            "f43ac35a623a71f01af5459d5e7f82a63f729cf5b655984d49b21fed0bf3c1de",
            "5a05540fbc6625c41b7dbf89d75e88aebb0e1fe64d2dd63a644e20b7fd7bf70c",
            "854b5e42b1466f84a6dd6b1b6b910dfc6ac9755a3048dde1aa0cec14f0ff5ea2",
            "50c05b14674f1e3c25b657658c7097f1c40ba5902551068f7c5a5cc7830aa9b6",
            "e359115c9d68ee1f510f19c1270fd82656e0801da78930dd94b54458f1f5c289",
            "56398083abc7ccfded4d31df21d06b467e3124fd79fc4240528cd2f9fc60810d",
            "956eb635d65f873e2c2eeed4bb28b9d719d74e0dd8ccdd2317b00331252210ef",
            "ef3660b7b0422b26d2455977046721f521a7c4cffe3880c553bb331296669f52",
            "18316ac32ca59e269c60620421688083192c0cd986b3b7db51b6f794d1376d3d",
            "76a43c0bd50c40bab1dcca2b9c9139af0f1c49d9eea08095081490a07538342b",
            "e906c3bc667cb6edeae1f118d33055780d45d04e37e4b888d1606e78fce504bd",
            "666fcb4c4e295afa34ede9572558e0d28bbf4bf70d3e760c077eb86ead83a11f",
            "4b8138aade6422b84f37bebe9aa0af193fc4fe7a72862f82b64d2026ddb9b018",
            "e2c2d740c00576c176117d056e4699275d060014960de3b00faccb508437c830",
            "ea12188bc7fc4b7c7b5bc2f0435e6149ac59ffacb770bccd1e5ef66e5e22e40a",
            "6077d245bd7d3a7f9cdb8e2d765d1627595ea22274c57fedc8e23ef37ae59a8b",
            "5f89bc6bad257e9e75d66ce8a4f847cf718009895c9e314bb999d10c2b8b45c6",
            "ee561dd720eb13f390caebebad947ca559af78983569582a1e380c20563df896",
            "35ee3ef2653a6d8ece784ed67a8063e261d2b512739e7b4934a2294923e0bf1a",
            "c58ae4d69ab1026fb050e791b45f9546b0588cdf2866cc7b16ab99dcc74fe3aa",
            "a2838bb49d3d58fc68dfda84d7bcc717a49f10702d4b347b0eccc992edb9dcad",
            "20cd5048ccec2be2c31694bc06a4a5f5a12f3eebe1043f70dd78d23805d190ed",
            "644745f94a4d0bfba768bd7a00fa1f2114838976402a06f3dc63f20306175004",
            "cfc518bc8634ba4eb2aac413b1477213471b207d800565bbe1954a58c06d644e",
            "2c4d56200901416d49e2953e478a36eece186ffde246bf6e3d9aef1f2195f7c5",
            "737e09725bb62dc7b97907dcdf4ffadc1e86e38ac93a77705f04317df33ac87a",
            "5b4eefcbd1dd0a778f7936f012c014ae3bb06d5e5943908251bb7e3ff26cb807",
            "216839151d179510439f401c3e8de1c8d246f891b0a6638f9fe8b1c1cfbe597e",
            "7cb3571e3e3dc5c27872fb56d5c0923bca9aeb0f685d8fd017c7aa920e40bce4",
            "0cf0cdd17b4d38e0de7f9fd897eda7cd4a33f7119ecef6a1303614af9a7e0ec1",
            "eaf75753f83a5098f30d8fe2221c8d7361fd543f8f3e40e6fee316eb6bb48e9d",
            "c564c5f944663184ec04bf87c732ae8a882f08596c8645e672fb741efb654432",
            "e68fab3ca13724716bd3fbb99b846f7cb05f7e1e0fabbde72a144ffdb1255499",
            "991cf14899a491559c893a60eafbdf0f1ca11d13baf4bb620842e30244d71bdb",
            "c315127cebc70178b11962714c12a22c38f673ddd5e47c64372d87198825c740",
            "7b1b94f7467641edcca1e41263ef9df8e2bb4493ef69f7d525f9d2a635027225",
            "e10188e0243af5977bff9ceefd530c455ba82d6e9234c087b14e5c3d9f9a285e",
            "2b6d86f08a0cbeacf40c3cb486e19f4e1d029d2f9b972680884d6ca6fbfbb4b5",
            "f130241f4cb0884c91c603fa89a7d282cc04c65f719c4f0b05b6ab16226fed03",
            "636301325b206df4b2ca4ae667e6a3c1c5a8d691613f7c1eb814ccf2c03ae522",
            "945364d152fc216d36b29e4fc73dcf0c2a4f16510258e248345feb70d0ec33c8",
            "0fd8eaf22be77feac3b5c3251463e88a4de7140dd6c2ca59d4093877965c0fb0",
            "f304c7acede8d890a726e258333513817229745f3ed170e5f6f0792a52f29630",
            "98dc88de8b12f7adec0618e78cdff59a4a53a838d1f4a452f21a7f86393b4cb6",
            "64517ce1b973decd5cc2d4df3aeac28f939615c0f62a18cf51e7590d27990f53",
            "108517",
        ));
        reference_vector::<XmssMtSha2_20_2_256>(1029, PUBLIC_KEY, SIGNATURE);
    }
}
