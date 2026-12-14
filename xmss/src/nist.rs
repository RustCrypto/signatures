#![allow(non_camel_case_types)]

//! SP 800-208 implementation.

use crate::{
    IndexSize,
    rfc::{Rfc, prefix_len},
};
use hbss::{Element, TruncateWrapper, merkle, winternitz};
use sha2::{
    Sha256,
    digest::{
        Digest, Output, OutputSizeUser, XofFixedWrapper,
        common::{InnerUser, Iv, IvSizeUser},
        consts::{U0, U1, U2, U3, U5, U7, U10, U11, U16, U20, U24, U32},
        typenum::Unsigned,
    },
};

/// SHA-256 with its output truncated to 192 bits.
pub type Sha256_192 = TruncateWrapper<Sha256, U24>;

/// XMSS with the seed-dependent WOTS+ key generation specified by SP 800-208.
///
/// The per-tree height is `H` and the hypertree order is `O`. A single tree has order zero.
#[derive(Debug)]
pub struct Nist<Hash: OutputSizeUser, H, O>(
    /// The RFC 8391 scheme state.
    pub Rfc<Hash, H, O>,
    Output<Hash>,
);

impl<Hash: Digest, H, O> From<&Output<Hash>> for Nist<Hash, H, O> {
    fn from(seed: &Output<Hash>) -> Self {
        Self(Rfc::from(seed), seed.clone())
    }
}

impl<Hash: OutputSizeUser, H, O> InnerUser for Nist<Hash, H, O> {
    type Inner = Hash;
}

impl<Hash: OutputSizeUser, H, O> IvSizeUser for Nist<Hash, H, O> {
    type IvSize = Hash::OutputSize;
}

impl<Hash: Digest + Clone, H: Unsigned, O> winternitz::Scheme for Nist<Hash, H, O>
where
    Rfc<Hash, H, O>: winternitz::Scheme<Inner = Hash>,
{
    const W: u8 = <Rfc<Hash, H, O> as winternitz::Scheme>::W;
    type SignatureLength = <Rfc<Hash, H, O> as winternitz::Scheme>::SignatureLength;

    fn from_seed(seed: &Iv<Self>) -> Self {
        Self::from(seed)
    }

    fn chain(&self, chain_index: u16, hash_index: u8, element: &Element<Self>) -> Element<Self> {
        self.0.chain(chain_index, hash_index, element)
    }

    fn encode(message: &Element<Self>) -> impl Iterator<Item = u8> {
        Rfc::<Hash, H, O>::encode(message)
    }

    fn compress(&self, elements: impl IntoIterator<Item = Element<Self>>) -> Element<Self> {
        self.0.compress(elements)
    }

    // SP 800-208, Sections 5, 6.2 and 7.2.1 (PRFkeygen).
    fn generate(&self, key: &Element<Self>) -> impl Iterator<Item = Element<Self>> {
        let tree = self.0.tree_index();

        (0..Self::SignatureLength::U32).map(move |chain_index| {
            let mut digest = Hash::new();
            let mut prefix = Output::<Hash>::default();
            prefix[Hash::OutputSize::USIZE - 1] = 4;
            digest.update(&prefix[Hash::OutputSize::USIZE - prefix_len(Hash::OutputSize::USIZE)..]);
            digest.update(key);
            digest.update(&self.1);
            digest.update(u32::from(self.0.layer).to_be_bytes());
            digest.update(tree.to_be_bytes());
            digest.update(0_u32.to_be_bytes());
            digest.update(self.0.leaf_index.to_be_bytes());
            digest.update(chain_index.to_be_bytes());
            digest.update([0_u8; 8]);
            digest.finalize()
        })
    }
}

impl<Hash: Digest + Clone, H: Unsigned, O> merkle::Scheme for Nist<Hash, H, O>
where
    Rfc<Hash, H, O>: merkle::Scheme<Inner = Hash>,
{
    type Height = <Rfc<Hash, H, O> as merkle::Scheme>::Height;
    type Order = <Rfc<Hash, H, O> as merkle::Scheme>::Order;

    fn layer(&mut self, layer: u8) {
        self.0.layer(layer);
    }

    fn leaf(&mut self, leaf: u32) {
        self.0.leaf(leaf);
    }

    fn base_tree_index(&mut self, index: u64) {
        self.0.base_tree_index(index);
    }

    fn parent(
        &self,
        height: u8,
        index: u32,
        node: &Element<Self>,
        sibling: &Element<Self>,
    ) -> (Element<Self>, u32) {
        self.0.parent(height, index, node, sibling)
    }
}

impl<Hash: OutputSizeUser, H, O> IndexSize for Nist<Hash, H, O>
where
    Rfc<Hash, H, O>: IndexSize,
{
    type Size = <Rfc<Hash, H, O> as IndexSize>::Size;
}

/// SP 800-208 `XMSS-SHA2_10_256` parameter set.
pub type XmssSha2_10_256 = Nist<Sha256, U10, U0>;

/// SP 800-208 `XMSS-SHA2_16_256` parameter set.
pub type XmssSha2_16_256 = Nist<Sha256, U16, U0>;

/// SP 800-208 `XMSS-SHA2_20_256` parameter set.
pub type XmssSha2_20_256 = Nist<Sha256, U20, U0>;

/// SP 800-208 `XMSS-SHA2_10_192` parameter set.
pub type XmssSha2_10_192 = Nist<Sha256_192, U10, U0>;

/// SP 800-208 `XMSS-SHA2_16_192` parameter set.
pub type XmssSha2_16_192 = Nist<Sha256_192, U16, U0>;

/// SP 800-208 `XMSS-SHA2_20_192` parameter set.
pub type XmssSha2_20_192 = Nist<Sha256_192, U20, U0>;

/// SP 800-208 `XMSS-SHAKE256_10_256` parameter set.
pub type XmssShake256_10_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U10, U0>;

/// SP 800-208 `XMSS-SHAKE256_16_256` parameter set.
pub type XmssShake256_16_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U16, U0>;

/// SP 800-208 `XMSS-SHAKE256_20_256` parameter set.
pub type XmssShake256_20_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U20, U0>;

/// SP 800-208 `XMSS-SHAKE256_10_192` parameter set.
pub type XmssShake256_10_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U10, U0>;

/// SP 800-208 `XMSS-SHAKE256_16_192` parameter set.
pub type XmssShake256_16_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U16, U0>;

/// SP 800-208 `XMSS-SHAKE256_20_192` parameter set.
pub type XmssShake256_20_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U20, U0>;

/// SP 800-208 `XMSSMT-SHA2_20/2_256` parameter set.
pub type XmssMtSha2_20_2_256 = Nist<Sha256, U10, U1>;

/// SP 800-208 `XMSSMT-SHA2_20/4_256` parameter set.
pub type XmssMtSha2_20_4_256 = Nist<Sha256, U5, U3>;

/// SP 800-208 `XMSSMT-SHA2_40/2_256` parameter set.
pub type XmssMtSha2_40_2_256 = Nist<Sha256, U20, U1>;

/// SP 800-208 `XMSSMT-SHA2_40/4_256` parameter set.
pub type XmssMtSha2_40_4_256 = Nist<Sha256, U10, U3>;

/// SP 800-208 `XMSSMT-SHA2_40/8_256` parameter set.
pub type XmssMtSha2_40_8_256 = Nist<Sha256, U5, U7>;

/// SP 800-208 `XMSSMT-SHA2_60/3_256` parameter set.
pub type XmssMtSha2_60_3_256 = Nist<Sha256, U20, U2>;

/// SP 800-208 `XMSSMT-SHA2_60/6_256` parameter set.
pub type XmssMtSha2_60_6_256 = Nist<Sha256, U10, U5>;

/// SP 800-208 `XMSSMT-SHA2_60/12_256` parameter set.
pub type XmssMtSha2_60_12_256 = Nist<Sha256, U5, U11>;

/// SP 800-208 `XMSSMT-SHA2_20/2_192` parameter set.
pub type XmssMtSha2_20_2_192 = Nist<Sha256_192, U10, U1>;

/// SP 800-208 `XMSSMT-SHA2_20/4_192` parameter set.
pub type XmssMtSha2_20_4_192 = Nist<Sha256_192, U5, U3>;

/// SP 800-208 `XMSSMT-SHA2_40/2_192` parameter set.
pub type XmssMtSha2_40_2_192 = Nist<Sha256_192, U20, U1>;

/// SP 800-208 `XMSSMT-SHA2_40/4_192` parameter set.
pub type XmssMtSha2_40_4_192 = Nist<Sha256_192, U10, U3>;

/// SP 800-208 `XMSSMT-SHA2_40/8_192` parameter set.
pub type XmssMtSha2_40_8_192 = Nist<Sha256_192, U5, U7>;

/// SP 800-208 `XMSSMT-SHA2_60/3_192` parameter set.
pub type XmssMtSha2_60_3_192 = Nist<Sha256_192, U20, U2>;

/// SP 800-208 `XMSSMT-SHA2_60/6_192` parameter set.
pub type XmssMtSha2_60_6_192 = Nist<Sha256_192, U10, U5>;

/// SP 800-208 `XMSSMT-SHA2_60/12_192` parameter set.
pub type XmssMtSha2_60_12_192 = Nist<Sha256_192, U5, U11>;

/// SP 800-208 `XMSSMT-SHAKE256_20/2_256` parameter set.
pub type XmssMtShake256_20_2_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U10, U1>;

/// SP 800-208 `XMSSMT-SHAKE256_20/4_256` parameter set.
pub type XmssMtShake256_20_4_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U5, U3>;

/// SP 800-208 `XMSSMT-SHAKE256_40/2_256` parameter set.
pub type XmssMtShake256_40_2_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U20, U1>;

/// SP 800-208 `XMSSMT-SHAKE256_40/4_256` parameter set.
pub type XmssMtShake256_40_4_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U10, U3>;

/// SP 800-208 `XMSSMT-SHAKE256_40/8_256` parameter set.
pub type XmssMtShake256_40_8_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U5, U7>;

/// SP 800-208 `XMSSMT-SHAKE256_60/3_256` parameter set.
pub type XmssMtShake256_60_3_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U20, U2>;

/// SP 800-208 `XMSSMT-SHAKE256_60/6_256` parameter set.
pub type XmssMtShake256_60_6_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U10, U5>;

/// SP 800-208 `XMSSMT-SHAKE256_60/12_256` parameter set.
pub type XmssMtShake256_60_12_256 = Nist<XofFixedWrapper<shake::Shake256, U32>, U5, U11>;

/// SP 800-208 `XMSSMT-SHAKE256_20/2_192` parameter set.
pub type XmssMtShake256_20_2_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U10, U1>;

/// SP 800-208 `XMSSMT-SHAKE256_20/4_192` parameter set.
pub type XmssMtShake256_20_4_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U5, U3>;

/// SP 800-208 `XMSSMT-SHAKE256_40/2_192` parameter set.
pub type XmssMtShake256_40_2_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U20, U1>;

/// SP 800-208 `XMSSMT-SHAKE256_40/4_192` parameter set.
pub type XmssMtShake256_40_4_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U10, U3>;

/// SP 800-208 `XMSSMT-SHAKE256_40/8_192` parameter set.
pub type XmssMtShake256_40_8_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U5, U7>;

/// SP 800-208 `XMSSMT-SHAKE256_60/3_192` parameter set.
pub type XmssMtShake256_60_3_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U20, U2>;

/// SP 800-208 `XMSSMT-SHAKE256_60/6_192` parameter set.
pub type XmssMtShake256_60_6_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U10, U5>;

/// SP 800-208 `XMSSMT-SHAKE256_60/12_192` parameter set.
pub type XmssMtShake256_60_12_192 = Nist<XofFixedWrapper<shake::Shake256, U24>, U5, U11>;

#[cfg(test)]
mod tests {
    use super::{XmssMtSha2_20_2_192, XmssSha2_10_192};
    use crate::tests::{hex, reference_vector};

    #[test]
    fn reference() {
        // XMSS-SHA2_10_192: unmodified C reference, using SP 800-208 PRFkeygen.
        const PUBLIC_KEY: &[u8] = &hex::<48>(concat!(
            "414a7ddb55551fd130e43c95d3a019df98bfe9695b3468b02424242424242424",
            "24242424242424242424242424242424",
        ));
        const SIGNATURE: &[u8] = &hex::<1492>(concat!(
            "00000000e8f8900b498c3279ad4f7cf5c78eaeffa1f276e412df661118b3076a",
            "ec7d4ff3f7e1c22143c7c84a3b13f7ad2d22d4dbbc9cd1618c7a84ff4482c903",
            "341364624341f263c89c67eb92b45768dee56f3ad728b7dfae8730031b8b857a",
            "470bed162a6a75d9b2ba1bef9b991d5f2f6cabcf5e3cf988b55e63d2e0a0fd75",
            "22608eff740235183221bfba8ad2e544044b6c2face58dc34de6f1def3bb47f3",
            "a7ae9934120fbca4dce545bfd1a03ead9af5a19a815da3577023a8e79aaafacb",
            "4f0779fa5a6024c53ee2e4b76d42c7340bcfe4a39b4d665bbb232a01793d8469",
            "86d3745b1ffb5af3f2390df98b01d6c745c656b05fae9aefc04668e2ef6244b9",
            "722711237b5bf500f6616ab7ec0cab54daaeadecfaef7cef5ae27fcf8e6c06ba",
            "77da39e0f3e31d5598ff9a5b689ccf0155fd2f6030848f2e43f4ebf48db9ed72",
            "bc62bb8278f01b66d9e190d813a33378aa1c1657bc39d93691b5f3113993a97f",
            "e59533f16959bb24d342a8d99ffd31254288f9636be4fe0f5fab81d28f7de96e",
            "0b2d272226a79cd2788503e41daf9de5c62794ea407dae56d77e0d57969acf8e",
            "217a47b7ffa5ceea984128b37a252e6404f36dc952403795af7371f87427bfed",
            "a7f363f4348a27ecf3a19eca842fe5f734010355678b34bf8e4108de019d71fb",
            "423401d903cad979c7f68e2d9c052c41e10a038ec6c017280d8425cfbba2a4e4",
            "e08d5115f55e12a8c861678ee8577e3b207a704f7e02a612b910efb91a94aa72",
            "baccd1f1aa6400680bbfec98dc4fd4ed9cc8395461d09c1ed1144c8ac7d048ac",
            "49a6df01db3341e482972fd5b1c0a24710ea172db9647046cc14f7ddb37ed6ad",
            "2323b0e52a716cf238e9fbafbae0a2f44f79ac080b7bc3007e0a8054fedb737a",
            "9b3e1a85d1fc6c3d7a84d69fa92844fb4d9d2dafaf1bc2186a5ec871e65071f0",
            "73cdfa1ae1169d6345e563c6757c6155783deef778dbf687f7b96393a95ffbf2",
            "1c745a6487bb9505bbc5d0bc3a44c5b5c36b26d0d1f06d90dd3e16c741278f51",
            "0ae77ff3c8ee56d7b310ad8973fb26c1044d5668cafd5391a17b29d44a1b6fbe",
            "462f355c917bcfba24a5e88550ffd172185afaacfff9f9592013b72b642237f2",
            "ad04c11dc1ee6f188bd29199fe5bec3b725865fee3edac1d02d1cb08c16d5b49",
            "95dc7c91c289f4d7883eb385d37c1d31c3f589b116fbafb833d8444c8f86b7f3",
            "9f27258dffc8167d29b1f0a1b07957ee3af06902058d034baa81b4d92ac2dda2",
            "8cb7046bd53a8e6782377a7205ae12aabd40843afbf81690fdab918741fc9c5e",
            "1f13bdd2e3f88a8c3bc50d09e60018a848acd6c651536695b9c09d4d2f679914",
            "4bb225cf5ff1a54a1bccf975e95f538cd7f6078863c0d4a8d4981ee24e7636a5",
            "33060f8218695ac5f5f991d3274ea54873db35c2bfcdd13af009a281cc14340b",
            "4ce8ec15c8e253ffdcdddc618f0ba8e72d59df85ca2120440d219c1b7ed3745d",
            "638659f8f615cc5f7db45a3d72ceeedb6f2488b9fa5cdecf172534a05d0143f2",
            "98b7292ca99d9f29641d116ab099bad20ef000b170575ec7b15f5109622f0ed1",
            "19bb942f381b874f9e420fbf26bbc5ead865cc972ae5a60399fa5fc01bbf3885",
            "8f9df5f7fe7579573220156070b76f130abb10eb743e03cafedec5b4ae1ab022",
            "1ca7a2b708fab7bee24d3fe3c55797e08ceb66153f08df2e3babc2d7cee23f59",
            "7a71b82f10cd6f7b761fa16faa317e6d53bf6a6c70bc86722e48844203b18d20",
            "d55c2d17dc529243105e405d74c46984d6b4f0104a2c7f0706f44933b20e2efb",
            "f75c85f71629e509cfe9c2cac50fc83efb5b470ce98f0373c5ff69fd6960eb86",
            "22971e8bec1f0ffaa2aae2576682afcb0b7f34aa9f10369a038cdf702fdfb51b",
            "20e23d40afa21524ec9288edafbf99d0e77d30f769509ccbf7440407f0ff6354",
            "f8c0d7dcbf216d8621db0075c11d458a67773d3582abbb0aa55e369688ab85be",
            "505ce6e40a3af95ab9ae356fc692f667aef223455e77cb88c229d7f46e4954a5",
            "f64376f21d276781a6d961ee08c48b811c8467bf7553beacad296a9ad9cbd449",
            "e6bb127baf53bf7ca664cfec45a3193488176274",
        ));
        reference_vector::<XmssSha2_10_192>(0, PUBLIC_KEY, SIGNATURE);
    }

    #[test]
    fn reference_xmssmt() {
        // The unmodified C reference uses SP 800-208 PRFkeygen.
        const PUBLIC_KEY: &[u8] = &hex::<48>(concat!(
            "e3aafa393747dad5464060a7ac0d25a4a74cb188a056b5392424242424242424",
            "24242424242424242424242424242424",
        ));
        const SIGNATURE: &[u8] = &hex::<2955>(concat!(
            "000405720d79d880a8d0e8aa48bbcb12256b5eb1ed5af735186453beeceb53ab",
            "b8c585f0eab0671c8f25c500ceaa0d89387b9b9c093e24e2fdf44ac657197744",
            "2a6ff05db0f079d9915fffc963262ef36f494f4f0612d4d4c34de4744bdffc80",
            "959f9e122a9689b357c5ecc8edbe1429ad6d061f178d93d41e1c892dab0bbd1a",
            "c5a2777b2cef3dd21cc6e41ea1026a3be2f59945738ffa4c161a45db65a1bb2b",
            "9a844eddf7d9f4c28c3619cba0f32e2e417d4f0005a3cefe3678d049376c6060",
            "33a29b17a8e4585d0db6a20db3d6d216ed442d34fcee0fe8aac376103cdcbad7",
            "7783c81a7e3a3a3c192a2fe1a54c411327af2097cadec06a6313eec12df651ce",
            "3a914a20ec6316142d3ed63d5ecc4f0e796e7c473bffa7a79213b28f05472349",
            "b1dfb3a78209bbbf81935f12564bf930f19661558cc61d5bdf6876aefe81772a",
            "b5dba4c00469ca4553c4ab33f2697ec7d7b2ddd94cc4cafb49b02e846b8d278a",
            "edfe64f0a35fdddc728a23ce20d41f92d80b708ef9a05d1e7b994a4289d1b410",
            "07a25f74f69458bb83950bbecf1ba2c4c60547221260ee8d5509415810e5cc42",
            "ad199cbdd156de04d24e47d5288c9c4347d9bfab4df9b929c8370534ade3a1c6",
            "f443887b2f21bb875a397e34a4d42debbfa2ee3fce2e3059dbe8508def83f4ec",
            "80274ffc30069cf92f66e535d53748eda96026b28bc4637f0d5cac796366f58f",
            "4f11db7f1b9ab425090b3abb945f7da29c10fe706bd6fe09852dc7ff802c9bd9",
            "827a18da0f9cf71716ba36dd139440e30af14b832b71fb24375474f8eaeee1bd",
            "324075311f092add0285e0ec019ef133da1544be9802b1db7e7db107929ae52d",
            "74c11aa3f12838f0e9f6d81864f7d2ad187bd7f517bbcd396163b46e3f4e1e8b",
            "2f36b22d3732c96037b51a330d84c05d3ba86b1d5b3dceb5eb2f4c81c3270312",
            "8abff6e958f880278a660e30152c5e5c9b9a5c901706346903c2cbc4b9b06b71",
            "5baddd9e6253dbe8f45858a221f7bd77ad3e7e48b6ced09a1389b1614e6d5a5d",
            "2896e0aa22aaf1e10db510d33b6dec0228e3754e55d10d8c24ee14b711f30a57",
            "2631a94bccdec275a1cd69027a3a6d5e024a5ab78d22abc9174522437f0e4f0b",
            "20c98f9e44650376c3837071649adfab9cd8720cab1b9fd10febecc22281742f",
            "431a0601948c6aa5825d5da9dc8e1a0cdbf777a8abe6a1b799c86ac4153b6a5d",
            "c1a195fbe99df6d97b0cca6fbc094b9b1d4c812e40889edef15c2378c690233e",
            "dec42f370439c6303f1cd85a8c8e4cce5227adcef3f6ec4f0ebab2672deea46c",
            "f77bd2122b5ea83f12f3665fc77592f1f555a7db2f27ed7b6e4626fad3606f2e",
            "68f69565191f43ecd32d2bb5316fe00d1bfe7f937ce775689091194ecebf5d4c",
            "6eb5a8a3d5f69679dd1719235cc9494105cacd80520b5c99f99348ff9b73976e",
            "157d243a9cde0d1ba5184c975f449810bd1a9bdb9679c4fec9c9c4c066bc90da",
            "ee978c49e45ad77671fce133256605ede65490cb7b496a37359e7a8a7a069c3f",
            "52b755276c484c843134506052692e8f1cf7fb739845437d112c8bd5c26d8eec",
            "da06fbf8ce38b295603c444d9344e9f51854b503cde4ccc9dcf5f0440748b39b",
            "505a21f48fc291793c2553091fa63d1440b540309c53fc4c404b449ed00a3d18",
            "ed958ad16ce39c92e7c783a261f01bd649c236c76ce13d6938b5a896a8edbca1",
            "3cfda08d64acd1969aac3e6b0ac98ed7986b0be7ef207cb3969ed0156a2d27bf",
            "c02a09e4f123e9cc85caae1de453bedd4e1b12400000d2090c5a087fcd1a7f26",
            "e7085702755266c1ee02a1f15ed73f882863705f62f0c34923d1e2ca168098c6",
            "cfddf3b7b31e3dad2d2c4974d7b094d1b323da89871ab4ac4da955e2317c2537",
            "b2bef6106f166b4b207ae742adc536ad30e619ad3fe9c488bc6682b00fbcb40b",
            "1e810deba345815c6cbfbf5d50a07ebf5e67b0f4092d8c35ccfc133f42c3ae33",
            "6900d93fed83d6598235b5650d5f13e0a0b6a72e3dc72b2953d623ed189d963e",
            "ba454d22820031d5eab02ad34b24039862ada0ea9b6bd0d31a918b05ca2f71bd",
            "98ad4d2d5095bd9e6819675d7db1a17ff9b4c0b28ff84f912873d8f4c83338c6",
            "82ec08739077c0eeb5709a09339df7b3249a90c935283cfc0fe84a15178cc47b",
            "f1a31226ff1aba7c104fe899a75096afab029fa42c92897de18d469173498a85",
            "0f4adee03718a831f227265e15ef4aac0716f204c224b2038b42eecfe968cb5a",
            "3d601b805f2120e3f735c29bd475b80687964db6791e506039ad26cd7d324233",
            "abf661f3f368c659dfbf7c677554589fba8d2a45d1b2937e774e86be674d2615",
            "8626ab4685c7bdf6b8fda08a4d96145574b6a72e9f949ae8625533ea719d0521",
            "70c6f5c9e84558156d1f04c761104ae81c2b7f6f27d8040640762c2f26e0a7f0",
            "552902dc87d9b197ae339256c9a5d1bdcb1c541224a59f4111a8eb3978ad7bee",
            "9260a0944e7d4eb631a0a095d2b36972303be5b40a3235828d269a01bc10a1f8",
            "fcef7a204dab0dd12098ba74ebfe70c2cfe37525686f2dc7fcb488d9d4a1e062",
            "fde71579df6a0eea9d0cc0fb3b743145f47458859cdbf1984a351aec27dd4e0c",
            "c142323820f93fa7bc5c44129e2971e65fb507d9f73fa602dc9e50d68c362295",
            "1fc36ebddffc9a377441433d50f8cc82123bddfc105e531eddd7916b97d5f884",
            "2d7987c190d6a3730686d3f2e90239dbbf146ccf3a8f57a8a66806b5673736aa",
            "79a45ddc536bf413900519edb40d7ae102a89a2ebd11f15cedbdf3d2e0a5bd0e",
            "1ddbaa313a172ba879029972619abfc3f2af22eddae61533daf4edb787e42c35",
            "7e727c073faa2a7542221890bf9ff368f9a496fa20a50071b78e6628e5a8e87b",
            "5e833d3e180bb6d4597fb65a326b65dd44b732cb3938b7baed9d80bf5a30d802",
            "9f2ed703655b6d5ed52d4f02391078daef7e6527bccf13a0ae8bdeb0f2b89c45",
            "aca2d7f9eecefef1388bf8481023fedf472071d09647cf9b2d77b7ee879a70e3",
            "1bce2cce366742359c490b1052aec4c4684f50ca5651b0830a20f3f44be4b88b",
            "733b70221948e82bac3b63ae156afa02b4acd44b670ad541f458efd4f404cb4d",
            "6fad7d85e976a2cc803289e5c08cefc02bbb42ac78ea88dfd0944da5a95b9b9e",
            "691084d962aaa839e8159d08580ff6bb9f252fb108000ab63dc127f4e56d9d11",
            "0e098e0f8465e8cfc110425b378ee5aa2241dc375328c5d577c4eedd78b6bbaf",
            "5efe069560ab48c05e0a4737d364295c615cc8b39927597a0b724d438ef5a93c",
            "069f78cdbd81bb3f6e4055bda6faacd90a544841c13e918d946013be40e797ce",
            "124e7db6ae0b5373563100a5dfb85319ad07c130e53a975304a8b29b8e35b766",
            "addf9c4f85d29cf314fa2ad998b8f19f4033232432ac67f9901bbb9afcf0d951",
            "50388cc1b698d55e366503fdd0ce6ed9358f7c448145e3ceff8b114e7499e994",
            "46bfdd89a2ba8ae27afddd1b575e8f2686d2f20e8dbd99f4d90927303756f3c3",
            "d241457fa32f65c5c3699394529416dfec20e6f2592cebd3a05dd66b1762c7cb",
            "5381d5ffde0bdf2fdc4c1b1d52d4851f1e95892c0e876ff677e28c5811f37d76",
            "5c6597c1ae06e411850d5af6fa2424bb72a99c4cff3a9fcb308fbeb409d3b8c9",
            "9287aa837aee76026b48f3f39a27e90c2ab0fe0df3e15015dcfb00ea7f685c07",
            "fb2b6ed8770f22fa5710f5cf083ac4e8dcecd49c8a878d5f35f7d95b6732fe49",
            "fdb68b8cb549a7eb2154b4db038389bad88162436086e4b25054c23c5058935f",
            "ea9eda5d5937078484a73cfa3a9aa47a9e97dab2579fe0e9cd5922c795141cef",
            "9e82530e43c36e88fb1476db1ecaf5af539d0e57082d2a8f554781687d05c7c5",
            "3c65625434f8eb4630a1ad2a53d6136119944e1d7517e9bafd75f89b34472168",
            "ee3fe27c71526dad4ddd2e0dbc01b111d76ee7a89091cb5c83ee4ae1f78a4884",
            "0a1267554607a3fb18d3c9865a7441155116f77a842e6f0b332568ff8b7461ec",
            "9cb800651c13f9baaf11149adb7f265ba13099715bff38afa5fec9d78b5147d0",
            "a4fa3c2e7743e7b305ec67c655fc8ff055af3d128847dc1283c834f7f3c9aa9a",
            "9388fa46308144da52e620b8c1cf37783b8bf49132dfccd8391d61c01a7b2ed2",
            "83cf65bf2077dd90c4976e",
        ));
        reference_vector::<XmssMtSha2_20_2_192>(1029, PUBLIC_KEY, SIGNATURE);
    }
}
