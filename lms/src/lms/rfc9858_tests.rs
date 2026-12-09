//! Known-answer tests for the SHA-256/192 parameter sets from
//! [RFC 9858 Appendix A](https://www.rfc-editor.org/rfc/rfc9858#appendix-A).
//!
//! The RFC gives HSS encodings with one level. The LMS public key is the HSS
//! public key without its 4-byte `levels` prefix, and the LMS signature is the
//! HSS signature without its 4-byte `Nspk` prefix.

use super::{LmsSha256M24H5, Signature, SigningKey, VerifyingKey};
use crate::constants::{D_INTR, D_LEAF};
use crate::ots::tests::ConstantRng;
use crate::ots::{LmsOtsSha256N24W4, LmsOtsSha256N24W8};
use crate::sha256_192::Sha256_192;
use digest::Digest;
use hex_literal::hex;
use hybrid_array::Array;
use signature::{RandomizedSignerMut, SignatureEncoding, Verifier};

type ModeA1 = LmsSha256M24H5<LmsOtsSha256N24W8>;

// Test Case 1: LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W8
const A1_SEED: [u8; 24] = hex!("000102030405060708090a0b0c0d0e0f1011121314151617");
const A1_ID: [u8; 16] = hex!("202122232425262728292a2b2c2d2e2f");
// "Test message for SHA256-192\n"
const A1_MSG: &[u8] = &hex!("54657374206d65737361676520666f72205348413235362d3139320a");
const A1_C: [u8; 24] = hex!("0b5040a18c1b5cabcbc85b047402ec6294a30dd8da8fc3da");
const A1_PK: [u8; 48] = hex!(
    "0000000a00000008202122232425262728292a2b2c2d2e2f"
    "2c571450aed99cfb4f4ac285da14882796618314508b12d2"
);
const A1_SIG: [u8; 780] = hex!(
    "00000005000000080b5040a18c1b5cabcbc85b047402ec62"
    "94a30dd8da8fc3dae13b9f0875f09361dc77fcc4481ea463"
    "c073716249719193614b835b4694c059f12d3aedd34f3db9"
    "3f3580fb88743b8b3d0648c0537b7a50e433d7ea9d6672ff"
    "fc5f42770feab4f98eb3f3b23fd2061e4d0b38f832860ae7"
    "6673ad1a1a52a9005dcf1bfb56fe16ff723627612f9a48f7"
    "90f3c47a67f870b81e919d99919c8db48168838cece0abfb"
    "683da48b9209868be8ec10c63d8bf80d36498dfc205dc45d"
    "0dd870572d6d8f1d90177cf5137b8bbf7bcb67a46f86f26c"
    "fa5a44cbcaa4e18da099a98b0b3f96d5ac8ac375d8da2a7c"
    "248004ba11d7ac775b9218359cddab4cf8ccc6d54cb7e1b3"
    "5a36ddc9265c087063d2fc6742a7177876476a324b03295b"
    "fed99f2eaf1f38970583c1b2b616aad0f31cd7a4b1bb0a51"
    "e477e94a01bbb4d6f8866e2528a159df3d6ce244d2b6518d"
    "1f0212285a3c2d4a927054a1e1620b5b02aab0c8c10ed48a"
    "e518ea73cba81fcfff88bff461dac51e7ab4ca75f47a6259"
    "d24820b9995792d139f61ae2a8186ae4e3c9bfe0af2cc717"
    "f424f41aa67f03faedb0665115f2067a46843a4cbbd297d5"
    "e83bc1aafc18d1d03b3d894e8595a6526073f02ab0f08b99"
    "fd9eb208b59ff6317e5545e6f9ad5f9c183abd043d5acd6e"
    "b2dd4da3f02dbc3167b468720a4b8b92ddfe7960998bb7a0"
    "ecf2a26a37598299413f7b2aecd39a30cec527b4d9710c44"
    "73639022451f50d01c0457125da0fa4429c07dad859c846c"
    "bbd93ab5b91b01bc770b089cfede6f651e86dd7c15989c8b"
    "5321dea9ca608c71fd862323072b827cee7a7e28e4e2b999"
    "647233c3456944bb7aef9187c96b3f5b79fb98bc76c3574d"
    "d06f0e95685e5b3aef3a54c4155fe3ad817749629c30adbe"
    "897c4f4454c86c490000000ae9ca10eaa811b22ae07fb195"
    "e3590a334ea64209942fbae338d19f152182c807d3c40b18"
    "9d3fcbea942f44682439b191332d33ae0b761a2a8f984b56"
    "b2ac2fd4ab08223a69ed1f7719c7aa7e9eee96504b0e60c6"
    "bb5c942d695f0493eb25f80a5871cffd131d0e04ffe5065b"
    "c7875e82d34b40b69dd9f3c1"
);

// Appendix A.4: LMS_SHA256_M24_H20, LMOTS_SHA256_N24_W4 (q = 100)
const A4_ID: [u8; 16] = hex!("404142434445464748494a4b4c4d4e4f");
// "Test message for SHA256/192 w=4"
const A4_MSG: &[u8] = &hex!(
    "54657374206d65737361676520666f72205348413235362f"
    "31393220773d34"
);
const A4_K: [u8; 24] = hex!("9c08a50d170406869892802ee4142fcdeac990f110c2460c");
const A4_OTS_SIG: [u8; 1252] = hex!(
    "00000007853fa6e1a65fef076acd2485505b93be9aeb2641"
    "e3d3805c1887f26f4bcdb6ac0337b76fa5d6603834287e01"
    "0b20516f7c336df2134c0a981f1ec2bb7baee516e91e67d3"
    "bd16c8d945a7f2be4fd84a604ae3743efc609ee0e69572e9"
    "c6d4a68250e877b75d3cae63e9d5c15a32bb3cd17045f6b3"
    "e195284fdd1ee3cfbe18f1cbd06ef3e7af34b1844d42dac4"
    "53115a4507ed525cec120d054b403c61a7e5034fac4be6ef"
    "5412d194d4b6bbc0ae6cd3fe9993d583ee06f4030bc832ef"
    "ec24d1f713f5088731b91a98491fa3adf1b322bce26df24c"
    "8415e3a46bdfe07a6fd48e6d951515758cd6434991098bf6"
    "949249fca338ec235871dd564998d07d9b1b1b8d644e657f"
    "ee8039da8fe195d129faddb12d543b86b0ab8cf6f26c1217"
    "83f3b828d03f793b42909272f688e4ef6d46e82bdd1a02b1"
    "ff86c3b79920b2e6f19faf75c623242f1f2c549f84fb2f4c"
    "3ffead3120d97baea507467bb2da79f132bbe15b596fdfcb"
    "70983107ebca2597de9d55bd83bcae5c28a85259dadb3548"
    "59986e60c8afa0b10bd08a8f9ed9b1ede3377075fe0ae363"
    "49f7d2ed7bfc9ece0d4cd6972059329419feaf3b9a1045b6"
    "cfa4ae89b1cea8950aea4af870d1a3a3909ebc5a3013d6de"
    "b927abc0f95093e83cb36a9c1d6f13add19268ac7a0371f8"
    "335b0952a57fdb0141d55d937dd6ebb08fee8a5cf426ac97"
    "d54ee7aa17e6c57be5e62a52a6b1b986730d3a3aad8a7d32"
    "7ddf883e6bc7b636eb2a5c4f2a635ae5bada5418d43dfedb"
    "69c0a0209334fac89d420d6ad5a2e1df95d26a1bfeb99a5e"
    "8455061bfdf2d6e8394caf8a4be699b8afa38e524d405333"
    "0af478f85bf33d3ca3a35bc96987282bd513a8f6a52db9ba"
    "36aa90882b3bf573fa275449d8d49eb30bed2bb17a0ecc7d"
    "8a20807f2ea3dd37acd46c713cc2ac9d01a20a30d6832eef"
    "86a1e26d1cad7761bf4130a6565572766026509deeddaf46"
    "b605452b218a4e137a7ce063b546a35c52510f0ea2cac879"
    "192ec443e43b37c5ffa23da7a7fc254324a3de705c771794"
    "f10ea356e5a747e5146fd804a47719803c185b380e34b8dc"
    "c8269c2b073d86b2307cf90c6c3ef9271f2d53df2579f0c4"
    "cfb632db37a9025965f70b4616673228e98644be6576417b"
    "7a97f104350259e7f697408cdf8cf81a3e7741626ccdb87a"
    "d8531264cb5ceb7c8c097cec505091a3ee3a826c54f78169"
    "abc2e7d0a318dac10250ba940e51e79a3f572fb32bf442be"
    "6fd81267946e6387f9a8c705d945c653f2684655e3fa6b9e"
    "e311d8a091bef9898292fa272fb8761f066c23d87aa10d67"
    "871cc5419c843b796855c51ad1272e9264acd2035a82b12c"
    "2ddbc85adfcd7c22366a36495349391dbf0001064b8f6b28"
    "365445d733e48f1b058a6cb3e71bbb8df3e90406299894f4"
    "ca682943ceeba410b33b07716ffc18d6eab75f2d6372f113"
    "3605fa3c3ed66f2d8f7c5abe59e87d4500965e347523d73c"
    "b356c144827aaa22b1c72a15293c7400e02aaefcf36f68a8"
    "246900e6e6228e7ad19d1450c23434f1e45043dc2b6db57f"
    "20d8f5b344d4162aa651333287cd8bf8fac41c78d61fe292"
    "9209bfe2dc5a2f80205c043b22e540a29f0ea0a5ff529e55"
    "bf1dfe4296fc4bb4ac2e875322ab115db479fe979d64f784"
    "09af4ec3ad3b758fff83af1b9c48e90ca39366f426c2fb92"
    "1df55c72786a9217723945a1ac1a66af7def4f8b36700173"
    "2cce0e5bac91ac9d603807f8bab105b46d315d4cb88feb1c"
    "8686884b"
);
const A4_PATH: [u8; 20 * 24] = hex!(
    "13d1a8ef00c5811c15c4d774fdcf75155315aff53ebdff8f"
    "b6a54f12c165963dd5690cc9842b0e2190afc5443497584c"
    "832155599d00aced84bb3b59170396f7db4fa84aa8577f76"
    "cf9367d6e99d3d5be3555d7156b004f2002f505681b1ad22"
    "9b9b46a666672aa8ee662c3a0456a9adda7a44fbaca46789"
    "577dcd36dc5cdff34b864d0a32492a0acbcaa6c011748f20"
    "5b91ab2ab84f2333fb3e3b9acaecdac38b58aa5f32e718e2"
    "25631ed6674cccb8c119acbd4992ab3130a6e912deec5983"
    "5ab52fbc549430f8b403e4a2a51cc7f46fc143d365763aa1"
    "708fd25bcd657a790e54718d970906242a3b8a97dff18e91"
    "a44c4ba818a8dd2d242251265b023b826077eb740f6682e6"
    "c4ada2b85a67988d406132c2ad899099e44cfe610c3a5af7"
    "0b406224411a59597e5dda0f31cd16c914b67e96141661f0"
    "074f43eb02273481bc324ded26c64f2388559d8c8bd0ef8b"
    "34ca4afebfac2a689b4246c264241488dcf922350dc44f7b"
    "c09d57dc1126291b2318810e0f44801c071e572fd032c780"
    "f44c9503a4c03c37417dc96422ba0849c37956f9fd5d33ea"
    "4fcab84276effec652ca77d7d47ac93c633d99e0a236f03d"
    "5587d1990ffaef737fced1f5cdd8f373844e9f316aad41a0"
    "b12302639f83a2d74c9fe30d305a942bc0c30352a5e44dfb"
);

#[test]
fn test_rfc9858_a1_public_key() {
    let sk = SigningKey::<ModeA1>::new_from_seed(A1_ID, A1_SEED).unwrap();
    let pk: Array<u8, _> = sk.public().into();
    assert_eq!(pk.as_slice(), &A1_PK[..]);
}

#[test]
fn test_rfc9858_a1_sign() {
    // The vector signs with leaf q = 5. Use leaves 0 to 4 first, then sign
    // with the RFC's randomizer C.
    let mut sk = SigningKey::<ModeA1>::new_from_seed(A1_ID, A1_SEED).unwrap();
    let mut randomizers = [0u8; 6 * 24];
    randomizers[5 * 24..].copy_from_slice(&A1_C);
    let mut rng = ConstantRng(&randomizers);
    for _ in 0..5 {
        sk.try_sign_with_rng(&mut rng, b"unused").unwrap();
    }
    let sig = sk.try_sign_with_rng(&mut rng, A1_MSG).unwrap().to_bytes();
    assert_eq!(sig, &A1_SIG[..]);
}

#[test]
fn test_rfc9858_a1_verify() {
    let pk = VerifyingKey::<ModeA1>::try_from(&A1_PK[..]).unwrap();
    let sig = Signature::<ModeA1>::try_from(&A1_SIG[..]).unwrap();
    assert!(pk.verify(A1_MSG, &sig).is_ok());
    assert!(pk.verify(b"Test message for SHA256-193\n", &sig).is_err());
}

/// Appendix A.4 uses H20, which does not implement `LmsMode` yet
/// (RustCrypto/signatures#1438).
/// This checks the crate's LM-OTS key recovery for W = 4: the recovered key,
/// folded up the published path as in RFC 8554 Algorithm 6a, must give the
/// published root K.
#[test]
fn test_rfc9858_a4_root() {
    let q = 100;
    let ots_sig = crate::ots::Signature::<LmsOtsSha256N24W4>::try_from(&A4_OTS_SIG[..]).unwrap();
    let candidate = ots_sig.recover_pubkey(A4_ID, q, A4_MSG);

    let mut node_num: u32 = (1 << 20) + q;
    let mut tmp = Sha256_192::new()
        .chain_update(A4_ID)
        .chain_update(node_num.to_be_bytes())
        .chain_update(D_LEAF)
        .chain_update(candidate.k)
        .finalize();
    for sibling in A4_PATH.chunks_exact(24) {
        let parent = Sha256_192::new()
            .chain_update(A4_ID)
            .chain_update((node_num / 2).to_be_bytes())
            .chain_update(D_INTR);
        tmp = if node_num % 2 == 1 {
            parent.chain_update(sibling).chain_update(tmp)
        } else {
            parent.chain_update(tmp).chain_update(sibling)
        }
        .finalize();
        node_num /= 2;
    }
    assert_eq!(node_num, 1);
    assert_eq!(tmp.as_slice(), &A4_K[..]);
}
