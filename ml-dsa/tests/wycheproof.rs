//! Test against the Wycheproof test vectors.

// Implementation is based in part on `rsa` which is in turn based on Graviola.

use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, de::Error};
use signature::{Keypair, SignatureEncoding, Signer, Verifier, digest::Update};
use std::fs::File;

#[derive(Deserialize, Debug)]
struct TestFile {
    #[serde(rename(deserialize = "testGroups"))]
    groups: Vec<TestGroup>,
    header: Vec<String>,
    algorithm: String,
}

#[derive(Deserialize, Debug)]
struct TestGroup {
    #[allow(dead_code)]
    #[serde(rename(deserialize = "type"))]
    type_: String,

    #[serde(default, rename(deserialize = "privateSeed"), with = "hex::serde")]
    private_seed: Vec<u8>,

    /// `null` in the signing groups whose seed has the wrong length.
    #[serde(
        default,
        rename(deserialize = "publicKey"),
        deserialize_with = "opt_hex"
    )]
    public_key: Option<Vec<u8>>,

    tests: Vec<Test>,
}

#[derive(Deserialize, Debug)]
struct Test {
    #[serde(rename(deserialize = "tcId"))]
    id: usize,
    comment: String,
    /// Absent from the signing vectors that give only `mu`.
    #[serde(default, deserialize_with = "opt_hex")]
    msg: Option<Vec<u8>>,
    #[serde(default, with = "hex::serde")]
    ctx: Vec<u8>,
    /// Message representative, in signing vectors only.
    #[serde(default, deserialize_with = "opt_hex")]
    mu: Option<Vec<u8>>,
    /// Signing randomness of the hedged variant; deterministic signing when absent.
    #[serde(default, deserialize_with = "opt_hex")]
    rnd: Option<Vec<u8>>,
    #[serde(with = "hex::serde")]
    sig: Vec<u8>,
    result: ExpectedResult,
}

#[derive(Copy, Clone, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
enum ExpectedResult {
    Valid,
    Invalid,
    Acceptable,
}

/// Decode an optional hex string, which may be missing or `null`.
fn opt_hex<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error> {
    Option::<String>::deserialize(deserializer)?
        .map(|s| hex::decode(s).map_err(D::Error::custom))
        .transpose()
}

macro_rules! load_json_file {
    ($json_file:expr) => {{
        let path = format!("../thirdparty/wycheproof/testvectors_v1/{}", $json_file);
        let data_file = File::open(&path)
            .expect("failed to open data file (try running `git submodule update --init`)");

        println!("Loading file: {path}");

        let tests: TestFile = serde_json::from_reader(data_file).expect("invalid test JSON");
        println!("{}:\n{}\n", tests.algorithm, tests.header.join(""));
        tests
    }};
}

macro_rules! mldsa_sign_seed_test {
    ($name:ident, $json_file:expr, $params:ident) => {
        #[test]
        fn $name() {
            let tests = load_json_file!($json_file);

            for group in tests.groups {
                let Ok(seed) = group.private_seed.as_slice().try_into() else {
                    // A seed of the wrong length cannot be turned into a key.
                    for test in &group.tests {
                        println!("Test #{}: {} ({:?})", test.id, &test.comment, &test.result);
                        assert_eq!(test.result, ExpectedResult::Invalid);
                    }
                    continue;
                };
                let sk = SigningKey::<$params>::from_seed(&seed);
                let esk = sk.expanded_key();
                let vk = sk.verifying_key();

                if let Some(public_key) = &group.public_key {
                    assert_eq!(vk.encode().as_slice(), public_key.as_slice());
                }

                for test in &group.tests {
                    println!("Test #{}: {} ({:?})", test.id, &test.comment, &test.result);

                    let mu = test.mu.as_deref().map(|mu| mu.try_into().unwrap());

                    let Some(msg) = &test.msg else {
                        // Only the message representative is given.
                        let sig = esk.sign_mu_deterministic(&mu.expect("neither msg nor mu"));
                        assert_eq!(&*sig.to_bytes(), test.sig.as_slice());
                        continue;
                    };

                    let result = if let Some(rnd) = &test.rnd {
                        // There is no API to sign with a context and a chosen `rnd`, so format
                        // the message as ML-DSA.Sign does (FIPS 204, Algorithm 2, step 10).
                        let ctx_len = u8::try_from(test.ctx.len()).unwrap();
                        let rnd = rnd.as_slice().try_into().unwrap();
                        Ok(esk.sign_internal(&[&[0, ctx_len], &test.ctx, msg], &rnd))
                    } else if test.ctx.is_empty() {
                        sk.try_sign(msg)
                    } else {
                        esk.sign_deterministic(msg, &test.ctx)
                    };

                    match test.result {
                        ExpectedResult::Valid => {
                            assert_eq!(
                                &*result.expect("should be valid").to_bytes(),
                                test.sig.as_slice()
                            );
                        }
                        ExpectedResult::Invalid => {
                            assert!(result.is_err());
                            continue;
                        }
                        other => todo!("{:?}", other),
                    }

                    // Check the message representative, and signing from it.
                    if let Some(mu) = mu {
                        let computed = vk.compute_mu(|h| Ok(h.update(msg)), &test.ctx);
                        assert_eq!(computed.unwrap(), mu);

                        if test.rnd.is_none() {
                            let sig = esk.sign_mu_deterministic(&mu);
                            assert_eq!(&*sig.to_bytes(), test.sig.as_slice());
                        }
                    }
                }
            }
        }
    };
}

macro_rules! mldsa_verify_test {
    ($name:ident, $json_file:expr, $params:ident) => {
        #[test]
        fn $name() {
            let tests = load_json_file!($json_file);

            for group in &tests.groups {
                let public_key = group.public_key.as_deref().unwrap_or_default();
                if let Ok(encoded_vk) = public_key.try_into() {
                    let vk = VerifyingKey::<$params>::decode(&encoded_vk);
                    for test in &group.tests {
                        println!("Test #{}: {} ({:?})", test.id, &test.comment, &test.result);

                        if let Some(sig) = test
                            .sig
                            .as_slice()
                            .try_into()
                            .ok()
                            .and_then(|sig| Signature::<$params>::decode(&sig))
                        {
                            let msg = test.msg.as_deref().expect("missing msg");
                            if test.ctx.is_empty() {
                                let result = vk.verify(msg, &sig);

                                match test.result {
                                    ExpectedResult::Valid => assert!(result.is_ok()),
                                    ExpectedResult::Invalid => assert!(result.is_err()),
                                    other => todo!("{:?}", other),
                                }
                            } else {
                                let result = vk.verify_with_context(msg, &test.ctx, &sig);

                                match test.result {
                                    ExpectedResult::Valid => assert!(result),
                                    ExpectedResult::Invalid => assert!(!result),
                                    other => todo!("{:?}", other),
                                }
                            }
                        } else {
                            println!("error decoding signature (length: {})", test.sig.len(),);
                            assert_eq!(test.result, ExpectedResult::Invalid);
                        }
                    }
                }
            }
        }
    };
}

mldsa_sign_seed_test!(
    mldsa_44_sign_seed_test,
    "mldsa_44_sign_seed_test.json",
    MlDsa44
);
mldsa_sign_seed_test!(
    mldsa_65_sign_seed_test,
    "mldsa_65_sign_seed_test.json",
    MlDsa65
);
mldsa_sign_seed_test!(
    mldsa_87_sign_seed_test,
    "mldsa_87_sign_seed_test.json",
    MlDsa87
);
mldsa_verify_test!(mldsa_44_verify_test, "mldsa_44_verify_test.json", MlDsa44);
mldsa_verify_test!(mldsa_65_verify_test, "mldsa_65_verify_test.json", MlDsa65);
mldsa_verify_test!(mldsa_87_verify_test, "mldsa_87_verify_test.json", MlDsa87);
