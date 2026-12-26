//! PKCS#8 tests (i.e. private key serialization)

#![cfg(all(feature = "pkcs8", feature = "alloc"))]

use core::ops::Deref;
use ml_dsa::{
    ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, SigningKey, VerifyingKey,
    signature::Keypair,
};
use pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, KeyError,
    PrivateKeyInfoRef,
    der::{AnyRef, Encode, asn1::BitStringRef, pem::LineEnding},
    spki::{self, AssociatedAlgorithmIdentifier, SubjectPublicKeyInfoRef},
};

#[test]
fn private_key_serialization() {
    fn test_roundtrip<P>(private_bytes: &str, public_bytes: &str)
    where
        P: MlDsaParams,
        P: AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
    {
        let sk = ExpandedSigningKey::<P>::from_pkcs8_pem(private_bytes).expect("parse private key");
        let ssk = SigningKey::<P>::from_pkcs8_pem(private_bytes).expect("parse private key");
        assert!(sk == *ssk.expanded_key());
        assert_eq!(
            ssk.to_pkcs8_pem(LineEnding::LF)
                .expect("serialize private seed")
                .deref(),
            private_bytes
        );

        let pk = VerifyingKey::<P>::from_public_key_pem(public_bytes).expect("parse public key");
        assert_eq!(
            pk.to_public_key_pem(LineEnding::LF)
                .expect("serialize public key")
                .deref(),
            public_bytes
        );

        assert_eq!(sk.verifying_key(), pk);
        assert_eq!(ssk.verifying_key(), pk);
    }

    test_roundtrip::<MlDsa44>(
        include_str!("examples/ML-DSA-44-seed.priv"),
        include_str!("examples/ML-DSA-44.pub"),
    );
    test_roundtrip::<MlDsa65>(
        include_str!("examples/ML-DSA-65-seed.priv"),
        include_str!("examples/ML-DSA-65.pub"),
    );
    test_roundtrip::<MlDsa87>(
        include_str!("examples/ML-DSA-87-seed.priv"),
        include_str!("examples/ML-DSA-87.pub"),
    );
}

#[test]
fn algorithm_identifier_parameters_rejected() {
    fn check<P>()
    where
        P: MlDsaParams,
        P: AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
    {
        let sk = SigningKey::<P>::from_seed(&Seed::from([0x42; 32]));

        let sk_der = sk.to_pkcs8_der().expect("serialize private key");
        let mut private_key_info =
            PrivateKeyInfoRef::try_from(sk_der.as_bytes()).expect("parse private key");
        private_key_info.algorithm.parameters = Some(AnyRef::NULL);
        let der = private_key_info.to_der().expect("serialize private key");
        assert_eq!(
            SigningKey::<P>::from_pkcs8_der(&der).err(),
            Some(pkcs8::Error::ParametersMalformed)
        );
        assert_eq!(
            ExpandedSigningKey::<P>::from_pkcs8_der(&der).err(),
            Some(pkcs8::Error::ParametersMalformed)
        );

        let pk_der = sk
            .verifying_key()
            .to_public_key_der()
            .expect("serialize public key");
        let mut spki =
            SubjectPublicKeyInfoRef::try_from(pk_der.as_bytes()).expect("parse public key");
        spki.algorithm.parameters = Some(AnyRef::NULL);
        let der = spki.to_der().expect("serialize public key");
        assert_eq!(
            VerifyingKey::<P>::from_public_key_der(&der).err(),
            Some(spki::Error::KeyMalformed)
        );
    }

    check::<MlDsa44>();
    check::<MlDsa65>();
    check::<MlDsa87>();
}

#[test]
fn pkcs8_v2_public_key_verification() {
    fn check<P>()
    where
        P: MlDsaParams,
        P: AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
    {
        let sk = SigningKey::<P>::from_seed(&Seed::from([0x0b; 32]));
        let other_sk = SigningKey::<P>::from_seed(&Seed::from([0x0c; 32]));
        let pk_bytes = sk.verifying_key().encode();
        let other_pk_bytes = other_sk.verifying_key().encode();

        let sk_der = sk.to_pkcs8_der().expect("serialize private key");
        let base_info = PrivateKeyInfoRef::try_from(sk_der.as_bytes()).expect("parse private key");

        // Matching v2 publicKey is accepted.
        let mut valid_info = base_info.clone();
        valid_info.public_key = Some(BitStringRef::new(0, pk_bytes.as_slice()).expect("bitstring"));
        let valid_der = valid_info.to_der().expect("serialize valid v2");
        assert!(SigningKey::<P>::from_pkcs8_der(&valid_der).is_ok());
        assert!(ExpandedSigningKey::<P>::from_pkcs8_der(&valid_der).is_ok());

        // Short/truncated v2 publicKey is rejected.
        let mut short_info = base_info.clone();
        short_info.public_key = Some(BitStringRef::new(0, &[0x00]).expect("bitstring"));
        let short_der = short_info.to_der().expect("serialize short v2");
        assert_eq!(
            SigningKey::<P>::from_pkcs8_der(&short_der).err(),
            Some(pkcs8::Error::KeyMalformed(KeyError::Invalid))
        );
        assert_eq!(
            ExpandedSigningKey::<P>::from_pkcs8_der(&short_der).err(),
            Some(pkcs8::Error::KeyMalformed(KeyError::Invalid))
        );

        // Right-length v2 publicKey from another seed is rejected.
        let mut mismatch_info = base_info.clone();
        mismatch_info.public_key =
            Some(BitStringRef::new(0, other_pk_bytes.as_slice()).expect("bitstring"));
        let mismatch_der = mismatch_info.to_der().expect("serialize mismatched v2");
        assert_eq!(
            SigningKey::<P>::from_pkcs8_der(&mismatch_der).err(),
            Some(pkcs8::Error::KeyMalformed(KeyError::Invalid))
        );

        // Non-zero unused bits in the BIT STRING are rejected.
        let mut padded_bytes = pk_bytes.as_slice().to_vec();
        if let Some(last) = padded_bytes.last_mut() {
            *last &= 0xfe;
        }
        let mut unused_bits_info = base_info;
        unused_bits_info.public_key =
            Some(BitStringRef::new(1, &padded_bytes).expect("bitstring with unused bit"));
        let unused_bits_der = unused_bits_info.to_der().expect("serialize unused-bits v2");
        assert_eq!(
            SigningKey::<P>::from_pkcs8_der(&unused_bits_der).err(),
            Some(pkcs8::Error::KeyMalformed(KeyError::Invalid))
        );
    }

    check::<MlDsa44>();
    check::<MlDsa65>();
    check::<MlDsa87>();

    // Exact reproducer from RustCrypto/signatures#1479 (ML-DSA-44, 1-byte publicKey).
    let repro = hex::decode(
        "3038020101300b0609608648016503040311042280200b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b81020000",
    )
    .expect("valid hex");
    assert!(SigningKey::<MlDsa44>::from_pkcs8_der(&repro).is_err());
    assert!(ExpandedSigningKey::<MlDsa44>::from_pkcs8_der(&repro).is_err());
}
