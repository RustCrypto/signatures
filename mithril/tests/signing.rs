//! End-to-end checks for the round functions and the participant state machine.
//!
//! Only exhaustion of the candidate slots permits another signing attempt.
//! Once aggregation succeeds, decoding or verification failure must fail the
//! test immediately, even if another attempt would have succeeded.

use hex_literal::hex;
use mithril::thml_dsa::{
    aggregate, get_threshold_params_for_type, round1::round1, round2::round2, round3::round3,
    threshold_keygen_from_seed, SigningError, SigningParams, SigningParticipant,
    SigningRoundMessage, SigningRoundOutput, ThmldsaVariantMarker,
};
use mithril::{AggregationKey, MlDsa44, MlDsa65, MlDsa87, Seed, Signature};
use ml_dsa::Verifier;
use rand::{rngs::StdRng, SeedableRng};
use shake::{digest::ExtendableOutput, Shake256};

/// Pin the 2-of-3 group keys generated from the all-zero seed before
/// replacing the embedded ML-DSA implementation (signatures 2d284be).
#[test]
fn group_key_vectors() {
    fn check<P: ThmldsaVariantMarker>(expected: [u8; 64]) {
        let params = get_threshold_params_for_type::<P>(2, 3).unwrap();
        let (group, keys) = threshold_keygen_from_seed::<P>(&Seed::default(), &params).unwrap();

        // FIPS 204 binds the public key to each message via tr = H(pk, 64).
        // Compute it independently from the bytes a verifier would receive.
        let mut tr = [0u8; 64];
        Shake256::digest_xof(group.verifying_key().encode(), &mut tr);
        assert_eq!(tr, expected);
        for party in keys.iter().flatten() {
            assert_eq!(party.tr.as_slice(), expected);
            assert!(std::ptr::eq(
                group.verifying_key(),
                party.aggregation_key.verifying_key()
            ));
        }
    }

    check::<MlDsa44>(hex!(
        "097b79484bcf00b4255dfbb066b3e4c1e90be2a05591b5b5b89501d5a3a8142b"
        "e90d15cd61bd82a66e1e385bf9f2f447e0f979ce0a7bbf891c79d9d96d456496"
    ));
    check::<MlDsa65>(hex!(
        "cba6f931b5b072dbf85d0ccebf5ea4f7c785ed41baa08b250b66a47cf6ef61e1"
        "834af924163e8d3fe77bbe12af9be4737ca56568f438adad60f9d2da37c73064"
    ));
    check::<MlDsa87>(hex!(
        "d084713ba482ca1ff04ec2dbf1db79576f726f4a2dac405889d1905122d95739"
        "5b3f29b1b1baddf7ac9a50273b4e3d8f03ddf9ceccb52a54dd2ed4c4d6ac8342"
    ));
}

/// Keep the seed and order of random draws from the ML-DSA-44 transcript
/// that previously produced an incorrect hint in the first successful output.
#[test]
fn threshold_hint_regression() {
    sign_and_verify::<MlDsa44>(2, 3, [0xff; 32], b"");
}

#[test]
fn threshold_interoperability_44() {
    check_groups::<MlDsa44>();
}

#[test]
fn threshold_interoperability_65() {
    check_groups::<MlDsa65>();
}

#[test]
fn threshold_interoperability_87() {
    check_groups::<MlDsa87>();
}

fn check_groups<P: ThmldsaVariantMarker>() {
    sign_and_verify::<P>(2, 3, [0; 32], b"");
    sign_and_verify::<P>(3, 5, [1; 32], b"Mithril test");
}

fn sign_and_verify<P: ThmldsaVariantMarker>(t: u8, n: u8, seed: [u8; 32], ctx: &[u8]) {
    let params = get_threshold_params_for_type::<P>(t, n).unwrap();
    let (pk, keys) = threshold_keygen_from_seed::<P>(&Seed::from(seed), &params).unwrap();
    let signers: Vec<_> = keys[..usize::from(t)]
        .iter()
        .map(|key| key.as_ref().unwrap())
        .collect();
    let signing = SigningParams {
        message: b"Mithril benchmark".to_vec(),
        context: ctx.to_vec(),
        active_signers: (1 << t) - 1,
    };

    // A retry replaces all commitments. Advance the deterministic test RNG
    // across attempts so each signer draws fresh samples.
    let mut rng = StdRng::from_seed([1; 32]);
    for _ in 0..64 {
        let (hashes, first): (Vec<_>, Vec<_>) = signers
            .iter()
            .map(|sk| round1(sk, &params, &signing, &mut rng).unwrap())
            .unzip();
        let (openings, second): (Vec<_>, Vec<_>) = signers
            .iter()
            .zip(&first)
            .map(|(sk, state)| round2(sk, &hashes, state, &signing, &params).unwrap())
            .unzip();
        let responses: Vec<_> = signers
            .iter()
            .zip(&first)
            .zip(&second)
            .map(|((sk, a), b)| round3(sk, &openings, a, b, &params, &signing).unwrap())
            .collect();

        let bytes = match aggregate(&pk, &openings, &responses, &signing, &params) {
            Err(SigningError::SignatureGenerationFailed) => continue,
            result => result.unwrap().signature,
        };

        // A remote coordinator gets only the standard public key. It
        // must reproduce the same signature without any signing shares.
        let vk: &ml_dsa::VerifyingKey<P> = pk.as_ref();
        let remote = AggregationKey::from(ml_dsa::VerifyingKey::<P>::decode(&vk.encode()));
        let other = aggregate(&remote, &openings, &responses, &signing, &params).unwrap();
        assert_eq!(other.signature, bytes);

        // Both types pass directly to an independent ML-DSA consumer.
        let signature: ml_dsa::Signature<P> = Signature::<P>::try_from(bytes.as_slice()).unwrap();
        assert!(vk.verify_with_context(&signing.message, ctx, &signature));
        assert_eq!(signature.encode().as_slice(), bytes);
        assert!(!vk.verify_with_context(&signing.message, b"other", &signature));
        if ctx.is_empty() {
            vk.verify(&signing.message, &signature).unwrap();
        }
        return;
    }
    panic!("no signature in 64 attempts");
}

#[test]
fn participant_44() {
    check_participants::<MlDsa44>();
}

#[test]
fn participant_65() {
    check_participants::<MlDsa65>();
}

#[test]
fn participant_87() {
    check_participants::<MlDsa87>();
}

fn check_participants<P: ThmldsaVariantMarker>() {
    let params = get_threshold_params_for_type::<P>(2, 3).unwrap();
    let (pk, keys) = threshold_keygen_from_seed::<P>(&Seed::default(), &params).unwrap();
    let message = b"Test message";
    let mut rng = StdRng::from_seed([2; 32]);

    for _ in 0..64 {
        let mut parties = [0, 1].map(|i| {
            SigningParticipant::new(
                keys[i].as_ref().unwrap().clone(),
                params,
                message.to_vec(),
                vec![],
                0b011,
                StdRng::from_rng(&mut rng),
            )
            .unwrap()
        });

        // Each peer records its own broadcast. Deliver only the other peer's
        // message, after both parties have advanced to the receiving round.
        for _ in 0..3 {
            let [a, b] = parties.each_mut().map(|party| match party.run().unwrap() {
                SigningRoundOutput::Round1(msg) => SigningRoundMessage::Round1(msg),
                SigningRoundOutput::Round2(msg) => SigningRoundMessage::Round2(msg),
                SigningRoundOutput::Round3(msg) => SigningRoundMessage::Round3(msg),
                SigningRoundOutput::ReadyForAggregation => panic!("unexpected round"),
            });
            parties[0].receive(b).unwrap();
            parties[1].receive(a).unwrap();
        }

        let output = match parties[0].aggregate_with_key(&pk) {
            Err(SigningError::SignatureGenerationFailed) => continue,
            result => result.unwrap(),
        };
        let signature = Signature::<P>::try_from(output.signature.as_slice()).unwrap();
        pk.verifying_key().verify(message, &signature).unwrap();
        assert!(parties[0].completed());
        assert_eq!(
            parties[0].get_signature(),
            Some(output.signature.as_slice())
        );
        return;
    }
    panic!("no signature in 64 attempts");
}
