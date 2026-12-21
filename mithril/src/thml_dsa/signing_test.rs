//! Integration tests for threshold signing protocol

#[cfg(test)]
mod tests {
    use crate::ml_dsa::param::MlDsaParams;
    use crate::ml_dsa::util::B32;
    use crate::ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
    use crate::thml_dsa::round1::round1;
    use crate::thml_dsa::round2::round2;
    use crate::thml_dsa::round3::round3;
    use crate::thml_dsa::ThmldsaVariantMarker;
    use crate::thml_dsa::{
        aggregate, get_threshold_params_for_type, threshold_keygen_from_seed, SigningParams,
        SigningParticipant,
    };

    #[test]
    fn test_end_to_end_threshold_signature_verification_mldsa44() {
        test_end_to_end_threshold_signature_verification::<MlDsa44>();
    }
    #[test]
    fn test_end_to_end_threshold_signature_verification_mldsa65() {
        test_end_to_end_threshold_signature_verification::<MlDsa65>();
    }
    #[test]
    fn test_end_to_end_threshold_signature_verification_mldsa87() {
        test_end_to_end_threshold_signature_verification::<MlDsa87>();
    }

    /// End-to-end test: Generate threshold signature and verify with standard ML-DSA verifier
    /// This test ensures the threshold signature is compatible with standard ML-DSA verification
    fn test_end_to_end_threshold_signature_verification<P: MlDsaParams + ThmldsaVariantMarker>() {
        let seed = B32::default();
        let params = get_threshold_params_for_type::<P>(2, 3).unwrap();

        // Generate threshold keys
        let (pk, sks) = threshold_keygen_from_seed::<P>(&seed, &params).unwrap();

        let sk0 = sks[0].as_ref().unwrap();
        let sk1 = sks[1].as_ref().unwrap();

        let message = b"End-to-end threshold signature test message";
        let context = vec![];
        let active_signers = 0b011; // Parties 0 and 1

        let signing_params = SigningParams {
            message: message.to_vec(),
            context,
            active_signers,
        };

        // Try multiple signing attempts due to rejection sampling
        let mut signature_verified = false;
        let max_attempts = 10; // Increased attempts for rejection sampling

        for attempt in 0..max_attempts {
            // Round 1: Both parties generate commitments
            let mut rng0 = rand::rng();
            let mut rng1 = rand::rng();

            let (round1_broadcast_0, round1_state_0) =
                round1::<P, _>(sk0, &params, &signing_params, &mut rng0).unwrap();
            let (round1_broadcast_1, round1_state_1) =
                round1::<P, _>(sk1, &params, &signing_params, &mut rng1).unwrap();

            // Round 2: Both parties reveal commitments and compute mu
            // Use the round1_msgs that correspond to the current round1 states
            let round1_msgs = vec![round1_broadcast_0.clone(), round1_broadcast_1.clone()];

            let (round2_broadcast_0, round2_state_0) =
                round2::<P>(sk0, &round1_msgs, &round1_state_0, &signing_params, &params).unwrap();

            let (round2_broadcast_1, round2_state_1) =
                round2::<P>(sk1, &round1_msgs, &round1_state_1, &signing_params, &params).unwrap();

            // Round 3: Both parties compute responses
            let round2_msgs = vec![round2_broadcast_0.clone(), round2_broadcast_1.clone()];

            let round3_result_0 = round3::<P>(
                sk0,
                &round2_msgs,
                &round1_state_0,
                &round2_state_0,
                &params,
                &signing_params,
            );

            let round3_result_1 = round3::<P>(
                sk1,
                &round2_msgs,
                &round1_state_1,
                &round2_state_1,
                &params,
                &signing_params,
            );

            // If both round3 succeeded, try aggregation
            if let (Ok(r3_0), Ok(r3_1)) = (round3_result_0, round3_result_1) {
                let round3_msgs = vec![r3_0, r3_1];

                // Aggregate and generate signature
                match aggregate::<P>(&pk, &round2_msgs, &round3_msgs, &signing_params, &params) {
                    Ok(output) => {
                        // Decode the signature
                        let sig_bytes = &output.signature;
                        match crate::ml_dsa::Signature::<P>::try_from(sig_bytes.as_slice()) {
                            Ok(sig) => {
                                // Verify using standard ML-DSA verify_with_context (Algorithm 3 from FIPS 204)
                                // We use verify_with_context because our signing uses the domain separator (0x00)
                                // verify_internal does NOT use the domain separator, so it won't match
                                let ctx: &[u8] = &[];
                                let is_valid = pk.verify_with_context(message, ctx, &sig);

                                if is_valid {
                                    signature_verified = true;
                                    println!("Successfully generated and verified threshold signature on attempt {}", attempt + 1);

                                    // Also test the standard signature::Verifier trait (uses empty context)
                                    use crate::ml_dsa::signature::Verifier;
                                    let verify_result = pk.verify(message, &sig);
                                    assert!(
                                        verify_result.is_ok(),
                                        "Standard Verifier trait should also work"
                                    );

                                    break;
                                } else {
                                    eprintln!(
                                        "Attempt {}: Signature generated but verification failed",
                                        attempt + 1
                                    );
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "Attempt {}: Failed to decode signature: {:?}",
                                    attempt + 1,
                                    e
                                );
                            }
                        }
                    }
                    Err(e) => {
                        // Aggregation failed - this is expected due to rejection sampling
                        if attempt == max_attempts - 1 {
                            eprintln!("Final attempt: Aggregation failed with error: {:?}", e);
                        }
                    }
                }
            } else {
                // Round3 failed for one or both parties - expected due to rejection sampling
                if attempt == max_attempts - 1 {
                    eprintln!("Final attempt: Round3 failed for one or both parties");
                }
            }
        }

        // Assert that we successfully generated and verified at least one signature
        assert!(signature_verified, "Failed to generate and verify a valid threshold signature after {} attempts. This may indicate a bug in the signing protocol.", max_attempts);
    }

    /// Test SigningParticipant state machine
    #[test]
    fn test_signing_participant_state_machine_mldsa44() {
        test_signing_participant_state_machine::<MlDsa44>();
    }
    #[test]
    fn test_signing_participant_state_machine_mldsa65() {
        test_signing_participant_state_machine::<MlDsa65>();
    }
    #[test]
    fn test_signing_participant_state_machine_mldsa87() {
        test_signing_participant_state_machine::<MlDsa87>();
    }

    fn test_signing_participant_state_machine<P: MlDsaParams + ThmldsaVariantMarker>() {
        let seed = B32::default();
        let params = get_threshold_params_for_type::<P>(2, 3).unwrap();

        let (pk, sks) = threshold_keygen_from_seed::<P>(&seed, &params).unwrap();
        let sk0 = sks[0].as_ref().unwrap().clone();
        let sk1 = sks[1].as_ref().unwrap().clone();

        let message = b"Test message";
        let active_signers = 0b011; // Parties 0 and 1

        // Retry whole protocol because Round 3 rejection sampling may fail.
        let mut verified = false;
        let max_attempts = 10;

        for _attempt in 0..max_attempts {
            // Create participants fresh for each attempt.
            let mut p0 = SigningParticipant::<P, _>::new(
                sk0.clone(),
                params,
                message.to_vec(),
                vec![],
                active_signers,
                rand::rng(),
            )
            .unwrap();

            let mut p1 = SigningParticipant::<P, _>::new(
                sk1.clone(),
                params,
                message.to_vec(),
                vec![],
                active_signers,
                rand::rng(),
            )
            .unwrap();

            // Round 1
            let r1_p0 = p0.run().unwrap();
            let r1_p1 = p1.run().unwrap();

            // Exchange Round 1 messages
            if let crate::thml_dsa::SigningRoundOutput::Round1(msg) = r1_p0 {
                p1.receive(crate::thml_dsa::SigningRoundMessage::Round1(msg))
                    .unwrap();
            }
            if let crate::thml_dsa::SigningRoundOutput::Round1(msg) = r1_p1 {
                p0.receive(crate::thml_dsa::SigningRoundMessage::Round1(msg))
                    .unwrap();
            }

            // Round 2
            let r2_p0 = p0.run().unwrap();
            let r2_p1 = p1.run().unwrap();

            // Exchange Round 2 messages
            if let crate::thml_dsa::SigningRoundOutput::Round2(msg) = r2_p0 {
                p1.receive(crate::thml_dsa::SigningRoundMessage::Round2(msg))
                    .unwrap();
            }
            if let crate::thml_dsa::SigningRoundOutput::Round2(msg) = r2_p1 {
                p0.receive(crate::thml_dsa::SigningRoundMessage::Round2(msg))
                    .unwrap();
            }

            // Round 3 (may fail due to rejection sampling)
            let r3_p0 = p0.run();
            let r3_p1 = p1.run();

            // If both succeeded, try aggregation
            if let (Ok(r3_0), Ok(r3_1)) = (r3_p0, r3_p1) {
                if let crate::thml_dsa::SigningRoundOutput::Round3(msg) = r3_0 {
                    p1.receive(crate::thml_dsa::SigningRoundMessage::Round3(msg))
                        .unwrap();
                }
                if let crate::thml_dsa::SigningRoundOutput::Round3(msg) = r3_1 {
                    p0.receive(crate::thml_dsa::SigningRoundMessage::Round3(msg))
                        .unwrap();
                }

                // Try aggregation
                let result = p0.aggregate_with_key(&pk);
                if let Ok(output) = result {
                    // Verify produced signature matches the ML-DSA verifier rules.
                    if let Ok(sig) =
                        crate::ml_dsa::Signature::<P>::try_from(output.signature.as_slice())
                    {
                        let is_valid = pk.verify_with_context(message, &[], &sig);
                        if is_valid {
                            assert!(p0.completed());
                            verified = true;
                            break;
                        }
                    }
                }
            }
        }

        assert!(
            verified,
            "Failed to generate and verify a valid threshold signature in state machine"
        );
    }
}
