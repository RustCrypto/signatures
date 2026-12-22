//! The coordinator aggregates responses and generates the final signature
//!
//! For more details, refer to [Figure 7](https://eprint.iacr.org/2026/013.pdf) of the original paper 2026/013.

use crate::algebra::{add_assign, copy_coefficients, high_bits, infinity_norm, NttVector, Vector};
use crate::ntt::{mat_vec, Ntt, NttInverse};
use crate::sampling::sample_in_ball;
use crate::thml_dsa::round3::{aggregate_commitments, challenge};
use crate::thml_dsa::{
    Round2BroadcastData, Round3BroadcastData, SigningError, SigningOutput, SigningParams,
    ThresholdParams,
};
use crate::{AggregationKey, MlDsaParams};
use hybrid_array::typenum::Unsigned;
use hybrid_array::Array;
use module_lattice::Truncate;

/// Aggregate responses from all parties
fn aggregate_responses<P>(
    round3_msgs: &[Round3BroadcastData],
    params: &ThresholdParams,
) -> Result<Vec<Vector<P::L>>, SigningError>
where
    P: MlDsaParams,
{
    let (first, rest) = round3_msgs
        .split_first()
        .ok_or(SigningError::NotEnoughSigners)?;

    // Validate every length before decoding the first slot.
    let expected_size = usize::from(params.K) * P::ZSize::USIZE;
    for msg in round3_msgs {
        if msg.responses.len() != expected_size {
            return Err(SigningError::InvalidState);
        }
    }

    // Each checked message contains exactly K encoded vectors and no
    // remainder. Borrow them directly, using the first party's responses
    // as the initial sums and adding matching slots from the other parties.
    let (slots, _) = Array::<u8, P::ZSize>::slice_as_chunks(&first.responses);
    let mut z_finals: Vec<Vector<P::L>> = slots
        .iter()
        .map(|slot| copy_coefficients(&P::decode_z(slot)))
        .collect();
    for msg in rest {
        let (slots, _) = Array::<u8, P::ZSize>::slice_as_chunks(&msg.responses);
        for (sum, slot) in z_finals.iter_mut().zip(slots) {
            add_assign(sum, &copy_coefficients(&P::decode_z(slot)));
        }
    }

    Ok(z_finals)
}

/// FIPS 204, Algorithms 39 and 20. Compare the high bits of the
/// verifier's reconstruction with the original commitment's high bits.
/// Emit the differing coefficient indices in order, followed by the
/// cumulative count at the end of each polynomial.
fn pack_hint<P: MlDsaParams>(
    r: &Vector<P::K>,
    w1: &Vector<P::K>,
) -> Option<Array<u8, P::HintSize>> {
    let mut encoded = Array::default();
    let (indices, cuts) = encoded.split_at_mut(P::Omega::USIZE);
    let mut count = 0;
    for ((poly, target), cut) in r.0.iter().zip(&w1.0).zip(cuts) {
        for (j, (&x, &high)) in poly.0.iter().zip(&target.0).enumerate() {
            if high_bits::<P::TwoGamma2>(x) != high {
                // At most omega indices fit. Reject this candidate if the
                // next hint would overflow the fixed-size encoding.
                *indices.get_mut(count)? = Truncate::truncate(j);
                count += 1;
            }
        }
        *cut = Truncate::truncate(count);
    }
    Some(encoded)
}

/// Combine the signers' openings and responses into an ML-DSA signature.
///
/// Each slot contains a separate candidate. For each one, reconstruct the
/// verifier's polynomial vector and encode the hints that recover the high
/// bits of the original commitment (Figure 7 of the [Mithril paper]).
///
/// If all slots are rejected, this returns [`SigningError::SignatureGenerationFailed`].
/// Restart the protocol with fresh commitments from every signer. Verify
/// the resulting signature against the group key, message, and context.
///
/// [Mithril paper]: https://eprint.iacr.org/2026/013
pub fn aggregate<P: MlDsaParams>(
    pk: &AggregationKey<P>,
    round2_msgs: &[Round2BroadcastData],
    round3_msgs: &[Round3BroadcastData],
    signing_params: &SigningParams,
    params: &ThresholdParams,
) -> Result<SigningOutput, SigningError> {
    // Step 2: compute mu = H(tr || 0x00 || ctx_len || ctx || msg)
    let mu = pk.compute_mu(signing_params)?;

    // Step 3: aggregate all commitments
    let w_finals = aggregate_commitments::<P>(round2_msgs, params)?;

    // Step 7: aggregate all z_i responses
    let z_finals = aggregate_responses::<P>(round3_msgs, params)?;

    // For each K iteration, try to generate a valid signature
    for i in 0..params.K as usize {
        if i >= z_finals.len() || i >= w_finals.len() {
            continue;
        }

        // A response outside the ML-DSA bound cannot be used. Check it
        // before decomposing the commitment or computing the challenge.
        let z = &z_finals[i];
        if infinity_norm(z) >= P::GAMMA1_MINUS_BETA {
            continue;
        }

        // The verifier must recover these same high bits from its value r.
        let (w1, c_tilde) = challenge::<P>(&mu, &w_finals[i]);

        // Step 6: sample c = SampleInBall(c_tilde, TAU)
        let c_poly = sample_in_ball(&c_tilde, P::TAU);
        let c_hat = c_poly.ntt();

        // Step 8:
        //   1. Compute Az using matrix multiplication (keep in NTT domain for subtraction)
        let z_hat = z.ntt();
        let Az_hat = mat_vec(pk.matrix(), &z_hat);

        //   2. Compute 2^d * c * t1 in NTT domain
        //      pk.scaled_t1() is already 2^d * t1 in NTT domain
        let mut ct1_2d_hat = NttVector::<P::K>::default();
        for j in 0..P::K::USIZE {
            ct1_2d_hat.0[j] = &c_hat * &pk.scaled_t1().0[j];
        }

        //   3. Compute r = Az - 2^d * c * t1 (subtract in NTT domain, then convert back)
        let r_hat = &Az_hat - &ct1_2d_hat;
        let r = r_hat.ntt_inverse();

        //   4. Compute f = r - w_final
        let f = &r - &w_finals[i];

        // Step 10: Check ||f||∞ > γ2
        if infinity_norm(&f) > P::Gamma2::U32 {
            continue;
        }

        // FIPS 204, Algorithm 39 takes a correction and a full field
        // element. Here f = r - w_final, so MakeHint(-f, r) compares
        // HighBits(r) with HighBits(r - f) = w1, already computed above.
        let Some(hint_encoded) = pack_hint::<P>(&r, &w1) else {
            continue;
        };

        // ML-DSA supplies BitPack for z and the final signature layout.
        let z_encoded = P::encode_z(&copy_coefficients(z));
        let signature = P::concat_sig(c_tilde, z_encoded, hint_encoded);

        return Ok(SigningOutput {
            signature: signature.to_vec(),
        });
    }

    Err(SigningError::SignatureGenerationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algebra::Elem;
    use crate::thml_dsa::{get_threshold_params_for_type, threshold_keygen_from_seed};
    use crate::MlDsa44;
    use crate::B32;

    #[test]
    fn hint_weight_limit() {
        fn check<P: MlDsaParams>() {
            let mut r = Vector::<P::K>::default();
            let w1 = Vector::<P::K>::default();
            let omega = P::Omega::USIZE;

            // Moving one unit past gamma2 changes the high part from
            // zero to one. Put omega such changes in the first polynomial.
            let changed = Elem::new(P::Gamma2::U32 + 1);
            r.0[0].0[..omega].fill(changed);
            let hint = pack_hint::<P>(&r, &w1).unwrap();
            let (indices, cuts) = hint.split_at(omega);
            assert!(indices.iter().copied().map(usize::from).eq(0..omega));
            assert!(cuts.iter().all(|&cut| usize::from(cut) == omega));

            // The limit applies to the whole vector, across polynomials.
            r.0[1].0[255] = changed;
            assert!(pack_hint::<P>(&r, &w1).is_none());
        }

        check::<MlDsa44>();
        check::<crate::MlDsa65>();
        check::<crate::MlDsa87>();
    }

    #[test]
    fn aggregate_response_slots() {
        fn encode<P: MlDsaParams>(v: &Vector<P::L>) -> Array<u8, P::ZSize> {
            P::encode_z(&copy_coefficients(v))
        }
        let params = get_threshold_params_for_type::<MlDsa44>(2, 3).unwrap();
        let mut messages = [0, 1].map(|sender| Round3BroadcastData {
            sender,
            responses: Vec::new(),
        });

        // Distinguish adjacent slots and exercise reduction across zero.
        // In slot i the two contributions sum to (i + 1) - 1 = i.
        let mut expected = Vec::new();
        for i in 0..u32::from(params.K) {
            let mut z = Vector::default();
            z.0[0].0[0] = Elem::new(i + 1);
            messages[0]
                .responses
                .extend_from_slice(&encode::<MlDsa44>(&z));
            z.0[0].0[0] = -Elem::new(1);
            messages[1]
                .responses
                .extend_from_slice(&encode::<MlDsa44>(&z));
            z.0[0].0[0] = Elem::new(i);
            expected.push(z);
        }

        assert_eq!(
            aggregate_responses::<MlDsa44>(&messages, &params).unwrap(),
            expected
        );
        messages[1].responses.pop();
        assert_eq!(
            aggregate_responses::<MlDsa44>(&messages, &params),
            Err(SigningError::InvalidState)
        );
    }

    #[test]
    fn context_length_limit() {
        let params = get_threshold_params_for_type::<MlDsa44>(2, 3).unwrap();
        let (pk, _) = threshold_keygen_from_seed::<MlDsa44>(&B32::default(), &params).unwrap();

        let mut signing = SigningParams {
            message: b"test message".to_vec(),
            context: vec![0; 255],
            active_signers: 0b011,
        };

        // The last encodable context length gets as far as checking
        // the empty opening list. The next length fails while computing mu.
        assert!(matches!(
            aggregate(&pk, &[], &[], &signing, &params),
            Err(SigningError::NotEnoughSigners)
        ));
        signing.context.push(0);
        assert!(matches!(
            aggregate(&pk, &[], &[], &signing, &params),
            Err(SigningError::ContextLengthTooLong)
        ));
    }
}
