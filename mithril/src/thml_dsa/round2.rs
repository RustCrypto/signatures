//! Round 2 - Record the hashes and reveal commitments
//!
//! For more details, refer to [Figure 6](https://eprint.iacr.org/2026/013.pdf) of the original paper 2026/013.

use std::collections::BTreeMap;

use crate::thml_dsa::{
    Round1BroadcastData, Round1State, Round2BroadcastData, Round2State, SigningError,
    SigningParams, ThresholdParams, ThresholdSigningKey,
};
use crate::MlDsaParams;

/// Record the hashes by sender and reveal the opening hashed in round one.
/// Round three checks the openings against these hashes.
pub fn round2<P: MlDsaParams>(
    sk: &ThresholdSigningKey<P>,
    round1_msgs: &[Round1BroadcastData],
    round1_state: &Round1State<P>,
    signing_params: &SigningParams,
    params: &ThresholdParams,
) -> Result<(Round2BroadcastData, Round2State), SigningError> {
    let signer_count = signing_params.active_signers.count_ones();
    if signer_count < params.T as u32 {
        return Err(SigningError::NotEnoughSigners);
    }
    if (signing_params.active_signers & (1 << sk.id)) == 0 {
        return Err(SigningError::PartyNotInSigningSet);
    }

    // Store commitment hashes keyed by sender (Round 3 verifies openings by sender, not vec order).
    let mut commitment_hashes: BTreeMap<u8, [u8; 32]> = BTreeMap::new();
    for msg in round1_msgs {
        if commitment_hashes
            .insert(msg.sender, msg.commitment_hash)
            .is_some()
        {
            return Err(SigningError::DuplicateMessage);
        }
    }

    Ok((
        Round2BroadcastData {
            sender: sk.id,
            w_packed: std::sync::Arc::clone(&round1_state.w_packed),
        },
        Round2State { commitment_hashes },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::thml_dsa::round1::round1;
    use crate::thml_dsa::ThmldsaVariantMarker;
    use crate::thml_dsa::{get_threshold_params_for_type, threshold_keygen_from_seed};
    use crate::B32;
    use crate::{MlDsa44, MlDsa65, MlDsa87};

    #[test]
    fn test_round2_runs_mldsa44() {
        test_round2_runs::<MlDsa44>();
    }
    #[test]
    fn test_round2_runs_mldsa65() {
        test_round2_runs::<MlDsa65>();
    }
    #[test]
    fn test_round2_runs_mldsa87() {
        test_round2_runs::<MlDsa87>();
    }

    fn test_round2_runs<P: MlDsaParams + ThmldsaVariantMarker>() {
        let seed = B32::default();
        let params = get_threshold_params_for_type::<P>(2, 3).unwrap();

        let (_, sks) = threshold_keygen_from_seed::<P>(&seed, &params).unwrap();
        let sk = sks[0].as_ref().unwrap();

        let signing_params = SigningParams {
            message: b"test message".to_vec(),
            context: vec![],
            active_signers: 0b111, // All 3 parties
        };
        let mut rng = rand::rng();
        let (round1_broadcast, round1_state) =
            round1::<P, _>(sk, &params, &signing_params, &mut rng).unwrap();

        let round1_msgs = vec![round1_broadcast];
        let result = round2::<P>(sk, &round1_msgs, &round1_state, &signing_params, &params);

        assert!(result.is_ok());
        let (round2_broadcast, round2_state) = result.unwrap();

        assert_eq!(round2_broadcast.sender, sk.id);
        assert!(std::sync::Arc::ptr_eq(
            &round2_broadcast.w_packed,
            &round1_state.w_packed
        ));
        assert_eq!(round2_state.commitment_hashes.len(), 1);
    }
}
