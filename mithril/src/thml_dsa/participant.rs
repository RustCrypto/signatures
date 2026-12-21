//! SigningParticipant - State machine for threshold signing protocol

use crate::ml_dsa::param::SignatureParams;
use crate::ml_dsa::{MlDsaParams, VerifyingKey};
use crate::thml_dsa::aggregate::aggregate;
use crate::thml_dsa::round1::round1;
use crate::thml_dsa::round2::round2;
use crate::thml_dsa::round3::round3;
use crate::thml_dsa::{
    Round1BroadcastData, Round1State, Round2BroadcastData, Round2State, Round3BroadcastData,
    SigningError, SigningOutput, SigningParams, ThresholdParams, ThresholdSigningKey,
};
use rand_core::CryptoRng;
use std::collections::BTreeMap;

/// Current round of signing protocol
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SigningRound {
    #[default]
    One,
    Two,
    Three,
    Aggregation,
    Complete,
}

/// A signing participant that maintains state across rounds
pub struct SigningParticipant<P: MlDsaParams, R: CryptoRng> {
    /// Party identifier
    id: u8,
    /// Signing key
    signing_key: ThresholdSigningKey<P>,
    /// Threshold parameters
    params: ThresholdParams,
    /// Signing session parameters
    signing_params: SigningParams,
    /// Current round
    round: SigningRound,
    /// Random number generator
    rng: R,

    // Round states
    round1_state: Option<Round1State<P>>,
    round1_msgs: BTreeMap<u8, Round1BroadcastData>,

    round2_state: Option<Round2State>,
    round2_msgs: BTreeMap<u8, Round2BroadcastData>,

    round3_msgs: BTreeMap<u8, Round3BroadcastData>,

    /// Final signature (if completed)
    signature: Option<Vec<u8>>,
}

impl<P, R> SigningParticipant<P, R>
where
    P: MlDsaParams + SignatureParams,
    R: CryptoRng,
{
    /// Create a new signing participant
    pub fn new(
        signing_key: ThresholdSigningKey<P>,
        params: ThresholdParams,
        message: Vec<u8>,
        context: Vec<u8>,
        active_signers: u8,
        rng: R,
    ) -> Result<Self, SigningError> {
        // Verify that this party is in the signing set
        if (active_signers & (1 << signing_key.id)) == 0 {
            return Err(SigningError::PartyNotInSigningSet);
        }

        // Verify we have enough signers
        let signer_count = active_signers.count_ones();
        if signer_count < params.T as u32 {
            return Err(SigningError::NotEnoughSigners);
        }

        Ok(Self {
            id: signing_key.id,
            signing_key,
            params,
            signing_params: SigningParams {
                message,
                context,
                active_signers,
            },
            round: SigningRound::One,
            rng,
            round1_state: None,
            round1_msgs: BTreeMap::new(),
            round2_state: None,
            round2_msgs: BTreeMap::new(),
            round3_msgs: BTreeMap::new(),
            signature: None,
        })
    }

    /// Run the current round and return output to broadcast
    pub fn run(&mut self) -> Result<SigningRoundOutput, SigningError> {
        match self.round {
            SigningRound::One => {
                let (broadcast, state) = round1(
                    &self.signing_key,
                    &self.params,
                    &self.signing_params,
                    &mut self.rng,
                )?;
                self.round1_state = Some(state);
                self.round1_msgs.insert(self.id, broadcast.clone());
                self.round = SigningRound::Two;
                Ok(SigningRoundOutput::Round1(broadcast))
            }
            SigningRound::Two => {
                let round1_state = self
                    .round1_state
                    .as_ref()
                    .ok_or(SigningError::InvalidState)?;

                // Collect all round1 messages
                let round1_msgs: Vec<Round1BroadcastData> =
                    self.round1_msgs.values().cloned().collect();

                let (broadcast, state) = round2(
                    &self.signing_key,
                    &round1_msgs,
                    round1_state,
                    &self.signing_params,
                    &self.params,
                )?;

                self.round2_state = Some(state);
                self.round2_msgs.insert(self.id, broadcast.clone());
                self.round = SigningRound::Three;
                Ok(SigningRoundOutput::Round2(broadcast))
            }
            SigningRound::Three => {
                let round1_state = self
                    .round1_state
                    .as_ref()
                    .ok_or(SigningError::InvalidState)?;
                let round2_state = self
                    .round2_state
                    .as_ref()
                    .ok_or(SigningError::InvalidState)?;

                // Collect all round2 messages
                let round2_msgs: Vec<Round2BroadcastData> =
                    self.round2_msgs.values().cloned().collect();

                let broadcast = round3(
                    &self.signing_key,
                    &round2_msgs,
                    round1_state,
                    round2_state,
                    &self.params,
                    &self.signing_params,
                )?;

                self.round3_msgs.insert(self.id, broadcast.clone());
                self.round = SigningRound::Aggregation;
                Ok(SigningRoundOutput::Round3(broadcast))
            }
            SigningRound::Aggregation => {
                // Aggregation is done externally with the verifying key
                self.round = SigningRound::Complete;
                Ok(SigningRoundOutput::ReadyForAggregation)
            }
            SigningRound::Complete => Err(SigningError::InvalidState),
        }
    }

    /// Receive a message from another party
    pub fn receive(&mut self, msg: SigningRoundMessage) -> Result<(), SigningError> {
        match msg {
            SigningRoundMessage::Round1(data) => {
                if self.round != SigningRound::One && self.round != SigningRound::Two {
                    return Err(SigningError::WrongRound);
                }
                if self.round1_msgs.contains_key(&data.sender) {
                    return Err(SigningError::DuplicateMessage);
                }
                self.round1_msgs.insert(data.sender, data);
                Ok(())
            }
            SigningRoundMessage::Round2(data) => {
                if self.round != SigningRound::Two && self.round != SigningRound::Three {
                    return Err(SigningError::WrongRound);
                }
                if self.round2_msgs.contains_key(&data.sender) {
                    return Err(SigningError::DuplicateMessage);
                }
                self.round2_msgs.insert(data.sender, data);
                Ok(())
            }
            SigningRoundMessage::Round3(data) => {
                if self.round != SigningRound::Three && self.round != SigningRound::Aggregation {
                    return Err(SigningError::WrongRound);
                }
                if self.round3_msgs.contains_key(&data.sender) {
                    return Err(SigningError::DuplicateMessage);
                }
                self.round3_msgs.insert(data.sender, data);
                Ok(())
            }
        }
    }

    /// Check if signing is complete
    pub fn completed(&self) -> bool {
        self.round == SigningRound::Complete || self.signature.is_some()
    }

    /// Get the final signature (if available)
    pub fn get_signature(&self) -> Option<&[u8]> {
        self.signature.as_deref()
    }

    /// Set the final signature (called after aggregation)
    pub fn set_signature(&mut self, signature: Vec<u8>) {
        self.signature = Some(signature);
        self.round = SigningRound::Complete;
    }

    /// Aggregate responses and generate signature (requires verifying key)
    pub fn aggregate_with_key(
        &mut self,
        pk: &VerifyingKey<P>,
    ) -> Result<SigningOutput, SigningError> {
        if self.round != SigningRound::Aggregation {
            return Err(SigningError::WrongRound);
        }

        // Collect all messages
        let round2_msgs: Vec<Round2BroadcastData> =
            self.round2_msgs.values().map(|x| (*x).clone()).collect();
        let round3_msgs: Vec<Round3BroadcastData> =
            self.round3_msgs.values().map(|x| (*x).clone()).collect();

        let output = aggregate(
            pk,
            &round2_msgs,
            &round3_msgs,
            &self.signing_params,
            &self.params,
        )?;

        self.set_signature(output.signature.clone());
        Ok(output)
    }
}

/// Output from a signing round
pub enum SigningRoundOutput {
    Round1(Round1BroadcastData),
    Round2(Round2BroadcastData),
    Round3(Round3BroadcastData),
    ReadyForAggregation,
}

/// Message types for signing protocol
pub enum SigningRoundMessage {
    Round1(Round1BroadcastData),
    Round2(Round2BroadcastData),
    Round3(Round3BroadcastData),
}
