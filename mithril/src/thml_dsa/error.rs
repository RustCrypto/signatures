//! Error types for the threshold signing protocol.

use std::array::TryFromSliceError;
use thiserror::Error;

/// Errors that can occur during threshold signing operations.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SigningError {
    /// Invalid protocol state.
    #[error("invalid protocol state")]
    InvalidState,
    /// Wrong round for operation.
    #[error("wrong round for operation")]
    WrongRound,
    /// Not enough signers (need T).
    #[error("not enough signers (need T)")]
    NotEnoughSigners,
    /// Party not in signing set.
    #[error("party not in signing set")]
    PartyNotInSigningSet,
    /// Commitment hash mismatch.
    #[error("commitment hash mismatch")]
    CommitmentHashMismatch,
    /// Invalid response (norm check failed).
    #[error("invalid response (norm check failed)")]
    InvalidResponse,
    /// Rejection sampling exhausted.
    #[error("rejection sampling exhausted")]
    RejectionSamplingExhausted,
    /// Signature generation failed.
    #[error("signature generation failed")]
    SignatureGenerationFailed,
    /// Duplicate message.
    #[error("duplicate message")]
    DuplicateMessage,
    /// Invalid signer set.
    #[error("invalid signer set")]
    InvalidSignerSet,
    /// Unsupported threshold parameter combination.
    #[error("unsupported threshold parameter combination")]
    UnsupportedParameters,
    /// Missing share in recover base case.
    #[error("missing share in recover base case")]
    RecoverMissingBaseShare,
    /// Invalid signer index for sharing pattern.
    #[error("invalid signer index for sharing pattern")]
    RecoverInvalidSharingIndex,
    /// Sampling error.
    #[error("sampling error: {0}")]
    SamplingError(String),
    /// Context length too long.
    #[error("context length too long")]
    ContextLengthTooLong,
}

impl From<TryFromSliceError> for SigningError {
    fn from(error: TryFromSliceError) -> Self {
        SigningError::SamplingError(error.to_string())
    }
}
