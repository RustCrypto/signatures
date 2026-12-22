//! Experimental Mithril threshold signatures for ML-DSA.
//!
//! [`thml_dsa::SigningParticipant`] drives a participant through the signing
//! rounds. The caller supplies message transport and handles retries.
//! [`threshold_keygen_from_seed`] generates shares from a single seed.
//!
//! [`threshold_keygen_from_seed`] returns an [`AggregationKey`] for the
//! coordinator. Its [`verifying_key`][AggregationKey::verifying_key] and the
//! final [`Signature`] are ordinary [`ml_dsa`] types. Verifiers only need
//! the group public key, message, context, and signature.
//!
//! **Research use only.** This implementation is unaudited. Do not use
//! production keys with it.

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg"
)]
#![allow(non_snake_case)]

mod algebra;
mod ntt;
mod sampling;

pub mod thml_dsa;

pub use ml_dsa::{
    self, EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87,
    MlDsaParams, Seed, Signature, SigningKey, VerifyingKey, B32,
};
pub use module_lattice::{self, define_field};
pub use thml_dsa::{
    default_threshold_params, get_threshold_params_for, get_threshold_params_for_type,
    threshold_keygen_from_seed, AggregationKey, ThmldsaVariant, ThmldsaVariantMarker,
    ThresholdError, ThresholdParams, ThresholdSigningKey, ThresholdSigningKeyShare,
};

type B64 = hybrid_array::Array<u8, hybrid_array::typenum::U64>;
