//! Experimental Mithril threshold signatures for ML-DSA.
//!
//! [`thml_dsa::SigningParticipant`] drives a participant through the signing
//! rounds. The caller supplies message transport and handles retries.
//! [`threshold_keygen_from_seed`] generates shares from a single seed.
//!
//! The embedded [`ml_dsa`] implementation uses RustCrypto's `module-lattice`
//! for arithmetic, transforms, and encodings. See the [crate README] for
//! provenance and scope.
//!
//! [crate README]: https://github.com/RustCrypto/signatures/tree/master/mithril

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg"
)]
#![allow(non_snake_case)]

pub mod ml_dsa;
pub mod thml_dsa;

// Preserve the macro exported by the original embedded module.
pub use module_lattice::define_field;

// Re-export threshold types
pub use thml_dsa::{
    default_threshold_params, get_threshold_params_for, get_threshold_params_for_type,
    threshold_keygen_from_seed, ThmldsaVariant, ThmldsaVariantMarker, ThresholdError,
    ThresholdParams, ThresholdSigningKey, ThresholdSigningKeyShare,
};

// Re-export commonly used ml_dsa types
pub use ml_dsa::{
    MlDsa44, MlDsa65, MlDsa87, MlDsaParams, ParameterSet, Seed, Signature, SigningKey,
    VerifyingKey, B32,
};
