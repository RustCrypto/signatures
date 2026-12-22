//! Public data used when computing and aggregating threshold commitments.

use super::{SigningError, SigningParams};
use crate::{
    algebra::{copy_coefficients, Elem, NttMatrix, NttVector, Vector},
    sampling::expand_a,
    MlDsaParams, VerifyingKey, B32, B64,
};
use module_lattice::ntt::Ntt;
use shake::{
    digest::{ExtendableOutput, Update},
    Shake256,
};
use std::sync::Arc;

/// A group's public ML-DSA key and the precomputations needed for aggregation.
///
/// Generated alongside the shares by [`super::threshold_keygen_from_seed`].
/// A separate coordinator can construct this from a [`VerifyingKey`] with
/// [`From::from`]. Clones share the expanded public data. Verifiers only
/// need the ordinary ML-DSA key returned by [`Self::verifying_key`].
///
/// ```
/// use mithril::{get_threshold_params_for_type, threshold_keygen_from_seed, AggregationKey, Seed};
/// use ml_dsa::{MlDsa44, VerifyingKey};
///
/// // Use a fixed seed only for this example.
/// let params = get_threshold_params_for_type::<MlDsa44>(2, 3).unwrap();
/// let (group, _) = threshold_keygen_from_seed::<MlDsa44>(&Seed::default(), &params).unwrap();
/// let encoded = group.verifying_key().encode();
///
/// // A coordinator can recover the public data from the group key alone.
/// let key = VerifyingKey::<MlDsa44>::decode(&encoded);
/// let coordinator = AggregationKey::from(key);
/// assert_eq!(coordinator.verifying_key().encode(), encoded);
/// ```
#[derive(Clone)]
pub struct AggregationKey<P: MlDsaParams>(Arc<PublicData<P>>);

struct PublicData<P: MlDsaParams> {
    key: VerifyingKey<P>,
    A_hat: NttMatrix<P::K, P::L>,
    t1_2d_hat: NttVector<P::K>,
}

impl<P: MlDsaParams> AggregationKey<P> {
    pub(super) fn new(rho: B32, t1: Vector<P::K>, A_hat: NttMatrix<P::K, P::L>) -> (Self, B64) {
        // FIPS 204, Algorithm 22. Use ML-DSA's public key encoding so
        // the group has the same wire format as an ordinary signer.
        let encoded = P::concat_vk(rho, P::encode_t1(&copy_coefficients(&t1)));
        // Round one binds the openings to tr = H(pk). Reuse the bytes
        // above for the hash before handing them to the verifier.
        let mut tr = B64::default();
        Shake256::digest_xof(&encoded, &mut tr);
        (
            Self::from_parts(VerifyingKey::decode(&encoded), t1, A_hat),
            tr,
        )
    }

    fn from_parts(key: VerifyingKey<P>, t1: Vector<P::K>, A_hat: NttMatrix<P::K, P::L>) -> Self {
        // Aggregation reconstructs Az - c*2^d*t1 for each candidate.
        // The factor 2^d (d = 13) undoes the scaling in Power2Round.
        // Cache the two public transforms independently of ML-DSA's verifier.
        let t1_2d_hat = (Elem::new(1 << 13) * &t1).ntt();
        Self(Arc::new(PublicData {
            key,
            A_hat,
            t1_2d_hat,
        }))
    }

    /// Borrow the standard ML-DSA key for verifying the group's signatures.
    pub fn verifying_key(&self) -> &VerifyingKey<P> {
        &self.0.key
    }

    pub(super) fn matrix(&self) -> &NttMatrix<P::K, P::L> {
        &self.0.A_hat
    }

    pub(super) fn scaled_t1(&self) -> &NttVector<P::K> {
        &self.0.t1_2d_hat
    }

    /// Signers and the coordinator must bind the same key, context, and
    /// message. ML-DSA handles the domain separator and context length.
    pub(super) fn compute_mu(&self, params: &SigningParams) -> Result<B64, SigningError> {
        self.verifying_key()
            .compute_mu(
                |h| {
                    h.update(&params.message);
                    Ok(())
                },
                &params.context,
            )
            .map_err(|_| SigningError::ContextLengthTooLong)
    }
}

impl<P: MlDsaParams> AsRef<VerifyingKey<P>> for AggregationKey<P> {
    fn as_ref(&self) -> &VerifyingKey<P> {
        self.verifying_key()
    }
}

impl<P: MlDsaParams> From<VerifyingKey<P>> for AggregationKey<P> {
    fn from(key: VerifyingKey<P>) -> Self {
        // FIPS 204, Algorithms 23 and 32. A coordinator starting from
        // the public key can regenerate A from rho once for all sessions.
        let encoded = key.encode();
        let (rho, t1) = P::split_vk(&encoded);
        let t1 = copy_coefficients(&P::decode_t1(t1));
        Self::from_parts(key, t1, expand_a(rho))
    }
}
