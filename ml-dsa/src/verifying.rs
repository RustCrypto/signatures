//! ML-DSA signature verification.

#[cfg(feature = "alloc")]
use crate::sampling::expand_a;
use crate::{
    B32, B64, EncodedVerifyingKey, MlDsaParams, MuBuilder, Signature,
    algebra::{NttMatrix, NttPolynomial, NttVector, Polynomial, Vector, shift_left_13},
    crypto::H,
    ntt::Ntt,
    param::ParameterSet,
    param::VerifyingKeySize,
    sampling::sample_in_ball,
};
#[cfg(not(feature = "alloc"))]
use crate::{ntt::dot_minus_ntt_inverse, sampling::expand_a_row};
use common::{Key, KeyExport, KeyInit, KeySizeUser};
use module_lattice::MaybeBox;
#[cfg(not(feature = "alloc"))]
use module_lattice::Truncate;
use shake::Shake256;
use signature::{DigestVerifier, Error, MultipartVerifier};

/// An ML-DSA verification key.
///
/// The `alloc` feature trades memory for faster repeated verification with the same key. With it,
/// the key stores the expanded public matrix. Without it, the key is smaller and decoding and
/// verifying need far less stack, but every verification expands the matrix again.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifyingKey<P: ParameterSet> {
    /// Public seed used to deterministically re-expand `A_hat`.
    rho: B32,

    /// High bits of the public key polynomial `t`.
    t1: MaybeBox<Vector<P::K>>,

    /// Precomputed expanded values.
    precomputed_values: MaybeBox<PrecomputedValues<P>>,
}

/// Cached values derived from `rho` and `t1` at key construction time to avoid re-expanding them
/// when verifying signatures.
#[derive(Clone, Debug, PartialEq)]
struct PrecomputedValues<P: ParameterSet> {
    /// Expanded public matrix in NTT domain.
    ///
    /// Only kept with `alloc`. Without it, verification expands one row at a time instead, which
    /// is slower but needs far less stack.
    #[cfg(feature = "alloc")]
    A_hat: NttMatrix<P::K, P::L>,

    /// `2ᵈ ⋅ t1` which can be reused in signature verification.
    t1_2d_hat: NttVector<P::K>,

    /// Hash of the encoded public key, used to bind messages to the key this was precomputed from.
    tr: B64,
}

impl<P: MlDsaParams> VerifyingKey<P> {
    /// `A_hat` is reused if given and expanded from `rho` otherwise. It is only kept with `alloc`.
    pub(crate) fn new(
        rho: B32,
        t1: Vector<P::K>,
        A_hat: Option<&NttMatrix<P::K, P::L>>,
        tr: B64,
    ) -> Self {
        #[cfg(not(feature = "alloc"))]
        let _ = A_hat;

        let mut t1_2d = t1.clone();
        shift_left_13(&mut t1_2d);

        let precomputed_values = PrecomputedValues {
            #[cfg(feature = "alloc")]
            A_hat: A_hat.map_or_else(|| expand_a(&rho), Clone::clone),
            t1_2d_hat: t1_2d.ntt(),
            tr,
        };

        Self {
            rho,
            t1: MaybeBox::new(t1),
            precomputed_values: MaybeBox::new(precomputed_values),
        }
    }

    /// Compute row `i` of `NTT^-1(A_hat * z_hat - c_hat * t1_2d_hat)` into `out`.
    fn mul_sub_row_ntt_inverse(
        &self,
        i: usize,
        z_hat: &NttVector<P::L>,
        c_hat: &NttPolynomial,
        out: &mut Polynomial,
    ) {
        let t1_2d_hat = &self.precomputed_values.t1_2d_hat.0[i];

        #[cfg(feature = "alloc")]
        self.precomputed_values
            .A_hat
            .mul_sub_row_ntt_inverse(i, z_hat, c_hat, t1_2d_hat, out);

        #[cfg(not(feature = "alloc"))]
        {
            let A_hat_i = expand_a_row::<P::L>(&self.rho, Truncate::truncate(i));
            dot_minus_ntt_inverse(&A_hat_i.0, &z_hat.0, Some((c_hat, t1_2d_hat)), out);
        }
    }

    /// Returns `tr`, the hash of the encoded key.
    pub(crate) fn hash_encoding(rho: &B32, t1: &Vector<P::K>) -> B64 {
        let enc = Self::encode_internal(rho, t1);
        H::default().absorb(&enc).squeeze_new()
    }

    /// Computes µ according to FIPS 204 for use in `ML-DSA.Sign` and `ML-DSA.Verify`.
    ///
    /// # Errors
    /// Returns [`Error`] if the context string is more than 255 bytes long or the given `Mp`
    /// returns one. An oversized context is rejected before `Mp` is called.
    pub fn compute_mu<F: FnOnce(&mut Shake256) -> Result<(), Error>>(
        &self,
        Mp: F,
        ctx: &[u8],
    ) -> Result<B64, Error> {
        if ctx.len() > 255 {
            return Err(Error::new());
        }

        let mut mu = MuBuilder::new(&self.precomputed_values.tr, ctx);
        Mp(mu.as_mut())?;
        Ok(mu.finish())
    }

    /// Implementation of Algorithm 8: `ML-DSA.Verify_internal` algorithm from FIPS 204.
    ///
    /// It does not include the domain separator that distinguishes between the normal and
    /// pre-hashed cases, and it does not separate the context string from the rest of the message.
    pub fn verify_internal(&self, M: &[u8], sigma: &Signature<P>) -> bool
    where
        P: MlDsaParams,
    {
        let mu = MuBuilder::internal(&self.precomputed_values.tr, &[M]);
        self.raw_verify_mu(&mu, sigma)
    }

    pub(crate) fn raw_verify_mu(&self, mu: &B64, sigma: &Signature<P>) -> bool
    where
        P: MlDsaParams,
    {
        // Reconstruct w
        let c = sample_in_ball(&sigma.c_tilde, P::TAU);

        let z_hat = sigma.z.ntt();
        let c_hat = c.ntt();
        // Reconstruct one polynomial at a time to avoid temporary K-vectors.
        let mut w1p = Vector::<P::K>::default();
        for (i, w1p) in w1p.0.iter_mut().enumerate() {
            self.mul_sub_row_ntt_inverse(i, &z_hat, &c_hat, w1p);
        }
        sigma.h.use_hint(&mut w1p);

        let w1p_tilde = P::encode_w1(&w1p);
        let cp_tilde = H::default()
            .absorb(mu)
            .absorb(&w1p_tilde)
            .squeeze_new::<P::Lambda>();

        sigma.c_tilde == cp_tilde
    }

    /// Implementation of Algorithm 3: `ML-DSA.Verify` from FIPS 204.
    pub fn verify_with_context(&self, M: &[u8], ctx: &[u8], sigma: &Signature<P>) -> bool {
        self.raw_verify_with_context(&[M], ctx, sigma)
    }

    /// Implementation of Algorithm 3: `ML-DSA.Verify` from FIPS 204 with a pre-computed μ.
    pub fn verify_mu(&self, mu: &B64, sigma: &Signature<P>) -> bool {
        self.raw_verify_mu(mu, sigma)
    }

    fn raw_verify_with_context(&self, M: &[&[u8]], ctx: &[u8], sigma: &Signature<P>) -> bool {
        if ctx.len() > 255 {
            return false;
        }

        let mu = MuBuilder::new(&self.precomputed_values.tr, ctx).message(M);
        self.verify_mu(&mu, sigma)
    }

    pub(crate) fn encode_internal(rho: &B32, t1: &Vector<P::K>) -> EncodedVerifyingKey<P> {
        let t1_enc = P::encode_t1(t1);
        P::concat_vk(rho.clone(), t1_enc)
    }

    /// Encode the key in a fixed-size byte array.
    ///
    /// Implementation of Algorithm 22: `pkEncode` from FIPS 204.
    #[must_use]
    pub fn encode(&self) -> EncodedVerifyingKey<P> {
        Self::encode_internal(&self.rho, &self.t1)
    }

    /// Decode the key from an appropriately sized byte array.
    ///
    /// Implementation of Algorithm 23: `pkDecode` from FIPS 204.
    pub fn decode(enc: &EncodedVerifyingKey<P>) -> Self {
        let (rho, t1_enc) = P::split_vk(enc);
        let t1 = P::decode_t1(t1_enc);
        let tr = H::default().absorb(enc).squeeze_new();
        Self::new(rho.clone(), t1, None, tr)
    }
}

impl<P: MlDsaParams> KeySizeUser for VerifyingKey<P> {
    type KeySize = VerifyingKeySize<P>;
}

impl<P: MlDsaParams> KeyInit for VerifyingKey<P> {
    fn new(key: &Key<Self>) -> Self {
        Self::decode(key)
    }
}

impl<P: MlDsaParams> KeyExport for VerifyingKey<P> {
    fn to_bytes(&self) -> Key<Self> {
        self.encode()
    }
}

impl<P: MlDsaParams> core::hash::Hash for VerifyingKey<P> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.encode().hash(state);
    }
}

impl<P: MlDsaParams> signature::Verifier<Signature<P>> for VerifyingKey<P> {
    fn verify(&self, msg: &[u8], signature: &Signature<P>) -> Result<(), Error> {
        self.multipart_verify(&[msg], signature)
    }
}

impl<P: MlDsaParams> MultipartVerifier<Signature<P>> for VerifyingKey<P> {
    fn multipart_verify(&self, msg: &[&[u8]], signature: &Signature<P>) -> Result<(), Error> {
        self.raw_verify_with_context(msg, &[], signature)
            .then_some(())
            .ok_or(Error::new())
    }
}

impl<P: MlDsaParams> DigestVerifier<Shake256, Signature<P>> for VerifyingKey<P> {
    fn verify_digest<F: Fn(&mut Shake256) -> Result<(), Error>>(
        &self,
        f: F,
        signature: &Signature<P>,
    ) -> Result<(), Error> {
        let mut mu = MuBuilder::new(&self.precomputed_values.tr, &[]);
        f(mu.as_mut())?;
        let mu = mu.finish();

        self.raw_verify_mu(&mu, signature)
            .then_some(())
            .ok_or(Error::new())
    }
}
