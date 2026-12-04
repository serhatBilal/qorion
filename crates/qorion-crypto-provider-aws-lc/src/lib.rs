//! QORION cryptography provider backed by AWS-LC through `aws-lc-rs` 1.19.0 (non-FIPS build).
//!
//! Implements Ed25519 and ML-DSA-65 signatures. Its purpose in M0 is **differential testing**
//! against the RustCrypto provider (same keys from the same seeds, cross-verification) and a
//! second data point in EXP-001.
//!
//! Not implemented here, with reasons (see `docs/research/pqc-rust-providers.md`):
//! * SLH-DSA: not exposed by `aws-lc-rs` 1.19.0.
//! * ML-KEM-768 as a [`qorion_crypto::KemProvider`]: `aws-lc-rs` 1.19.0 cannot import a
//!   decapsulation key from the FIPS 203 64-byte seed, which is QORION's canonical ML-KEM secret
//!   form. KEM interoperability is tested directly against `aws-lc-rs` instead.
//!
//! This crate is built with the default (non-FIPS) AWS-LC. AWS-LC has FIPS 140-3 validated
//! *modules* for specific versions and build configurations; this build is **not** one of them
//! and nothing here is FIPS validated.

use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, ParsedPublicKey,
    PqdsaKeyPair,
};
use curve25519_dalek::edwards::CompressedEdwardsY;
use qorion_crypto::provider::{require_same, require_signature};
use qorion_crypto::{
    AlgorithmId, CryptoError, PreparedSigner, ProviderInfo, PublicKey, SecretKey, Signature,
    SignatureProvider,
};
use zeroize::Zeroizing;

/// QORION Ed25519 validity rule (ADR-0011), the part AWS-LC does not enforce: the public key
/// `A` and the signature's `R` must decode to curve points, and neither may be of small order.
/// AWS-LC then checks `S < L` and the cofactorless equation. Together this is the rule
/// `ed25519-dalek`'s `verify_strict` applies, so both providers accept the same signatures
/// (EXP-002). The checks use `curve25519-dalek`; nothing is implemented here.
fn ed25519_point_rule(a: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
    ed25519_full_order_point(Some(a)).ok_or(CryptoError::VerificationFailed)?;
    ed25519_full_order_point(sig.get(..32)).ok_or(CryptoError::VerificationFailed)
}

/// `Some(())` iff `b` is 32 bytes that decompress to a point that is not of small order.
fn ed25519_full_order_point(b: Option<&[u8]>) -> Option<()> {
    let bytes: [u8; 32] = b?.try_into().ok()?;
    let p = CompressedEdwardsY(bytes).decompress()?;
    (!p.is_small_order()).then_some(())
}

const SIGNATURE_ALGORITHMS: &[AlgorithmId] = &[AlgorithmId::Ed25519, AlgorithmId::MlDsa65];

/// The AWS-LC provider. Stateless.
#[derive(Clone, Copy, Debug, Default)]
pub struct AwsLcProvider;

enum Key {
    Ed25519(Ed25519KeyPair), // AWS-LC frees (and cleanses) the key on drop
    MlDsa65(PqdsaKeyPair),
}

struct AwsLcSigner {
    alg: AlgorithmId,
    key: Key,
    public: PublicKey,
}

impl PreparedSigner for AwsLcSigner {
    fn algorithm(&self) -> AlgorithmId {
        self.alg
    }
    fn public_key(&self) -> &PublicKey {
        &self.public
    }
    fn sign(&self, msg: &[u8]) -> Result<Signature, CryptoError> {
        match &self.key {
            Key::Ed25519(k) => Signature::from_raw(self.alg, k.sign(msg).as_ref().to_vec()),
            Key::MlDsa65(k) => {
                let mut out = vec![0u8; self.alg.sizes().output];
                let n = k
                    .sign(msg, &mut out)
                    .map_err(|_| CryptoError::Provider("ml-dsa sign"))?;
                out.truncate(n);
                Signature::from_raw(self.alg, out)
            }
        }
    }
}

fn verification_algorithm(
    alg: AlgorithmId,
) -> Result<&'static dyn aws_lc_rs::signature::VerificationAlgorithm, CryptoError> {
    match alg {
        AlgorithmId::Ed25519 => Ok(&ED25519),
        AlgorithmId::MlDsa65 => Ok(&ML_DSA_65),
        other => Err(CryptoError::UnsupportedAlgorithm(other)),
    }
}

fn parse(pk: &PublicKey) -> Result<ParsedPublicKey, CryptoError> {
    ParsedPublicKey::new(verification_algorithm(pk.algorithm())?, pk.as_bytes())
        .map_err(|_| CryptoError::InvalidKey)
}

impl ProviderInfo for AwsLcProvider {
    fn name(&self) -> &'static str {
        "aws-lc"
    }
    fn backend_versions(&self) -> &'static str {
        "aws-lc-rs 1.19.0 (aws-lc-sys, non-FIPS)"
    }
}

impl SignatureProvider for AwsLcProvider {
    fn signature_algorithms(&self) -> &'static [AlgorithmId] {
        SIGNATURE_ALGORITHMS
    }

    fn generate_signing_key(
        &self,
        alg: AlgorithmId,
    ) -> Result<(SecretKey, PublicKey), CryptoError> {
        require_signature(self, alg)?;
        let mut seed = Zeroizing::new(vec![0u8; 32]);
        aws_lc_rs::rand::fill(&mut seed).map_err(|_| CryptoError::Randomness)?;
        let sk = SecretKey::from_raw(alg, seed)?;
        let pk = self.derive_public_key(&sk)?;
        Ok((sk, pk))
    }

    fn derive_public_key(&self, sk: &SecretKey) -> Result<PublicKey, CryptoError> {
        Ok(self.signer(sk)?.public_key().clone())
    }

    fn validate_public_key(&self, pk: &PublicKey) -> Result<(), CryptoError> {
        require_signature(self, pk.algorithm())?;
        if pk.algorithm() == AlgorithmId::Ed25519 {
            // registration uses the verification rule (ADR-0011): AWS-LC alone checks only
            // the length of an Ed25519 key
            ed25519_full_order_point(Some(pk.as_bytes())).ok_or(CryptoError::InvalidKey)?;
        }
        parse(pk).map(|_| ())
    }

    fn signer(&self, sk: &SecretKey) -> Result<Box<dyn PreparedSigner>, CryptoError> {
        let alg = sk.algorithm();
        require_signature(self, alg)?;
        let (key, public) = match alg {
            AlgorithmId::Ed25519 => {
                let k = Ed25519KeyPair::from_seed_unchecked(sk.expose_secret())
                    .map_err(|_| CryptoError::InvalidKey)?;
                let p = k.public_key().as_ref().to_vec();
                (Key::Ed25519(k), p)
            }
            AlgorithmId::MlDsa65 => {
                let k = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, sk.expose_secret())
                    .map_err(|_| CryptoError::InvalidKey)?;
                let p = k.public_key().as_ref().to_vec();
                (Key::MlDsa65(k), p)
            }
            other => return Err(CryptoError::UnsupportedAlgorithm(other)),
        };
        Ok(Box::new(AwsLcSigner {
            alg,
            key,
            public: PublicKey::from_raw(alg, public)?,
        }))
    }

    fn verify_raw(&self, pk: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        require_same(pk, sig)?;
        require_signature(self, pk.algorithm())?;
        if pk.algorithm() == AlgorithmId::Ed25519 {
            ed25519_point_rule(pk.as_bytes(), sig.as_bytes())?;
        }
        parse(pk)?
            .verify_sig(msg, sig.as_bytes())
            .map_err(|_| CryptoError::VerificationFailed)
    }
}
