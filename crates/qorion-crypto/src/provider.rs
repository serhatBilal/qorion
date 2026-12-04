//! Provider interfaces. A provider wraps one cryptographic implementation (e.g. RustCrypto,
//! AWS-LC) behind algorithm-independent types. Blockchain code depends on these traits only, so
//! a provider can be replaced without changing domain logic (ADR-0003).
//!
//! Providers operate on **raw messages**: they add no domain separation. Protocol code must use
//! [`crate::policy::sign_with_policy`] / [`crate::policy::verify_with_policy`].

use crate::algorithm::AlgorithmId;
use crate::error::CryptoError;
use crate::keys::{Ciphertext, PublicKey, SecretKey, SharedSecret, Signature};

/// Identification of a provider, recorded in benchmark reports and test logs.
pub trait ProviderInfo {
    /// Short stable name, e.g. `"rustcrypto"`.
    fn name(&self) -> &'static str;
    /// Versions of the underlying implementation crates, e.g. `"ml-dsa 0.1.2, ..."`.
    fn backend_versions(&self) -> &'static str;
}

/// Digital signature operations.
pub trait SignatureProvider: ProviderInfo + Send + Sync {
    /// Signature algorithms this provider implements.
    fn signature_algorithms(&self) -> &'static [AlgorithmId];

    /// Whether `alg` is implemented.
    fn supports_signature(&self, alg: AlgorithmId) -> bool {
        self.signature_algorithms().contains(&alg)
    }

    /// Generate a key pair using the operating system CSPRNG.
    ///
    /// # Errors
    /// Unsupported or non-signature algorithm; randomness failure.
    fn generate_signing_key(&self, alg: AlgorithmId)
    -> Result<(SecretKey, PublicKey), CryptoError>;

    /// Recompute the public key from a secret key.
    ///
    /// # Errors
    /// Unsupported algorithm; invalid secret key.
    fn derive_public_key(&self, sk: &SecretKey) -> Result<PublicKey, CryptoError>;

    /// Check that the bytes are a valid public key for its algorithm (beyond length).
    ///
    /// # Errors
    /// [`CryptoError::InvalidKey`].
    fn validate_public_key(&self, pk: &PublicKey) -> Result<(), CryptoError>;

    /// Parse and expand a secret key once, for repeated signing (a wallet or validator keeps
    /// the prepared signer in memory). Expanded key material is zeroized on drop by the
    /// underlying implementation.
    ///
    /// # Errors
    /// Unsupported algorithm; invalid secret key.
    fn signer(&self, sk: &SecretKey) -> Result<Box<dyn PreparedSigner>, CryptoError>;

    /// Sign `msg` exactly as given (no domain separation). Prepares the key on every call; use
    /// [`SignatureProvider::signer`] for repeated signing.
    ///
    /// # Errors
    /// Unsupported algorithm; invalid key; randomness failure.
    fn sign_raw(&self, sk: &SecretKey, msg: &[u8]) -> Result<Signature, CryptoError> {
        self.signer(sk)?.sign(msg)
    }

    /// Verify a signature over `msg` exactly as given.
    ///
    /// # Errors
    /// [`CryptoError::AlgorithmMismatch`] if key and signature algorithms differ,
    /// [`CryptoError::InvalidKey`], [`CryptoError::MalformedSignature`] or
    /// [`CryptoError::VerificationFailed`].
    fn verify_raw(&self, pk: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), CryptoError>;
}

/// A secret key prepared for signing.
pub trait PreparedSigner: Send + Sync {
    /// The algorithm.
    fn algorithm(&self) -> AlgorithmId;
    /// The matching public key.
    fn public_key(&self) -> &PublicKey;
    /// Sign `msg` exactly as given (no domain separation).
    ///
    /// # Errors
    /// Randomness failure or provider failure.
    fn sign(&self, msg: &[u8]) -> Result<Signature, CryptoError>;
}

/// Key encapsulation operations (key establishment; never signatures).
pub trait KemProvider: ProviderInfo + Send + Sync {
    /// KEM algorithms this provider implements.
    fn kem_algorithms(&self) -> &'static [AlgorithmId];

    /// Generate a decapsulation/encapsulation key pair.
    ///
    /// # Errors
    /// Unsupported or non-KEM algorithm; randomness failure.
    fn generate_kem_key(&self, alg: AlgorithmId) -> Result<(SecretKey, PublicKey), CryptoError>;

    /// Recompute the encapsulation (public) key from a secret key in QORION's seed form.
    ///
    /// # Errors
    /// Unsupported algorithm; invalid secret key.
    fn derive_kem_public_key(&self, sk: &SecretKey) -> Result<PublicKey, CryptoError>;

    /// Encapsulate to `pk`: a ciphertext and the shared secret.
    ///
    /// # Errors
    /// Unsupported algorithm; invalid key; randomness failure.
    fn encapsulate(&self, pk: &PublicKey) -> Result<(Ciphertext, SharedSecret), CryptoError>;

    /// Decapsulate. ML-KEM uses implicit rejection: a tampered ciphertext yields an unrelated
    /// shared secret, not an error.
    ///
    /// # Errors
    /// Unsupported algorithm; algorithm mismatch; invalid key.
    fn decapsulate(&self, sk: &SecretKey, ct: &Ciphertext) -> Result<SharedSecret, CryptoError>;
}

/// A provider of both signature and KEM operations.
pub trait CryptoProvider: SignatureProvider + KemProvider {}

impl<T: SignatureProvider + KemProvider> CryptoProvider for T {}

/// Check that `alg` is a supported signature algorithm of `p`.
///
/// # Errors
/// [`CryptoError::WrongAlgorithmKind`] or [`CryptoError::UnsupportedAlgorithm`].
pub fn require_signature<P: SignatureProvider + ?Sized>(
    p: &P,
    alg: AlgorithmId,
) -> Result<(), CryptoError> {
    alg.require(crate::AlgorithmKind::Signature)?;
    if p.supports_signature(alg) {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedAlgorithm(alg))
    }
}

/// Check that key and signature use the same algorithm.
///
/// # Errors
/// [`CryptoError::AlgorithmMismatch`].
pub fn require_same(pk: &PublicKey, sig: &Signature) -> Result<(), CryptoError> {
    if pk.algorithm() == sig.algorithm() {
        Ok(())
    } else {
        Err(CryptoError::AlgorithmMismatch {
            expected: pk.algorithm(),
            found: sig.algorithm(),
        })
    }
}
