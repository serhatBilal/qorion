//! QORION cryptography SDK: algorithm-independent interfaces.
//!
//! This crate contains **no cryptographic primitives**. It defines
//!
//! * [`AlgorithmId`]: explicit, versioned algorithm identifiers ([`algorithm`]);
//! * [`PublicKey`], [`SecretKey`], [`Signature`], [`Ciphertext`], [`SharedSecret`]: typed byte
//!   containers with a canonical, versioned binary encoding ([`keys`], [`encoding`]);
//! * [`SignatureProvider`] and [`KemProvider`]: the interfaces concrete implementations
//!   (e.g. `qorion-crypto-provider-rust`) satisfy ([`provider`]);
//! * [`SignaturePolicy`]: which algorithms an account requires, including the experimental
//!   strict hybrid Ed25519 + ML-DSA-65 policy, with domain separation and key commitment
//!   ([`policy`]).
//!
//! Providers sign and verify **raw bytes**. Protocol code must sign through [`policy`], which
//! adds domain separation, the policy identifier, the algorithm identifiers and the key
//! commitment to every signed message (ADR-0003, RFC-0001).
//!
//! The SDK does not depend on any QORION blockchain crate.

pub mod algorithm;
pub mod encoding;
pub mod error;
pub mod keys;
pub mod policy;
pub mod provider;

#[cfg(feature = "conformance")]
pub mod conformance;

pub use algorithm::{AlgorithmId, AlgorithmKind};
pub use error::CryptoError;
pub use keys::{Ciphertext, PublicKey, SecretKey, SharedSecret, Signature};
pub use policy::{
    PolicyPublicKey, PolicySecretKey, PolicySigner, SignatureEnvelope, SignaturePolicy,
    sign_with_policy, validate_policy_public_key, verify_with_policy,
};
pub use provider::{CryptoProvider, KemProvider, PreparedSigner, ProviderInfo, SignatureProvider};
