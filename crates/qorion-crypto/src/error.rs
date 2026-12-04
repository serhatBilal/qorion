//! Errors. Messages never contain key material or signed data.

use crate::algorithm::{AlgorithmId, AlgorithmKind};

/// Every failure of the cryptography layer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// An algorithm identifier that is not registered.
    UnknownAlgorithm(u16),
    /// A signature algorithm where a KEM is required, or vice versa.
    WrongAlgorithmKind {
        /// The algorithm supplied.
        algorithm: AlgorithmId,
        /// The kind required.
        expected: AlgorithmKind,
    },
    /// Two objects that must use the same algorithm do not.
    AlgorithmMismatch {
        /// What the context requires.
        expected: AlgorithmId,
        /// What was supplied.
        found: AlgorithmId,
    },
    /// The provider does not implement this algorithm.
    UnsupportedAlgorithm(AlgorithmId),
    /// A byte string has the wrong length for its algorithm.
    InvalidLength {
        /// What the bytes are (e.g. "public key").
        what: &'static str,
        /// Required length.
        expected: usize,
        /// Supplied length.
        found: usize,
    },
    /// The encoding version byte is unknown.
    UnsupportedEncodingVersion(u8),
    /// An encoding ended early.
    Truncated,
    /// Bytes after a complete encoding.
    TrailingBytes,
    /// A structurally invalid encoding (wrong tag, count, ...).
    MalformedEncoding(&'static str),
    /// Bytes of the right length that the algorithm rejects as a key.
    InvalidKey,
    /// Bytes of the right length that the algorithm rejects as a signature/ciphertext.
    MalformedSignature,
    /// The signature does not verify.
    VerificationFailed,
    /// A signature policy is unknown or its requirements are not met.
    PolicyViolation(&'static str),
    /// The operating system random number generator failed.
    Randomness,
    /// The provider reported an internal failure.
    Provider(&'static str),
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CryptoError::UnknownAlgorithm(v) => write!(f, "unknown algorithm identifier 0x{v:04x}"),
            CryptoError::WrongAlgorithmKind {
                algorithm,
                expected,
            } => {
                write!(f, "{algorithm} is not a {expected:?} algorithm")
            }
            CryptoError::AlgorithmMismatch { expected, found } => {
                write!(f, "algorithm mismatch: expected {expected}, found {found}")
            }
            CryptoError::UnsupportedAlgorithm(a) => write!(f, "provider does not support {a}"),
            CryptoError::InvalidLength {
                what,
                expected,
                found,
            } => {
                write!(
                    f,
                    "invalid {what} length: expected {expected}, found {found}"
                )
            }
            CryptoError::UnsupportedEncodingVersion(v) => {
                write!(f, "unsupported encoding version {v}")
            }
            CryptoError::Truncated => f.write_str("truncated encoding"),
            CryptoError::TrailingBytes => f.write_str("trailing bytes after encoding"),
            CryptoError::MalformedEncoding(what) => write!(f, "malformed encoding: {what}"),
            CryptoError::InvalidKey => f.write_str("invalid key"),
            CryptoError::MalformedSignature => f.write_str("malformed signature"),
            CryptoError::VerificationFailed => f.write_str("signature verification failed"),
            CryptoError::PolicyViolation(what) => write!(f, "signature policy violation: {what}"),
            CryptoError::Randomness => f.write_str("operating system randomness unavailable"),
            CryptoError::Provider(what) => write!(f, "provider failure: {what}"),
        }
    }
}

impl std::error::Error for CryptoError {}
