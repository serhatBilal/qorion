//! Transaction errors.

use qorion_codec::CodecError;
use qorion_crypto::CryptoError;
use qorion_primitives::{Height, Nonce};

/// Why a transaction was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxError {
    /// Malformed or non-canonical encoding.
    Codec(CodecError),
    /// Signature policy layer failure (including a signature that does not verify).
    Crypto(CryptoError),
    /// A transaction format version other than [`crate::TX_VERSION`].
    UnsupportedVersion(u16),
    /// Signed for another chain.
    WrongChain,
    /// The body's policy, the envelope's policy and the sender key's policy disagree.
    PolicyMismatch,
    /// The sender field is not the key commitment of the key used to verify.
    SenderMismatch,
    /// An experimental policy (the hybrid) where the configuration does not allow it.
    ExperimentalPolicy,
    /// A transfer of zero.
    ZeroAmount,
    /// A transfer to the sender itself, or an account creation of the sender's own key.
    SelfReference,
    /// Not the sender's next nonce (replay, reordering or gap).
    NonceMismatch {
        /// The sender's next nonce.
        expected: Nonce,
        /// The transaction's nonce.
        found: Nonce,
    },
    /// The current height is past the transaction's `valid_until`.
    Expired {
        /// The transaction's last valid height.
        valid_until: Height,
        /// The height at which inclusion was attempted.
        height: Height,
    },
}

impl From<CodecError> for TxError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl From<CryptoError> for TxError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl core::fmt::Display for TxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "encoding: {e}"),
            Self::Crypto(e) => write!(f, "signature: {e}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported transaction version {v}"),
            Self::WrongChain => f.write_str("transaction is for another chain"),
            Self::PolicyMismatch => f.write_str("signature policy mismatch"),
            Self::SenderMismatch => f.write_str("sender is not the signing key's account"),
            Self::ExperimentalPolicy => f.write_str("experimental signature policy not allowed"),
            Self::ZeroAmount => f.write_str("zero amount"),
            Self::SelfReference => f.write_str("transaction refers to its own sender"),
            Self::NonceMismatch { expected, found } => {
                write!(f, "nonce {} but account expects {}", found.0, expected.0)
            }
            Self::Expired {
                valid_until,
                height,
            } => {
                write!(f, "expired at height {} (now {})", valid_until.0, height.0)
            }
        }
    }
}

impl std::error::Error for TxError {}
