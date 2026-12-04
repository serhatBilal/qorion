//! Runtime errors.

use qorion_codec::CodecError;
use qorion_crypto::CryptoError;
use qorion_primitives::Height;
use qorion_transaction::TxError;

/// Why a transaction cannot be executed on the current state.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxRejection {
    /// Stateless or replay check failed (signature, chain, policy, nonce, expiry...).
    Tx(TxError),
    /// The sender has no account.
    UnknownSender,
    /// A transfer to an account that does not exist (accounts are created only by
    /// CreateAccount, which registers their key).
    UnknownRecipient,
    /// CreateAccount for a key whose account already exists.
    AccountExists,
    /// The sender's balance is below the amount.
    InsufficientBalance,
    /// The recipient's balance would overflow.
    BalanceOverflow,
    /// The sender's nonce cannot advance (`u64::MAX` transactions sent).
    NonceExhausted,
    /// A key to register (CreateAccount, RotateKey) is not valid (ADR-0011 for Ed25519).
    InvalidKey(CryptoError),
    /// A payload type this runtime version does not execute.
    UnsupportedPayload,
}

impl From<TxError> for TxRejection {
    fn from(e: TxError) -> Self {
        Self::Tx(e)
    }
}

impl core::fmt::Display for TxRejection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Tx(e) => write!(f, "{e}"),
            Self::UnknownSender => f.write_str("sender account does not exist"),
            Self::UnknownRecipient => f.write_str("recipient account does not exist"),
            Self::AccountExists => f.write_str("account already exists"),
            Self::InsufficientBalance => f.write_str("insufficient balance"),
            Self::BalanceOverflow => f.write_str("recipient balance would overflow"),
            Self::NonceExhausted => f.write_str("sender nonce exhausted"),
            Self::InvalidKey(e) => write!(f, "invalid key: {e}"),
            Self::UnsupportedPayload => f.write_str("unsupported payload"),
        }
    }
}

impl std::error::Error for TxRejection {}

/// Why a block (or genesis) is invalid.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeError {
    /// Encoding failure.
    Codec(CodecError),
    /// The header's chain id is not this chain's.
    WrongChain,
    /// The header's height is not the parent's height + 1.
    WrongHeight {
        /// Required height.
        expected: Height,
        /// Header height.
        found: Height,
    },
    /// The header's parent is not the parent block's id.
    WrongParent,
    /// The encoded block exceeds the chain's `max_block_bytes`.
    TooLarge {
        /// The limit.
        max: u32,
        /// The block's encoded size.
        found: usize,
    },
    /// `tx_count` differs from the number of transactions.
    TxCountMismatch,
    /// `tx_root` differs from the root of the transactions.
    TxRootMismatch,
    /// `state_root` differs from the root of the post-state.
    StateRootMismatch,
    /// A transaction cannot be executed.
    Tx {
        /// Its position in the block.
        index: usize,
        /// Why.
        rejection: TxRejection,
    },
    /// The chain cannot grow (height `u64::MAX`).
    HeightExhausted,
    /// An invalid genesis configuration.
    Genesis(&'static str),
    /// A genesis account with an invalid key.
    GenesisKey {
        /// Its position in the configuration.
        index: usize,
        /// Why.
        error: CryptoError,
    },
}

impl From<CodecError> for RuntimeError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl core::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "encoding: {e}"),
            Self::WrongChain => f.write_str("block is for another chain"),
            Self::WrongHeight { expected, found } => {
                write!(f, "height {} but expected {}", found.0, expected.0)
            }
            Self::WrongParent => f.write_str("parent is not the previous block"),
            Self::TooLarge { max, found } => write!(f, "block of {found} bytes exceeds {max}"),
            Self::TxCountMismatch => f.write_str("tx_count does not match the transactions"),
            Self::TxRootMismatch => f.write_str("tx_root does not match the transactions"),
            Self::StateRootMismatch => f.write_str("state_root does not match the post-state"),
            Self::Tx { index, rejection } => write!(f, "transaction {index}: {rejection}"),
            Self::HeightExhausted => f.write_str("height exhausted"),
            Self::Genesis(m) => write!(f, "genesis: {m}"),
            Self::GenesisKey { index, error } => write!(f, "genesis account {index}: {error}"),
        }
    }
}

impl std::error::Error for RuntimeError {}
