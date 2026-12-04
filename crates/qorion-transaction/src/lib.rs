//! Transaction format version 1 (RFC-0002, `docs/protocol/transaction.md`).
//!
//! ```text
//! TransactionBody   = version:u16 (=1) | chain_id:u64 | sender:[32] | policy:u16
//!                     | nonce:u64 | valid_until:u64 | payload
//! payload           = 0x0001 Transfer      | recipient:[32] | amount:u128
//!                   | 0x0002 CreateAccount | bytes(≤ MAX_POLICY_PUBLIC_KEY_BYTES): PolicyPublicKey
//!                   | 0x0003 RotateKey     | bytes(≤ MAX_POLICY_PUBLIC_KEY_BYTES): PolicyPublicKey
//! SignedTransaction = TransactionBody | bytes(≤ MAX_ENVELOPE_BYTES): SignatureEnvelope
//!
//! signed message    = "QORION/tx-signing/v1\0" || TransactionBody encoding
//! tx id             = H(TxId, TransactionBody encoding)        (excludes the signature)
//! Merkle leaf       = H(MerkleLeaf, SignedTransaction encoding) (includes it)
//! ```
//!
//! The signed message is passed to the signature policy layer (`qorion-crypto`, RFC-0001),
//! which binds each component signature to the policy, the sender's key commitment and the
//! component's position. Together with the fields of the body, the signed context therefore
//! contains: protocol (format) version, chain id, sender account, the signing key's
//! commitment, nonce, validity (expiry height), signature policy identifier and the canonical
//! payload. The signing key is the one registered for the sender in state (RFC-0003 §5).

mod body;
mod error;
mod validate;

pub use body::{
    MAX_ENVELOPE_BYTES, MAX_POLICY_PUBLIC_KEY_BYTES, Payload, SignedTransaction, TX_VERSION,
    TransactionBody,
};
pub use error::TxError;
pub use validate::{AccountContext, ValidationConfig, check_context, verify_signed};
