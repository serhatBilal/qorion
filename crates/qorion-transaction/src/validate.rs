//! Validation: stateless (signature and self-consistency) and the stateful replay checks.

use qorion_crypto::{PolicyPublicKey, SignatureProvider, verify_with_policy};
use qorion_hashing::Hash32;
use qorion_primitives::{AccountId, Amount, ChainId, Height, Nonce};

use crate::{Payload, SignedTransaction, TX_VERSION, TxError};

/// Chain-level parameters of validation.
#[derive(Clone, Copy, Debug)]
pub struct ValidationConfig {
    /// The chain this node validates for.
    pub chain_id: ChainId,
    /// Whether experimental policies (the hybrid, RFC-0001) are accepted.
    pub allow_experimental: bool,
}

/// Validate everything that does not depend on chain state except the sender's key.
///
/// `sender_key` is the policy public key registered for `tx.body.sender` (from state, M2).
/// Checks, in order: version; chain id; policy agreement between body, envelope and key;
/// sender = key commitment; experimental-policy rule; payload rules; signatures (strict AND
/// over all components, via `verify_with_policy`). Returns the transaction id.
///
/// # Errors
/// The first failing check as a [`TxError`].
pub fn verify_signed<P: SignatureProvider + ?Sized>(
    provider: &P,
    cfg: &ValidationConfig,
    tx: &SignedTransaction,
    sender_key: &PolicyPublicKey,
) -> Result<Hash32, TxError> {
    let b = &tx.body;
    if b.version != TX_VERSION {
        return Err(TxError::UnsupportedVersion(b.version));
    }
    if b.chain_id != cfg.chain_id {
        return Err(TxError::WrongChain);
    }
    if sender_key.policy() != b.policy || tx.envelope.policy() != b.policy {
        return Err(TxError::PolicyMismatch);
    }
    if AccountId::of(sender_key) != b.sender {
        return Err(TxError::SenderMismatch);
    }
    if b.policy.is_experimental() && !cfg.allow_experimental {
        return Err(TxError::ExperimentalPolicy);
    }
    match &b.payload {
        Payload::Transfer { recipient, amount } => {
            if *amount == Amount(0) {
                return Err(TxError::ZeroAmount);
            }
            if *recipient == b.sender {
                return Err(TxError::SelfReference);
            }
        }
        Payload::CreateAccount { public_key } => {
            if public_key.policy().is_experimental() && !cfg.allow_experimental {
                return Err(TxError::ExperimentalPolicy);
            }
            if AccountId::of(public_key) == b.sender {
                return Err(TxError::SelfReference);
            }
        }
    }
    verify_with_policy(
        provider,
        b.policy,
        sender_key,
        &b.signing_message()?,
        &tx.envelope,
    )?;
    b.id()
}

/// The sender's state relevant to replay protection.
#[derive(Clone, Copy, Debug)]
pub struct AccountContext {
    /// The nonce the sender's next transaction must carry.
    pub next_nonce: Nonce,
    /// Height of the block the transaction would be included in.
    pub height: Height,
}

/// Replay and validity-window check: the nonce must be exactly the sender's next nonce and
/// the inclusion height must not exceed `valid_until`. After inclusion the state transition
/// (M2) advances the sender's nonce, so the same transaction can never be included again;
/// the chain id in the signed body prevents replay on other chains.
///
/// # Errors
/// [`TxError::NonceMismatch`], [`TxError::Expired`].
pub fn check_context(tx: &SignedTransaction, ctx: &AccountContext) -> Result<(), TxError> {
    if tx.body.nonce != ctx.next_nonce {
        return Err(TxError::NonceMismatch {
            expected: ctx.next_nonce,
            found: tx.body.nonce,
        });
    }
    if ctx.height > tx.body.valid_until {
        return Err(TxError::Expired {
            valid_until: tx.body.valid_until,
            height: ctx.height,
        });
    }
    Ok(())
}
