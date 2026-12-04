//! Transaction execution, block validation and block production.

use qorion_block::{BLOCK_VERSION, Block, BlockHeader};
use qorion_codec::encode_to_vec;
use qorion_crypto::{SignatureProvider, validate_policy_public_key};
use qorion_primitives::{AccountId, Height};
use qorion_state::{Account, Changes, Overlay, State};
use qorion_transaction::{
    AccountContext, Payload, SignedTransaction, ValidationConfig, check_context, verify_signed,
};

use crate::{ChainParams, RuntimeError, TxRejection};

/// Execute one transaction on `overlay` at block height `height`. Either every effect is
/// written or none (all checks precede the writes).
///
/// Order: the sender must exist; stateless and signature checks against the sender's
/// registered key; nonce and expiry; then the payload:
///
/// * Transfer: recipient exists; sender balance ≥ amount; recipient balance does not overflow.
/// * CreateAccount: the key is valid ([`validate_policy_public_key`]); its account does not
///   exist; the new account starts with nonce 0 and balance 0.
/// * RotateKey: the new key is valid; it replaces the sender's key; the id is unchanged.
///
/// The sender's nonce advances by one.
///
/// # Errors
/// The first failing rule as a [`TxRejection`].
pub fn execute_tx<P: SignatureProvider + ?Sized>(
    provider: &P,
    cfg: &ValidationConfig,
    overlay: &mut Overlay<'_>,
    height: Height,
    tx: &SignedTransaction,
) -> Result<(), TxRejection> {
    let b = &tx.body;
    let mut sender = overlay
        .get(&b.sender)
        .ok_or(TxRejection::UnknownSender)?
        .clone();
    verify_signed(provider, cfg, tx, &sender.key)?;
    check_context(
        tx,
        &AccountContext {
            next_nonce: sender.nonce,
            height,
        },
    )?;
    sender.nonce = sender.nonce.next().ok_or(TxRejection::NonceExhausted)?;
    match &b.payload {
        Payload::Transfer { recipient, amount } => {
            // recipient != sender is a stateless rule (verify_signed)
            let mut to = overlay
                .get(recipient)
                .ok_or(TxRejection::UnknownRecipient)?
                .clone();
            sender.balance = sender
                .balance
                .checked_sub(*amount)
                .ok_or(TxRejection::InsufficientBalance)?;
            to.balance = to
                .balance
                .checked_add(*amount)
                .ok_or(TxRejection::BalanceOverflow)?;
            overlay.put(b.sender, sender);
            overlay.put(*recipient, to);
        }
        Payload::CreateAccount { public_key } => {
            validate_policy_public_key(provider, public_key).map_err(TxRejection::InvalidKey)?;
            let id = AccountId::of(public_key);
            if overlay.get(&id).is_some() {
                return Err(TxRejection::AccountExists);
            }
            overlay.put(b.sender, sender);
            overlay.put(
                id,
                Account::new(public_key.clone(), qorion_primitives::Amount(0)),
            );
        }
        Payload::RotateKey { new_key } => {
            validate_policy_public_key(provider, new_key).map_err(TxRejection::InvalidKey)?;
            sender.key = new_key.clone();
            overlay.put(b.sender, sender);
        }
        _ => return Err(TxRejection::UnsupportedPayload),
    }
    Ok(())
}

fn next_height(parent: &BlockHeader) -> Result<Height, RuntimeError> {
    parent
        .height
        .0
        .checked_add(1)
        .map(Height)
        .ok_or(RuntimeError::HeightExhausted)
}

/// Validate and execute `block` on `state`, whose last block is `parent`; returns the changes
/// without applying them.
///
/// Checks: chain id; height = parent height + 1; parent = parent's id; encoded size ≤
/// `max_block_bytes`; `tx_count` and `tx_root` match the transactions; every transaction
/// executes ([`execute_tx`]) in order; `state_root` matches the post-state.
///
/// # Errors
/// The first failing check as a [`RuntimeError`].
pub fn execute_block<P: SignatureProvider + ?Sized>(
    provider: &P,
    params: &ChainParams,
    state: &State,
    parent: &BlockHeader,
    block: &Block,
) -> Result<Changes, RuntimeError> {
    let h = &block.header;
    if h.chain_id != params.chain_id {
        return Err(RuntimeError::WrongChain);
    }
    let height = next_height(parent)?;
    if h.height != height {
        return Err(RuntimeError::WrongHeight {
            expected: height,
            found: h.height,
        });
    }
    if h.parent != parent.id()? {
        return Err(RuntimeError::WrongParent);
    }
    let size = block.to_bytes()?.len();
    if size > usize::try_from(params.max_block_bytes).unwrap_or(usize::MAX) {
        return Err(RuntimeError::TooLarge {
            max: params.max_block_bytes,
            found: size,
        });
    }
    if usize::try_from(h.tx_count).ok() != Some(block.txs.len()) {
        return Err(RuntimeError::TxCountMismatch);
    }
    if h.tx_root != qorion_block::tx_root(&block.txs)? {
        return Err(RuntimeError::TxRootMismatch);
    }
    let cfg = params.validation();
    let mut overlay = Overlay::new(state);
    for (index, tx) in block.txs.iter().enumerate() {
        execute_tx(provider, &cfg, &mut overlay, height, tx)
            .map_err(|rejection| RuntimeError::Tx { index, rejection })?;
    }
    if h.state_root != overlay.root()? {
        return Err(RuntimeError::StateRootMismatch);
    }
    Ok(overlay.into_changes())
}

/// [`execute_block`], then apply the changes to `state`. On error `state` is unchanged.
///
/// # Errors
/// As [`execute_block`].
pub fn apply_block<P: SignatureProvider + ?Sized>(
    provider: &P,
    params: &ChainParams,
    state: &mut State,
    parent: &BlockHeader,
    block: &Block,
) -> Result<(), RuntimeError> {
    let changes = execute_block(provider, params, state, parent, block)?;
    state.apply(changes);
    Ok(())
}

/// A candidate transaction left out of a built block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejected {
    /// The transaction.
    pub tx: SignedTransaction,
    /// Why; `None` if it is valid but did not fit in the block.
    pub rejection: Option<TxRejection>,
}

/// The output of [`build_block`].
#[derive(Clone, Debug)]
pub struct BuiltBlock {
    /// The block.
    pub block: Block,
    /// Its state changes (apply with [`State::apply`]).
    pub changes: Changes,
    /// Candidates not included, in input order.
    pub rejected: Vec<Rejected>,
}

/// Build the next block on `state` (whose last block is `parent`) from `candidates`, in order:
/// each candidate that executes on the state left by the earlier ones and still fits in
/// `max_block_bytes` is included; the others are returned. The result passes
/// [`execute_block`] by construction (tested).
///
/// # Errors
/// [`RuntimeError::HeightExhausted`]; encoding failures.
pub fn build_block<P: SignatureProvider + ?Sized>(
    provider: &P,
    params: &ChainParams,
    state: &State,
    parent: &BlockHeader,
    candidates: impl IntoIterator<Item = SignedTransaction>,
) -> Result<BuiltBlock, RuntimeError> {
    let height = next_height(parent)?;
    let cfg = params.validation();
    let max = usize::try_from(params.max_block_bytes).unwrap_or(usize::MAX);
    let mut size = BlockHeader::ENCODED_LEN.saturating_add(4);
    let mut overlay = Overlay::new(state);
    let (mut txs, mut rejected) = (Vec::new(), Vec::new());
    for tx in candidates {
        let len = encode_to_vec(&tx)?.len();
        let fits = size.checked_add(len).is_some_and(|s| s <= max)
            && txs.len() < qorion_block::MAX_BLOCK_TXS;
        if !fits {
            rejected.push(Rejected {
                tx,
                rejection: None,
            });
            continue;
        }
        match execute_tx(provider, &cfg, &mut overlay, height, &tx) {
            Ok(()) => {
                size = size.saturating_add(len);
                txs.push(tx);
            }
            Err(r) => rejected.push(Rejected {
                tx,
                rejection: Some(r),
            }),
        }
    }
    let header = BlockHeader {
        version: BLOCK_VERSION,
        chain_id: params.chain_id,
        height,
        parent: parent.id()?,
        tx_count: u32::try_from(txs.len())
            .map_err(|_| qorion_codec::CodecError::InvalidValue("transaction count"))?,
        tx_root: qorion_block::tx_root(&txs)?,
        state_root: overlay.root()?,
    };
    Ok(BuiltBlock {
        block: Block { header, txs },
        changes: overlay.into_changes(),
        rejected,
    })
}
