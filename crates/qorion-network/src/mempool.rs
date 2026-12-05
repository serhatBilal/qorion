//! Pending transactions (RFC-0005 §6).

use std::collections::HashMap;

use qorion_crypto::SignatureProvider;
use qorion_hashing::Hash32;
use qorion_primitives::{AccountId, Height};
use qorion_runtime::ChainParams;
use qorion_state::State;
use qorion_transaction::{SignedTransaction, verify_signed};

/// Most transactions held.
pub const MEMPOOL_MAX: usize = 8_192;
/// Admitted nonces lie in `[state nonce, state nonce + NONCE_WINDOW)`.
pub const NONCE_WINDOW: u64 = 16;

/// Why a transaction was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAdmitted {
    /// Already pending.
    Duplicate,
    /// Another transaction with the same sender and nonce is pending (the first one seen
    /// wins).
    NonceTaken,
    /// The mempool is full.
    Full,
    /// Unknown sender, bad signature or other stateless failure, nonce outside the window,
    /// or expired.
    Invalid(&'static str),
}

/// The mempool.
#[derive(Debug, Default)]
pub struct Mempool {
    txs: HashMap<Hash32, (u64, SignedTransaction)>,
    /// The pending transaction of each (sender, nonce).
    slots: HashMap<(AccountId, u64), Hash32>,
    next_seq: u64,
}

fn slot(tx: &SignedTransaction) -> (AccountId, u64) {
    (tx.body.sender, tx.body.nonce.0)
}

fn in_window(state: &State, next: Height, tx: &SignedTransaction) -> Result<(), &'static str> {
    let sender = state.get(&tx.body.sender).ok_or("unknown sender")?;
    let lo = sender.nonce.0;
    let n = tx.body.nonce.0;
    if n < lo || n.saturating_sub(lo) >= NONCE_WINDOW {
        return Err("nonce outside the window");
    }
    if tx.body.valid_until < next {
        return Err("expired");
    }
    Ok(())
}

impl Mempool {
    /// Admit `tx` against `state`, whose next block has height `next`; returns its id.
    ///
    /// # Errors
    /// [`NotAdmitted`].
    pub fn admit<P: SignatureProvider + ?Sized>(
        &mut self,
        provider: &P,
        params: &ChainParams,
        state: &State,
        next: Height,
        tx: SignedTransaction,
    ) -> Result<Hash32, NotAdmitted> {
        let id = tx.body.id().map_err(|_| NotAdmitted::Invalid("encoding"))?;
        if self.txs.contains_key(&id) {
            return Err(NotAdmitted::Duplicate);
        }
        if self.slots.contains_key(&slot(&tx)) {
            return Err(NotAdmitted::NonceTaken);
        }
        if self.txs.len() >= MEMPOOL_MAX {
            return Err(NotAdmitted::Full);
        }
        in_window(state, next, &tx).map_err(NotAdmitted::Invalid)?;
        let sender = state
            .get(&tx.body.sender)
            .ok_or(NotAdmitted::Invalid("unknown sender"))?;
        verify_signed(provider, &params.validation(), &tx, &sender.key)
            .map_err(|_| NotAdmitted::Invalid("transaction does not verify"))?;
        self.slots.insert(slot(&tx), id);
        self.txs.insert(id, (self.next_seq, tx));
        self.next_seq = self.next_seq.saturating_add(1);
        Ok(id)
    }

    /// Candidates for the next block: by nonce, then by arrival.
    #[must_use]
    pub fn candidates(&self) -> Vec<SignedTransaction> {
        let mut v: Vec<&(u64, SignedTransaction)> = self.txs.values().collect();
        v.sort_by_key(|(seq, tx)| (tx.body.nonce.0, *seq));
        v.into_iter().map(|(_, tx)| tx.clone()).collect()
    }

    /// Drop transactions that are no longer admissible after a block (included ones fall
    /// below the sender's nonce).
    pub fn prune(&mut self, state: &State, next: Height) {
        self.txs
            .retain(|_, (_, tx)| in_window(state, next, tx).is_ok());
        let txs = &self.txs;
        self.slots.retain(|_, id| txs.contains_key(id));
    }

    /// Drop the transaction with id `id`.
    pub fn remove(&mut self, id: &Hash32) {
        if let Some((_, tx)) = self.txs.remove(id) {
            self.slots.remove(&slot(&tx));
        }
    }

    /// Number of pending transactions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.txs.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }
}
