//! Account state and its commitment (RFC-0003 §4, `docs/protocol/state.md`).
//!
//! ```text
//! Account     = bytes(≤ MAX_POLICY_PUBLIC_KEY_BYTES): PolicyPublicKey | nonce:u64 | balance:u128
//! entry(id,a) = H(StateEntry, id || Account encoding)
//! state root  = MTH([leaf_hash(entry(id, a)) for (id, a) in accounts, ascending by id])
//! ```
//!
//! The root commits to every account (id, registered key, nonce, balance) in a canonical
//! order. Each account's leaf hash is cached next to it and recomputed only when the account
//! changes (a node-side optimisation; the root is the same). The interior nodes are still
//! recomputed for every root, which is O(n): EXP-005 measured about 400 ns per account. A
//! commitment with stable positions is a later protocol decision (RFC-0003 §3). Accounts are
//! never deleted.
//!
//! Atomicity: a block is executed against an [`Overlay`] that records changes without
//! touching the base [`State`]; only a fully valid block's [`Changes`] are applied.

use std::collections::BTreeMap;
use std::collections::btree_map;
use std::iter::Peekable;

use qorion_codec::{CodecError, Decode, Encode, Reader, Writer, encode_to_vec};
use qorion_crypto::PolicyPublicKey;
use qorion_hashing::{Domain, Hash32, hash};
use qorion_primitives::{AccountId, Amount, Nonce};
use qorion_transaction::MAX_POLICY_PUBLIC_KEY_BYTES;

/// Upper bound on the number of accounts in an encoded [`State`] snapshot.
pub const MAX_ACCOUNTS: usize = 1 << 24;

/// One account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// The key that currently controls the account (changed by RotateKey).
    pub key: PolicyPublicKey,
    /// The nonce the account's next transaction must carry.
    pub nonce: Nonce,
    /// Balance.
    pub balance: Amount,
}

impl Account {
    /// A new account controlled by `key`, with nonce 0.
    #[must_use]
    pub fn new(key: PolicyPublicKey, balance: Amount) -> Self {
        Self {
            key,
            nonce: Nonce(0),
            balance,
        }
    }
}

impl Encode for Account {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        let key = self
            .key
            .encode()
            .map_err(|_| CodecError::InvalidValue("policy public key"))?;
        w.bytes(&key, MAX_POLICY_PUBLIC_KEY_BYTES)?;
        self.nonce.encode(w)?;
        self.balance.encode(w)
    }
}

impl Decode for Account {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let key = PolicyPublicKey::decode(r.bytes(MAX_POLICY_PUBLIC_KEY_BYTES)?)
            .map_err(|_| CodecError::InvalidValue("policy public key"))?;
        Ok(Self {
            key,
            nonce: Nonce::decode(r)?,
            balance: Amount::decode(r)?,
        })
    }
}

/// `H(StateEntry, id || Account encoding)`.
///
/// # Errors
/// Encoding failure (not possible for accounts built from registered types).
pub fn entry_hash(id: &AccountId, account: &Account) -> Result<Hash32, CodecError> {
    Ok(hash(Domain::StateEntry, &[&id.0, &encode_to_vec(account)?]))
}

/// `H(MerkleLeaf, entry_hash(id, account))`: the account's leaf in the state tree.
///
/// # Errors
/// As [`entry_hash`].
pub fn leaf_hash(id: &AccountId, account: &Account) -> Result<Hash32, CodecError> {
    entry_hash(id, account).map(|e| qorion_merkle::leaf_hash(e.as_bytes()))
}

fn root_of(leaves: impl Iterator<Item = Result<Hash32, CodecError>>) -> Result<Hash32, CodecError> {
    let leaves = leaves.collect::<Result<Vec<_>, _>>()?;
    Ok(qorion_merkle::root(&leaves))
}

/// An account with its cached leaf hash (`None` only if hashing failed, which registered
/// key types cannot cause; the root then recomputes it and reports the error).
#[derive(Clone, Debug)]
struct Entry {
    account: Account,
    leaf: Option<Hash32>,
}

impl Entry {
    fn new(id: &AccountId, account: Account) -> Self {
        let leaf = leaf_hash(id, &account).ok();
        Self { account, leaf }
    }

    fn leaf(&self, id: &AccountId) -> Result<Hash32, CodecError> {
        self.leaf.map_or_else(|| leaf_hash(id, &self.account), Ok)
    }
}

/// The set of accounts.
#[derive(Clone, Debug, Default)]
pub struct State {
    accounts: BTreeMap<AccountId, Entry>,
}

/// Equality of the accounts (the cache is a function of them).
impl PartialEq for State {
    fn eq(&self, other: &Self) -> bool {
        self.accounts.len() == other.accounts.len()
            && self
                .accounts
                .iter()
                .zip(&other.accounts)
                .all(|((i, a), (j, b))| i == j && a.account == b.account)
    }
}

impl Eq for State {}

impl State {
    /// The empty state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The account `id`, if it exists.
    #[must_use]
    pub fn get(&self, id: &AccountId) -> Option<&Account> {
        self.accounts.get(id).map(|e| &e.account)
    }

    /// Number of accounts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    /// Whether there are no accounts.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }

    /// Accounts in ascending id order.
    pub fn iter(&self) -> impl Iterator<Item = (&AccountId, &Account)> {
        self.accounts.iter().map(|(id, e)| (id, &e.account))
    }

    /// The state root.
    ///
    /// # Errors
    /// Encoding failure (see [`entry_hash`]).
    pub fn root(&self) -> Result<Hash32, CodecError> {
        root_of(self.accounts.iter().map(|(id, e)| e.leaf(id)))
    }

    /// The root computed without the leaf cache (rehashing every account), for tests and
    /// audits of the cache.
    ///
    /// # Errors
    /// As [`State::root`].
    pub fn root_uncached(&self) -> Result<Hash32, CodecError> {
        root_of(
            self.accounts
                .iter()
                .map(|(id, e)| leaf_hash(id, &e.account)),
        )
    }

    /// Apply the changes of a validated block (rehashing only the changed accounts).
    pub fn apply(&mut self, changes: Changes) {
        for (id, account) in changes.0 {
            let entry = Entry::new(&id, account);
            self.accounts.insert(id, entry);
        }
    }

    /// Sum of all balances, or `None` on overflow (supply checks in tests and genesis).
    #[must_use]
    pub fn total_balance(&self) -> Option<Amount> {
        self.accounts
            .values()
            .try_fold(Amount(0), |acc, e| acc.checked_add(e.account.balance))
    }
}

/// Snapshot encoding: `count:u32 | (id:[32] | Account)*`, ids strictly ascending (so the
/// encoding of a state is unique).
impl Encode for State {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.len(self.accounts.len(), MAX_ACCOUNTS)?;
        for (id, e) in &self.accounts {
            id.encode(w)?;
            e.account.encode(w)?;
        }
        Ok(())
    }
}

impl Decode for State {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let n = r.len(MAX_ACCOUNTS)?;
        let mut accounts = BTreeMap::new();
        let mut last: Option<AccountId> = None;
        for _ in 0..n {
            let id = AccountId::decode(r)?;
            if last.is_some_and(|l| l >= id) {
                return Err(CodecError::InvalidValue(
                    "account ids not strictly ascending",
                ));
            }
            last = Some(id);
            accounts.insert(id, Entry::new(&id, Account::decode(r)?));
        }
        Ok(Self { accounts })
    }
}

/// Account changes produced by executing a block, applied with [`State::apply`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes(BTreeMap<AccountId, Account>);

impl Changes {
    /// Number of accounts created or modified.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether nothing changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A copy-on-write view of a [`State`]: reads fall through to the base, writes are recorded.
#[derive(Debug)]
pub struct Overlay<'a> {
    base: &'a State,
    changes: BTreeMap<AccountId, Account>,
}

impl<'a> Overlay<'a> {
    /// An overlay with no changes.
    #[must_use]
    pub fn new(base: &'a State) -> Self {
        Self {
            base,
            changes: BTreeMap::new(),
        }
    }

    /// The account `id` as seen through the overlay.
    #[must_use]
    pub fn get(&self, id: &AccountId) -> Option<&Account> {
        self.changes.get(id).or_else(|| self.base.get(id))
    }

    /// Number of accounts created or modified so far.
    #[must_use]
    pub fn changed(&self) -> usize {
        self.changes.len()
    }

    /// Create or replace account `id`.
    pub fn put(&mut self, id: AccountId, account: Account) {
        self.changes.insert(id, account);
    }

    /// The root of the base state with the changes applied (without applying them).
    ///
    /// # Errors
    /// Encoding failure (see [`entry_hash`]).
    pub fn root(&self) -> Result<Hash32, CodecError> {
        root_of(Merged {
            base: self.base.accounts.iter().peekable(),
            changes: self.changes.iter().peekable(),
        })
    }

    /// The recorded changes.
    #[must_use]
    pub fn into_changes(self) -> Changes {
        Changes(self.changes)
    }
}

/// Ascending merge of base and changes, yielding leaf hashes: cached for unchanged base
/// accounts, computed for changed ones (a changed account replaces its base entry).
struct Merged<'a> {
    base: Peekable<btree_map::Iter<'a, AccountId, Entry>>,
    changes: Peekable<btree_map::Iter<'a, AccountId, Account>>,
}

impl Merged<'_> {
    fn base_leaf(&mut self) -> Option<Result<Hash32, CodecError>> {
        self.base.next().map(|(id, e)| e.leaf(id))
    }

    fn change_leaf(&mut self) -> Option<Result<Hash32, CodecError>> {
        self.changes.next().map(|(id, a)| leaf_hash(id, a))
    }
}

impl Iterator for Merged<'_> {
    type Item = Result<Hash32, CodecError>;

    fn next(&mut self) -> Option<Self::Item> {
        match (self.base.peek(), self.changes.peek()) {
            (Some((b, _)), Some((c, _))) => match b.cmp(c) {
                std::cmp::Ordering::Less => self.base_leaf(),
                std::cmp::Ordering::Equal => {
                    self.base.next();
                    self.change_leaf()
                }
                std::cmp::Ordering::Greater => self.change_leaf(),
            },
            (Some(_), None) => self.base_leaf(),
            (None, _) => self.change_leaf(),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use qorion_codec::decode_exact;
    use qorion_crypto::{PolicySecretKey, SignaturePolicy};
    use qorion_crypto_provider_rust::RustCryptoProvider;

    fn key() -> PolicyPublicKey {
        PolicySecretKey::generate(&RustCryptoProvider, SignaturePolicy::Ed25519)
            .unwrap()
            .1
    }

    fn accounts(n: usize) -> Vec<(AccountId, Account)> {
        let mut v: Vec<_> = (0..n)
            .map(|i| {
                let k = key();
                (AccountId::of(&k), Account::new(k, Amount(i as u128)))
            })
            .collect();
        v.sort_by_key(|(id, _)| *id);
        v
    }

    #[test]
    fn empty_state_root_is_the_empty_tree() {
        assert_eq!(State::new().root().unwrap(), qorion_merkle::empty_root());
    }

    #[test]
    fn overlay_root_equals_root_after_apply_and_base_is_untouched() {
        let acc = accounts(9);
        let mut state = State::new();
        let mut o = Overlay::new(&state);
        for (id, a) in &acc[..6] {
            o.put(*id, a.clone());
        }
        let ch = o.into_changes();
        state.apply(ch);
        let before = state.clone();
        // modify one existing account (middle), add three new ones interleaved by id order
        let mut o = Overlay::new(&state);
        let mut changed = acc[2].1.clone();
        changed.balance = Amount(1000);
        changed.nonce = Nonce(1);
        o.put(acc[2].0, changed.clone());
        for (id, a) in &acc[6..] {
            o.put(*id, a.clone());
        }
        let predicted = o.root().unwrap();
        assert_eq!(o.get(&acc[2].0), Some(&changed));
        let ch = o.into_changes();
        assert_eq!(state, before);
        state.apply(ch);
        assert_eq!(state.root().unwrap(), predicted);
        assert_eq!(state.root_uncached().unwrap(), predicted);
        assert_eq!(state.len(), 9);
        // root is order-independent of insertion and changes with any field
        let mut fresh = State::new();
        let mut o = Overlay::new(&fresh);
        for (id, a) in state.iter().collect::<Vec<_>>().into_iter().rev() {
            o.put(*id, a.clone());
        }
        let ch = o.into_changes();
        fresh.apply(ch);
        assert_eq!(fresh.root().unwrap(), predicted);
        let mut o = Overlay::new(&fresh);
        let mut a = fresh.get(&acc[0].0).unwrap().clone();
        a.nonce = Nonce(7);
        o.put(acc[0].0, a);
        assert_ne!(o.root().unwrap(), predicted);
    }

    #[test]
    fn snapshot_encoding_is_canonical() {
        let mut state = State::new();
        let mut o = Overlay::new(&state);
        for (id, a) in accounts(4) {
            o.put(id, a);
        }
        let ch = o.into_changes();
        state.apply(ch);
        let bytes = encode_to_vec(&state).unwrap();
        assert_eq!(decode_exact::<State>(&bytes).unwrap(), state);
        // swapping the first two entries (out of order) is rejected
        let entry_len = (bytes.len() - 4) / 4;
        let mut swapped = bytes[..4].to_vec();
        swapped.extend_from_slice(&bytes[4 + entry_len..4 + 2 * entry_len]);
        swapped.extend_from_slice(&bytes[4..4 + entry_len]);
        swapped.extend_from_slice(&bytes[4 + 2 * entry_len..]);
        assert!(decode_exact::<State>(&swapped).is_err());
    }
}
