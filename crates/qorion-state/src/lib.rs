//! Account state and its commitment (RFC-0003, RFC-0004, `docs/protocol/state.md`).
//!
//! ```text
//! Account    = bytes(≤ MAX_POLICY_PUBLIC_KEY_BYTES): PolicyPublicKey | nonce:u64 | balance:u128
//! LeafData   = id:[32] | key_commitment:[32] | nonce:u64 | balance:u128
//! leaf       = H(StateLeaf, LeafData)       node = H(StateNode, l || r)       EMPTY = H(StateEmpty, "")
//! state root = compressed binary sparse Merkle tree keyed by id (RFC-0004 §4)
//! ```
//!
//! The root depends only on the set of accounts. A block costs O(k log n) for k changed
//! accounts among n: the tree's nodes are shared between versions, and an [`Overlay`] rebuilds
//! only the paths of its changes, without touching the base. [`State::prove`] and
//! [`verify_proof`] give membership and non-membership proofs (RFC-0004 §5). Accounts are never
//! deleted.
//!
//! Atomicity: a block is executed against an [`Overlay`] that records changes without
//! touching the base [`State`]; only a fully valid block's [`Changes`] are applied.

mod tree;

use std::cell::OnceCell;
use std::collections::BTreeMap;

use qorion_codec::{CodecError, Decode, Encode, Reader, Writer};
use qorion_crypto::PolicyPublicKey;
use qorion_hashing::{Domain, Hash32, hash};
use qorion_primitives::{AccountId, Amount, Nonce};
use qorion_transaction::MAX_POLICY_PUBLIC_KEY_BYTES;

use tree::{Item, Node};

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

/// What a state leaf commits to: the account with its key replaced by the key's commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafData {
    /// Account id (the tree key).
    pub id: AccountId,
    /// Commitment of the account's current key (RFC-0001); equals `id` until a rotation.
    pub key_commitment: [u8; 32],
    /// Nonce.
    pub nonce: Nonce,
    /// Balance.
    pub balance: Amount,
}

impl LeafData {
    /// Encoded length.
    pub const ENCODED_LEN: usize = 88;

    /// The leaf data of account `id`.
    #[must_use]
    pub fn of(id: &AccountId, account: &Account) -> Self {
        Self {
            id: *id,
            key_commitment: *account.key.commitment(),
            nonce: account.nonce,
            balance: account.balance,
        }
    }

    /// `H(StateLeaf, LeafData encoding)`.
    #[must_use]
    pub fn hash(&self) -> Hash32 {
        hash(
            Domain::StateLeaf,
            &[
                &self.id.0,
                &self.key_commitment,
                &self.nonce.0.to_be_bytes(),
                &self.balance.0.to_be_bytes(),
            ],
        )
    }
}

impl Encode for LeafData {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        self.id.encode(w)?;
        w.raw(&self.key_commitment);
        self.nonce.encode(w)?;
        self.balance.encode(w)
    }
}

impl Decode for LeafData {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            id: AccountId::decode(r)?,
            key_commitment: r.array()?,
            nonce: Nonce::decode(r)?,
            balance: Amount::decode(r)?,
        })
    }
}

/// The leaf hash of account `id` (`LeafData::of(id, account).hash()`).
#[must_use]
pub fn leaf_hash(id: &AccountId, account: &Account) -> Hash32 {
    LeafData::of(id, account).hash()
}

/// The root of the empty state, `H(StateEmpty, "")`.
#[must_use]
pub fn empty_root() -> Hash32 {
    tree::empty()
}

fn items<'a>(accounts: impl Iterator<Item = (&'a AccountId, &'a Account)>) -> Vec<Item> {
    accounts.map(|(id, a)| (id.0, leaf_hash(id, a))).collect()
}

/// The set of accounts and its tree.
#[derive(Clone, Debug, Default)]
pub struct State {
    accounts: BTreeMap<AccountId, Account>,
    tree: Node,
}

/// Equality of the accounts (the tree is a function of them).
impl PartialEq for State {
    fn eq(&self, other: &Self) -> bool {
        self.accounts == other.accounts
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
        self.accounts.get(id)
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
        self.accounts.iter()
    }

    /// The state root (kept up to date; O(1)).
    #[must_use]
    pub fn root(&self) -> Hash32 {
        self.tree.hash()
    }

    /// The root rebuilt from the accounts alone (O(n)), for tests and audits of the
    /// maintained tree.
    #[must_use]
    pub fn root_uncached(&self) -> Hash32 {
        tree::build(0, &items(self.accounts.iter())).hash()
    }

    /// A membership proof for `id` if it exists, else a non-membership proof
    /// (RFC-0004 §5).
    #[must_use]
    pub fn prove(&self, id: &AccountId) -> StateProof {
        let (siblings, end) = tree::path(&self.tree, &id.0);
        let terminal = end.and_then(|k| {
            let other = AccountId(k);
            self.accounts.get(&other).map(|a| LeafData::of(&other, a))
        });
        StateProof { siblings, terminal }
    }

    /// Apply the changes of a validated block. Adopts the tree the overlay computed if this
    /// state still has the root it was computed from; otherwise updates the tree here.
    pub fn apply(&mut self, changes: Changes) {
        let Changes { accounts, tree } = changes;
        self.tree = match tree {
            Some((base, t)) if base == self.root() => t,
            _ => tree::update(&self.tree, 0, &items(accounts.iter())),
        };
        self.accounts.extend(accounts);
    }

    /// Sum of all balances, or `None` on overflow (supply checks in tests and genesis).
    #[must_use]
    pub fn total_balance(&self) -> Option<Amount> {
        self.accounts
            .values()
            .try_fold(Amount(0), |acc, a| acc.checked_add(a.balance))
    }
}

/// Snapshot encoding: `count:u32 | (id:[32] | Account)*`, ids strictly ascending (so the
/// encoding of a state is unique). Decoding rebuilds the tree.
impl Encode for State {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.len(self.accounts.len(), MAX_ACCOUNTS)?;
        for (id, a) in &self.accounts {
            id.encode(w)?;
            a.encode(w)?;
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
            accounts.insert(id, Account::decode(r)?);
        }
        let tree = tree::build(0, &items(accounts.iter()));
        Ok(Self { accounts, tree })
    }
}

/// A proof about one account id against a state root (RFC-0004 §5).
///
/// ```text
/// StateProof = count:u32 (≤ 256) | sibling:[32]*count | tag:u8 (0 = empty, 1 = leaf) | LeafData if 1
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateProof {
    /// Sibling hashes from the root down.
    pub siblings: Vec<Hash32>,
    /// The leaf the path ends in, or `None` for an empty subtree.
    pub terminal: Option<LeafData>,
}

impl Encode for StateProof {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.len(self.siblings.len(), tree::KEY_BITS)?;
        for s in &self.siblings {
            s.encode(w)?;
        }
        match &self.terminal {
            None => w.u8(0),
            Some(l) => {
                w.u8(1);
                l.encode(w)?;
            }
        }
        Ok(())
    }
}

impl Decode for StateProof {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let n = r.len(tree::KEY_BITS)?;
        let siblings = (0..n)
            .map(|_| Hash32::decode(r))
            .collect::<Result<Vec<_>, _>>()?;
        let terminal = match r.u8()? {
            0 => None,
            1 => Some(LeafData::decode(r)?),
            _ => return Err(CodecError::InvalidValue("state proof terminal tag")),
        };
        Ok(Self { siblings, terminal })
    }
}

/// Verify a claim about `id` against `root`: that it is `account` (`Some`) or that no account
/// has this id (`None`). RFC-0004 §5.
#[must_use]
pub fn verify_proof(
    root: &Hash32,
    id: &AccountId,
    account: Option<&Account>,
    proof: &StateProof,
) -> bool {
    let depth = proof.siblings.len();
    if depth > tree::KEY_BITS {
        return false;
    }
    let claim_holds = match (account, &proof.terminal) {
        (Some(a), Some(leaf)) => *leaf == LeafData::of(id, a),
        (Some(_), None) => false,
        (None, None) => true,
        (None, Some(leaf)) => leaf.id != *id && tree::shares_prefix(&leaf.id.0, &id.0, depth),
    };
    let terminal = proof.terminal.map_or_else(tree::empty, |l| l.hash());
    claim_holds && tree::fold_path(&id.0, terminal, &proof.siblings) == *root
}

/// Account changes produced by executing a block, applied with [`State::apply`]. Carries the
/// post-state tree if the overlay computed it, with the root of the state it was built on.
#[derive(Clone, Debug, Default)]
pub struct Changes {
    accounts: BTreeMap<AccountId, Account>,
    tree: Option<(Hash32, Node)>,
}

/// Equality of the account changes.
impl PartialEq for Changes {
    fn eq(&self, other: &Self) -> bool {
        self.accounts == other.accounts
    }
}

impl Eq for Changes {}

impl Changes {
    /// Number of accounts created or modified.
    #[must_use]
    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    /// Whether nothing changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }
}

/// A copy-on-write view of a [`State`]: reads fall through to the base, writes are recorded.
#[derive(Debug)]
pub struct Overlay<'a> {
    base: &'a State,
    changes: BTreeMap<AccountId, Account>,
    /// The post-state tree, once [`Overlay::root`] computed it; cleared by [`Overlay::put`].
    tree: OnceCell<Node>,
}

impl<'a> Overlay<'a> {
    /// An overlay with no changes.
    #[must_use]
    pub fn new(base: &'a State) -> Self {
        Self {
            base,
            changes: BTreeMap::new(),
            tree: OnceCell::new(),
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
        self.tree.take();
        self.changes.insert(id, account);
    }

    /// The root of the base state with the changes applied, without applying them:
    /// O(k log n) for k changes.
    #[must_use]
    pub fn root(&self) -> Hash32 {
        self.tree
            .get_or_init(|| tree::update(&self.base.tree, 0, &items(self.changes.iter())))
            .hash()
    }

    /// The recorded changes.
    #[must_use]
    pub fn into_changes(self) -> Changes {
        let base = self.base.root();
        Changes {
            accounts: self.changes,
            tree: self.tree.into_inner().map(|t| (base, t)),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use qorion_codec::{decode_exact, encode_to_vec};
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

    fn state_of(acc: &[(AccountId, Account)]) -> State {
        let mut state = State::new();
        let mut o = Overlay::new(&state);
        for (id, a) in acc {
            o.put(*id, a.clone());
        }
        let ch = o.into_changes();
        state.apply(ch);
        state
    }

    fn hex(h: &Hash32) -> String {
        h.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn known_answers_from_an_independent_reference() {
        // Values from a Python implementation written from RFC-0004 §4 alone
        // (hashlib.sha3_256). Ids exercise a lifted leaf, a split at bit 7 and a 255-bit
        // shared prefix (split at the last bit).
        assert_eq!(
            hex(&empty_root()),
            "f2a32b471b877367c7f385b77d687aa456ebdad15990f86bd6f12db377b3f796"
        );
        let mut ids = [[0u8; 32]; 5];
        ids[1][0] = 0x80;
        ids[2][0] = 0x81;
        ids[3][0] = 0x81;
        ids[3][31] = 0x01;
        ids[4] = [0xff; 32];
        ids[4][0] = 0x40;
        let leaves: Vec<LeafData> = ids
            .iter()
            .zip(1u8..)
            .map(|(id, i)| LeafData {
                id: AccountId(*id),
                key_commitment: [i; 32],
                nonce: Nonce(u64::from(i)),
                balance: Amount(1000 * u128::from(i)),
            })
            .collect();
        assert_eq!(
            hex(&leaves[0].hash()),
            "5ce227a13ab5e6c381c66564c9e834c06c7da4c492ca05e0d47380e58319ccfd"
        );
        // the leaf hash is the hash of the canonical LeafData encoding
        let enc = encode_to_vec(&leaves[0]).unwrap();
        assert_eq!(enc.len(), LeafData::ENCODED_LEN);
        assert_eq!(leaves[0].hash(), hash(Domain::StateLeaf, &[&enc]));
        let mut items: Vec<Item> = leaves.iter().map(|l| (l.id.0, l.hash())).collect();
        items.sort_by_key(|(k, _)| *k);
        assert_eq!(
            hex(&tree::build(0, &items).hash()),
            "2066d5c3c2cb58178dfef8c0478cd809b05a7e216dfd50e44ec88851f160f240"
        );
        let abc: Vec<Item> = leaves[..3].iter().map(|l| (l.id.0, l.hash())).collect();
        assert_eq!(
            hex(&tree::build(0, &abc).hash()),
            "5fc745e1dd0f47509b5d3cc225225e6d3ba1e2838905d10348dddb78f20f8a97"
        );
        // built incrementally, one leaf at a time in reverse order: the same root
        let t = items
            .iter()
            .rev()
            .fold(tree::Node::Empty, |t, it| tree::update(&t, 0, &[*it]));
        assert_eq!(t.hash(), tree::build(0, &items).hash());
    }

    #[test]
    fn empty_state() {
        let s = State::new();
        assert_eq!(s.root(), empty_root());
        assert_eq!(s.root_uncached(), empty_root());
        let id = AccountId([7; 32]);
        let p = s.prove(&id);
        assert!(p.siblings.is_empty() && p.terminal.is_none());
        assert!(verify_proof(&s.root(), &id, None, &p));
    }

    #[test]
    fn overlay_root_equals_root_after_apply_and_base_is_untouched() {
        let acc = accounts(9);
        let mut state = state_of(&acc[..6]);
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
        let predicted = o.root();
        assert_eq!(o.get(&acc[2].0), Some(&changed));
        let ch = o.into_changes();
        assert_eq!(state, before);
        assert_eq!(state.root(), before.root());
        state.apply(ch);
        assert_eq!(state.root(), predicted);
        assert_eq!(state.root_uncached(), predicted);
        assert_eq!(state.len(), 9);
        // root is independent of insertion order and changes with any field
        // (one account per block, in reverse id order)
        let all: Vec<_> = state.iter().map(|(i, a)| (*i, a.clone())).collect();
        let mut fresh = State::new();
        for (id, a) in all.into_iter().rev() {
            let mut o = Overlay::new(&fresh);
            o.put(id, a);
            let ch = o.into_changes();
            fresh.apply(ch);
        }
        assert_eq!(fresh.root(), predicted);
        let mut o = Overlay::new(&fresh);
        let mut a = fresh.get(&acc[0].0).unwrap().clone();
        a.nonce = Nonce(7);
        o.put(acc[0].0, a);
        assert_ne!(o.root(), predicted);
    }

    #[test]
    fn changes_applied_to_a_different_state_recompute_the_tree() {
        let acc = accounts(5);
        let a = state_of(&acc[..2]);
        let mut b = state_of(&acc[..3]);
        let mut o = Overlay::new(&a);
        o.put(acc[4].0, acc[4].1.clone());
        let _ = o.root(); // caches a tree built on `a`
        let ch = o.into_changes();
        b.apply(ch); // `b` has a different root: the cached tree must not be adopted
        assert_eq!(b.root(), b.root_uncached());
        assert_eq!(b.len(), 4);
        // a put after root() invalidates the overlay's cached tree
        let mut o = Overlay::new(&a);
        o.put(acc[3].0, acc[3].1.clone());
        let r1 = o.root();
        o.put(acc[4].0, acc[4].1.clone());
        assert_ne!(o.root(), r1);
        let mut c = a.clone();
        c.apply(o.into_changes());
        assert_eq!(c.root(), c.root_uncached());
    }

    #[test]
    fn proofs_of_membership_and_non_membership() {
        let acc = accounts(40);
        let state = state_of(&acc[..30]);
        let root = state.root();
        for (id, a) in &acc[..30] {
            let p = state.prove(id);
            assert!(verify_proof(&root, id, Some(a), &p));
            assert!(!verify_proof(&root, id, None, &p));
            let mut other = a.clone();
            other.balance = Amount(a.balance.0 + 1);
            assert!(!verify_proof(&root, id, Some(&other), &p));
            // canonical encoding round trip
            let bytes = encode_to_vec(&p).unwrap();
            assert_eq!(decode_exact::<StateProof>(&bytes).unwrap(), p);
            // a wrong sibling or a dropped level fails
            if !p.siblings.is_empty() {
                let mut q = p.clone();
                q.siblings[0].0[0] ^= 1;
                assert!(!verify_proof(&root, id, Some(a), &q));
                let mut q = p.clone();
                q.siblings.pop();
                assert!(!verify_proof(&root, id, Some(a), &q));
            }
            // padding the path with an empty sibling (non-canonical) fails
            let mut q = p.clone();
            q.siblings.push(empty_root());
            assert!(!verify_proof(&root, id, Some(a), &q));
        }
        for (id, a) in &acc[30..] {
            let p = state.prove(id);
            assert!(verify_proof(&root, id, None, &p));
            assert!(!verify_proof(&root, id, Some(a), &p));
        }
        // a proof for one root does not verify against another
        let (id, a) = &acc[0];
        assert!(!verify_proof(
            &state_of(&acc[..31]).root(),
            id,
            Some(a),
            &state.prove(id)
        ));
    }

    #[test]
    fn a_present_account_cannot_be_proven_absent_by_relabelling_its_leaf() {
        // RFC-0004 §5: take the membership proof of `id` and claim its terminal leaf belongs to
        // another id with the same prefix. The verifier recomputes the leaf hash from the
        // LeafData, so the relabelled leaf no longer hashes to the root.
        let acc = accounts(20);
        let state = state_of(&acc);
        let root = state.root();
        for (id, _) in &acc {
            let p = state.prove(id);
            let mut forged = p.clone();
            let mut leaf = p.terminal.unwrap();
            leaf.id.0[31] ^= 1; // shares at least 255 bits with `id`, more than the depth
            forged.terminal = Some(leaf);
            assert!(!verify_proof(&root, id, None, &forged));
            // and the empty terminal cannot replace a leaf either
            let mut forged = p.clone();
            forged.terminal = None;
            assert!(!verify_proof(&root, id, None, &forged));
        }
    }

    #[test]
    fn proof_encoding_is_bounded_and_strict() {
        let p = StateProof {
            siblings: vec![Hash32([1; 32]); 257],
            terminal: None,
        };
        assert!(encode_to_vec(&p).is_err());
        let mut bytes = encode_to_vec(&StateProof {
            siblings: vec![Hash32([1; 32])],
            terminal: None,
        })
        .unwrap();
        *bytes.last_mut().unwrap() = 2;
        assert!(decode_exact::<StateProof>(&bytes).is_err());
        assert!(!verify_proof(
            &Hash32([0; 32]),
            &AccountId([0; 32]),
            None,
            &p
        ));
    }

    #[test]
    fn snapshot_encoding_is_canonical_and_rebuilds_the_tree() {
        let state = state_of(&accounts(4));
        let bytes = encode_to_vec(&state).unwrap();
        let back = decode_exact::<State>(&bytes).unwrap();
        assert_eq!(back, state);
        assert_eq!(back.root(), state.root());
        // swapping the first two entries (out of order) is rejected
        let entry_len = (bytes.len() - 4) / 4;
        let mut swapped = bytes[..4].to_vec();
        swapped.extend_from_slice(&bytes[4 + entry_len..4 + 2 * entry_len]);
        swapped.extend_from_slice(&bytes[4..4 + entry_len]);
        swapped.extend_from_slice(&bytes[4 + 2 * entry_len..]);
        assert!(decode_exact::<State>(&swapped).is_err());
    }

    #[test]
    fn random_batches_match_a_rebuild() {
        // many small blocks of updates and insertions, checked against a full rebuild
        let acc = accounts(120);
        let mut state = State::new();
        let mut seed = 5u64;
        let mut below = |n: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % n
        };
        for round in 0..30 {
            let mut o = Overlay::new(&state);
            for _ in 0..1 + below(8) {
                let (id, a) = &acc[below(acc.len())];
                let mut a = o.get(id).cloned().unwrap_or_else(|| a.clone());
                a.nonce = Nonce(round);
                o.put(*id, a);
            }
            let predicted = o.root();
            let ch = o.into_changes();
            state.apply(ch);
            assert_eq!(state.root(), predicted);
            assert_eq!(state.root_uncached(), predicted, "round {round}");
        }
    }
}
