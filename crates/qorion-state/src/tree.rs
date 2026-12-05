//! Compressed binary sparse Merkle tree keyed by account id (RFC-0004 §4).
//!
//! Nodes are immutable and shared through `Arc`; an update copies only the paths of the
//! changed keys. One recursive pass over the sorted changes hashes every touched node once.

use std::sync::{Arc, LazyLock};

use qorion_hashing::{Domain, Hash32, hash};

/// Key length in bits.
pub(crate) const KEY_BITS: usize = 256;

/// A leaf to insert or replace: `(key, leaf hash)`.
pub(crate) type Item = ([u8; 32], Hash32);

static EMPTY: LazyLock<Hash32> = LazyLock::new(|| hash(Domain::StateEmpty, &[]));

/// `H(state-empty, "")`: the root of the empty state.
pub(crate) fn empty() -> Hash32 {
    *EMPTY
}

/// `H(state-node, left || right)`.
pub(crate) fn node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    hash(Domain::StateNode, &[left.as_bytes(), right.as_bytes()])
}

/// Bit `depth` of `key`, bit 0 being the most significant bit of byte 0.
pub(crate) fn bit(key: &[u8; 32], depth: usize) -> bool {
    let Some(byte) = key.get(depth / 8) else {
        return false;
    };
    let shift = u32::try_from(depth % 8).unwrap_or(0);
    byte.wrapping_shl(shift) & 0x80 != 0
}

#[derive(Clone, Default)]
pub(crate) enum Node {
    #[default]
    Empty,
    Leaf(Arc<Leaf>),
    Internal(Arc<Internal>),
}

pub(crate) struct Leaf {
    pub(crate) key: [u8; 32],
    hash: Hash32,
}

pub(crate) struct Internal {
    left: Node,
    right: Node,
    hash: Hash32,
}

/// Prints only the hash (a full tree can have millions of nodes).
impl core::fmt::Debug for Node {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Node({:?})", self.hash())
    }
}

impl Node {
    pub(crate) fn hash(&self) -> Hash32 {
        match self {
            Self::Empty => empty(),
            Self::Leaf(l) => l.hash,
            Self::Internal(n) => n.hash,
        }
    }

    fn leaf(item: &Item) -> Self {
        Self::Leaf(Arc::new(Leaf {
            key: item.0,
            hash: item.1,
        }))
    }
}

/// The parent of two subtrees, keeping the tree canonical: a subtree holding one leaf is that
/// leaf (so an empty sibling lifts it), and two empty subtrees are empty.
///
/// Without deletions the first three arms are never taken (`build` turns a single item into a
/// leaf before splitting, and subtrees only grow); they keep the tree canonical if deletions
/// are ever added. Mutation testing confirms they are unreachable today.
fn combine(left: Node, right: Node) -> Node {
    match (&left, &right) {
        (Node::Empty, Node::Empty) => Node::Empty,
        (Node::Empty, Node::Leaf(_)) => right,
        (Node::Leaf(_), Node::Empty) => left,
        _ => {
            let hash = node_hash(&left.hash(), &right.hash());
            Node::Internal(Arc::new(Internal { left, right, hash }))
        }
    }
}

/// Split sorted items by bit `depth`: (bit 0, bit 1).
fn split(depth: usize, items: &[Item]) -> (&[Item], &[Item]) {
    let i = items.partition_point(|(k, _)| !bit(k, depth));
    items.split_at_checked(i).unwrap_or((items, &[]))
}

/// The tree of `items` (sorted ascending, distinct keys sharing their first `depth` bits).
pub(crate) fn build(depth: usize, items: &[Item]) -> Node {
    match items {
        [] => Node::Empty,
        [item] => Node::leaf(item),
        // distinct keys always split before depth 256; stop rather than recurse forever
        [.., last] if depth >= KEY_BITS => Node::leaf(last),
        _ => {
            let (l, r) = split(depth, items);
            let next = depth.saturating_add(1);
            combine(build(next, l), build(next, r))
        }
    }
}

/// `node` (at `depth`) with `changes` inserted or replacing leaves of the same key. `changes`
/// are sorted ascending with distinct keys, all under `node`'s prefix.
pub(crate) fn update(node: &Node, depth: usize, changes: &[Item]) -> Node {
    if changes.is_empty() {
        return node.clone();
    }
    match node {
        Node::Empty => build(depth, changes),
        Node::Leaf(leaf) => {
            let at = changes.partition_point(|(k, _)| *k < leaf.key);
            let replaced = changes.get(at).is_some_and(|(k, _)| *k == leaf.key);
            if replaced {
                build(depth, changes)
            } else {
                let (before, after) = changes.split_at_checked(at).unwrap_or((changes, &[]));
                let mut merged = Vec::with_capacity(changes.len().saturating_add(1));
                merged.extend_from_slice(before);
                merged.push((leaf.key, leaf.hash));
                merged.extend_from_slice(after);
                build(depth, &merged)
            }
        }
        Node::Internal(n) => {
            if depth >= KEY_BITS {
                return node.clone(); // unreachable in a tree built by this module
            }
            let (l, r) = split(depth, changes);
            let next = depth.saturating_add(1);
            combine(update(&n.left, next, l), update(&n.right, next, r))
        }
    }
}

/// The sibling hashes on the path to `key`, from the root down, and the key of the leaf the
/// path ends in (`None` if it ends in an empty subtree).
pub(crate) fn path(root: &Node, key: &[u8; 32]) -> (Vec<Hash32>, Option<[u8; 32]>) {
    let mut siblings = Vec::new();
    let mut node = root;
    loop {
        match node {
            Node::Empty => return (siblings, None),
            Node::Leaf(l) => return (siblings, Some(l.key)),
            Node::Internal(n) => {
                if bit(key, siblings.len()) {
                    siblings.push(n.left.hash());
                    node = &n.right;
                } else {
                    siblings.push(n.right.hash());
                    node = &n.left;
                }
            }
        }
    }
}

/// The root implied by a path: fold `terminal` up through `siblings` along `key`'s bits.
pub(crate) fn fold_path(key: &[u8; 32], terminal: Hash32, siblings: &[Hash32]) -> Hash32 {
    siblings
        .iter()
        .enumerate()
        .rev()
        .fold(terminal, |acc, (depth, sib)| {
            if bit(key, depth) {
                node_hash(sib, &acc)
            } else {
                node_hash(&acc, sib)
            }
        })
}

/// Whether `a` and `b` agree in their first `bits` bits.
pub(crate) fn shares_prefix(a: &[u8; 32], b: &[u8; 32], bits: usize) -> bool {
    (0..bits.min(KEY_BITS)).all(|d| bit(a, d) == bit(b, d))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn key(first: u8, last: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = first;
        k[31] = last;
        k
    }

    #[test]
    fn bits_are_msb_first() {
        let k = key(0b1010_0000, 1);
        assert!(bit(&k, 0) && !bit(&k, 1) && bit(&k, 2) && !bit(&k, 3));
        assert!(bit(&k, 255) && !bit(&k, 254));
        assert!(!bit(&k, 256));
    }

    #[test]
    fn single_leaf_is_lifted_and_update_matches_build() {
        let h = |b: u8| hash(Domain::StateLeaf, &[&[b]]);
        let a = (key(0x00, 0), h(1));
        let b = (key(0x80, 0), h(2));
        let c = (key(0x81, 0), h(3)); // shares 7 bits with b
        assert_eq!(build(0, &[a]).hash(), a.1);
        assert_eq!(
            build(0, &[a, b]).hash(),
            node_hash(&a.1, &b.1),
            "two leaves differing in bit 0"
        );
        // b and c split at bit 7: six internal nodes with an empty sibling above them
        let mut bc = node_hash(&b.1, &c.1);
        for _ in 1..7 {
            bc = node_hash(&bc, &empty());
        }
        assert_eq!(build(0, &[a, b, c]).hash(), node_hash(&a.1, &bc));
        // incremental insertion in any order gives the same tree
        let t = update(&update(&build(0, &[c]), 0, &[a]), 0, &[b]);
        assert_eq!(t.hash(), build(0, &[a, b, c]).hash());
        // replacing a leaf
        let c2 = (c.0, h(9));
        assert_eq!(update(&t, 0, &[c2]).hash(), build(0, &[a, b, c2]).hash());
    }
}
