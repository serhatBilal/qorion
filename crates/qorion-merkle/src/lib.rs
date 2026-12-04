//! Binary Merkle trees (`docs/protocol/merkle.md`).
//!
//! The tree shape and the inclusion-proof algorithms are those of RFC 9162 (Certificate
//! Transparency 2.0, §2.1), with QORION's hash domains instead of the `0x00`/`0x01` prefixes:
//!
//! ```text
//! MTH([])      = H(MerkleEmpty, "")
//! MTH([l])     = l                                  (l is already a leaf hash)
//! MTH(L[0..n]) = H(MerkleNode, MTH(L[0..k]) || MTH(L[k..n])),  k = largest power of 2 < n
//! ```
//!
//! Leaves are hashed by the caller in the [`Domain::MerkleLeaf`] domain ([`leaf_hash`]), so a
//! leaf can never be confused with an interior node (the second-preimage problem of
//! unseparated trees). Unbalanced trees are split, never padded by duplicating the last
//! element, so two different leaf lists cannot have the same root (the Bitcoin CVE-2012-2459
//! duplication problem does not arise).

use qorion_hashing::{Domain, Hash32, hash};

/// `H(MerkleLeaf, data)`: the hash of one leaf's canonical encoding.
#[must_use]
pub fn leaf_hash(data: &[u8]) -> Hash32 {
    hash(Domain::MerkleLeaf, &[data])
}

fn node(left: &Hash32, right: &Hash32) -> Hash32 {
    hash(Domain::MerkleNode, &[left.as_bytes(), right.as_bytes()])
}

/// The root of an empty tree.
#[must_use]
pub fn empty_root() -> Hash32 {
    hash(Domain::MerkleEmpty, &[])
}

/// Largest power of two strictly less than `n` (`n >= 2`).
fn split(n: usize) -> usize {
    n.next_power_of_two() >> 1
}

fn mth(leaves: &[Hash32]) -> Hash32 {
    match leaves {
        [] => empty_root(),
        [l] => *l,
        _ => {
            let (a, b) = leaves.split_at(split(leaves.len()));
            node(&mth(a), &mth(b))
        }
    }
}

/// The Merkle root of `leaves` (leaf hashes, in order).
#[must_use]
pub fn root(leaves: &[Hash32]) -> Hash32 {
    mth(leaves)
}

/// The inclusion proof (audit path, leaf level first) for `leaves[index]`, or `None` if
/// `index` is out of range.
#[must_use]
pub fn inclusion_proof(leaves: &[Hash32], index: usize) -> Option<Vec<Hash32>> {
    if index >= leaves.len() {
        return None;
    }
    let (mut lo, mut hi, mut m) = (0usize, leaves.len(), index);
    // descend from the root, collecting siblings; reversed at the end (leaf level first)
    let mut siblings = Vec::new();
    while hi.saturating_sub(lo) > 1 {
        let n = hi.saturating_sub(lo);
        let k = split(n);
        let mid = lo.saturating_add(k);
        let (left, right) = (leaves.get(lo..mid)?, leaves.get(mid..hi)?);
        if m < k {
            siblings.push(mth(right));
            hi = mid;
        } else {
            siblings.push(mth(left));
            lo = mid;
            m = m.saturating_sub(k);
        }
    }
    siblings.reverse();
    Some(siblings)
}

/// Verify that `leaf` is at `index` in a tree of `size` leaves with root `root`
/// (RFC 9162 §2.1.3.2).
///
/// `root` and `size` must both come from an authenticated source (a block header): the
/// proof alone does not bind the tree size, since trees of different sizes can share the
/// same audit-path shape for a leaf.
#[must_use]
pub fn verify_inclusion(
    index: u64,
    size: u64,
    leaf: &Hash32,
    path: &[Hash32],
    root: &Hash32,
) -> bool {
    if index >= size {
        return false;
    }
    let (mut f, mut s) = (index, size.saturating_sub(1));
    let mut r = *leaf;
    for p in path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r == *root
}

#[cfg(test)]
mod tests;
