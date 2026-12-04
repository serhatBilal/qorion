#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use super::*;

fn leaves(n: usize) -> Vec<Hash32> {
    (0..n)
        .map(|i| leaf_hash(&(i as u32).to_be_bytes()))
        .collect()
}

/// Independent reference: RFC 9162 MTH written directly from the definition, recursively
/// on index ranges with k computed by a loop.
fn reference(l: &[Hash32]) -> Hash32 {
    match l.len() {
        0 => empty_root(),
        1 => l[0],
        n => {
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            node(&reference(&l[..k]), &reference(&l[k..]))
        }
    }
}

#[test]
fn split_is_largest_power_of_two_below() {
    for (n, k) in [(2, 1), (3, 2), (4, 2), (5, 4), (8, 4), (9, 8), (1000, 512)] {
        assert_eq!(split(n), k, "n={n}");
    }
}

#[test]
fn root_matches_reference() {
    for n in 0..70 {
        assert_eq!(root(&leaves(n)), reference(&leaves(n)), "n={n}");
    }
}

#[test]
fn known_answer_three_leaves() {
    // Computed independently with Python hashlib (see docs/protocol/merkle.md):
    // leaves "a","b","c"; root = N(N(L(a),L(b)), L(c))
    let l: Vec<Hash32> = [b"a", b"b", b"c"].iter().map(|d| leaf_hash(*d)).collect();
    assert_eq!(format!("{:?}", root(&l)), format!("Hash32({KAT_ROOT_ABC})"));
    assert_eq!(
        format!("{:?}", empty_root()),
        format!("Hash32({KAT_EMPTY})")
    );
}

#[test]
fn every_inclusion_proof_verifies() {
    for n in 1..=40usize {
        let l = leaves(n);
        let r = root(&l);
        for i in 0..n {
            let p = inclusion_proof(&l, i).unwrap();
            assert!(
                verify_inclusion(i as u64, n as u64, &l[i], &p, &r),
                "n={n} i={i}"
            );
        }
        assert!(inclusion_proof(&l, n).is_none());
    }
}

#[test]
fn tampered_proofs_fail() {
    let n = 13;
    let l = leaves(n);
    let r = root(&l);
    for i in 0..n {
        let p = inclusion_proof(&l, i).unwrap();
        let ok = |idx: u64, size: u64, leaf: &Hash32, path: &[Hash32]| {
            verify_inclusion(idx, size, leaf, path, &r)
        };
        // wrong leaf, wrong index, wrong size, flipped path element, truncated/extended path
        assert!(!ok(i as u64, n as u64, &leaf_hash(b"x"), &p));
        assert!(!ok(((i + 1) % n) as u64, n as u64, &l[i], &p));
        // (a wrong `size` is not always detected: see `verify_inclusion`; tested below)
        assert!(!ok(i as u64, n as u64, &l[i], &p[..p.len() - 1]));
        let mut longer = p.clone();
        longer.push(l[0]);
        assert!(!ok(i as u64, n as u64, &l[i], &longer));
        for j in 0..p.len() {
            let mut q = p.clone();
            q[j].0[0] ^= 1;
            assert!(!ok(i as u64, n as u64, &l[i], &q));
        }
        assert!(!ok(n as u64, n as u64, &l[i], &p));
    }
}

#[test]
fn different_leaf_lists_have_different_roots() {
    // duplicating the last leaf (the Bitcoin CVE-2012-2459 shape) changes the root
    let mut l = leaves(3);
    let r3 = root(&l);
    l.push(l[2]);
    assert_ne!(root(&l), r3);
    // an interior node presented as a leaf does not reproduce the root of its children
    let l2 = leaves(2);
    assert_ne!(root(&[root(&l2)]), root(&l2[..1]));
}

const KAT_ROOT_ABC: &str = "5a5464c9eccb23a710f2088be4791a1ed41b5c676f5b96ad891308ca69415853";
const KAT_EMPTY: &str = "b268b668d95f591a7e4e7372d5a6cccd625f941fb3902471611d04da1d3d072d";

#[test]
fn size_is_not_bound_by_the_proof_alone() {
    // RFC 9162 property: in trees of 13 and 14 leaves, leaf 0 has the same audit-path shape,
    // so the 13-leaf proof also passes the shape check for size 14 against the 13-leaf root.
    // The verifier must take `size` from an authenticated source (the block header).
    let l = leaves(13);
    let p = inclusion_proof(&l, 0).unwrap();
    assert!(verify_inclusion(0, 14, &l[0], &p, &root(&l)));
    // but never against the 14-leaf root
    let l14 = leaves(14);
    assert!(!verify_inclusion(0, 14, &l[0], &p, &root(&l14)));
}
