# Merkle trees

Status: M1. Implementation: `crates/qorion-merkle`.

Shape and proof algorithms of RFC 9162 §2.1 (Certificate Transparency 2.0), with QORION
hash domains (`docs/protocol/hashing.md`) instead of the `0x00`/`0x01` prefixes:

```text
MTH([])      = H(merkle-empty, "")
MTH([l])     = l                     where l = H(merkle-leaf, data)
MTH(L[0..n]) = H(merkle-node, MTH(L[0..k]) || MTH(L[k..n])),   k = largest power of 2 < n
```

* Leaves and nodes are in different domains: a node cannot be presented as a leaf.
* Unbalanced trees are split, never padded by duplicating an element: different leaf lists
  give different roots (no CVE-2012-2459-style ambiguity).
* Inclusion proofs: audit path, leaf level first (RFC 9162 §2.1.3.1); verification per
  §2.1.3.2. **The tree size and root must come from an authenticated source** (the block
  header): the proof alone does not bind the size (tested: leaf 0 of 13 and of 14 leaves).
* Consistency proofs (§2.1.4) are not implemented; no current use.

Known answers (Python `hashlib`): leaves `"a","b","c"` → root
`5a5464c9eccb23a710f2088be4791a1ed41b5c676f5b96ad891308ca69415853`; empty root
`b268b668d95f591a7e4e7372d5a6cccd625f941fb3902471611d04da1d3d072d`.
