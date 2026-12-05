# ADR-0013: Peer transport is TLS 1.3 over TCP (rustls), authenticated by QORION keys above TLS

Status: Accepted (M3, 2026-12-05). Approved by the maintainer after the comparison in
`docs/research/network-transport.md`. Protocol: `docs/rfc/RFC-0005-devnet-network.md`.

## Context
M3 adds a permissioned multi-node devnet. The architecture plan named libp2p. The comparison
found two problems with it. libp2p peer identities are classical only (Ed25519, RSA, secp256k1,
ECDSA). And libp2p exposes no TLS exporter, so a hybrid identity of ours cannot be bound to its
sessions. It would also add 178 crates (1.1 M lines of Rust) to the workspace.

## Options
1. rust-libp2p (TCP or QUIC, Noise or TLS, gossipsub).
2. QUIC with quinn + rustls on tokio, with our own message protocol.
3. **TCP + TLS 1.3 with rustls, blocking threads, with our own message protocol.**
4. TCP and a key exchange of our own design (rejected without measurement: no new
   cryptographic protocol where TLS 1.3 exists).

## Decision
Option 3.
* rustls 0.23.48, pinned exactly, `default-features = false`, features `aws_lc_rs` and `std`.
  This adds 5 crates to the workspace: rustls, rustls-webpki, rustls-pki-types, untrusted and
  once_cell. aws-lc-rs is already a dependency.
* TLS 1.3 only. X25519MLKEM768 is the only key-exchange group, so a classical-only peer is
  refused.
* A peer is admitted by a hybrid Ed25519 + ML-DSA-65 signature over the TLS exporter, sent as
  the first message (RFC-0005 §3). The TLS-level key is an ephemeral raw public key and proves
  nothing.
* No async runtime. Each peer gets one reader and one writer thread.
* Messages use the canonical codec, not Protobuf (no `protoc`).

## Consequences
* The authentication protocol of RFC-0005 §3 is ours. It follows the TLS exporter
  channel-binding pattern (RFC 9266), but it is unreviewed. It is listed as a gap in the
  threat model until an external review.
* `qorion-network` uses rustls's `dangerous()` verifier API. The connection type exposes no
  stream before the peer's first message is verified. Tests and fuzz targets cover the
  rejection paths.
* Thread-per-peer suits tens of peers. QUIC (option 2) is the documented path if an experiment
  shows TCP limiting propagation. The exporter binding carries over unchanged.
* No discovery, NAT traversal or open membership: peers come from a static configuration.
* No FIPS claim (the `fips` feature is not used). Nothing is claimed beyond the hybrid
  property: the session is secure while either X25519 or ML-KEM-768 holds, and admission
  holds while either Ed25519 or ML-DSA-65 is unforgeable.
