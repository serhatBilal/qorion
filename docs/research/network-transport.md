# Research: Peer-to-peer transport for M3 (comparison of 2026-12-05)

Status: **proposal, awaiting the maintainer's approval** of the dependency it recommends
(ADR-0009: large dependencies are compared and approved before they are added). Nothing in the
workspace depends on any of these crates yet. After approval, an ADR records the decision and an
RFC specifies the wire protocol.

Method: crate sources of the exact versions named below, read from the downloaded packages;
dependency trees from `cargo tree` (normal edges, Rust 1.97.1, resolved 2026-12-05); a
feasibility prototype for the recommended option. The comparison can be reproduced with
`network-transport/count-deps.sh`, and the prototype is in `network-transport/`. Nothing here
is an audit.

## 1. What M3 needs from a transport

M3 is a **permissioned** multi-node devnet: a fixed, configured set of peers (tens, not
thousands) exchanges transactions and blocks. There is no consensus yet (M4), and there is no
peer discovery, NAT traversal or open membership.

1. **Peer admission by QORION identity.** A peer is admitted if it proves possession of a
   configured hybrid Ed25519 + ML-DSA-65 key (RFC-0001), identified by its key commitment, as
   accounts are. The proof must not rest only on a classical signature.
2. **Post-quantum key exchange, no classical-only fallback.** X25519 + ML-KEM-768 hybrid. A
   peer that offers only classical groups is refused, so there is nothing to downgrade to.
3. **Bounded input before decoding.** Every message has a length limit checked before it is
   buffered and is decoded with the canonical codec (ADR-0010), which is already fuzzed.
4. **Architecture rule 4** (`docs/architecture/overview.md`): networking and any async runtime
   stay out of the consensus-critical crates. The network crate hands them decoded values.
5. **Small, auditable dependency set** (ADR-0009), testable in one process.

**What transport security protects here, and what it does not.** Transactions are already
hybrid-signed. Blocks will be authenticated in the protocol (M4), and the content is public.
So transport authentication does not protect the chain's integrity. It decides **who may
connect**: in a permissioned devnet, that bounds who can send load to a node, who sees its
traffic, and who can eclipse it. If peer authentication were classical, a future quantum
attacker could impersonate an admitted peer. It could not forge transactions or blocks.
Confidentiality matters little for public chain data, but the hybrid KEM costs nothing
measurable (§4). The PQ transport is therefore defence in depth and consistency with
RFC-0001, not the chain's main line of defence.

## 2. Options

* **(A) rust-libp2p** 0.57.1: the plan named it in `overview.md`. Transports: TCP or QUIC, with
  Noise or TLS, multiplexed by yamux. Also gossipsub, request-response and identify.
* **(B) QUIC with quinn** 0.11.12 + rustls 0.23.48 (aws-lc-rs provider) on tokio, with our own
  message protocol.
* **(C) TCP + TLS 1.3 with rustls** 0.23.48 (aws-lc-rs provider), blocking `std::net`, one
  thread per peer, with our own message protocol. No async runtime.
* **(D) TCP and a handshake of our own** composed from ML-KEM, X25519, HKDF and an AEAD.

(D) is rejected without measurement. It would put a new authenticated key-exchange protocol
in the critical path, which is the kind of design the project rules keep out (no cryptography
of our own where a vetted protocol exists). TLS 1.3 is analysed far more deeply than anything
we could write.

## 3. Findings from the sources

| | (A) libp2p | (B) quinn + rustls | (C) TCP + rustls |
|---|---|---|---|
| peer identity key types | Ed25519, RSA, secp256k1, ECDSA only (`libp2p-identity` 0.3.1 `Keypair`); **no PQ identity** | ours, above TLS | ours, above TLS |
| key exchange | TLS: `libp2p-tls` 0.7.0 prefers X25519MLKEM768 (aws-lc-rs default list; classical groups remain as fallback). Noise: `Noise_XX_25519_ChaChaPoly_SHA256`, classical only | X25519MLKEM768, can be the only group | X25519MLKEM768, can be the only group |
| TLS exporter (channel binding) | not exposed by `libp2p-tls`, `libp2p-quic` or `libp2p-noise` | `quinn::Connection::export_keying_material` | `rustls::ConnectionCommon::export_keying_material` |
| gossip message authentication | gossipsub signs with the libp2p identity (classical) or not at all (`Anonymous`) | ours | ours |
| async runtime | tokio (or async-std) | tokio | none |
| also pulls in | `ring` 0.17 next to aws-lc-rs (two TLS crypto back ends), protobuf codecs, multiaddr/multihash | tokio, quinn-proto, quinn-udp | nothing beyond rustls's own crates |

rustls 0.23.48 also supports ML-DSA-44/65/87 handshake signatures with the aws-lc-rs provider.
A TLS signature is a single scheme, though, so the strict *hybrid* identity of RFC-0001 cannot
be carried in the TLS handshake itself. In (B) and (C) it is carried one layer up, bound to the
TLS session through the exporter (§5). In (A) that binding is not possible, because the exporter
is not exposed. The best (A) can do is sign over libp2p peer ids, which are classical keys, so
the identity would be only as strong as Ed25519.

## 4. Measurements

Machine and conditions as in EXP-001 to EXP-006: 12 threads, frequency not fixed (turbo on).
These are rough engineering numbers, not a registered experiment.

| | (A) libp2p | (B) quinn + rustls | (C) TCP + rustls |
|---|---:|---:|---:|
| crates in the dependency tree | 211 | 39 | 9 |
| crates **new to this workspace** (rest already locked) | 178 | 26 | **5** |
| lines of Rust in those new crates | 1.10 M | 295 k | **67 k** |
| clean debug build, standalone crate (aws-lc-sys included in all three) | 31.3 s | 16.1 s | 12.6 s |
| `target/` after that build | 955 MB | 274 MB | 142 MB |

(C) adds `rustls`, `rustls-webpki`, `rustls-pki-types`, `untrusted` and `once_cell`. The
licences are Apache-2.0, MIT and ISC, all allowed by `deny.toml`. `aws-lc-rs` 1.19.0 (the same
version), `aws-lc-sys`, `zeroize` and `subtle` are already in `Cargo.lock` through the AWS-LC
provider.

**Prototype (C)** (`network-transport/src/main.rs`, three runs of 500 connections each, client
and server in one process over loopback):

* TLS 1.3 negotiates `TLS13_AES_256_GCM_SHA384` with **X25519MLKEM768**, the only group offered.
* A client that offers only X25519 is refused (`NoKxGroupsInCommon` / `HandshakeFailure`).
* Each side presents a fresh Ed25519 key as an RFC 7250 raw public key, so no certificate
  generator is needed. The handshake signature is still checked against that key.
* Exporter outputs (`EXPERIMENTAL-QORION/p2p-auth/v1`, 32 bytes) are equal on both ends and
  distinct across all 500 connections.
* A full handshake plus a one-byte round trip takes **0.43 ms** median (p10 0.39, p90 0.49) on
  every run.
* The hybrid sign and verify of §5 add about 0.2 ms per side (EXP-001, AWS-LC: 124.7 µs + 72.4
  µs). A connection is therefore authenticated in under 1 ms. With a static peer set this
  happens once per peer per restart.

## 5. Recommendation: (C), with QORION authentication bound to the TLS exporter

**Transport.** TLS 1.3 only, over TCP, with rustls on the aws-lc-rs provider (already the
second crypto provider of the SDK). The key-exchange group list is exactly `[X25519MLKEM768]`.
Each connection uses a fresh Ed25519 raw public key. The TLS-level key proves nothing about
identity: it only lets rustls finish a standard handshake, and its signature is still checked.

**Peer authentication (application layer, before any other message).** Each side sends:

```text
Hello = version:u16 | chain:[32] | role:u8 (0 initiator, 1 responder) | PolicyPublicKey | signature
signed message = H(p2p-auth, exporter(32) | chain | role | PolicyPublicKey encoding)
```

Here `exporter` is the RFC 8446 §7.5 exporter with label `EXPERIMENTAL-QORION/p2p-auth/v1`,
`chain` is the genesis block id, and the signature is RFC-0001's strict hybrid. The receiver:

1. checks the frame length and decodes canonically;
2. checks `version` and `chain`, and that `role` is the opposite of its own;
3. checks the key commitment against its configured peer set;
4. verifies the hybrid signature over its own view of the exporter.

The connection is dropped on any failure, and no other message is read before success.

* **Binding.** A man in the middle terminates two TLS sessions with different exporters, so a
  Hello relayed from one session fails verification in the other.
* **Reflection.** The role byte stops a node's own Hello being reflected back to it.
* **Cross-chain.** The `chain` field stops a Hello being replayed between chains.

This is the same idea as channel binding with the TLS exporter (RFC 9266) and as TLS Exported
Authenticators (RFC 9261, which rustls does not implement). It is a protocol of ours all the
same, and the RFC must analyse it.

**Messages.** Frames of `length:u32 | type:u8 | payload`, with a per-type maximum checked
before buffering (a block frame at most the 1 MiB block limit plus its header). Payloads use
the canonical codec, not Protobuf, so `protoc` is not needed (`docs/development/setup.md`
anticipated it). Message types for M3: Hello, transaction, block, block request by height,
and status (height, tip id). Exact formats, limits and per-peer rate rules go into the RFC.

**Threads, not async.** One reader thread and one writer thread per peer, with bounded
channels to the node and read and write timeouts. Tens of peers are tens of threads. This keeps
tokio out of the workspace (rule 4 is satisfied by construction) and keeps tests deterministic
in one process.

**Why not (A).** It cannot meet requirement 1 (no PQ or hybrid identity, no exporter to bind
one to) without forking or extending `libp2p-identity`. Its main strengths (discovery, NAT
traversal, gossip over large meshes) are things a permissioned devnet of tens of nodes does not
need. It costs 178 new crates and 1.1 M lines, including a second TLS crypto back end (`ring`).

**Why not (B) now.** QUIC's advantages (no head-of-line blocking between streams, 0-RTT,
connection migration) matter on lossy links and at scale, not for a handful of long-lived peer
connections. It needs tokio and 26 new crates. (C)'s frame format and authentication carry
over to (B) unchanged, since quinn exposes the same exporter. If a later experiment shows TCP
limiting block propagation, moving costs only the transport module.

## 6. Risks and uncertainty

* **Custom certificate verifier.** (C) uses rustls's `dangerous()` API, because identity is
  checked above TLS, not by certificates. A bug there, such as reading a message before the
  Hello succeeds, would admit anyone. Mitigations:
  * the connection type does not expose a stream until authentication has returned the peer's
    key commitment;
  * tests cover a wrong key, a wrong chain, a reflected Hello, a relayed Hello (two sessions)
    and a classical-only client;
  * the Hello decoder and the frame reader get fuzz targets.
* **The authentication protocol is ours** (§5). It is small and follows a standard pattern,
  but it is unreviewed. The RFC states its security argument, and the threat model lists it
  as a gap until an external review.
* **Hybrid KEM security** is that of rustls and AWS-LC's X25519MLKEM768. We claim only the
  hybrid property (secure while either component holds). Nothing is quantum-proof, and no FIPS
  claim is made: the `fips` feature is not used.
* **Thread per peer** stops scaling at hundreds of peers. That is outside M3's permissioned
  scope, and (B) is the documented path.
* rustls is pre-1.0 (0.23.x). It is pinned exactly and upgraded deliberately, like the other
  crypto crates.

## 7. Decision requested

Approve adding **rustls 0.23.48** (`default-features = false`, features `aws_lc_rs` and `std`)
as a dependency of a new crate `qorion-network`. This brings 5 crates new to the workspace and
no async runtime. On approval:

1. ADR-0013 records this choice. `overview.md` and `setup.md` drop libp2p and protoc.
2. RFC-0005 specifies the transport, Hello, frames and limits, and its security argument, and
   EXP-007 registers its hypotheses (propagation latency, throughput of 1 MiB blocks between
   local nodes).
3. `qorion-network` is implemented as above, and then the multi-node devnet.

Alternatives the maintainer may prefer instead: (B) if QUIC is wanted from the start, or (A)
if libp2p compatibility matters more than a PQ identity. Each of those changes §5.
