# RFC-0005: Permissioned devnet network (version 1)

Status: Draft (M3). Transport decision: ADR-0013, from the comparison in
`docs/research/network-transport.md`. Depends on RFC-0001 (signature policies), RFC-0002
(transactions) and RFC-0003 (blocks). Implemented in `qorion-network`. Evaluated by EXP-007:
authentication and transport are cheap (H1, H2 and H4 accepted). Propagation and sync cost
more than execution alone, because of the durable append and of co-located nodes sharing a CPU
(H3 and H5 rejected). Per-peer limits (§6–§7) evaluated by EXP-008: they bound what one
malicious admitted peer costs.

## 1. Scope and fault model

A **permissioned devnet**: a fixed set of nodes, listed in a configuration file that all of
them share, exchanges transactions and blocks over authenticated, encrypted connections.
Exactly one node, the **authority**, produces blocks and seals each one with its key. The
others, the **followers**, validate, store and relay them.

The fault model is stated plainly because it is weak.

* **This is not consensus.** If the authority stops, the chain stops. If the authority signs
  two different blocks at one height (equivocation), followers can split. Followers detect and
  log a conflicting block, but they cannot resolve it. Byzantine fault tolerance is M4. Its
  quorum certificate takes the place of the seal: both are a structure stored next to the
  block, as RFC-0003 §2 anticipated.
* **A follower cannot forge chain content.**
  * Transactions are signed by their senders (RFC-0002).
  * Blocks are sealed by the authority (§5), and every receiver executes them in full.
  * A malicious admitted follower can withhold, delay or flood. Limits (§7) bound the cost of
    flooding to one connection's worth.
* **Outsiders cannot connect.** Only the configured keys are admitted (§3).
* No discovery, NAT traversal, open membership, fees or spam pricing.

## 2. Configuration and connections

```text
network file (text, one entry per line; '#' comments):
  authority <key-commitment hex>
  peer <key-commitment hex> <host:port> <public key file>
```

Every node, the authority included, is a `peer` line. A node finds itself by its own key
commitment. The public key files hold `PolicyPublicKey` encodings, and their policy must be
`HybridEd25519MlDsa65`. The file is a deployment parameter, not consensus. The chain itself is
fixed by the genesis file (RFC-0003), and its **genesis block id** is called `chain` below.

**One connection per pair.** A node dials every peer whose key commitment is greater (as
bytes) than its own, and accepts connections from peers whose commitment is smaller. It
redials after a failure, with backoff from 0.5 s up to 10 s. When a newly authenticated
connection arrives from a peer that already has one, the new one replaces the old: the old
one may be dead without having noticed yet.

## 3. Transport and peer authentication

**TLS.** TLS 1.3 over TCP (rustls, aws-lc-rs provider).
* Key-exchange groups: exactly `[X25519MLKEM768]`.
* ALPN: `qorion/1`.
* Both endpoints use an Ed25519 key generated at process start, presented as an RFC 7250 raw
  public key. The TLS client checks the server's handshake signature against that key and
  otherwise accepts it. TLS client authentication is not used. Neither TLS key identifies
  anyone. TLS requires them, and identity is established by the Hello.

**Hello.** The first frame in each direction:

```text
Hello      = version:u16 (= 1) | chain:[32] | role:u8 (0 = TLS client, 1 = TLS server)
           | key: bytes(≤ 4096) PolicyPublicKey | signature: bytes(≤ 8192) SignatureEnvelope
signed msg = H(p2p-auth, exporter | version | chain | role)       (RFC-0001 policy signature)
exporter   = TLS-Exporter("EXPERIMENTAL-QORION/p2p-auth/v1", no context, 32)   (RFC 8446 §7.5)
```

Each side sends its Hello as soon as the TLS handshake completes. Until the peer's Hello has
been verified, it sends nothing else and processes nothing else. Within 5 s it reads the
peer's Hello and checks, in order:

1. the frame type and length, and that the Hello decodes canonically;
2. `version = 1` and `chain` = its own genesis block id;
3. `role` is the opposite of its own;
4. the key commitment is a configured peer, and the encoded key equals the configured one;
5. on the dialling side, that it is the peer it dialled; on the accepting side, that this
   peer's commitment is smaller than its own (the dial rule);
6. `signature` verifies with `verify_with_policy` under `HybridEd25519MlDsa65`, over the
   message built from its **own** exporter.

Any failure closes the connection. Only after success does the connection expose message
I/O, tagged with the peer's commitment.

**Security argument (sketch).** Assumptions:
* the TLS 1.3 key schedule gives both endpoints of a session the same exporter value, and
  gives different sessions independent values;
* the session key is secret while X25519 or ML-KEM-768 holds;
* the strict hybrid signature is unforgeable while Ed25519 or ML-DSA-65 is (RFC-0001).

Then:

* **Authentication.** A verified Hello means the holder of the configured secret key signed
  this session's exporter. It was produced for this session, by that key holder, after the
  session's key exchange.
* **No relay (man in the middle).** An attacker in the middle runs two TLS sessions with
  different exporters. A Hello relayed from one fails step 6 in the other. This holds even
  against an attacker who can forge the ephemeral Ed25519 TLS keys, for example with a
  quantum computer. Such an attacker can complete both TLS handshakes but learns only the two
  Hellos, which are public data, because nothing else is sent before verification.
* **No reflection.** A node's own Hello sent back to it fails step 3.
* **No replay across sessions or chains.** The exporter is fresh per session, and `chain` is
  signed.
* **Identity binding.** The policy layer signs over the signer's key commitment (RFC-0001), so
  a signature cannot be presented as another key's. Both Hellos are bound to the same exporter,
  so both ends agree on which session they authenticated.

This is the channel-binding pattern of RFC 9266, in the spirit of TLS Exported Authenticators
(RFC 9261). It has not been reviewed outside this project, and the threat model lists it as a
gap until it is.

## 4. Frames and messages

```text
Frame = length:u32 | type:u8 | payload        length = 1 + payload length, ≤ the type's maximum
```

The receiver reads the 5-byte head, checks `type` and the type's maximum, and only then reads
the payload. Payloads are canonical encodings (ADR-0010), decoded with `decode_exact`. An
unknown type, an oversized frame or a payload that does not decode closes the connection.

| type | message | payload | maximum payload |
|---:|---|---|---:|
| 1 | Hello | §3 | 16 384 |
| 2 | Status | `height:u64 \| tip:[32]` (tip = id of the block at `height`) | 40 |
| 3 | Transaction | `SignedTransaction` (RFC-0002) | 49 152 |
| 4 | Block | `SealedBlock` (§5) | `max_block_bytes` + 16 384 |
| 5 | GetBlocks | `from:u64 \| count:u16` (1 ≤ count ≤ 16) | 10 |

* **Status** follows the Hello, is sent again after every block the node adds, and every
  10 s otherwise. A connection with nothing received for 30 s is closed.
* **GetBlocks** is answered with up to `count` Block frames, for heights `from`, `from + 1`,
  …, as far as the responder has them. Fewer frames, or none, mean it has no more.

## 5. Sealed blocks

```text
seal        = SignatureEnvelope by the authority's key over H(block-seal, chain | block id)
SealedBlock = Block | seal: bytes(≤ 16 384) SignatureEnvelope
```

The authority builds a block from its mempool (§6), seals it, stores block and seal durably
together, applies it, and sends it to all peers. A node that receives a SealedBlock at its
height + 1 verifies the seal against the configured authority key under
`HybridEd25519MlDsa65`, imports the block with full validation (`execute_block`), stores block
and seal together, and announces its new height with Status.

**Blocks are pushed once, then pulled.** The authority pushes each block to every peer it is
connected to. Followers do not forward full blocks. A follower that missed a push (its link
to the authority was down, or it restarted) sees a greater height in some peer's Status and
requests the missing blocks from that peer (§4 GetBlocks), at most one request at a time.
In a full mesh, flooding would send each 1 MiB block to every follower n − 1 times. This way
it is sent once, plus one extra round trip on the repair path.
* **Below or at its height:** if the block id differs from the stored one, the node logs a
  conflicting sealed block (evidence of equivocation) and keeps its chain.
* **Above height + 1:** the node asks the sender for the missing range (§4 GetBlocks).
* **Seal does not verify:** the connection is closed.
* **Block fails validation:** the connection is closed. A correctly sealed invalid block means
  the authority is faulty, and the node does not follow it.

Seals are stored next to their blocks (`docs/development/storage.md`), so any node can serve
sync. An authority restarted from its own directory continues from its head.

## 6. Mempool

Each node keeps a mempool of at most 8 192 transactions. A Transaction message, or a
transaction handed to the node locally, is admitted if all of these hold:

* its id is not already in the mempool;
* no other transaction with the same sender and nonce is in the mempool. The first one seen
  wins. A sender therefore holds at most 16 places, one per nonce in the window. Without this
  rule one funded account could fill the mempool with variants of a single nonce (EXP-008);
* the sender exists, and `verify_signed` passes under the sender's current key;
* `nonce` lies in `[state nonce, state nonce + 16)`;
* `valid_until ≥ height + 1`.

An admitted transaction is relayed once to every peer except the one it came from. A rejected
one is dropped. It does not close the connection, because a valid transaction can
legitimately arrive before the block it depends on.

After each block, transactions that were included or are no longer admissible are removed.
The authority offers its mempool to `build_block` sorted by nonce, then by arrival, so that a
sender's consecutive transactions can share a block. When the mempool is full, new
transactions are dropped.

## 7. Limits

| limit | value |
|---|---|
| Hello deadline after TCP accept | 5 s (TLS handshake and Hello) |
| connections awaiting their Hello | 16 (more are closed at accept) |
| idle | 30 s without any frame |
| outbound queue per peer | 1 024 frames **and** 64 MiB. When either is exceeded, the peer is disconnected (a slow or stuck reader) |
| GetBlocks | served only while fewer than 16 maximum-size Block frames' worth of bytes are queued to that peer; otherwise ignored. The requester times out and asks again |
| inbound credit per peer | at most 4 MiB of received frames waiting to be processed (one frame is always allowed). Until the service has processed enough of them, the connection is not read |
| inbound rate per peer and type | token buckets, applied before a message is queued: |
| — Transaction | 2 000 per second, burst 1 024 |
| — Block | 200 per second, burst 32 |
| — GetBlocks | 4 per second, burst 4 |
| — Status | 100 per second, burst 100 |
| stale blocks | a Block at or below our height is compared (for `Conflict`) only with block ids held in memory: the last 256 blocks this process imported or produced. Otherwise it is dropped. Storage is never read for it |

**Backpressure, not loss.** A peer that exceeds its credit or a rate is not disconnected and
its messages are not dropped. The connection is simply not read until it is within its
limits again, so TCP pushes back on the sender. An honest peer can exceed a rate only by
relaying more than 2 000 transactions per second. That is more than six full blocks per
second, above what this devnet executes (EXP-007). If it does, its later messages, its blocks
included, wait behind its transactions.

**What this bounds.** Per malicious admitted peer:
* memory: at most its credit inbound and 64 MiB outbound;
* service work: at most its rates times the per-message cost. Transaction flood: 2 000
  signature verifications per second. Block flood: 200 seal checks or cheap drops per second.
  GetBlocks: one batch at a time, at most 4 per second;
* delay to other peers' messages: only what its queued credit costs to process.

It does not bound the number of malicious peers. Each one adds its own share, and the fault
model (§1) assumes configured operators. It also does not stop an unauthenticated host from
occupying the 16 handshake slots for up to 5 s at a time. That is an open item (§9).

## 8. Hash domains

* `p2p-auth` (`QORION/p2p-auth/v1`): the Hello's signed message.
* `block-seal` (`QORION/block-seal/v1`): the authority's seal.

Both are registered in `qorion-hashing` with the other domains. Neither input can be read as
a transaction or as a block header.

## 9. Open questions

* Quorum certificates (M4) in place of the seal, and an authority set in genesis rather than in
  a deployment file.
* Peer scoring: disconnecting or banning peers that send invalid signatures. Today that is
  bounded by rate, not punished (§6, §7).
* Unauthenticated hosts occupying the 16 handshake slots (slowloris). A source-address
  allowlist taken from the network file is a candidate.
* Light-client proof transport (RFC-0004 proofs).
* QUIC (ADR-0013) if TCP measurably limits propagation.
