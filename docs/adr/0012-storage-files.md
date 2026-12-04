# ADR-0012: Node storage as an append-only block log and state snapshots (no database yet)

Status: Accepted (M2, 2026-12-05).

## Context
M2 needs durable single-node storage and crash recovery. The architecture plan named RocksDB
as the candidate to evaluate. A node at this stage stores blocks in order, reads them back in
order (replay) or by height, and needs the current state, which fits in memory at devnet
scale.

## Options
1. RocksDB (`rocksdb` crate): mature LSM store. It brings a large C++ build dependency
   (compiler toolchain, longer builds, a C++ supply chain), its own recovery semantics and
   configuration surface, and it is not needed for sequential access.
2. Another embedded database (sled, redb, LMDB bindings): smaller, but each still adds a
   dependency and a format whose crash behaviour must be trusted rather than tested here.
3. **Plain files with the standard library**: an append-only log of checksummed block records
   plus atomic state snapshots (`docs/development/storage.md`).

## Decision
Option 3. Its crash behaviour is small enough to test exhaustively: every truncation point of
the last record, damage in the middle, interrupted snapshots, and repeated SIGKILL. It adds no
dependency (ADR-0009).

## Consequences
* The format and recovery code are ours and must be maintained; they are not consensus, so
  they can change without a protocol change.
* Revisit when one of these holds: the state no longer fits comfortably in memory; random
  access to historical state is needed (an API, M5); open time (reading the log) becomes
  material; or an incremental state commitment needs a node store. A database would then be
  evaluated by measurement (an EXP), with the same crash tests.
* Power-loss behaviour is assumed from `fsync` semantics, not tested (no fault injection yet).
