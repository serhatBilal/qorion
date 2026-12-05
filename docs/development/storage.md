# Node storage and crash recovery (M2)

Implementation: `crates/qorion-storage` (files), `crates/qorion-node` (recovery, production,
import). Decision record: ADR-0012. Not consensus: two nodes may store differently; only blocks
and state roots must agree.

## Files

```text
<dir>/genesis.bin                 record("QGEN", Genesis encoding)
<dir>/blocks.log                  record("QBK2", StoredBlock)*, the i-th holds height i + 1
       StoredBlock = Block encoding | certificate: bytes(≤ 65 536)
                     (empty on a single node; the authority's seal on the devnet, RFC-0005 §5)
<dir>/snapshot-<height:020>.bin   record("QSNP", height:u64 | block_id:[32] | State snapshot)

record(magic, p) = magic:[4] | len:u32 | header_check:[4] | p | check:[32]
header_check     = first 4 bytes of H(storage-record, "header" || magic || len)
check            = H(storage-record, magic || len || header_check || p)
```

The checks detect accidental damage. They are **not** authentication: anyone who can write the
files can recompute them. Blocks read back are re-validated in full on replay; a snapshot is
used only if its block id and state root match the stored block at its height.

## Write path

1. Build the block (`produce`) or validate it (`import`) against the in-memory state.
2. Append the record (block and certificate together) to `blocks.log` and `sync_data`.
   **The block is committed when this returns.** Logs written before the certificate was
   added (`QBLK` records) are reported as corrupt rather than misread; re-create them from
   their genesis file.
3. Apply the changes in memory.
4. Every `snapshot_interval` blocks: write the snapshot to `*.tmp`, `sync_all`, rename, sync
   the directory; delete all but the newest two snapshots.

Genesis is written the same way (temporary file, sync, rename, directory sync), after an empty
`blocks.log` exists. A store exists once `genesis.bin` does.

## Recovery (`Node::open`)

1. Delete leftover `*.tmp` files (interrupted genesis or snapshot writes).
2. Scan `blocks.log`:
   * a record that is incomplete at the end of the file, a complete **last** record whose check
     fails, or trailing zero bytes: a torn write. The log is truncated to the last good record
     and the number of bytes cut is reported;
   * any other failure (damage followed by more data, or a bad header followed by non-zero
     bytes): `Corrupt`. Opening fails; nothing is dropped silently. The header check makes a
     damaged length field detectable, so it cannot pass for a record running past the end of
     the file.
3. Rebuild the genesis block and state from `genesis.bin`.
4. Take the newest snapshot that decodes, is not ahead of the log and matches the stored
   block. Others are reported as skipped. With none usable, start from genesis.
5. Replay every later block with `apply_block`, which validates it in full.

## What is tested, and what is not

| scenario | test |
|---|---|
| reopen: newest snapshot + replay; snapshots pruned to two | `reopen_uses_the_newest_snapshot_and_replays_the_rest` |
| torn last write cut at **every byte** of the last record; trailing zeros; damaged last payload | `a_torn_last_write_is_cut_off_at_every_byte` |
| damage in the middle (payload, length, magic): reported, not dropped | `damage_in_the_middle_of_the_log_is_reported_not_dropped` |
| damaged newest snapshot, both damaged, snapshot ahead of the log, another chain's snapshot | `unusable_snapshots_fall_back_to_older_ones_or_genesis` |
| interrupted snapshot write (`*.tmp` left) | `interrupted_snapshot_writes_leave_no_trace` |
| invalid import stores nothing | `an_invalid_import_stores_nothing` |
| every single-bit flip and every prefix of a record | `frame::tests` |
| **process crash**: the `qorion load` producer killed with SIGKILL 10 times at varying delays; after each kill the chain opens, replays from genesis to the same state, conserves supply, heights never decrease | `qorion-cli/tests/cli.rs::repeated_sigkill_during_block_production_recovers` |

Mutation check: (1) treating a bad header as a torn tail, (2) skipping the snapshot
consistency check, and (3) skipping the truncation each make one of these tests fail.

**Not tested: power loss and kernel crashes.** SIGKILL kills the process, but data already
handed to `write` survives in the page cache, so it exercises interrupted sequences of
operations, not lost or reordered disk writes. The torn-write tests construct such files by
hand instead. Real power-loss testing needs fault injection below the file system (for example
`dm-flakey`, or a virtual machine that is reset mid-write). That requires root and is a
follow-up. The design relies on `fsync` semantics as documented for Linux ext4/xfs. A rename
is assumed atomic and durable after the directory `fsync`.

## Limits

* The whole log is read into memory on open, and the index of block offsets is kept in memory.
  That is fine at devnet scale and must be revisited for long chains (ADR-0012).
* Replay after a crash costs up to `snapshot_interval` blocks. A snapshot is the full state,
  so its cost is O(accounts).
* No pruning of old blocks. There is one writer per directory, but no lock file enforces it
  yet.
