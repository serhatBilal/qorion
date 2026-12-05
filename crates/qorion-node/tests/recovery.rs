//! Crash-recovery tests of the single-node chain: persistence, torn tail writes at every byte
//! of the last record, damage in the middle of the log, unusable snapshots, interrupted
//! snapshot writes and rejected imports. (Process kills are tested in `qorion-cli`.)

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    missing_docs
)]

use std::fs;
use std::path::{Path, PathBuf};

use qorion_crypto::{PolicySecretKey, PolicySigner, SignaturePolicy};
use qorion_crypto_provider_rust::RustCryptoProvider;
use qorion_node::{Node, NodeConfig, NodeError};
use qorion_primitives::{AccountId, Amount, ChainId, Height, Nonce};
use qorion_runtime::{ChainParams, Genesis, GenesisAccount};
use qorion_state::State;
use qorion_storage::StorageError;
use qorion_transaction::{Payload, SignedTransaction, TX_VERSION, TransactionBody};

const P: RustCryptoProvider = RustCryptoProvider;
const PARAMS: ChainParams = ChainParams {
    chain_id: ChainId(5),
    allow_experimental: false,
    max_block_bytes: 1 << 20,
};
const CFG: NodeConfig = NodeConfig {
    snapshot_interval: 10,
};

struct Fixture {
    alice: PolicySigner,
    bob: PolicySigner,
    genesis: Genesis,
}

fn signer() -> PolicySigner {
    let (sk, pk) = PolicySecretKey::generate(&P, SignaturePolicy::Ed25519).unwrap();
    PolicySigner::new(&P, &sk, &pk).unwrap()
}

impl Fixture {
    fn new() -> Self {
        let (alice, bob) = (signer(), signer());
        let genesis = Genesis {
            params: PARAMS,
            accounts: [&alice, &bob]
                .iter()
                .map(|s| GenesisAccount {
                    key: s.public_key().clone(),
                    balance: Amount(1_000_000),
                })
                .collect(),
        };
        Self {
            alice,
            bob,
            genesis,
        }
    }
    fn pay(&self, nonce: u64) -> SignedTransaction {
        TransactionBody {
            version: TX_VERSION,
            chain_id: PARAMS.chain_id,
            sender: AccountId::of(self.alice.public_key()),
            policy: SignaturePolicy::Ed25519,
            nonce: Nonce(nonce),
            valid_until: Height(u64::MAX),
            payload: Payload::Transfer {
                recipient: AccountId::of(self.bob.public_key()),
                amount: Amount(u128::from(nonce) + 1),
            },
        }
        .sign(&self.alice)
        .unwrap()
    }
    /// A chain of `n` blocks (one transfer each) in `dir`; returns the state after each
    /// height (index = height).
    fn chain(&self, dir: &Path, n: u64) -> Vec<State> {
        let mut node = Node::init(dir, &self.genesis, P, CFG).unwrap();
        let mut states = vec![node.state().clone()];
        for i in 0..n {
            let (_, rejected) = node.produce([self.pay(i)]).unwrap();
            assert!(rejected.is_empty());
            states.push(node.state().clone());
        }
        states
    }
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("qorion-recovery-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    d
}

fn copy_dir(from: &Path, to: &Path) {
    let _ = fs::remove_dir_all(to);
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

fn open(dir: &Path) -> Result<(Node<RustCryptoProvider>, qorion_node::OpenReport), NodeError> {
    Node::open(dir, P, CFG)
}

#[test]
fn reopen_uses_the_newest_snapshot_and_replays_the_rest() {
    let f = Fixture::new();
    let dir = tmpdir("reopen");
    let states = f.chain(&dir, 25);
    let (mut node, report) = open(&dir).unwrap();
    assert_eq!(node.head().height, Height(25));
    assert_eq!(node.state(), &states[25]);
    assert_eq!(report.snapshot_used, Some(20));
    assert_eq!(report.replayed, 5);
    assert!(report.snapshots_skipped.is_empty());
    assert!(node.verify_from_genesis().unwrap());
    // only the newest two snapshots are kept
    let snaps: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_str()
                .unwrap()
                .starts_with("snapshot-")
        })
        .collect();
    assert_eq!(snaps.len(), 2);
    // the chain continues after reopening
    node.produce([f.pay(25)]).unwrap();
    drop(node);
    let (node, _) = open(&dir).unwrap();
    assert_eq!(node.head().height, Height(26));
    // init on an existing store is refused
    assert!(matches!(
        Node::init(&dir, &f.genesis, P, CFG),
        Err(NodeError::Storage(StorageError::AlreadyExists))
    ));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_torn_last_write_is_cut_off_at_every_byte() {
    let f = Fixture::new();
    let dir = tmpdir("torn-src");
    let states = f.chain(&dir, 13);
    let log = fs::read(dir.join("blocks.log")).unwrap();
    // the last record's start: reopen with one block less to learn the length
    let last_len = {
        let d = tmpdir("torn-len");
        let n = f.chain(&d, 12);
        drop(n);
        let l = fs::read(d.join("blocks.log")).unwrap().len();
        fs::remove_dir_all(&d).unwrap();
        log.len() - l
    };
    let start = log.len() - last_len;
    let work = tmpdir("torn-work");
    for cut in start..log.len() {
        copy_dir(&dir, &work);
        fs::write(work.join("blocks.log"), &log[..cut]).unwrap();
        let (node, report) = open(&work).unwrap();
        assert_eq!(node.head().height, Height(12), "cut at {cut}");
        assert_eq!(node.state(), &states[12]);
        assert_eq!(report.recovery.truncated_bytes, (cut - start) as u64);
        // the repaired log accepts the next block again
        drop(node);
        let (mut node, report) = open(&work).unwrap();
        assert_eq!(report.recovery.truncated_bytes, 0);
        node.produce([f.pay(12)]).unwrap();
    }
    // trailing zeros after a complete log (size extended before data reached the disk)
    copy_dir(&dir, &work);
    let mut zeros = log.clone();
    zeros.extend_from_slice(&[0u8; 300]);
    fs::write(work.join("blocks.log"), &zeros).unwrap();
    let (node, report) = open(&work).unwrap();
    assert_eq!(node.head().height, Height(13));
    assert_eq!(report.recovery.truncated_bytes, 300);
    // a complete last record with a damaged payload is a torn write too
    copy_dir(&dir, &work);
    let mut damaged = log.clone();
    let i = log.len() - 40;
    damaged[i] ^= 1;
    fs::write(work.join("blocks.log"), &damaged).unwrap();
    let (node, _) = open(&work).unwrap();
    assert_eq!(node.head().height, Height(12));
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&work).unwrap();
}

#[test]
fn damage_in_the_middle_of_the_log_is_reported_not_dropped() {
    let f = Fixture::new();
    let dir = tmpdir("mid");
    f.chain(&dir, 6);
    let log = fs::read(dir.join("blocks.log")).unwrap();
    let rec = log.len() / 6;
    // a payload byte, a length byte and a magic byte of the second record
    for off in [rec + 60, rec + 5, rec] {
        let mut m = log.clone();
        m[off] ^= 0x04;
        fs::write(dir.join("blocks.log"), &m).unwrap();
        assert!(
            matches!(
                open(&dir),
                Err(NodeError::Storage(StorageError::Corrupt { .. }))
            ),
            "offset {off}"
        );
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn unusable_snapshots_fall_back_to_older_ones_or_genesis() {
    let f = Fixture::new();
    let dir = tmpdir("snap");
    let states = f.chain(&dir, 25); // snapshots at 10 and 20
    let snap = |h: u64| dir.join(format!("snapshot-{h:020}.bin"));
    // newest damaged: start from 10
    let mut s20 = fs::read(snap(20)).unwrap();
    let mid = s20.len() / 2;
    s20[mid] ^= 1;
    fs::write(snap(20), &s20).unwrap();
    let (node, report) = open(&dir).unwrap();
    assert_eq!(report.snapshot_used, Some(10));
    assert_eq!(report.snapshots_skipped, vec![20]);
    assert_eq!(report.replayed, 15);
    assert_eq!(node.state(), &states[25]);
    drop(node);
    // both damaged: replay from genesis
    let mut s10 = fs::read(snap(10)).unwrap();
    let last = s10.len() - 1;
    s10[last] ^= 1;
    fs::write(snap(10), &s10).unwrap();
    let (node, report) = open(&dir).unwrap();
    assert_eq!(report.snapshot_used, None);
    assert_eq!(report.replayed, 25);
    assert_eq!(node.state(), &states[25]);
    fs::remove_dir_all(&dir).unwrap();

    // a snapshot ahead of the log (log cut back after the snapshot was written) is skipped
    let dir = tmpdir("snap-ahead");
    let states = f.chain(&dir, 20);
    let log = fs::read(dir.join("blocks.log")).unwrap();
    let keep = log.len() / 20 * 15; // records have equal size here
    fs::write(dir.join("blocks.log"), &log[..keep]).unwrap();
    let (node, report) = open(&dir).unwrap();
    assert_eq!(report.snapshots_skipped, vec![20]);
    assert_eq!(report.snapshot_used, Some(10));
    assert_eq!(node.head().height, Height(15));
    assert_eq!(node.state(), &states[15]);
    fs::remove_dir_all(&dir).unwrap();

    // a valid-looking snapshot of another chain's state is rejected by the root check
    let dir = tmpdir("snap-foreign");
    f.chain(&dir, 10);
    let other = tmpdir("snap-foreign-2");
    Fixture::new().chain(&other, 10);
    fs::copy(
        other.join("snapshot-00000000000000000010.bin"),
        dir.join("snapshot-00000000000000000010.bin"),
    )
    .unwrap();
    let (_, report) = open(&dir).unwrap();
    assert_eq!(report.snapshots_skipped, vec![10]);
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&other).unwrap();
}

#[test]
fn interrupted_snapshot_writes_leave_no_trace() {
    let f = Fixture::new();
    let dir = tmpdir("tmpfile");
    let states = f.chain(&dir, 12);
    // a crash between creating the temporary file and renaming it
    fs::write(
        dir.join("snapshot-00000000000000000012.bin.tmp"),
        b"partial",
    )
    .unwrap();
    let (node, report) = open(&dir).unwrap();
    assert_eq!(report.recovery.removed_temporary_files, 1);
    assert_eq!(report.snapshot_used, Some(10));
    assert_eq!(node.state(), &states[12]);
    assert!(!dir.join("snapshot-00000000000000000012.bin.tmp").exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_invalid_import_stores_nothing() {
    let f = Fixture::new();
    let (a, b) = (tmpdir("import-a"), tmpdir("import-b"));
    f.chain(&a, 3);
    let mut src = open(&a).unwrap().0;
    let mut dst = Node::init(&b, &f.genesis, P, CFG).unwrap();
    for h in 1..=3 {
        dst.import(&src.block(h).unwrap()).unwrap();
    }
    assert_eq!(dst.state(), src.state());
    // a block with a wrong state root
    src.produce([f.pay(3)]).unwrap();
    let mut bad = src.block(4).unwrap();
    bad.header.state_root.0[0] ^= 1;
    assert!(matches!(dst.import(&bad), Err(NodeError::InvalidBlock(_))));
    drop(dst);
    let (dst, _) = open(&b).unwrap();
    assert_eq!(dst.head().height, Height(3));
    fs::remove_dir_all(&a).unwrap();
    fs::remove_dir_all(&b).unwrap();
}

#[test]
fn certificates_are_stored_with_their_blocks_and_survive_reopen() {
    let f = Fixture::new();
    let (a, b) = (tmpdir("cert-a"), tmpdir("cert-b"));
    let mut src = Node::init(&a, &f.genesis, P, CFG).unwrap();
    let (block, cert, _) = src
        .produce_certified([f.pay(0)], |b| {
            Ok::<_, String>(b.header.id().unwrap().0.to_vec())
        })
        .unwrap();
    assert_eq!(cert, block.header.id().unwrap().0.to_vec());
    // a failing certificate callback stores nothing
    let failed = src.produce_certified([f.pay(1)], |_| Err::<Vec<u8>, _>("no key"));
    assert!(matches!(failed, Err(NodeError::Certificate(_))));
    assert_eq!(src.head().height, Height(1));
    // a certificate over the limit is refused by the store
    let big = vec![0u8; qorion_storage::MAX_CERTIFICATE_BYTES + 1];
    assert!(matches!(
        src.produce_certified([f.pay(1)], |_| Ok::<_, String>(big.clone())),
        Err(NodeError::Storage(StorageError::TooLarge))
    ));
    drop(src);
    let mut src = open(&a).unwrap().0;
    assert_eq!(src.head().height, Height(1));
    assert_eq!(
        src.block_with_certificate(1).unwrap(),
        (block.clone(), cert.clone())
    );
    // imported with its certificate on another node
    let mut dst = Node::init(&b, &f.genesis, P, CFG).unwrap();
    dst.import_certified(&block, &cert).unwrap();
    drop(dst);
    let mut dst = open(&b).unwrap().0;
    assert_eq!(dst.block_with_certificate(1).unwrap().1, cert);
    fs::remove_dir_all(&a).unwrap();
    fs::remove_dir_all(&b).unwrap();
}
