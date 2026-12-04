//! One measurement job: a state of `n` accounts of one policy and a full block of transfers.

use std::io::Write as _;
use std::path::Path;
use std::time::Instant;

use qorion_bench_common::stats::{Summary, summarize};
use qorion_block::BlockHeader;
use qorion_codec::{decode_exact, encode_to_vec};
use qorion_crypto::{PolicyPublicKey, PolicySecretKey, PolicySigner, PublicKey, SignaturePolicy};
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_crypto_provider_rust::RustCryptoProvider;
use qorion_hashing::Hash32;
use qorion_primitives::{AccountId, Amount, ChainId, Height, Nonce};
use qorion_runtime::{ChainParams, build_block, execute_block, execute_tx};
use qorion_state::{Account, Overlay, State, entry_hash};
use qorion_transaction::{Payload, TX_VERSION, TransactionBody};
use serde::Serialize;

use crate::Profile;

pub const BLOCK_BYTES: u32 = 1 << 20;
const EMPTY_BLOCK: usize = 122;

#[derive(Debug, Serialize, serde::Deserialize, Clone)]
pub struct WorkerResult {
    pub policy: String,
    pub n: usize,
    pub transfers: usize,
    pub full_block: bool,
    pub changed_accounts: usize,
    pub reps: usize,
    /// Full recomputation (every account rehashed): `State::root_uncached`.
    pub root_full: Summary,
    /// `State::root` with the node's leaf cache (absent in runs before the cache existed).
    #[serde(default)]
    pub root_cached: Option<Summary>,
    pub exec_block: Summary,
    pub exec_no_root: Summary,
    pub leafcache_root: Summary,
    pub nodes_only: Summary,
    pub node_hash_ns: f64,
    pub model_incremental_ns: f64,
    pub snapshot_bytes: usize,
    pub predicted_snapshot_bytes: usize,
    pub snapshot_encode: Summary,
    pub snapshot_write_sync: Summary,
    pub snapshot_decode: Summary,
    pub rss_state_kib: Option<u64>,
    pub mem_bytes_per_account: Option<f64>,
}

/// Deterministic generator for filler key bytes (SplitMix64).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn rss_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = s.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4)
}

fn time<F: FnMut()>(reps: usize, mut f: F) -> (Summary, Vec<u64>) {
    f(); // warm-up
    let samples: Vec<u64> = (0..reps)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_nanos() as u64
        })
        .collect();
    (summarize(&samples).expect("samples"), samples)
}

fn signed_transfer_len(policy: SignaturePolicy) -> usize {
    match policy {
        SignaturePolicy::Ed25519 => 191,
        SignaturePolicy::MlDsa65 => 3436,
        _ => unreachable!("EXP-005 measures Ed25519 and ML-DSA-65"),
    }
}

pub fn run(
    policy: SignaturePolicy,
    n: usize,
    profile: &Profile,
    scratch: &Path,
) -> Result<WorkerResult, String> {
    let alg = policy.components()[0];
    let key_len = alg.sizes().public_key;
    let full = (BLOCK_BYTES as usize - EMPTY_BLOCK - 4) / signed_transfer_len(policy);
    let transfers = full.min(n / 2);
    let reps = if n >= 1_000_000 {
        profile.reps_large
    } else {
        profile.reps
    };

    // --- state: `transfers` real-key senders, the rest filler keys (random bytes)
    let rss0 = rss_kib();
    let senders: Vec<PolicySigner> = (0..transfers)
        .map(|_| {
            let (sk, pk) = PolicySecretKey::generate(&RustCryptoProvider, policy).expect("keygen");
            PolicySigner::new(&RustCryptoProvider, &sk, &pk).expect("signer")
        })
        .collect();
    let mut rng = Rng(0x0e5_0005 ^ n as u64);
    let mut state = State::new();
    {
        let mut o = Overlay::new(&state);
        for s in &senders {
            o.put(
                AccountId::of(s.public_key()),
                Account::new(s.public_key().clone(), Amount(1 << 40)),
            );
        }
        for _ in transfers..n {
            let pk = PolicyPublicKey::new(
                policy,
                vec![PublicKey::from_raw(alg, rng.bytes(key_len)).map_err(|e| e.to_string())?],
            )
            .map_err(|e| e.to_string())?;
            o.put(AccountId::of(&pk), Account::new(pk, Amount(1)));
        }
        let ch = o.into_changes();
        state.apply(ch);
    }
    assert_eq!(state.len(), n);
    let rss1 = rss_kib();

    // --- a full block: sender i pays a distinct filler account
    let sender_ids: Vec<AccountId> = senders
        .iter()
        .map(|s| AccountId::of(s.public_key()))
        .collect();
    let recipients: Vec<AccountId> = state
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| !sender_ids.contains(id))
        .take(transfers)
        .collect();
    let params = ChainParams {
        chain_id: ChainId(1),
        allow_experimental: false,
        max_block_bytes: BLOCK_BYTES,
    };
    let parent = BlockHeader {
        version: 1,
        chain_id: params.chain_id,
        height: Height(0),
        parent: Hash32([0; 32]),
        tx_count: 0,
        tx_root: qorion_block::tx_root(&[]).map_err(|e| e.to_string())?,
        state_root: state.root().map_err(|e| e.to_string())?,
    };
    let txs: Vec<_> = senders
        .iter()
        .zip(&recipients)
        .map(|(s, r)| {
            TransactionBody {
                version: TX_VERSION,
                chain_id: params.chain_id,
                sender: AccountId::of(s.public_key()),
                policy,
                nonce: Nonce(0),
                valid_until: Height(10),
                payload: Payload::Transfer {
                    recipient: *r,
                    amount: Amount(1),
                },
            }
            .sign(s)
            .expect("sign")
        })
        .collect();
    let built =
        build_block(&AwsLcProvider, &params, &state, &parent, txs).map_err(|e| e.to_string())?;
    if !built.rejected.is_empty() || built.block.txs.len() != transfers {
        return Err(format!(
            "block: {} included, {} rejected",
            built.block.txs.len(),
            built.rejected.len()
        ));
    }
    let block = built.block;
    let mut post = state.clone();
    post.apply(built.changes);
    let changed: Vec<AccountId> = sender_ids.iter().chain(&recipients).copied().collect();

    // --- (a) full root, block execution with and without it
    let (root_full, _) = time(reps, || {
        std::hint::black_box(state.root_uncached().expect("root"));
    });
    let (root_cached, _) = time(reps, || {
        std::hint::black_box(state.root().expect("root"));
    });
    let (exec_block, _) = time(reps, || {
        execute_block(&AwsLcProvider, &params, &state, &parent, &block).expect("valid");
    });
    let cfg = params.validation();
    let (exec_no_root, _) = time(reps, || {
        std::hint::black_box(block.to_bytes().expect("enc").len());
        std::hint::black_box(qorion_block::tx_root(&block.txs).expect("root"));
        let mut o = Overlay::new(&state);
        for tx in &block.txs {
            execute_tx(&AwsLcProvider, &cfg, &mut o, Height(1), tx).expect("valid");
        }
        std::hint::black_box(o.into_changes());
    });

    // --- (b) leaf cache: rehash only changed accounts, recompute interior nodes
    let ids: Vec<AccountId> = state.iter().map(|(id, _)| *id).collect();
    let leaves0: Vec<Hash32> = state
        .iter()
        .map(|(id, a)| qorion_merkle::leaf_hash(entry_hash(id, a).expect("entry").as_bytes()))
        .collect();
    let positions: Vec<usize> = changed
        .iter()
        .map(|id| ids.binary_search(id).expect("present"))
        .collect();
    let leafcache = |leaves: &mut Vec<Hash32>| {
        for (&i, id) in positions.iter().zip(&changed) {
            let a = post.get(id).expect("account");
            leaves[i] = qorion_merkle::leaf_hash(entry_hash(id, a).expect("entry").as_bytes());
        }
        qorion_merkle::root(leaves)
    };
    {
        let mut l = leaves0.clone();
        if leafcache(&mut l) != post.root().map_err(|e| e.to_string())? {
            return Err("leaf-cache root differs from the state root".into());
        }
    }
    let mut samples = Vec::with_capacity(reps);
    for _ in 0..=reps {
        let mut l = leaves0.clone();
        let t = Instant::now();
        std::hint::black_box(leafcache(&mut l));
        samples.push(t.elapsed().as_nanos() as u64);
    }
    samples.remove(0);
    let leafcache_root = summarize(&samples).expect("samples");
    let (nodes_only, _) = time(reps, || {
        std::hint::black_box(qorion_merkle::root(&leaves0));
    });
    let node_hash_ns = nodes_only.median_ns / (n.saturating_sub(1)).max(1) as f64;
    let depth = (n as f64).log2().ceil();
    let model_incremental_ns = changed.len() as f64 * depth * node_hash_ns;

    // --- snapshots
    let snap_reps = profile.snapshot_reps;
    let bytes = encode_to_vec(&state).map_err(|e| e.to_string())?;
    let predicted_snapshot_bytes = 4 + state
        .iter()
        .map(|(_, a)| 32 + encode_to_vec(a).expect("enc").len())
        .sum::<usize>();
    let (snapshot_encode, _) = time(snap_reps, || {
        std::hint::black_box(encode_to_vec(&state).expect("enc"));
    });
    let path = scratch.join(format!("exp005-{}-{n}.snapshot", policy.name()));
    let (snapshot_write_sync, _) = time(snap_reps, || {
        let mut f = std::fs::File::create(&path).expect("create");
        f.write_all(&encode_to_vec(&state).expect("enc"))
            .expect("write");
        f.sync_all().expect("sync");
    });
    let _ = std::fs::remove_file(&path);
    let (snapshot_decode, _) = time(snap_reps, || {
        std::hint::black_box(decode_exact::<State>(&bytes).expect("decode"));
    });

    let rss_state_kib = rss0.zip(rss1).map(|(a, b)| b.saturating_sub(a));
    Ok(WorkerResult {
        policy: policy.name().into(),
        n,
        transfers,
        full_block: transfers == full,
        changed_accounts: changed.len(),
        reps,
        root_full,
        root_cached: Some(root_cached),
        exec_block,
        exec_no_root,
        leafcache_root,
        nodes_only,
        node_hash_ns,
        model_incremental_ns,
        snapshot_bytes: bytes.len(),
        predicted_snapshot_bytes,
        snapshot_encode,
        snapshot_write_sync,
        snapshot_decode,
        rss_state_kib,
        mem_bytes_per_account: rss_state_kib.map(|k| k as f64 * 1024.0 / n as f64),
    })
}
