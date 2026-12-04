//! The measurements of one (provider, policy) worker.

use std::collections::HashMap;
use std::hint::black_box;
use std::time::{Duration, Instant};

use qorion_bench_common::stats::{Summary, summarize};
use qorion_crypto::{
    PolicyPublicKey, PolicySecretKey, PolicySigner, SignaturePolicy, SignatureProvider,
    verify_with_policy,
};
use qorion_hashing::Hash32;
use qorion_primitives::{AccountId, Amount, ChainId, Height, Nonce};
use qorion_transaction::{
    AccountContext, Payload, SignedTransaction, TX_VERSION, TransactionBody, ValidationConfig,
    check_context, verify_signed,
};
use serde::{Deserialize, Serialize};

use crate::Profile;

pub const CHAIN: ChainId = ChainId(3);
pub const CFG: ValidationConfig = ValidationConfig {
    chain_id: CHAIN,
    allow_experimental: true,
};
/// Block payload budget used for the capacity and block-validation measurements.
pub const BLOCK_BYTES: usize = 1 << 20;
const CTX: AccountContext = AccountContext {
    next_nonce: Nonce(0),
    height: Height(1),
};

#[derive(Debug, Serialize, Deserialize)]
pub struct Sizes {
    pub transfer_body: usize,
    pub signed_transfer: usize,
    pub envelope_encoded: usize,
    pub signature_bytes: usize,
    pub policy_public_key: usize,
    pub create_account_body: usize,
    /// Signed transfers that fit in `BLOCK_BYTES` (sum of encodings; no block header yet).
    pub transfers_per_block: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Series {
    pub name: String,
    /// Distinct transactions cycled through.
    pub distinct_inputs: usize,
    pub summary: Summary,
    #[serde(skip)]
    pub samples: Vec<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BlockRun {
    pub threads: usize,
    pub transactions: usize,
    pub block_bytes: usize,
    /// Wall time per block: decode + key lookup + `verify_signed` + `check_context` + leaf
    /// hash for every transaction (in parallel over `threads`), then the Merkle root.
    pub block: Summary,
    pub transactions_per_sec: f64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WorkerResult {
    pub provider: String,
    pub policy: String,
    pub experimental: bool,
    pub sizes: Sizes,
    pub series: Vec<Series>,
    pub blocks: Vec<BlockRun>,
    /// Merkle root over this block's leaf hashes alone (single thread).
    pub merkle_root: Summary,
    pub peak_rss_kib: Option<u64>,
}

/// Time `f` repeatedly: warm-up, then until `target` iterations or the budget (≥ `min`).
pub fn measure(p: &Profile, mut f: impl FnMut()) -> Vec<u64> {
    let budget = Duration::from_millis(p.budget_ms);
    let t0 = Instant::now();
    let mut w = 0;
    while w < p.warmup && t0.elapsed() < budget / 10 {
        f();
        w += 1;
    }
    let mut out = Vec::with_capacity(p.target_iters.min(100_000));
    let start = Instant::now();
    while out.len() < p.target_iters && (out.len() < p.min_iters || start.elapsed() < budget) {
        let t = Instant::now();
        f();
        out.push(u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX));
    }
    out
}

struct Fixture {
    keys: HashMap<AccountId, PolicyPublicKey>,
    /// Encoded signed transfers, each from a different account, filling `BLOCK_BYTES`.
    block: Vec<Vec<u8>>,
    decoded: Vec<SignedTransaction>,
}

fn transfer(sender: &PolicyPublicKey, recipient: AccountId) -> TransactionBody {
    TransactionBody {
        version: TX_VERSION,
        chain_id: CHAIN,
        sender: AccountId::of(sender),
        policy: sender.policy(),
        nonce: Nonce(0),
        valid_until: Height(1_000),
        payload: Payload::Transfer {
            recipient,
            amount: Amount(1),
        },
    }
}

fn fixture(
    provider: &dyn SignatureProvider,
    policy: SignaturePolicy,
    max_txs: usize,
) -> Result<Fixture, String> {
    let e = |x: &dyn std::fmt::Display| x.to_string();
    let mut keys = HashMap::new();
    let (mut block, mut decoded, mut used) = (Vec::new(), Vec::new(), 0usize);
    let recipient = AccountId([0x5a; 32]);
    while block.len() < max_txs {
        let (sk, pk) = PolicySecretKey::generate(provider, policy).map_err(|x| e(&x))?;
        let signer = PolicySigner::new(provider, &sk, &pk).map_err(|x| e(&x))?;
        let tx = transfer(&pk, recipient).sign(&signer).map_err(|x| e(&x))?;
        let bytes = tx.to_bytes().map_err(|x| e(&x))?;
        if used + bytes.len() > BLOCK_BYTES {
            break;
        }
        used += bytes.len();
        keys.insert(AccountId::of(&pk), pk);
        block.push(bytes);
        decoded.push(tx);
    }
    Ok(Fixture {
        keys,
        block,
        decoded,
    })
}

/// The full per-transaction pipeline a validator runs; returns the Merkle leaf.
fn validate(
    provider: &dyn SignatureProvider,
    keys: &HashMap<AccountId, PolicyPublicKey>,
    bytes: &[u8],
) -> Result<Hash32, String> {
    let tx = SignedTransaction::from_bytes(bytes).map_err(|e| e.to_string())?;
    let pk = keys.get(&tx.body.sender).ok_or("unknown sender")?;
    verify_signed(provider, &CFG, &tx, pk).map_err(|e| e.to_string())?;
    check_context(&tx, &CTX).map_err(|e| e.to_string())?;
    Ok(qorion_merkle::leaf_hash(bytes))
}

fn validate_block(
    provider: &dyn SignatureProvider,
    f: &Fixture,
    threads: usize,
) -> Result<Hash32, String> {
    let chunk = f.block.len().div_ceil(threads.max(1)).max(1);
    let parts: Vec<Result<Vec<Hash32>, String>> = std::thread::scope(|s| {
        let handles: Vec<_> = f
            .block
            .chunks(chunk)
            .map(|c| s.spawn(move || c.iter().map(|b| validate(provider, &f.keys, b)).collect()))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or(Err("thread panicked".into())))
            .collect()
    });
    let mut leaves = Vec::with_capacity(f.block.len());
    for p in parts {
        leaves.extend(p?);
    }
    Ok(qorion_merkle::root(&leaves))
}

pub fn run(
    provider: &dyn SignatureProvider,
    policy: SignaturePolicy,
    p: &Profile,
) -> Result<WorkerResult, String> {
    let f = fixture(provider, policy, p.max_block_txs)?;
    let first = f.decoded.first().ok_or("empty block")?;
    let pk0 = f.keys.get(&first.body.sender).ok_or("key")?;
    let mut create = transfer(pk0, AccountId::default());
    create.payload = Payload::CreateAccount {
        public_key: pk0.clone(),
    };
    let sizes = Sizes {
        transfer_body: first.body.to_bytes().map_err(|e| e.to_string())?.len(),
        signed_transfer: f.block[0].len(),
        envelope_encoded: first.envelope.encode().map_err(|e| e.to_string())?.len(),
        signature_bytes: policy.components().iter().map(|a| a.sizes().output).sum(),
        policy_public_key: pk0.encode().map_err(|e| e.to_string())?.len(),
        create_account_body: create.to_bytes().map_err(|e| e.to_string())?.len(),
        transfers_per_block: BLOCK_BYTES / f.block[0].len(),
    };

    // per-transaction series over a pool of distinct transactions
    let pool = f.block.len().min(p.pool);
    let (bytes, txs) = (&f.block[..pool], &f.decoded[..pool]);
    let messages: Vec<Vec<u8>> = txs
        .iter()
        .map(|t| t.body.signing_message())
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    let key = |t: &SignedTransaction| f.keys.get(&t.body.sender).cloned().ok_or("key".to_string());
    let tkeys: Vec<PolicyPublicKey> = txs.iter().map(key).collect::<Result<_, _>>()?;
    let mut series = Vec::new();
    let mut add = |name: &str, samples: Vec<u64>| {
        if let Some(summary) = summarize(&samples) {
            series.push(Series {
                name: name.into(),
                distinct_inputs: pool,
                summary,
                samples,
            });
        }
    };
    let mut i = 0;
    let mut next = || {
        i = (i + 1) % pool;
        i
    };
    add(
        "decode",
        measure(p, || {
            black_box(SignedTransaction::from_bytes(&bytes[next()]).ok());
        }),
    );
    add(
        "key_lookup",
        measure(p, || {
            black_box(f.keys.get(&txs[next()].body.sender));
        }),
    );
    add(
        "signing_message",
        measure(p, || {
            black_box(txs[next()].body.signing_message().ok());
        }),
    );
    add(
        "policy_verify",
        measure(p, || {
            let j = next();
            black_box(
                verify_with_policy(provider, policy, &tkeys[j], &messages[j], &txs[j].envelope)
                    .ok(),
            );
        }),
    );
    add(
        "verify_signed",
        measure(p, || {
            let j = next();
            black_box(verify_signed(provider, &CFG, &txs[j], &tkeys[j]).ok());
        }),
    );
    add(
        "check_context",
        measure(p, || {
            black_box(check_context(&txs[next()], &CTX).ok());
        }),
    );
    add(
        "tx_id",
        measure(p, || {
            black_box(txs[next()].body.id().ok());
        }),
    );
    add(
        "leaf_hash",
        measure(p, || {
            black_box(qorion_merkle::leaf_hash(&bytes[next()]));
        }),
    );
    add(
        "pipeline",
        measure(p, || {
            black_box(validate(provider, &f.keys, &bytes[next()]).ok());
        }),
    );
    // a failing pipeline would be timed as fast: check every transaction once
    for b in &f.block {
        validate(provider, &f.keys, b)?;
    }

    let leaves: Vec<Hash32> = f
        .block
        .iter()
        .map(|b| qorion_merkle::leaf_hash(b))
        .collect();
    let block_bytes: usize = f.block.iter().map(Vec::len).sum();
    let merkle_root = summarize(&measure(p, || {
        black_box(qorion_merkle::root(&leaves));
    }))
    .ok_or("no samples")?;
    let expected_root = qorion_merkle::root(&leaves);
    let mut blocks = Vec::new();
    let threads_max = std::thread::available_parallelism().map_or(1, usize::from);
    let mut thread_counts = vec![1, (threads_max / 2).max(1), threads_max];
    thread_counts.dedup();
    for threads in thread_counts {
        let bp = Profile {
            warmup: 1,
            target_iters: p.block_runs,
            min_iters: 3,
            budget_ms: p.block_budget_ms,
            ..*p
        };
        let mut err = None;
        let samples = measure(&bp, || match validate_block(provider, &f, threads) {
            Ok(r) if r == expected_root => {}
            Ok(_) => err = Some("wrong root".to_string()),
            Err(e) => err = Some(e),
        });
        if let Some(e) = err {
            return Err(e);
        }
        let block = summarize(&samples).ok_or("no samples")?;
        blocks.push(BlockRun {
            threads,
            transactions: f.block.len(),
            block_bytes,
            transactions_per_sec: f.block.len() as f64 / (block.median_ns / 1e9),
            block,
        });
    }
    Ok(WorkerResult {
        provider: provider.name().into(),
        policy: policy.name().into(),
        experimental: policy.is_experimental(),
        sizes,
        series,
        blocks,
        merkle_root,
        peak_rss_kib: qorion_bench_common::env::peak_rss_kib(),
    })
}

/// Merkle root time as a function of the number of leaves (no cryptography provider).
pub fn merkle_scaling(p: &Profile) -> Vec<(usize, Summary)> {
    [1usize, 16, 256, 4096, 65_536]
        .into_iter()
        .filter_map(|n| {
            let leaves: Vec<Hash32> = (0..n as u64)
                .map(|i| qorion_merkle::leaf_hash(&i.to_be_bytes()))
                .collect();
            summarize(&measure(p, || {
                black_box(qorion_merkle::root(&leaves));
            }))
            .map(|s| (n, s))
        })
        .collect()
}
