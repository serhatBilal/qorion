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
use qorion_state::{Account, Overlay, State, verify_proof};
use qorion_transaction::{Payload, TX_VERSION, TransactionBody};
use serde::Serialize;

use crate::Profile;

pub const BLOCK_BYTES: u32 = 1 << 20;
const EMPTY_BLOCK: usize = 122;
const PROOF_SAMPLE: usize = 1000;

#[derive(Debug, Serialize, serde::Deserialize, Clone)]
pub struct WorkerResult {
    pub policy: String,
    pub n: usize,
    pub transfers: usize,
    pub full_block: bool,
    pub changed_accounts: usize,
    pub reps: usize,
    /// `State::root_uncached`: the tree built from scratch.
    pub rebuild: Summary,
    /// `Overlay::root` for the block's changes.
    pub overlay_root: Summary,
    /// `Overlay::root` for as many new accounts as the block changes.
    pub insert_root: Summary,
    pub exec_block: Summary,
    pub exec_no_root: Summary,
    /// `State::apply` of the block's changes (tree cached by the overlay).
    pub apply: Summary,
    /// Proof length (siblings) over a sample of present ids.
    pub proof_depth_mean: f64,
    pub proof_depth_max: usize,
    /// `verify_proof` per proof, over the sample.
    pub proof_verify_ns: f64,
    pub snapshot_bytes: usize,
    pub predicted_snapshot_bytes: usize,
    pub snapshot_reps: usize,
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

fn time<F: FnMut()>(reps: usize, mut f: F) -> Summary {
    f(); // warm-up
    let samples: Vec<u64> = (0..reps)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_nanos() as u64
        })
        .collect();
    summarize(&samples).expect("samples")
}

/// Time `run` on a fresh input from `setup` each repetition (setup not timed).
fn time_with<T, S: FnMut() -> T, F: FnMut(T)>(reps: usize, mut setup: S, mut run: F) -> Summary {
    run(setup()); // warm-up
    let samples: Vec<u64> = (0..reps)
        .map(|_| {
            let input = setup();
            let t = Instant::now();
            run(input);
            t.elapsed().as_nanos() as u64
        })
        .collect();
    summarize(&samples).expect("samples")
}

fn signed_transfer_len(policy: SignaturePolicy) -> usize {
    match policy {
        SignaturePolicy::Ed25519 => 191,
        SignaturePolicy::MlDsa65 => 3436,
        _ => unreachable!("EXP-006 measures Ed25519 and ML-DSA-65"),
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
    let large = n >= 1_000_000;
    let reps = if large {
        profile.reps_large
    } else {
        profile.reps
    };
    let mut rng = Rng(0x0e5_0006 ^ n as u64);
    let mut filler = || -> Result<PolicyPublicKey, String> {
        PolicyPublicKey::new(
            policy,
            vec![PublicKey::from_raw(alg, rng.bytes(key_len)).map_err(|e| e.to_string())?],
        )
        .map_err(|e| e.to_string())
    };

    // --- state: `transfers` real-key senders, the rest filler keys (random bytes)
    let rss0 = rss_kib();
    let senders: Vec<PolicySigner> = (0..transfers)
        .map(|_| {
            let (sk, pk) = PolicySecretKey::generate(&RustCryptoProvider, policy).expect("keygen");
            PolicySigner::new(&RustCryptoProvider, &sk, &pk).expect("signer")
        })
        .collect();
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
            let pk = filler()?;
            o.put(AccountId::of(&pk), Account::new(pk, Amount(1)));
        }
        let ch = o.into_changes();
        state.apply(ch);
    }
    assert_eq!(state.len(), n);
    let rss1 = rss_kib();
    let root0 = state.root();

    // --- a full block: sender i pays a distinct filler account, drawn at random (uniform in id
    // space, like real recipients; the first run of 2026-12-05 took the lowest ids instead,
    // which share paths and made block roots look cheaper)
    let sender_ids: Vec<AccountId> = senders
        .iter()
        .map(|s| AccountId::of(s.public_key()))
        .collect();
    let all_ids: Vec<AccountId> = state.iter().map(|(id, _)| *id).collect();
    let mut picked = std::collections::BTreeSet::new();
    let mut pick = Rng(0x0e5_0006_0001 ^ n as u64);
    let mut recipients = Vec::with_capacity(transfers);
    while recipients.len() < transfers {
        let id = all_ids[(pick.next() % n as u64) as usize];
        if !sender_ids.contains(&id) && picked.insert(id) {
            recipients.push(id);
        }
    }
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
        state_root: root0,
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
    let forward = built.changes;
    let changed: Vec<AccountId> = sender_ids.iter().chain(&recipients).copied().collect();

    // the block's post-state accounts, and changes that undo it (for the apply series)
    let original: Vec<(AccountId, Account)> = changed
        .iter()
        .map(|id| (*id, state.get(id).expect("present").clone()))
        .collect();
    state.apply(forward.clone());
    if state.root() != block.header.state_root || state.root() != state.root_uncached() {
        return Err("post-state root mismatch".into());
    }
    let post: Vec<(AccountId, Account)> = changed
        .iter()
        .map(|id| (*id, state.get(id).expect("present").clone()))
        .collect();
    let backward = {
        let mut o = Overlay::new(&state);
        for (id, a) in &original {
            o.put(*id, a.clone());
        }
        let _ = o.root();
        o.into_changes()
    };
    state.apply(backward.clone());
    if state.root() != root0 {
        return Err("undo did not restore the state".into());
    }

    // --- roots
    let rebuild = time(reps, || {
        std::hint::black_box(state.root_uncached());
    });
    let overlay_root = time_with(
        reps,
        || {
            let mut o = Overlay::new(&state);
            for (id, a) in &post {
                o.put(*id, a.clone());
            }
            o
        },
        |o| {
            std::hint::black_box(o.root());
        },
    );
    let inserts: Vec<(AccountId, Account)> = (0..changed.len())
        .map(|_| {
            let pk = filler().expect("filler key");
            (AccountId::of(&pk), Account::new(pk, Amount(1)))
        })
        .collect();
    let insert_root = time_with(
        reps,
        || {
            let mut o = Overlay::new(&state);
            for (id, a) in &inserts {
                o.put(*id, a.clone());
            }
            o
        },
        |o| {
            let r = o.root();
            std::hint::black_box(r);
        },
    );

    // --- block execution with and without the root
    let exec_block = time(reps, || {
        execute_block(&AwsLcProvider, &params, &state, &parent, &block).expect("valid");
    });
    let cfg = params.validation();
    let exec_no_root = time(reps, || {
        std::hint::black_box(block.to_bytes().expect("enc").len());
        std::hint::black_box(qorion_block::tx_root(&block.txs).expect("root"));
        let mut o = Overlay::new(&state);
        for tx in &block.txs {
            execute_tx(&AwsLcProvider, &cfg, &mut o, Height(1), tx).expect("valid");
        }
        std::hint::black_box(o.changed());
    });

    // --- apply (forward timed, undo untimed)
    let mut samples = Vec::with_capacity(reps);
    for _ in 0..=reps {
        let f = forward.clone();
        let t = Instant::now();
        state.apply(f);
        samples.push(t.elapsed().as_nanos() as u64);
        state.apply(backward.clone());
    }
    samples.remove(0);
    let apply = summarize(&samples).expect("samples");
    if state.root() != root0 {
        return Err("apply/undo cycle changed the state".into());
    }

    // --- proofs over a sample of present ids
    let sample: Vec<(AccountId, Account)> = state
        .iter()
        .step_by((n / PROOF_SAMPLE).max(1))
        .take(PROOF_SAMPLE)
        .map(|(id, a)| (*id, a.clone()))
        .collect();
    let proofs: Vec<_> = sample.iter().map(|(id, _)| state.prove(id)).collect();
    let depths: Vec<usize> = proofs.iter().map(|p| p.siblings.len()).collect();
    let t = Instant::now();
    for ((id, a), p) in sample.iter().zip(&proofs) {
        assert!(verify_proof(&root0, id, Some(a), p));
    }
    let proof_verify_ns = t.elapsed().as_nanos() as f64 / sample.len() as f64;

    // --- snapshots
    let snap_reps = if large { 1 } else { profile.snapshot_reps };
    let bytes = encode_to_vec(&state).map_err(|e| e.to_string())?;
    let predicted_snapshot_bytes = 4 + state
        .iter()
        .map(|(_, a)| 32 + encode_to_vec(a).expect("enc").len())
        .sum::<usize>();
    let snapshot_encode = time(snap_reps, || {
        std::hint::black_box(encode_to_vec(&state).expect("enc"));
    });
    let path = scratch.join(format!("exp006-{}-{n}.snapshot", policy.name()));
    let snapshot_write_sync = time(snap_reps, || {
        let mut f = std::fs::File::create(&path).expect("create");
        f.write_all(&encode_to_vec(&state).expect("enc"))
            .expect("write");
        f.sync_all().expect("sync");
    });
    let _ = std::fs::remove_file(&path);
    let snapshot_decode = time(snap_reps, || {
        let s = decode_exact::<State>(&bytes).expect("decode");
        assert_eq!(s.root(), root0);
    });

    let rss_state_kib = rss0.zip(rss1).map(|(a, b)| b.saturating_sub(a));
    Ok(WorkerResult {
        policy: policy.name().into(),
        n,
        transfers,
        full_block: transfers == full,
        changed_accounts: changed.len(),
        reps,
        rebuild,
        overlay_root,
        insert_root,
        exec_block,
        exec_no_root,
        apply,
        proof_depth_mean: depths.iter().sum::<usize>() as f64 / depths.len() as f64,
        proof_depth_max: depths.iter().copied().max().unwrap_or(0),
        proof_verify_ns,
        snapshot_bytes: bytes.len(),
        predicted_snapshot_bytes,
        snapshot_reps: snap_reps,
        snapshot_encode,
        snapshot_write_sync,
        snapshot_decode,
        rss_state_kib,
        mem_bytes_per_account: rss_state_kib.map(|k| k as f64 * 1024.0 / n as f64),
    })
}
