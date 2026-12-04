//! The measurement worker: one provider, one signature scheme, one process.
//!
//! Running each (provider, scheme) pair in its own process isolates peak-RSS measurements and
//! prevents one scheme's allocations or cache state from affecting another's.

use std::hint::black_box;
use std::path::Path;
use std::time::{Duration, Instant};

use qorion_crypto::policy::component_message;
use qorion_crypto::{
    CryptoError, PolicySecretKey, PolicySigner, SignaturePolicy, SignatureProvider,
    verify_with_policy,
};
use serde::{Deserialize, Serialize};

use qorion_bench_common::env;
use qorion_bench_common::stats::{Summary, summarize};

/// Measurement profile.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Profile {
    pub name: &'static str,
    /// Untimed warm-up iterations before each series (capped at 10 % of the budget).
    pub warmup: usize,
    /// Stop after this many timed iterations ...
    pub target_iters: usize,
    /// ... or when the time budget is spent, but never before this many.
    pub min_iters: usize,
    pub budget_ms: u64,
    /// Duration of the multi-threaded verification throughput run.
    pub parallel_ms: u64,
    /// Verification is timed over a pool of distinct signatures, used round-robin (EXP-001b:
    /// SLH-DSA verification cost depends on the signature). Up to this many signatures ...
    pub verify_pool: usize,
    /// ... or as many as can be made in this time per pool, but never fewer than two.
    pub pool_budget_ms: u64,
}

pub const PAYLOADS: [usize; 4] = [100, 1024, 4096, 16384];

impl Profile {
    /// Pipeline check only: not for reported results.
    pub const SMOKE: Profile = Profile {
        name: "smoke",
        verify_pool: 2,
        pool_budget_ms: 1000,
        warmup: 2,
        target_iters: 20,
        min_iters: 3,
        budget_ms: 300,
        parallel_ms: 200,
    };
    pub const QUICK: Profile = Profile {
        name: "quick",
        verify_pool: 8,
        pool_budget_ms: 5000,
        warmup: 20,
        target_iters: 500,
        min_iters: 20,
        budget_ms: 2_000,
        parallel_ms: 1_000,
    };
    pub const FULL: Profile = Profile {
        name: "full",
        verify_pool: 32,
        pool_budget_ms: 20000,
        warmup: 200,
        target_iters: 10_000,
        min_iters: 100,
        budget_ms: 20_000,
        parallel_ms: 5_000,
    };

    pub fn by_name(name: &str) -> Option<Profile> {
        [Self::SMOKE, Self::QUICK, Self::FULL]
            .into_iter()
            .find(|p| p.name == name)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Series {
    /// `policy`: through `qorion_crypto::policy` (domain separation, all components);
    /// `raw`: the provider alone on the raw payload (single-algorithm schemes only).
    pub layer: String,
    pub op: String,
    pub payload_bytes: usize,
    pub warmup: usize,
    pub summary: Summary,
    /// Thread CPU time over the timed iterations and their wall time (CPU consumption).
    pub cpu_ns: Option<u64>,
    pub wall_ns: u64,
    /// Distinct inputs cycled through (verification: signatures; 1 in results before EXP-001b).
    #[serde(default = "one")]
    pub distinct_inputs: usize,
    /// Per-iteration latencies (ns), written to the raw samples file, not to the summary.
    #[serde(skip)]
    pub samples: Vec<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Sizes {
    pub public_keys: Vec<(String, usize)>,
    pub signatures: Vec<(String, usize)>,
    pub secret_keys: Vec<(String, usize)>,
    /// Canonical encodings (`qorion_crypto::encoding`), including headers.
    pub policy_public_key_encoded: usize,
    pub envelope_encoded: usize,
    pub key_commitment: usize,
}

/// Modelled per-transaction authentication overhead (no transaction format exists yet).
#[derive(Debug, Serialize, Deserialize)]
pub struct Overhead {
    pub payload_bytes: usize,
    /// Account already known: the transaction carries the envelope only.
    pub steady_state_bytes: usize,
    /// First use: envelope plus the encoded policy public key.
    pub first_use_bytes: usize,
    pub steady_state_ratio: f64,
    pub first_use_ratio: f64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Parallel {
    pub threads: usize,
    pub payload_bytes: usize,
    pub verifications: u64,
    pub wall_ns: u64,
    pub verifications_per_sec: f64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WorkerResult {
    pub provider: String,
    pub provider_versions: String,
    pub scheme: String,
    pub policy_id: u16,
    pub components: Vec<String>,
    pub experimental: bool,
    /// The [`Profile`] used, as written.
    pub profile: serde_json::Value,
    pub sizes: Sizes,
    pub transaction_overhead: Vec<Overhead>,
    pub series: Vec<Series>,
    pub parallel: Option<Parallel>,
    pub peak_rss_kib: Option<u64>,
}

/// Deterministic payload of `len` bytes (content does not affect the algorithms' cost model,
/// but fixing it makes runs byte-for-byte repeatable).
#[must_use]
const fn one() -> usize {
    1
}

/// Distinct signatures over the same message: up to `verify_pool`, within `pool_budget_ms`,
/// at least two.
fn pool<T>(
    profile: &Profile,
    mut sign: impl FnMut() -> Result<T, CryptoError>,
) -> Result<Vec<T>, CryptoError> {
    let budget = Duration::from_millis(profile.pool_budget_ms);
    let start = Instant::now();
    let mut out = Vec::with_capacity(profile.verify_pool);
    while out.len() < profile.verify_pool && (out.len() < 2 || start.elapsed() < budget) {
        out.push(sign()?);
    }
    Ok(out)
}

pub fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(31).wrapping_add(7) % 256) as u8)
        .collect()
}

fn measure(
    profile: &Profile,
    mut f: impl FnMut() -> Result<(), CryptoError>,
) -> Result<(Vec<u64>, usize, Option<u64>, u64), CryptoError> {
    let budget = Duration::from_millis(profile.budget_ms);
    let warm_start = Instant::now();
    let mut warmup = 0;
    while warmup < profile.warmup && warm_start.elapsed() < budget / 10 {
        f()?;
        warmup += 1;
    }
    let mut samples = Vec::with_capacity(profile.target_iters.min(100_000));
    let cpu0 = env::thread_cpu_ns();
    let start = Instant::now();
    while samples.len() < profile.target_iters
        && (samples.len() < profile.min_iters || start.elapsed() < budget)
    {
        let t = Instant::now();
        f()?;
        samples.push(u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX));
    }
    let wall = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let cpu = match (cpu0, env::thread_cpu_ns()) {
        (Some(a), Some(b)) => Some(b.saturating_sub(a)),
        _ => None,
    };
    Ok((samples, warmup, cpu, wall))
}

fn series(
    profile: &Profile,
    layer: &str,
    op: &str,
    payload_bytes: usize,
    f: impl FnMut() -> Result<(), CryptoError>,
) -> Result<Series, CryptoError> {
    let (samples, warmup, cpu_ns, wall_ns) = measure(profile, f)?;
    let summary = summarize(&samples).ok_or(CryptoError::Provider("no samples"))?;
    Ok(Series {
        layer: layer.into(),
        op: op.into(),
        payload_bytes,
        warmup,
        summary,
        cpu_ns,
        wall_ns,
        distinct_inputs: 1,
        samples,
    })
}

/// Run every measurement of one scheme with one provider.
///
/// # Errors
/// Any cryptographic failure aborts the run (a benchmark must never time a failing operation).
pub fn run(
    provider: &dyn SignatureProvider,
    policy: SignaturePolicy,
    profile: &Profile,
) -> Result<WorkerResult, CryptoError> {
    let mut out = Vec::new();

    // key generation (all components + key commitment)
    out.push(series(profile, "policy", "keygen", 0, || {
        black_box(PolicySecretKey::generate(provider, policy)?);
        Ok(())
    })?);

    let (sk, pk) = PolicySecretKey::generate(provider, policy)?;
    out.push(series(profile, "policy", "prepare", 0, || {
        black_box(PolicySigner::new(provider, &sk, &pk)?);
        Ok(())
    })?);
    let signer = PolicySigner::new(provider, &sk, &pk)?;
    let single = policy.components().len() == 1;
    let raw_signer = provider.signer(sk.keys().first().ok_or(CryptoError::InvalidKey)?)?;
    let raw_pk = pk.keys().first().ok_or(CryptoError::InvalidKey)?.clone();

    let mut envelope_len = 0;
    for len in PAYLOADS {
        let msg = payload(len);
        out.push(series(profile, "policy", "sign", len, || {
            black_box(signer.sign(&msg)?);
            Ok(())
        })?);
        let envs = pool(profile, || signer.sign(&msg))?;
        envelope_len = envs
            .first()
            .ok_or(CryptoError::Provider("empty signature pool"))?
            .encode()?
            .len();
        let mut i = 0;
        let mut x = series(profile, "policy", "verify", len, || {
            i = (i + 1) % envs.len();
            verify_with_policy(provider, policy, &pk, black_box(&msg), &envs[i])
        })?;
        x.distinct_inputs = envs.len();
        out.push(x);
        if single {
            out.push(series(profile, "raw", "sign", len, || {
                black_box(raw_signer.sign(&msg)?);
                Ok(())
            })?);
            let sigs = pool(profile, || raw_signer.sign(&msg))?;
            let mut i = 0;
            let mut x = series(profile, "raw", "verify", len, || {
                i = (i + 1) % sigs.len();
                provider.verify_raw(&raw_pk, black_box(&msg), &sigs[i])
            })?;
            x.distinct_inputs = sigs.len();
            out.push(x);
        }
        // the component message construction alone (domain separation cost)
        out.push(series(profile, "policy", "component_message", len, || {
            black_box(component_message(&pk, 0, &msg)?);
            Ok(())
        })?);
    }

    let parallel = parallel_verify(provider, policy, &signer, profile)?;

    let policy_pk_len = pk.encode()?.len();
    let sizes = Sizes {
        public_keys: pk
            .keys()
            .iter()
            .map(|k| (k.algorithm().name().into(), k.as_bytes().len()))
            .collect(),
        signatures: policy
            .components()
            .iter()
            .map(|a| (a.name().into(), a.sizes().output))
            .collect(),
        secret_keys: sk
            .keys()
            .iter()
            .map(|k| (k.algorithm().name().into(), k.expose_secret().len()))
            .collect(),
        policy_public_key_encoded: policy_pk_len,
        envelope_encoded: envelope_len,
        key_commitment: pk.commitment().len(),
    };
    let transaction_overhead = PAYLOADS
        .iter()
        .map(|&p| Overhead {
            payload_bytes: p,
            steady_state_bytes: envelope_len,
            first_use_bytes: envelope_len + policy_pk_len,
            steady_state_ratio: envelope_len as f64 / p as f64,
            first_use_ratio: (envelope_len + policy_pk_len) as f64 / p as f64,
        })
        .collect();

    Ok(WorkerResult {
        provider: provider.name().into(),
        provider_versions: provider.backend_versions().into(),
        scheme: policy.name().into(),
        policy_id: policy.to_u16(),
        components: policy
            .components()
            .iter()
            .map(|a| a.name().into())
            .collect(),
        experimental: policy.is_experimental(),
        profile: serde_json::to_value(profile).unwrap_or_default(),
        sizes,
        transaction_overhead,
        series: out,
        parallel,
        peak_rss_kib: env::peak_rss_kib(),
    })
}

fn parallel_verify(
    provider: &dyn SignatureProvider,
    policy: SignaturePolicy,
    signer: &PolicySigner,
    profile: &Profile,
) -> Result<Option<Parallel>, CryptoError> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let len = 1024;
    let msg = payload(len);
    let envs = pool(profile, || signer.sign(&msg))?;
    let pk = signer.public_key();
    let deadline = Duration::from_millis(profile.parallel_ms);
    let start = Instant::now();
    let counts: Vec<Result<u64, CryptoError>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let (envs, msg) = (&envs, &msg);
                s.spawn(move || {
                    let mut n = 0u64;
                    let mut i = t;
                    while start.elapsed() < deadline {
                        i = (i + 1) % envs.len();
                        verify_with_policy(provider, policy, pk, msg, &envs[i])?;
                        n += 1;
                    }
                    Ok(n)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or(Err(CryptoError::Provider("thread panicked")))
            })
            .collect()
    });
    let wall = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let total = counts.into_iter().sum::<Result<u64, _>>()?;
    Ok(Some(Parallel {
        threads,
        payload_bytes: len,
        verifications: total,
        wall_ns: wall,
        verifications_per_sec: total as f64 * 1e9 / wall as f64,
    }))
}

/// Every timed iteration: `layer,op,payload_bytes,iteration,ns`.
pub fn write_samples(path: &Path, r: &WorkerResult) -> std::io::Result<()> {
    let mut s = String::from("provider,scheme,layer,op,payload_bytes,iteration,ns\n");
    for x in &r.series {
        for (i, ns) in x.samples.iter().enumerate() {
            s.push_str(&format!(
                "{},{},{},{},{},{},{}\n",
                r.provider, r.scheme, x.layer, x.op, x.payload_bytes, i, ns
            ));
        }
    }
    std::fs::write(path, s)
}

/// One row per series (summary statistics) for spreadsheet use.
pub fn write_csv(path: &Path, r: &WorkerResult) -> std::io::Result<()> {
    let mut s = String::from(
        "provider,scheme,layer,op,payload_bytes,n,warmup,mean_ns,sd_ns,min_ns,median_ns,p95_ns,p99_ns,max_ns,ops_per_sec,cpu_ns,wall_ns,distinct_inputs\n",
    );
    for x in &r.series {
        let m = &x.summary;
        let opt = |v: Option<u64>| v.map_or(String::new(), |v| v.to_string());
        s.push_str(&format!(
            "{},{},{},{},{},{},{},{:.1},{:.1},{},{:.1},{},{},{},{:.3},{},{},{}\n",
            r.provider,
            r.scheme,
            x.layer,
            x.op,
            x.payload_bytes,
            m.n,
            x.warmup,
            m.mean_ns,
            m.sd_ns,
            m.min_ns,
            m.median_ns,
            opt(m.p95_ns),
            opt(m.p99_ns),
            m.max_ns,
            m.ops_per_sec,
            opt(x.cpu_ns),
            x.wall_ns,
            x.distinct_inputs
        ));
    }
    std::fs::write(path, s)
}
