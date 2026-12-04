//! EXP-003 harness: transaction and block overhead of post-quantum signatures.
//!
//! ```text
//! exp003 run    --profile smoke|quick|full --out DIR [--require-fixed-frequency]
//! exp003 worker --provider rustcrypto|aws-lc|none --policy <name> --profile P --out DIR
//! exp003 report --in DIR
//! ```
//!
//! One worker process per (provider, policy), plus one for the Merkle scaling series.
//! Methodology: `docs/experiments/EXP-003.md`.

#![allow(
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::expect_used,
    missing_docs,
    unreachable_pub
)]

mod report;
mod work;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use qorion_bench_common::{cpufreq, env};
use qorion_crypto::{SignaturePolicy, SignatureProvider};
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_crypto_provider_rust::RustCryptoProvider;
use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Profile {
    pub name: &'static str,
    pub warmup: usize,
    pub target_iters: usize,
    pub min_iters: usize,
    pub budget_ms: u64,
    /// Distinct transactions cycled through in the per-transaction series.
    pub pool: usize,
    /// Upper bound on transactions per block (the 1 MiB budget usually binds first).
    pub max_block_txs: usize,
    pub block_runs: usize,
    pub block_budget_ms: u64,
}

impl Profile {
    const SMOKE: Self = Self {
        name: "smoke",
        warmup: 2,
        target_iters: 20,
        min_iters: 3,
        budget_ms: 200,
        pool: 4,
        max_block_txs: 16,
        block_runs: 3,
        block_budget_ms: 200,
    };
    const QUICK: Self = Self {
        name: "quick",
        warmup: 20,
        target_iters: 500,
        min_iters: 20,
        budget_ms: 1_500,
        pool: 16,
        max_block_txs: 100_000,
        block_runs: 5,
        block_budget_ms: 3_000,
    };
    const FULL: Self = Self {
        name: "full",
        warmup: 200,
        target_iters: 10_000,
        min_iters: 100,
        budget_ms: 10_000,
        pool: 64,
        max_block_txs: 100_000,
        block_runs: 30,
        block_budget_ms: 30_000,
    };

    fn by_name(n: &str) -> Option<Self> {
        [Self::SMOKE, Self::QUICK, Self::FULL]
            .into_iter()
            .find(|p| p.name == n)
    }
}

const PROVIDERS: [&str; 2] = ["aws-lc", "rustcrypto"];

fn provider(name: &str) -> Option<Box<dyn SignatureProvider>> {
    match name {
        "rustcrypto" => Some(Box::new(RustCryptoProvider)),
        "aws-lc" => Some(Box::new(AwsLcProvider)),
        _ => None,
    }
}

pub fn stem(provider: &str, policy: &str) -> String {
    format!("{provider}__{}", policy.replace('+', "_"))
}

struct Args(Vec<String>);

impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.0
            .iter()
            .position(|a| a == k)
            .and_then(|i| self.0.get(i + 1))
            .map(String::as_str)
    }
    fn flag(&self, k: &str) -> bool {
        self.0.iter().any(|a| a == k)
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = argv.split_first() else {
        eprintln!("usage: exp003 run|worker|report ...");
        return ExitCode::from(2);
    };
    let a = Args(rest.to_vec());
    let r = match cmd.as_str() {
        "run" => cmd_run(&a),
        "worker" => cmd_worker(&a),
        "report" => a
            .get("--in")
            .ok_or_else(|| "--in DIR required".to_string())
            .and_then(|d| report::write(Path::new(d))),
        other => Err(format!("unknown command {other}")),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn write_json<T: Serialize>(path: &Path, v: &T) -> Result<(), String> {
    let s = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    std::fs::write(path, s + "\n").map_err(|e| e.to_string())
}

fn cmd_run(a: &Args) -> Result<(), String> {
    let profile =
        Profile::by_name(a.get("--profile").unwrap_or("quick")).ok_or("unknown profile")?;
    let out = PathBuf::from(a.get("--out").ok_or("--out DIR required")?);
    if cfg!(debug_assertions) {
        return Err("refusing to benchmark a debug build: use `cargo run --release`".into());
    }
    if out.exists() && out.read_dir().map_err(|e| e.to_string())?.next().is_some() {
        return Err(format!("{} exists and is not empty", out.display()));
    }
    let infos = PROVIDERS
        .iter()
        .filter_map(|p| provider(p))
        .map(|p| (p.name().to_string(), p.backend_versions().to_string()))
        .collect();
    let environment = env::collect(infos);
    if a.flag("--require-fixed-frequency") && !environment.cpu_frequency.fixed_frequency {
        return Err("CPU frequency is not fixed: see infrastructure/scripts/cpufreq-pin.sh".into());
    }
    for d in ["summary", "raw"] {
        std::fs::create_dir_all(out.join(d)).map_err(|e| e.to_string())?;
    }
    write_json(&out.join("environment.json"), &environment)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut jobs: Vec<(String, String)> = vec![("none".into(), "merkle".into())];
    for p in PROVIDERS {
        let prov = provider(p).ok_or("provider")?;
        for s in SignaturePolicy::ALL {
            if s.components().iter().all(|x| prov.supports_signature(*x)) {
                jobs.push((p.into(), s.name().into()));
            }
        }
    }
    let mut monitor = cpufreq::Monitor::start();
    for (p, s) in &jobs {
        println!("[exp003] {p} / {s} ({} profile)", profile.name);
        monitor.begin(stem(p, s));
        let status = Command::new(&exe)
            .args([
                "worker",
                "--provider",
                p,
                "--policy",
                s,
                "--profile",
                profile.name,
                "--out",
            ])
            .arg(&out)
            .status()
            .map_err(|e| e.to_string())?;
        monitor.end();
        if !status.success() {
            return Err(format!("worker {p}/{s} failed: {status}"));
        }
    }
    let freq = monitor
        .finish(&out.join("raw").join("cpufreq.csv"))
        .map_err(|e| e.to_string())?;
    write_json(&out.join("summary").join("cpufreq.json"), &freq)?;
    report::write(&out)?;
    println!("[exp003] done: {}", out.join("report.md").display());
    Ok(())
}

fn cmd_worker(a: &Args) -> Result<(), String> {
    let profile = Profile::by_name(a.get("--profile").ok_or("--profile required")?)
        .ok_or("unknown profile")?;
    let out = PathBuf::from(a.get("--out").ok_or("--out required")?);
    let p = a.get("--provider").ok_or("--provider required")?;
    if p == "none" {
        let rows: Vec<_> = work::merkle_scaling(&profile)
            .into_iter()
            .map(|(n, s)| serde_json::json!({ "leaves": n, "root": s }))
            .collect();
        return write_json(&out.join("summary").join("merkle_scaling.json"), &rows);
    }
    let prov = provider(p).ok_or("unknown provider")?;
    let name = a.get("--policy").ok_or("--policy required")?;
    let policy = SignaturePolicy::ALL
        .into_iter()
        .find(|x| x.name() == name)
        .ok_or("unknown policy")?;
    let r = work::run(prov.as_ref(), policy, &profile)?;
    let st = stem(p, name);
    write_json(&out.join("summary").join(format!("{st}.json")), &r)?;
    let mut csv = String::from("series,ns\n");
    for x in &r.series {
        for v in &x.samples {
            let _ = writeln!(csv, "{},{v}", x.name);
        }
    }
    std::fs::write(out.join("raw").join(format!("{st}.samples.csv")), csv)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_worker_runs_for_both_providers() {
        for p in PROVIDERS {
            let prov = provider(p).expect("provider");
            let r =
                work::run(prov.as_ref(), SignaturePolicy::Ed25519, &Profile::SMOKE).expect("run");
            assert_eq!(r.sizes.signed_transfer, 191);
            assert!(r.series.iter().any(|s| s.name == "pipeline"));
            assert!(!r.blocks.is_empty());
        }
    }
}
