//! EXP-005 harness: cost of the state commitment as the number of accounts grows.
//!
//! ```text
//! exp005 run    --profile smoke|full|followup --out DIR
//! exp005 worker --policy <name> --n N --profile P --out DIR
//! exp005 report --in DIR
//! ```
//!
//! One worker process per (policy, n), so that memory is measured per state. Methodology and
//! registered hypotheses: `docs/experiments/EXP-005.md`.

#![allow(
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::expect_used,
    missing_docs,
    unreachable_pub
)]

mod report;
mod work;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use qorion_bench_common::{cpufreq, env};
use qorion_crypto::SignaturePolicy;
use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Profile {
    pub name: &'static str,
    pub ed25519_n: &'static [usize],
    pub mldsa_n: &'static [usize],
    pub reps: usize,
    pub reps_large: usize,
    pub snapshot_reps: usize,
}

impl Profile {
    const SMOKE: Self = Self {
        name: "smoke",
        ed25519_n: &[1_000],
        mldsa_n: &[1_000],
        reps: 3,
        reps_large: 2,
        snapshot_reps: 1,
    };
    const FULL: Self = Self {
        name: "full",
        ed25519_n: &[1_000, 10_000, 100_000, 1_000_000],
        mldsa_n: &[1_000, 10_000, 100_000],
        reps: 15,
        reps_large: 7,
        snapshot_reps: 3,
    };
    /// The large cases only, to measure the node's leaf cache (EXP-005 follow-up).
    const FOLLOWUP: Self = Self {
        name: "followup",
        ed25519_n: &[100_000, 1_000_000],
        mldsa_n: &[10_000, 100_000],
        reps: 15,
        reps_large: 7,
        snapshot_reps: 1,
    };
    fn by_name(n: &str) -> Option<Self> {
        match n {
            "smoke" => Some(Self::SMOKE),
            "full" => Some(Self::FULL),
            "followup" => Some(Self::FOLLOWUP),
            _ => None,
        }
    }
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
}

fn write_json<T: Serialize>(path: &Path, v: &T) -> Result<(), String> {
    let s = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    std::fs::write(path, s + "\n").map_err(|e| e.to_string())
}

fn policy_by_name(name: &str) -> Option<SignaturePolicy> {
    SignaturePolicy::ALL.into_iter().find(|p| p.name() == name)
}

fn cmd_run(a: &Args) -> Result<(), String> {
    let profile =
        Profile::by_name(a.get("--profile").unwrap_or("smoke")).ok_or("unknown profile")?;
    let out = PathBuf::from(a.get("--out").ok_or("--out DIR required")?);
    if cfg!(debug_assertions) {
        return Err("refusing to benchmark a debug build: use `cargo run --release`".into());
    }
    if out.exists() && out.read_dir().map_err(|e| e.to_string())?.next().is_some() {
        return Err(format!("{} is not empty", out.display()));
    }
    for d in ["summary", "raw"] {
        std::fs::create_dir_all(out.join(d)).map_err(|e| e.to_string())?;
    }
    let environment = env::collect(vec![("aws-lc".into(), "aws-lc-rs 1.19.0".into())]);
    write_json(&out.join("environment.json"), &environment)?;
    write_json(&out.join("profile.json"), &profile)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut jobs = Vec::new();
    for &n in profile.ed25519_n {
        jobs.push((SignaturePolicy::Ed25519, n));
    }
    for &n in profile.mldsa_n {
        jobs.push((SignaturePolicy::MlDsa65, n));
    }
    let mut monitor = cpufreq::Monitor::start();
    for (p, n) in &jobs {
        println!("[exp005] {} n={n} ({} profile)", p.name(), profile.name);
        monitor.begin(format!("{}__{n}", p.name()));
        let status = Command::new(&exe)
            .args([
                "worker",
                "--policy",
                p.name(),
                "--n",
                &n.to_string(),
                "--profile",
                profile.name,
                "--out",
            ])
            .arg(&out)
            .status()
            .map_err(|e| e.to_string())?;
        monitor.end();
        if !status.success() {
            return Err(format!("worker {}/{n} failed: {status}", p.name()));
        }
    }
    let freq = monitor
        .finish(&out.join("raw").join("cpufreq.csv"))
        .map_err(|e| e.to_string())?;
    write_json(&out.join("summary").join("cpufreq.json"), &freq)?;
    report::write(&out)?;
    println!("[exp005] done: {}", out.join("report.md").display());
    Ok(())
}

fn cmd_worker(a: &Args) -> Result<(), String> {
    let profile = Profile::by_name(a.get("--profile").ok_or("--profile required")?)
        .ok_or("unknown profile")?;
    let out = PathBuf::from(a.get("--out").ok_or("--out required")?);
    let policy =
        policy_by_name(a.get("--policy").ok_or("--policy required")?).ok_or("unknown policy")?;
    let n: usize = a
        .get("--n")
        .ok_or("--n required")?
        .parse()
        .map_err(|_| "bad --n")?;
    let r = work::run(policy, n, &profile, &out.join("raw"))?;
    write_json(
        &out.join("summary")
            .join(format!("{}__{n}.json", policy.name())),
        &r,
    )
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, rest) = match argv.split_first() {
        Some((c, r)) => (c.as_str(), Args(r.to_vec())),
        None => ("", Args(vec![])),
    };
    let r = match cmd {
        "run" => cmd_run(&rest),
        "worker" => cmd_worker(&rest),
        "report" => rest
            .get("--in")
            .ok_or_else(|| "--in DIR required".to_owned())
            .and_then(|d| report::write(Path::new(d))),
        _ => Err("usage: exp005 run|worker|report (see src/main.rs)".into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("exp005: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_job_runs_and_leaf_cache_matches() {
        let dir = std::env::temp_dir().join(format!("exp005-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        for p in [SignaturePolicy::Ed25519, SignaturePolicy::MlDsa65] {
            let r = work::run(p, 400, &Profile::SMOKE, &dir).expect("run");
            assert_eq!(r.n, 400);
            assert_eq!(r.transfers, 200);
            assert_eq!(r.snapshot_bytes, r.predicted_snapshot_bytes);
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
