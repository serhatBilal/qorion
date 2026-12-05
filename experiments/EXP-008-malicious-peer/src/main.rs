//! EXP-008 harness: what a malicious admitted peer costs, before and after the per-peer limits
//! of RFC-0005 §7.
//!
//! ```text
//! exp008 run    --variant before|after --profile smoke|full --out DIR [--only S1,S3]
//! exp008 worker --scenario S1 --profile full --out DIR
//! exp008 report --in DIR
//! ```
//!
//! One worker process per scenario, so that memory is measured per scenario. Scenarios and
//! registered hypotheses: `docs/experiments/EXP-008.md`.

#![allow(
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::expect_used,
    clippy::unwrap_used,
    missing_docs,
    unreachable_pub
)]

mod attack;
mod net;
mod scenario;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use qorion_bench_common::{cpufreq, env};
use serde::Serialize;

use scenario::Scenario;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Profile {
    pub name: &'static str,
    pub pre_blocks: u64,
    pub attack_blocks: u64,
    pub sync_blocks: u64,
}

impl Profile {
    const SMOKE: Self = Self {
        name: "smoke",
        pre_blocks: 16,
        attack_blocks: 2,
        sync_blocks: 20,
    };
    const FULL: Self = Self {
        name: "full",
        pre_blocks: 16,
        attack_blocks: 6,
        sync_blocks: 200,
    };
    fn by_name(n: &str) -> Option<Self> {
        match n {
            "smoke" => Some(Self::SMOKE),
            "full" => Some(Self::FULL),
            _ => None,
        }
    }
}

/// A full 1 MiB block of ML-DSA-65 transfers (EXP-003).
pub const TXS_PER_BLOCK: usize = 305;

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

#[derive(Serialize)]
struct RunInfo<'a> {
    variant: &'a str,
    profile: Profile,
}

fn cmd_run(a: &Args) -> Result<(), String> {
    let variant = a
        .get("--variant")
        .ok_or("--variant before|after required")?;
    let profile =
        Profile::by_name(a.get("--profile").unwrap_or("smoke")).ok_or("unknown profile")?;
    let out = PathBuf::from(a.get("--out").ok_or("--out DIR required")?);
    if cfg!(debug_assertions) {
        return Err("refusing to benchmark a debug build: use `cargo run --release`".into());
    }
    if out.exists() && out.read_dir().map_err(|e| e.to_string())?.next().is_some() {
        return Err(format!("{} is not empty", out.display()));
    }
    let only: Vec<Scenario> = match a.get("--only") {
        Some(list) => list
            .split(',')
            .map(|n| Scenario::by_name(n).ok_or(format!("unknown scenario {n}")))
            .collect::<Result<_, _>>()?,
        None => Scenario::ALL.to_vec(),
    };
    for d in ["summary", "raw"] {
        std::fs::create_dir_all(out.join(d)).map_err(|e| e.to_string())?;
    }
    let environment = env::collect(vec![
        ("aws-lc".into(), "aws-lc-rs 1.19.0".into()),
        (
            "tls".into(),
            "rustls 0.23.48 (aws-lc-rs, X25519MLKEM768 only)".into(),
        ),
    ]);
    write_json(&out.join("environment.json"), &environment)?;
    write_json(&out.join("run.json"), &RunInfo { variant, profile })?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut monitor = cpufreq::Monitor::start();
    for sc in only {
        println!("[exp008] {variant}: {}", sc.name());
        monitor.begin(sc.name().into());
        let status = Command::new(&exe)
            .args([
                "worker",
                "--scenario",
                sc.name(),
                "--profile",
                profile.name,
                "--out",
            ])
            .arg(&out)
            .status()
            .map_err(|e| e.to_string())?;
        monitor.end();
        if !status.success() {
            return Err(format!("worker {} failed: {status}", sc.name()));
        }
    }
    let freq = monitor
        .finish(&out.join("raw").join("cpufreq.csv"))
        .map_err(|e| e.to_string())?;
    write_json(&out.join("summary").join("cpufreq.json"), &freq)?;
    report(&out)
}

fn cmd_worker(a: &Args) -> Result<(), String> {
    let sc = Scenario::by_name(a.get("--scenario").ok_or("--scenario required")?)
        .ok_or("unknown scenario")?;
    let profile = Profile::by_name(a.get("--profile").ok_or("--profile required")?)
        .ok_or("unknown profile")?;
    let out = PathBuf::from(a.get("--out").ok_or("--out required")?);
    let tmp = std::env::temp_dir().join(format!("exp008-{}", std::process::id()));
    let r = scenario::run(sc, &profile, &tmp);
    let _ = std::fs::remove_dir_all(&tmp);
    write_json(
        &out.join("summary").join(format!("{}.json", sc.name())),
        &r?,
    )
}

fn fmt_ms(v: &serde_json::Value) -> String {
    v.as_f64()
        .map_or_else(|| "censored".into(), |x| format!("{x:.1} ms"))
}

fn report(dir: &Path) -> Result<(), String> {
    for sc in Scenario::ALL {
        let p = dir.join("summary").join(format!("{}.json", sc.name()));
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        match sc {
            Scenario::S5 => println!(
                "S5 sync: {:.0} ms",
                v["s5_sync_ms"].as_f64().unwrap_or(f64::NAN)
            ),
            Scenario::S4 => println!(
                "S4 stuffing: sent {}, control submit {}, reached authority {}, mempools V/C/A {}/{}/{}, RSS +{} MiB",
                v["s4"]["sent"],
                v["s4"]["control_submit"],
                v["s4"]["reached_authority"],
                v["s4"]["mempool_victim"],
                v["s4"]["mempool_control"],
                v["s4"]["mempool_authority"],
                v["rss_growth_kib"].as_u64().unwrap_or(0) / 1024
            ),
            _ => println!(
                "{} victim median {}, control median {}, RSS +{} MiB{}, frames {}, connections {}",
                sc.name(),
                fmt_ms(&v["victim_median_ms"]),
                fmt_ms(&v["control_median_ms"]),
                v["rss_growth_kib"].as_u64().unwrap_or(0) / 1024,
                if v["guard_tripped"].as_bool() == Some(true) {
                    " (guard tripped)"
                } else {
                    ""
                },
                v["frames_sent"],
                v["connections"]
            ),
        }
    }
    Ok(())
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
            .and_then(|d| report(Path::new(d))),
        _ => Err("usage: exp008 run|worker|report (see src/main.rs)".into()),
    };
    match r {
        Ok(()) => {
            // a worker's flooded services may still be draining: do not wait for them
            std::process::exit(0);
        }
        Err(e) => {
            eprintln!("exp008: {e}");
            ExitCode::FAILURE
        }
    }
}
