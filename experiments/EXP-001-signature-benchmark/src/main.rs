//! EXP-001 harness: post-quantum signature performance and hybrid evaluation.
//!
//! ```text
//! exp001 run    --profile smoke|quick|full --out DIR [--allow-debug] [--require-fixed-frequency]
//! exp001 worker --provider rustcrypto|aws-lc --scheme <policy> --profile P --out DIR
//! exp001 report --in DIR
//! exp001 compare --out DIR RUN_DIR RUN_DIR [...]
//! exp001 sigvar  --provider P --algorithm A [--keys K] --sigs N --reps R --out DIR
//! ```
//!
//! `run` records the environment, then starts one `worker` process per (provider, scheme) and
//! one baseline worker (no cryptography) for the peak-RSS reference, and finally writes the
//! report. Output layout: `environment.json`, `summary/*.json`, `raw/*.samples.csv`,
//! `raw/*.series.csv`, `report.md`. See `docs/experiments/EXP-001.md` for the methodology.

// A measurement CLI, not protocol code: printing, float statistics and casts are intended here.
#![allow(
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::expect_used,
    missing_docs,
    unreachable_pub
)]

mod bench;
mod charts;
mod compare;
mod cpufreq;
mod env;
mod report;
mod sigvar;
mod stats;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use qorion_crypto::{SignaturePolicy, SignatureProvider};
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_crypto_provider_rust::RustCryptoProvider;

use crate::bench::Profile;

const PROVIDERS: [&str; 2] = ["rustcrypto", "aws-lc"];

fn provider(name: &str) -> Option<Box<dyn SignatureProvider>> {
    match name {
        "rustcrypto" => Some(Box::new(RustCryptoProvider)),
        "aws-lc" => Some(Box::new(AwsLcProvider)),
        _ => None,
    }
}

fn scheme(name: &str) -> Option<SignaturePolicy> {
    SignaturePolicy::ALL.into_iter().find(|p| p.name() == name)
}

fn file_stem(provider: &str, scheme: &str) -> String {
    format!("{provider}__{}", scheme.replace('+', "_"))
}

struct Args(Vec<String>);

impl Args {
    fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .position(|a| a == key)
            .and_then(|i| self.0.get(i + 1))
            .map(String::as_str)
    }
    fn flag(&self, key: &str) -> bool {
        self.0.iter().any(|a| a == key)
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = argv.split_first() else {
        eprintln!("usage: exp001 run|worker|report|compare ...");
        return ExitCode::from(2);
    };
    let args = Args(rest.to_vec());
    let result = match cmd.as_str() {
        "run" => cmd_run(&args),
        "worker" => cmd_worker(&args),
        "report" => args
            .get("--in")
            .ok_or_else(|| "--in DIR required".to_string())
            .and_then(|d| report::write(Path::new(d))),
        "compare" => cmd_compare(rest),
        "sigvar" => cmd_sigvar(&args),
        other => Err(format!("unknown command {other}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_run(args: &Args) -> Result<(), String> {
    let profile = Profile::by_name(args.get("--profile").unwrap_or("quick"))
        .ok_or("unknown profile (smoke|quick|full)")?;
    let out = PathBuf::from(args.get("--out").ok_or("--out DIR required")?);
    if cfg!(debug_assertions) && !args.flag("--allow-debug") {
        return Err("refusing to benchmark a debug build: use `cargo run --release`".into());
    }
    if out.exists() && out.read_dir().map_err(|e| e.to_string())?.next().is_some() {
        return Err(format!(
            "{} exists and is not empty (results are never overwritten)",
            out.display()
        ));
    }
    // Record the environment before creating the output directory, so that a run inside the
    // repository reports the state of the checked-out tree, not its own output.
    let infos = PROVIDERS
        .iter()
        .filter_map(|p| provider(p))
        .map(|p| (p.name().to_string(), p.backend_versions().to_string()))
        .collect();
    let environment = env::collect(infos);
    if args.flag("--require-fixed-frequency") && !environment.cpu_frequency.fixed_frequency {
        return Err(format!(
            "CPU frequency is not fixed ({:?}, no_turbo {:?}): see infrastructure/scripts/cpufreq-pin.sh",
            environment.cpu_frequency.per_cpu_settings, environment.cpu_frequency.no_turbo
        ));
    }
    std::fs::create_dir_all(out.join("summary")).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(out.join("raw")).map_err(|e| e.to_string())?;
    write_json(&out.join("environment.json"), &environment)?;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut jobs: Vec<(String, String)> = vec![("none".into(), "baseline".into())];
    for p in PROVIDERS {
        let prov = provider(p).ok_or("provider")?;
        for s in SignaturePolicy::ALL {
            if s.components().iter().all(|a| prov.supports_signature(*a)) {
                jobs.push((p.into(), s.name().into()));
            }
        }
    }
    let mut monitor = cpufreq::Monitor::start();
    for (p, s) in &jobs {
        println!("[exp001] {p} / {s} ({} profile)", profile.name);
        monitor.begin(file_stem(p, s));
        let status = Command::new(&exe)
            .args([
                "worker",
                "--provider",
                p,
                "--scheme",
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
    println!("[exp001] done: {}", out.join("report.md").display());
    Ok(())
}

fn cmd_sigvar(args: &Args) -> Result<(), String> {
    if cfg!(debug_assertions) {
        return Err("refusing to benchmark a debug build".into());
    }
    let p = args.get("--provider").ok_or("--provider required")?;
    let prov = provider(p).ok_or("unknown provider")?;
    let a = args.get("--algorithm").ok_or("--algorithm required")?;
    let alg = qorion_crypto::AlgorithmId::ALL
        .into_iter()
        .find(|x| x.name() == a)
        .ok_or("unknown algorithm")?;
    let num = |k: &str| -> Result<usize, String> {
        args.get(k)
            .ok_or(format!("{k} required"))?
            .parse()
            .map_err(|e| format!("{k}: {e}"))
    };
    let (sigs, reps) = (num("--sigs")?, num("--reps")?);
    let keys = if args.get("--keys").is_some() {
        num("--keys")?
    } else {
        1
    };
    if sigs == 0 || reps == 0 || keys == 0 {
        return Err("--keys, --sigs and --reps must be positive".into());
    }
    let out = PathBuf::from(args.get("--out").ok_or("--out required")?);
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let stem = file_stem(p, a);
    let r = sigvar::run(
        prov.as_ref(),
        alg,
        keys,
        sigs,
        reps,
        &out.join(format!("{stem}.csv")),
    )
    .map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string(&r).map_err(|e| e.to_string())?);
    write_json(&out.join(format!("{stem}.json")), &r)
}

fn cmd_compare(rest: &[String]) -> Result<(), String> {
    let (Some(flag), Some(out), runs) =
        (rest.first(), rest.get(1), rest.get(2..).unwrap_or_default())
    else {
        return Err("usage: exp001 compare --out DIR RUN_DIR RUN_DIR [...]".into());
    };
    if flag != "--out" {
        return Err("usage: exp001 compare --out DIR RUN_DIR RUN_DIR [...]".into());
    }
    let dirs: Vec<&Path> = runs.iter().map(Path::new).collect();
    compare::write(&dirs, Path::new(out))
}

fn cmd_worker(args: &Args) -> Result<(), String> {
    let profile = Profile::by_name(args.get("--profile").ok_or("--profile required")?)
        .ok_or("unknown profile")?;
    let out = PathBuf::from(args.get("--out").ok_or("--out required")?);
    let p = args.get("--provider").ok_or("--provider required")?;
    if p == "none" {
        // Peak RSS of the harness itself with no cryptographic work: the reference for others.
        let baseline = serde_json::json!({ "peak_rss_kib": env::peak_rss_kib() });
        return write_json(&out.join("summary").join("baseline.json"), &baseline);
    }
    let prov = provider(p).ok_or("unknown provider")?;
    let s = scheme(args.get("--scheme").ok_or("--scheme required")?).ok_or("unknown scheme")?;
    let result = bench::run(prov.as_ref(), s, &profile).map_err(|e| e.to_string())?;
    let stem = file_stem(p, s.name());
    write_json(&out.join("summary").join(format!("{stem}.json")), &result)?;
    bench::write_samples(
        &out.join("raw").join(format!("{stem}.samples.csv")),
        &result,
    )
    .map_err(|e| e.to_string())?;
    bench::write_csv(&out.join("raw").join(format!("{stem}.series.csv")), &result)
        .map_err(|e| e.to_string())
}

fn write_json<T: serde::Serialize>(path: &Path, v: &T) -> Result<(), String> {
    let s = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    std::fs::write(path, s + "\n").map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_supported_scheme_runs_with_the_smoke_profile() {
        for p in PROVIDERS {
            let prov = provider(p).expect("provider");
            for s in [
                SignaturePolicy::Ed25519,
                SignaturePolicy::HybridEd25519MlDsa65,
            ] {
                let r = bench::run(prov.as_ref(), s, &Profile::SMOKE).expect("run");
                assert_eq!(r.scheme, s.name());
                assert!(
                    r.series
                        .iter()
                        .all(|x| x.summary.n >= Profile::SMOKE.min_iters)
                );
                assert_eq!(r.transaction_overhead.len(), bench::PAYLOADS.len());
                assert!(r.parallel.as_ref().is_some_and(|x| x.verifications > 0));
                assert_eq!(r.sizes.key_commitment, 32);
            }
        }
    }

    #[test]
    fn locked_versions_are_found() {
        let v = env::locked_versions(include_str!("../../../Cargo.lock"));
        assert!(v.iter().any(|(n, ver)| n == "ml-dsa" && ver == "0.1.2"));
    }
}
