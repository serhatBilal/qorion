//! Test-environment record (EXP-001 methodology: hardware, OS, toolchain, providers, flags).

use std::process::Command;

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Environment {
    pub cpu_model: String,
    pub logical_cpus: usize,
    pub mem_total_kib: Option<u64>,
    pub os: String,
    pub kernel: String,
    pub cpu_governor: Option<String>,
    pub intel_no_turbo: Option<String>,
    pub cpu_frequency: crate::cpufreq::FreqConfig,
    /// Thermal-throttle event counters (core, package) since boot, at the start of the run.
    pub throttle_counts_at_start: (u64, u64),
    pub rustc: &'static str,
    pub build_profile: &'static str,
    pub opt_level: &'static str,
    pub target: &'static str,
    pub debug_assertions: bool,
    pub git_commit: Option<String>,
    pub git_dirty: Option<bool>,
    pub providers: Vec<(String, String)>,
    /// Resolved versions of the cryptographic dependencies, from the workspace `Cargo.lock`.
    pub dependency_versions: Vec<(String, String)>,
}

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

fn field(text: &str, key: &str) -> Option<String> {
    text.lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_once([':', '=']))
        .map(|(_, v)| v.trim().trim_matches('"').to_string())
}

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[must_use]
pub fn collect(providers: Vec<(String, String)>) -> Environment {
    let cpuinfo = read("/proc/cpuinfo").unwrap_or_default();
    let meminfo = read("/proc/meminfo").unwrap_or_default();
    let os_release = read("/etc/os-release").unwrap_or_default();
    Environment {
        cpu_model: field(&cpuinfo, "model name").unwrap_or_else(|| "unknown".into()),
        logical_cpus: std::thread::available_parallelism().map_or(1, usize::from),
        mem_total_kib: field(&meminfo, "MemTotal")
            .and_then(|v| v.trim_end_matches("kB").trim().parse().ok()),
        os: field(&os_release, "PRETTY_NAME").unwrap_or_else(|| "unknown".into()),
        kernel: read("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".into()),
        cpu_governor: read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        intel_no_turbo: read("/sys/devices/system/cpu/intel_pstate/no_turbo"),
        cpu_frequency: crate::cpufreq::config(),
        throttle_counts_at_start: crate::cpufreq::throttle_counts(),
        rustc: env!("QORION_BENCH_RUSTC"),
        build_profile: env!("QORION_BENCH_PROFILE"),
        opt_level: env!("QORION_BENCH_OPT_LEVEL"),
        target: env!("QORION_BENCH_TARGET"),
        debug_assertions: cfg!(debug_assertions),
        git_commit: git(&["rev-parse", "HEAD"]),
        git_dirty: git(&["status", "--porcelain"]).map(|s| !s.is_empty()),
        providers,
        dependency_versions: locked_versions(include_str!("../../../Cargo.lock")),
    }
}

const TRACKED: &[&str] = &[
    "ed25519-dalek",
    "curve25519-dalek",
    "ml-dsa",
    "slh-dsa",
    "ml-kem",
    "sha2",
    "sha3",
    "aws-lc-rs",
    "aws-lc-sys",
    "getrandom",
];

/// `(name, version)` of the tracked crates in a `Cargo.lock`.
#[must_use]
pub fn locked_versions(lock: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut name: Option<&str> = None;
    for line in lock.lines() {
        if let Some(n) = line.strip_prefix("name = ") {
            name = Some(n.trim_matches('"'));
        } else if let (Some(v), Some(n)) = (line.strip_prefix("version = "), name.take())
            && TRACKED.contains(&n)
        {
            out.push((n.to_string(), v.trim_matches('"').to_string()));
        }
    }
    out
}

/// Peak resident set size of this process (KiB), from `/proc/self/status` `VmHWM`.
#[must_use]
pub fn peak_rss_kib() -> Option<u64> {
    let s = read("/proc/self/status")?;
    field(&s, "VmHWM")?
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()
}

/// CPU time consumed by the calling thread (ns), from `/proc/thread-self/schedstat`.
#[must_use]
pub fn thread_cpu_ns() -> Option<u64> {
    read("/proc/thread-self/schedstat")?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}
