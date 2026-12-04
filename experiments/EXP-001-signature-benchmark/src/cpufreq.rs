//! CPU frequency, temperature and thermal-throttle monitoring during a run (EXP-001b).
//!
//! Everything is read from sysfs without privileges. `scaling_cur_freq` under `intel_pstate`
//! is the kernel's APERF/MPERF-based estimate of the last interval, not an instantaneous
//! reading. A worker is single-threaded for most of its series, so the frequency of the
//! busiest CPU (the maximum over CPUs in a sample) is taken as the frequency it ran at; the
//! parallel phase loads all CPUs.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Serialize;

const CPU: &str = "/sys/devices/system/cpu";
const PERIOD: Duration = Duration::from_millis(100);

fn read_u64(path: &str) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn cpu_ids() -> Vec<usize> {
    let mut ids: Vec<usize> = std::fs::read_dir(CPU)
        .map(|d| {
            d.filter_map(Result::ok)
                .filter_map(|e| e.file_name().to_str()?.strip_prefix("cpu")?.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    ids.sort_unstable();
    ids
}

/// Package temperature in milli-degrees Celsius (`x86_pkg_temp` thermal zone), if present.
fn pkg_temp_mc() -> Option<u64> {
    let zones = std::fs::read_dir("/sys/class/thermal").ok()?;
    zones.filter_map(Result::ok).find_map(|z| {
        let p = z.path();
        let ty = std::fs::read_to_string(p.join("type")).ok()?;
        (ty.trim() == "x86_pkg_temp")
            .then(|| {
                std::fs::read_to_string(p.join("temp"))
                    .ok()?
                    .trim()
                    .parse()
                    .ok()
            })
            .flatten()
    })
}

/// Thermal-throttle event counters summed over CPUs: `(core, package)`.
#[must_use]
pub fn throttle_counts() -> (u64, u64) {
    let (mut core, mut pkg) = (0, 0);
    for id in cpu_ids() {
        let base = format!("{CPU}/cpu{id}/thermal_throttle");
        core += read_u64(&format!("{base}/core_throttle_count")).unwrap_or(0);
        // the package counter is reported identically by every CPU of the package
        if id == 0 {
            pkg = read_u64(&format!("{base}/package_throttle_count")).unwrap_or(0);
        }
    }
    (core, pkg)
}

/// Frequency configuration, recorded in `environment.json`.
#[derive(Debug, Serialize)]
pub struct FreqConfig {
    pub driver: Option<String>,
    pub no_turbo: Option<String>,
    /// Distinct `governor/epp/min_khz/max_khz` tuples over all CPUs (one entry when uniform).
    pub per_cpu_settings: Vec<String>,
    /// True when turbo is off and every CPU has `scaling_min_freq == scaling_max_freq`.
    pub fixed_frequency: bool,
    pub fixed_khz: Option<u64>,
    pub ac_online: Option<bool>,
}

fn read_s(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

#[must_use]
pub fn config() -> FreqConfig {
    let mut settings = Vec::new();
    let mut fixed: Option<Option<u64>> = None; // None = no CPU seen yet; Some(None) = not fixed
    for id in cpu_ids() {
        let base = format!("{CPU}/cpu{id}/cpufreq");
        let (min, max) = (
            read_u64(&format!("{base}/scaling_min_freq")),
            read_u64(&format!("{base}/scaling_max_freq")),
        );
        let s = format!(
            "{}/{}/{}/{}",
            read_s(&format!("{base}/scaling_governor")).unwrap_or_default(),
            read_s(&format!("{base}/energy_performance_preference")).unwrap_or_default(),
            min.unwrap_or(0),
            max.unwrap_or(0)
        );
        if !settings.contains(&s) {
            settings.push(s);
        }
        let this = match (min, max) {
            (Some(a), Some(b)) if a == b => Some(a),
            _ => None,
        };
        fixed = Some(match fixed {
            None => this,
            Some(prev) if prev == this => prev,
            Some(_) => None,
        });
    }
    let no_turbo = read_s(&format!("{CPU}/intel_pstate/no_turbo"));
    let fixed_khz = fixed.flatten().filter(|_| no_turbo.as_deref() == Some("1"));
    let ac_online = std::fs::read_dir("/sys/class/power_supply")
        .ok()
        .and_then(|d| {
            d.filter_map(Result::ok)
                .filter(|e| {
                    read_s(&format!("{}/type", e.path().display())).as_deref() == Some("Mains")
                })
                .find_map(|e| read_u64(&format!("{}/online", e.path().display())))
                .map(|v| v == 1)
        });
    FreqConfig {
        driver: read_s(&format!("{CPU}/cpu0/cpufreq/scaling_driver")),
        no_turbo,
        per_cpu_settings: settings,
        fixed_frequency: fixed_khz.is_some(),
        fixed_khz,
        ac_online,
    }
}

struct Sample {
    t_ms: u64,
    job: usize,
    max_khz: u64,
    min_khz: u64,
    temp_mc: Option<u64>,
}

/// Per-job frequency summary, `summary/cpufreq.json`.
#[derive(Debug, Serialize)]
pub struct JobFreq {
    pub job: String,
    pub samples: usize,
    /// Busiest-CPU frequency (kHz) over the job: median, 1st percentile, maximum.
    pub busy_khz_median: u64,
    pub busy_khz_p1: u64,
    pub busy_khz_max: u64,
    pub temp_c_max: Option<f64>,
    pub core_throttle_events: u64,
    pub package_throttle_events: u64,
}

/// A job's name with the throttle counters `(core, package)` before and after it.
struct Job {
    name: String,
    before: (u64, u64),
    after: (u64, u64),
}

/// Background sampler. `set_job` marks which job the following samples belong to.
pub struct Monitor {
    stop: Arc<AtomicBool>,
    job: Arc<Mutex<usize>>,
    samples: Arc<Mutex<Vec<Sample>>>,
    handle: Option<JoinHandle<()>>,
    jobs: Vec<Job>,
}

impl Monitor {
    #[must_use]
    pub fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let job = Arc::new(Mutex::new(usize::MAX));
        let samples = Arc::new(Mutex::new(Vec::new()));
        let (s, j, out) = (stop.clone(), job.clone(), samples.clone());
        let handle = std::thread::spawn(move || {
            let ids = cpu_ids();
            let t0 = Instant::now();
            while !s.load(Ordering::Relaxed) {
                let freqs: Vec<u64> = ids
                    .iter()
                    .filter_map(|id| read_u64(&format!("{CPU}/cpu{id}/cpufreq/scaling_cur_freq")))
                    .collect();
                let job = *j.lock().expect("lock");
                if let (Some(&max), Some(&min)) = (freqs.iter().max(), freqs.iter().min()) {
                    out.lock().expect("lock").push(Sample {
                        t_ms: t0.elapsed().as_millis() as u64,
                        job,
                        max_khz: max,
                        min_khz: min,
                        temp_mc: pkg_temp_mc(),
                    });
                }
                std::thread::sleep(PERIOD);
            }
        });
        Self {
            stop,
            job,
            samples,
            handle: Some(handle),
            jobs: Vec::new(),
        }
    }

    pub fn begin(&mut self, name: String) {
        let c = throttle_counts();
        self.jobs.push(Job {
            name,
            before: c,
            after: c,
        });
        *self.job.lock().expect("lock") = self.jobs.len() - 1;
    }

    pub fn end(&mut self) {
        *self.job.lock().expect("lock") = usize::MAX;
        if let Some(last) = self.jobs.last_mut() {
            last.after = throttle_counts();
        }
    }

    /// Stop sampling; write `raw/cpufreq.csv` and return the per-job summaries.
    pub fn finish(mut self, raw_csv: &Path) -> std::io::Result<Vec<JobFreq>> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let samples = std::mem::take(&mut *self.samples.lock().expect("lock"));
        let mut csv = String::from("t_ms,job,busiest_cpu_khz,idlest_cpu_khz,pkg_temp_mc\n");
        for x in &samples {
            let job = self.jobs.get(x.job).map_or("-", |j| j.name.as_str());
            let temp = x.temp_mc.map(|t| t.to_string()).unwrap_or_default();
            let _ = writeln!(csv, "{},{job},{},{},{temp}", x.t_ms, x.max_khz, x.min_khz);
        }
        std::fs::write(raw_csv, csv)?;
        Ok(self
            .jobs
            .iter()
            .enumerate()
            .map(
                |(
                    i,
                    Job {
                        name,
                        before,
                        after,
                    },
                )| {
                    let mut f: Vec<u64> = samples
                        .iter()
                        .filter(|x| x.job == i)
                        .map(|x| x.max_khz)
                        .collect();
                    f.sort_unstable();
                    let pick = |q: f64| -> u64 {
                        if f.is_empty() {
                            return 0;
                        }
                        let rank = ((q * f.len() as f64).ceil() as usize).clamp(1, f.len());
                        f[rank - 1]
                    };
                    let temp = samples
                        .iter()
                        .filter(|x| x.job == i)
                        .filter_map(|x| x.temp_mc)
                        .max()
                        .map(|t| t as f64 / 1000.0);
                    JobFreq {
                        job: name.clone(),
                        samples: f.len(),
                        busy_khz_median: pick(0.5),
                        busy_khz_p1: pick(0.01),
                        busy_khz_max: f.last().copied().unwrap_or(0),
                        temp_c_max: temp,
                        core_throttle_events: after.0.saturating_sub(before.0),
                        package_throttle_events: after.1.saturating_sub(before.1),
                    }
                },
            )
            .collect())
    }
}
