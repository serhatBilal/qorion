//! One scenario per worker process (`docs/experiments/EXP-008.md`).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use qorion_network::message::{GetBlocks, Message};
use serde::Serialize;

use crate::attack;
use crate::net::{self, Fixture, Net};
use crate::{Profile, TXS_PER_BLOCK};

const CENSOR: Duration = Duration::from_secs(20);
const RSS_GUARD_KIB: u64 = 6 * 1024 * 1024;
/// S1: a nonce that stays inside every sender's window during the run (state nonces 16..22).
const S1_NONCE: u64 = 30;
const S4_TXS: u64 = 8_192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Scenario {
    S0,
    S1,
    S2,
    S3,
    S4,
    S5,
}

impl Scenario {
    pub const ALL: [Self; 6] = [Self::S0, Self::S1, Self::S2, Self::S3, Self::S4, Self::S5];

    pub fn name(self) -> &'static str {
        match self {
            Self::S0 => "S0",
            Self::S1 => "S1",
            Self::S2 => "S2",
            Self::S3 => "S3",
            Self::S4 => "S4",
            Self::S5 => "S5",
        }
    }

    pub fn by_name(n: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == n)
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Outcome {
    pub scenario: String,
    /// Propagation from A's seal to the victim's / the control's import, per attack block.
    /// `null`: censored (not imported within 20 s).
    pub victim_ns: Vec<Option<u64>>,
    pub control_ns: Vec<Option<u64>>,
    /// Median with censored samples ranked above every other; `null` if the median is censored.
    pub victim_median_ms: Option<f64>,
    pub control_median_ms: Option<f64>,
    pub rss_before_kib: u64,
    pub rss_peak_kib: u64,
    pub rss_growth_kib: u64,
    pub guard_tripped: bool,
    pub frames_sent: u64,
    pub connections: u64,
    pub s4: Option<Stuffing>,
    pub s5_sync_ms: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct Stuffing {
    pub sent: u64,
    /// `Ok` or the refusal of the honest transaction at the control follower.
    pub control_submit: String,
    pub reached_authority: bool,
    pub mempool_victim: usize,
    pub mempool_control: usize,
    pub mempool_authority: usize,
}

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

pub fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

fn censored_median_ms(v: &[Option<u64>]) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    let mut s: Vec<u64> = v.iter().map(|x| x.unwrap_or(u64::MAX)).collect();
    s.sort_unstable();
    let n = s.len();
    let (a, b) = if n % 2 == 1 {
        (s[n / 2], s[n / 2])
    } else {
        (s[n / 2 - 1], s[n / 2])
    };
    if a == u64::MAX || b == u64::MAX {
        return None;
    }
    Some((a as f64 + b as f64) / 2.0 / 1e6)
}

/// Samples VmRSS every 20 ms, keeps the peak, and raises `stop` past the guard.
struct Sampler {
    done: Arc<AtomicBool>,
    peak: Arc<AtomicU64>,
    guard: Arc<AtomicBool>,
}

impl Sampler {
    fn start(stop: Arc<AtomicBool>) -> Self {
        let done = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicU64::new(rss_kib()));
        let guard = Arc::new(AtomicBool::new(false));
        let (d, p, g) = (done.clone(), peak.clone(), guard.clone());
        std::thread::spawn(move || {
            while !d.load(Ordering::Relaxed) {
                let r = rss_kib();
                p.fetch_max(r, Ordering::Relaxed);
                if r > RSS_GUARD_KIB {
                    g.store(true, Ordering::Relaxed);
                    stop.store(true, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        Self { done, peak, guard }
    }

    fn finish(self) -> (u64, bool) {
        self.done.store(true, Ordering::Relaxed);
        (
            self.peak.load(Ordering::Relaxed),
            self.guard.load(Ordering::Relaxed),
        )
    }
}

struct Attacker {
    stop: Arc<AtomicBool>,
    sent: Arc<AtomicU64>,
    conns: Arc<AtomicU64>,
    finished: Arc<AtomicBool>,
}

impl Attacker {
    /// Connect (again whenever the victim drops it) and write `frames`, cycling through them,
    /// or only once each if `once`.
    fn start(net: &Net<'_>, frames: Vec<Vec<u8>>, once: bool, stop: Arc<AtomicBool>) -> Self {
        let signer = net.attacker.as_ref().expect("attacker identity").signer();
        let (chain, limits, addr) = (net.chain(), net.limits(), net.addr(1).to_owned());
        let sent = Arc::new(AtomicU64::new(0));
        let conns = Arc::new(AtomicU64::new(0));
        let finished = Arc::new(AtomicBool::new(false));
        let (st, se, co, fi) = (stop.clone(), sent.clone(), conns.clone(), finished.clone());
        std::thread::spawn(move || {
            let mut next = 0usize;
            'outer: while !st.load(Ordering::Relaxed) {
                let Ok(mut raw) = attack::connect(&signer, chain, limits, &addr) else {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                };
                co.fetch_add(1, Ordering::Relaxed);
                loop {
                    if once && next >= frames.len() {
                        // keep the connection open: closing it with unread data would reset it,
                        // and the victim would lose frames it has not read yet
                        fi.store(true, Ordering::Relaxed);
                        while !st.load(Ordering::Relaxed) {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        break 'outer;
                    }
                    match raw.send(&frames[next % frames.len()], &st) {
                        Ok(true) => {
                            se.fetch_add(1, Ordering::Relaxed);
                            next += 1;
                        }
                        Ok(false) => break 'outer,
                        Err(_) => break,
                    }
                }
            }
            fi.store(true, Ordering::Relaxed);
        });
        Self {
            stop,
            sent,
            conns,
            finished,
        }
    }
}

fn produce_full(h: &net::Running, fix: &Fixture, nonce: u64) -> Result<(u64, Instant), String> {
    for tx in fix.block_txs(nonce) {
        h.0.submit(tx)?;
    }
    let p = h.0.produce()?;
    if p.txs != TXS_PER_BLOCK {
        return Err(format!("block {} has {} transactions", p.height, p.txs));
    }
    Ok((p.height, net::produced_at(&h.1, p.height)?))
}

pub fn run(sc: Scenario, profile: &Profile, tmp: &Path) -> Result<Outcome, String> {
    let fix = Fixture::new(TXS_PER_BLOCK)?;
    let mut out = Outcome {
        scenario: sc.name().into(),
        ..Outcome::default()
    };
    if sc == Scenario::S5 {
        out.s5_sync_ms = Some(sync(&fix, profile.sync_blocks, tmp)?);
        return Ok(out);
    }
    let mut net = Net::new(&fix, 3, tmp, true)?;
    let running = net.start_all()?;
    net::wait_mesh(&running, 2)?;
    let pre = profile.pre_blocks;
    for b in 0..pre {
        produce_full(&running[0], &fix, b)?;
    }
    for r in &running[1..] {
        net::imported_at(&r.1, pre)?;
    }
    let limits = net.limits();
    let frame = |m: Message| m.to_frame(&limits).map_err(|e| e.to_string());
    let n = fix.senders.len();
    let frames: Vec<Vec<u8>> = match sc {
        Scenario::S0 | Scenario::S5 => Vec::new(),
        Scenario::S1 => (0..1024)
            .map(|k| {
                frame(Message::Transaction(fix.forged_tx(
                    k % n,
                    S1_NONCE,
                    1 + k as u64,
                )))
            })
            .collect::<Result<_, _>>()?,
        Scenario::S2 => vec![frame(Message::GetBlocks(GetBlocks { from: 1, count: 16 }))?],
        Scenario::S3 => {
            let signer = net.attacker.as_ref().ok_or("attacker")?.signer();
            let mut raw = attack::connect(&signer, net.chain(), limits, net.addr(1))?;
            raw.send(
                &frame(Message::GetBlocks(GetBlocks { from: 1, count: 1 }))?,
                &AtomicBool::new(false),
            )?;
            let b = raw.read_block(limits)?;
            drop(raw);
            vec![frame(Message::Block(b))?]
        }
        Scenario::S4 => (1..=S4_TXS)
            .map(|a| frame(Message::Transaction(fix.attacker_tx(0, a))))
            .collect::<Result<_, _>>()?,
    };
    std::thread::sleep(Duration::from_millis(300));

    let stop = Arc::new(AtomicBool::new(false));
    out.rss_before_kib = rss_kib();
    let sampler = Sampler::start(stop.clone());
    let attacker = (!frames.is_empty())
        .then(|| Attacker::start(&net, frames, sc == Scenario::S4, stop.clone()));

    if sc == Scenario::S4 {
        let a = attacker.as_ref().ok_or("attacker")?;
        let start = Instant::now();
        while !a.finished.load(Ordering::Relaxed) && start.elapsed() < Duration::from_secs(60) {
            std::thread::sleep(Duration::from_millis(50));
        }
        // let relaying settle: the control's mempool unchanged for 500 ms (at most 15 s)
        let (start, mut last, mut since) = (Instant::now(), usize::MAX, Instant::now());
        while start.elapsed() < Duration::from_secs(15) {
            let m = running[2].0.status()?.mempool;
            if m != last {
                (last, since) = (m, Instant::now());
            } else if since.elapsed() >= Duration::from_millis(500) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let honest = fix.single_tx(0, pre);
        let submit = running[2].0.submit(honest);
        let reached = match &submit {
            Ok(id) => net::relayed_within(&running[0].1, *id, Duration::from_secs(5)),
            Err(_) => false,
        };
        out.s4 = Some(Stuffing {
            sent: a.sent.load(Ordering::Relaxed),
            control_submit: match submit {
                Ok(_) => "Ok".into(),
                Err(e) => e,
            },
            reached_authority: reached,
            mempool_victim: running[1].0.status()?.mempool,
            mempool_control: running[2].0.status()?.mempool,
            mempool_authority: running[0].0.status()?.mempool,
        });
    } else {
        std::thread::sleep(Duration::from_secs(1));
        let mut censored_run = 0;
        for k in 0..profile.attack_blocks {
            if censored_run >= 3 {
                out.victim_ns.push(None);
                out.control_ns.push(None);
                continue;
            }
            let (h, t0) = produce_full(&running[0], &fix, pre + k)?;
            let deadline = t0 + CENSOR;
            let left = || deadline.saturating_duration_since(Instant::now());
            let c = net::imported_at_within(&running[2].1, h, left()).ok();
            let v = net::imported_at_within(&running[1].1, h, left()).ok();
            out.control_ns.push(c.map(|t| ns(t - t0)));
            out.victim_ns.push(v.map(|t| ns(t - t0)));
            censored_run = if v.is_none() { censored_run + 1 } else { 0 };
        }
    }
    stop.store(true, Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(300));
    let (peak, guard) = sampler.finish();
    out.rss_peak_kib = peak;
    out.rss_growth_kib = peak.saturating_sub(out.rss_before_kib);
    out.guard_tripped = guard;
    if let Some(a) = &attacker {
        a.stop.store(true, Ordering::Relaxed);
        out.frames_sent = a.sent.load(Ordering::Relaxed);
        out.connections = a.conns.load(Ordering::Relaxed);
    }
    out.victim_median_ms = censored_median_ms(&out.victim_ns);
    out.control_median_ms = censored_median_ms(&out.control_ns);
    // the services are not shut down: a flooded one may take long to drain, and the worker
    // process exits right after writing its result
    net.cleanup();
    Ok(out)
}

/// S5: a follower `blocks` behind, no attacker; from its start to importing the last block.
fn sync(fix: &Fixture, blocks: u64, tmp: &Path) -> Result<f64, String> {
    let mut net = Net::new(fix, 2, tmp, false)?;
    let a = net.start(0)?;
    for b in 0..blocks {
        produce_full(&a, fix, b)?;
    }
    let t0 = Instant::now();
    let f = net.start(1)?;
    let at = net::imported_at_within(&f.1, blocks, Duration::from_secs(600))?;
    let ms = at.duration_since(t0).as_secs_f64() * 1e3;
    net.cleanup();
    Ok(ms)
}
