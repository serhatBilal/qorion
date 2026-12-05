//! EXP-007 harness: cost of the authenticated devnet network (RFC-0005).
//!
//! ```text
//! exp007 run --profile smoke|full|followup --out DIR [--nodes-dir DIR]
//! ```
//!
//! `--nodes-dir` puts the node directories elsewhere (default: the system temporary
//! directory); the follow-up uses a tmpfs to take `fsync` out of the measurement.
//!
//! Every node runs in this process, with its own threads, store and keys, connected over
//! loopback TLS. Series and registered hypotheses: `docs/experiments/EXP-007.md`.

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

mod net;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use qorion_bench_common::stats::{Summary, summarize};
use qorion_bench_common::{cpufreq, env};
use qorion_block::Block;
use qorion_network::message::{FrameReader, Limits, Message};
use qorion_network::tls::TlsContext;
use serde::Serialize;

use net::{Fixture, Net, P};

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Profile {
    pub name: &'static str,
    pub connect_reps: usize,
    pub stream_reps: usize,
    pub stream_frames: usize,
    pub propagate_nodes: &'static [usize],
    pub propagate_blocks: usize,
    pub tx_hops: usize,
    pub sync_blocks: u64,
}

impl Profile {
    const SMOKE: Self = Self {
        name: "smoke",
        connect_reps: 20,
        stream_reps: 2,
        stream_frames: 8,
        propagate_nodes: &[4],
        propagate_blocks: 3,
        tx_hops: 20,
        sync_blocks: 10,
    };
    const FULL: Self = Self {
        name: "full",
        connect_reps: 200,
        stream_reps: 5,
        stream_frames: 64,
        propagate_nodes: &[4, 8],
        propagate_blocks: 15,
        tx_hops: 200,
        sync_blocks: 200,
    };
    /// Post-hoc diagnostics after the full run (not registered): the propagation and sync
    /// series again, with `execute_parallel`, typically on a tmpfs.
    const FOLLOWUP: Self = Self {
        name: "followup",
        connect_reps: 20,
        stream_reps: 1,
        stream_frames: 8,
        propagate_nodes: &[4, 8],
        propagate_blocks: 15,
        tx_hops: 20,
        sync_blocks: 200,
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

/// Senders per block: a full 1 MiB block of ML-DSA-65 transfers (EXP-003).
pub const TXS_PER_BLOCK: usize = 305;

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

fn write_json<T: Serialize>(path: &Path, v: &T) -> Result<(), String> {
    let s = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    std::fs::write(path, s + "\n").map_err(|e| e.to_string())
}

fn write_csv(path: &Path, header: &str, rows: &[String]) -> Result<(), String> {
    let mut s = String::from(header);
    s.push('\n');
    for r in rows {
        s.push_str(r);
        s.push('\n');
    }
    std::fs::write(path, s).map_err(|e| e.to_string())
}

#[derive(Debug, Serialize)]
struct Results {
    connect: Summary,
    stream_mb_per_s: Vec<f64>,
    stream_mb_per_s_median: f64,
    block_frame_bytes: usize,
    block_frame_decode: Summary,
    propagate: Vec<Propagation>,
    tx_hop: Summary,
    sync: SyncResult,
    /// Diagnostic added after the smoke run (not a registered series): `Store::append` of a
    /// full sealed block, write plus `sync_data`, on the file system of the node directories.
    append: Summary,
}

#[derive(Debug, Serialize)]
struct Propagation {
    nodes: usize,
    blocks: usize,
    /// Seal stored at the authority to import at the last follower, per block.
    to_last: Summary,
    /// Every follower's import, per block.
    to_each: Summary,
    /// Single-node `execute_block` of the same blocks (median of 3 per block).
    execute: Summary,
    /// Median `to_last` minus median `execute`.
    overhead_last_ms: f64,
    /// Diagnostic added after the full run: the same blocks executed by `nodes - 1` threads at
    /// once (one per follower, as in the devnet), the slowest per block.
    execute_parallel_slowest: Summary,
}

#[derive(Debug, Serialize)]
struct SyncResult {
    blocks: u64,
    /// From starting the follower to importing the last block.
    sync_ms: f64,
    execute: Summary,
    execute_sum_ms: f64,
    /// `sync_ms / (blocks × median execute)`, the registered H5 ratio.
    ratio_to_median: f64,
    /// `sync_ms / Σ execute`.
    ratio_to_sum: f64,
}

/// `connect`: TCP connect, TLS, both Hellos verified, until the peer's first Status arrives.
fn series_connect(fix: &Fixture, reps: usize, tmp: &Path) -> Result<Summary, String> {
    let mut net = Net::new(fix, 2, &tmp.join("connect"))?;
    // the service is the node with the greater id; the harness dials as the smaller one
    let (me, them) = if net.id(0) < net.id(1) {
        (0, 1)
    } else {
        (1, 0)
    };
    let (svc, _obs) = net.start(them)?;
    let local = net.local(me);
    let entry = net.entry(them);
    let mut samples = Vec::with_capacity(reps);
    for _ in 0..reps {
        let t0 = Instant::now();
        let est = qorion_network::conn::dial(&local, &entry).map_err(|e| e.to_string())?;
        let (tx, rx) = std::sync::mpsc::channel();
        let link = est
            .start(move |i| {
                if matches!(
                    i,
                    qorion_network::conn::Inbound::Message(Message::Status(_), _)
                ) {
                    let _ = tx.send(Instant::now());
                }
            })
            .map_err(|e| e.to_string())?;
        let t1 = rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| "no Status after connecting")?;
        samples.push(ns(t1 - t0));
        drop(link);
    }
    drop(svc);
    net.cleanup();
    summarize(&samples).ok_or_else(|| "no samples".into())
}

/// `stream`: one TLS connection carrying `frames` copies of a real 1 MiB Block frame, read as
/// plaintext without decoding. MB/s = 10^6 bytes per second.
fn series_stream(frame: &[u8], reps: usize, frames: usize) -> Result<Vec<f64>, String> {
    let mut out = Vec::new();
    for _ in 0..reps {
        let tls = TlsContext::new().map_err(|e| e.to_string())?;
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let total = frame.len() * frames;
        let server_tls = tls.clone();
        let server = std::thread::spawn(move || -> Result<Instant, String> {
            let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
            let rustls::Connection::Server(conn) =
                server_tls.server().map_err(|e| e.to_string())?
            else {
                return Err("not a server connection".into());
            };
            let mut s = rustls::StreamOwned::new(conn, sock);
            let mut buf = vec![0u8; 256 * 1024];
            let mut got = 0usize;
            while got < total {
                let n = s.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("closed early".into());
                }
                got += n;
            }
            Ok(Instant::now())
        });
        let sock = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        sock.set_nodelay(true).map_err(|e| e.to_string())?;
        let rustls::Connection::Client(mut conn) = tls.client().map_err(|e| e.to_string())? else {
            return Err("not a client connection".into());
        };
        conn.set_buffer_limit(None);
        let mut s = rustls::StreamOwned::new(conn, sock);
        // complete the handshake before timing
        while s.conn.is_handshaking() {
            s.conn.complete_io(&mut s.sock).map_err(|e| e.to_string())?;
        }
        let t0 = Instant::now();
        for _ in 0..frames {
            s.write_all(frame).map_err(|e| e.to_string())?;
        }
        s.flush().map_err(|e| e.to_string())?;
        let t1 = server.join().map_err(|_| "server thread")??;
        out.push(total as f64 / (t1 - t0).as_secs_f64() / 1e6);
    }
    Ok(out)
}

fn series_decode(frame: &[u8], limits: Limits) -> Result<Summary, String> {
    let mut samples = Vec::new();
    for _ in 0..20 {
        let t0 = Instant::now();
        let mut r = FrameReader::new(limits);
        r.extend(frame);
        let m = r.next_message().map_err(|e| e.to_string())?;
        samples.push(ns(t0.elapsed()));
        if m.is_none() {
            return Err("frame did not decode".into());
        }
    }
    summarize(&samples).ok_or_else(|| "no samples".into())
}

/// Diagnostic: each block executed by `k` threads at once, each on its own copy of the
/// pre-state; the slowest thread's time per block. Separates CPU sharing between co-located
/// nodes from network cost.
fn execute_parallel(fix: &Fixture, blocks: &[Block], k: usize) -> Result<Vec<u64>, String> {
    let (gblock, mut state) =
        qorion_runtime::genesis(&P, &fix.genesis).map_err(|e| e.to_string())?;
    let mut parent = gblock.header;
    let mut out = Vec::new();
    for b in blocks {
        let barrier = std::sync::Barrier::new(k);
        let times: Vec<u64> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..k)
                .map(|_| {
                    let (st, bar) = (state.clone(), &barrier);
                    s.spawn(move || {
                        bar.wait();
                        let t0 = Instant::now();
                        let r =
                            qorion_runtime::execute_block(&P, &fix.genesis.params, &st, &parent, b);
                        (ns(t0.elapsed()), r.is_ok())
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .map(|(t, ok)| if ok { t } else { u64::MAX })
                        .unwrap_or(u64::MAX)
                })
                .collect()
        });
        if times.contains(&u64::MAX) {
            return Err("parallel execution failed".into());
        }
        out.push(times.into_iter().max().unwrap_or(0));
        let c = qorion_runtime::execute_block(&P, &fix.genesis.params, &state, &parent, b)
            .map_err(|e| e.to_string())?;
        state.apply(c);
        parent = b.header;
    }
    Ok(out)
}

/// Single-node `execute_block` of `blocks` (heights 1 ..) from genesis: median of 3 per block.
fn execute_baseline(fix: &Fixture, blocks: &[Block]) -> Result<Vec<u64>, String> {
    let (gblock, mut state) =
        qorion_runtime::genesis(&P, &fix.genesis).map_err(|e| e.to_string())?;
    let mut parent = gblock.header;
    let mut out = Vec::new();
    for b in blocks {
        let mut t = Vec::new();
        let mut changes = None;
        for _ in 0..3 {
            let t0 = Instant::now();
            let c = qorion_runtime::execute_block(&P, &fix.genesis.params, &state, &parent, b)
                .map_err(|e| e.to_string())?;
            t.push(ns(t0.elapsed()));
            changes = Some(c);
        }
        t.sort_unstable();
        out.push(t[1]);
        state.apply(changes.ok_or("no changes")?);
        parent = b.header;
    }
    Ok(out)
}

fn series_propagate(
    fix: &Fixture,
    nodes: usize,
    blocks: usize,
    tmp: &Path,
    raw: &mut Vec<String>,
) -> Result<(Propagation, Vec<Block>), String> {
    let mut net = Net::new(fix, nodes, &tmp.join(format!("propagate-{nodes}")))?;
    let running = net.start_all()?;
    net::wait_mesh(&running, nodes - 1)?;
    let mut to_last = Vec::new();
    let mut to_each = Vec::new();
    // block 1 is a warm-up and not counted
    for b in 0..=blocks {
        let txs = fix.block_txs(b as u64);
        for tx in txs {
            running[0].0.submit(tx)?;
        }
        net::wait_mempools(&running, TXS_PER_BLOCK)?;
        let p = running[0].0.produce()?;
        if p.txs != TXS_PER_BLOCK {
            return Err(format!("block {} has {} transactions", p.height, p.txs));
        }
        let t0 = net::produced_at(&running[0].1, p.height)?;
        let mut last = Duration::ZERO;
        for (i, (_, obs)) in running.iter().enumerate().skip(1) {
            let at = net::imported_at(obs, p.height)?;
            let d = at.duration_since(t0);
            if b > 0 {
                to_each.push(ns(d));
                raw.push(format!("{nodes},{},{i},{}", p.height, ns(d)));
            }
            last = last.max(d);
        }
        if b > 0 {
            to_last.push(ns(last));
        }
    }
    let mut handles = running.into_iter();
    let (auth, _) = handles.next().ok_or("no authority")?;
    drop(handles);
    let mut node = auth.shutdown().ok_or("authority did not stop")?;
    let mut produced = Vec::new();
    for h in 1..=(blocks as u64 + 1) {
        produced.push(node.block(h).map_err(|e| e.to_string())?);
    }
    drop(node);
    net.cleanup();
    let exec = execute_baseline(fix, &produced)?;
    let execute = summarize(&exec[1..]).ok_or("no samples")?;
    let par = execute_parallel(fix, &produced, nodes - 1)?;
    let execute_parallel_slowest = summarize(&par[1..]).ok_or("no samples")?;
    let to_last = summarize(&to_last).ok_or("no samples")?;
    let overhead_last_ms = (to_last.median_ns - execute.median_ns) / 1e6;
    Ok((
        Propagation {
            nodes,
            blocks,
            to_each: summarize(&to_each).ok_or("no samples")?,
            to_last,
            execute,
            overhead_last_ms,
            execute_parallel_slowest,
        },
        produced,
    ))
}

/// `tx_hop`: a transaction handed to a follower until it is in the authority's mempool.
fn series_tx_hop(fix: &Fixture, hops: usize, tmp: &Path) -> Result<Summary, String> {
    let mut net = Net::new(fix, 4, &tmp.join("tx_hop"))?;
    let running = net.start_all()?;
    net::wait_mesh(&running, 3)?;
    let follower = net.id(3);
    let mut samples = Vec::new();
    for k in 0..hops {
        let tx = fix.single_tx(k % fix.senders.len(), (k / fix.senders.len()) as u64);
        let t0 = Instant::now();
        let id = running[3].0.submit(tx)?;
        let at = net::admitted_at(&running[0].1, id, follower)?;
        samples.push(ns(at.duration_since(t0)));
        if (k + 1) % TXS_PER_BLOCK == 0 {
            running[0].0.produce()?;
        }
    }
    drop(running);
    net.cleanup();
    summarize(&samples).ok_or_else(|| "no samples".into())
}

fn series_sync(fix: &Fixture, blocks: u64, tmp: &Path) -> Result<SyncResult, String> {
    let mut net = Net::new(fix, 2, &tmp.join("sync"))?;
    let (auth, auth_obs) = net.start(0)?;
    for b in 0..blocks {
        for tx in fix.block_txs(b) {
            auth.submit(tx)?;
        }
        let p = auth.produce()?;
        if p.txs != TXS_PER_BLOCK {
            return Err(format!("block {} has {} transactions", p.height, p.txs));
        }
    }
    drop(auth_obs);
    let t0 = Instant::now();
    let (follower, obs) = net.start(1)?;
    let at = net::imported_at_within(&obs, blocks, Duration::from_secs(600))?;
    let sync_ms = at.duration_since(t0).as_secs_f64() * 1e3;
    drop(follower);
    let mut node = auth.shutdown().ok_or("authority did not stop")?;
    let mut produced = Vec::new();
    for h in 1..=blocks {
        produced.push(node.block(h).map_err(|e| e.to_string())?);
    }
    drop(node);
    net.cleanup();
    let exec = execute_baseline(fix, &produced)?;
    let execute = summarize(&exec).ok_or("no samples")?;
    let sum_ms = exec.iter().map(|&x| x as f64).sum::<f64>() / 1e6;
    Ok(SyncResult {
        blocks,
        sync_ms,
        ratio_to_median: sync_ms / (blocks as f64 * execute.median_ns / 1e6),
        ratio_to_sum: sync_ms / sum_ms,
        execute,
        execute_sum_ms: sum_ms,
    })
}

/// Diagnostic: the durable append each import pays (`Store::append`, write + `sync_data`).
fn series_append(fix: &Fixture, blocks: &[Block], tmp: &Path) -> Result<Summary, String> {
    let dir = tmp.join("append");
    let _ = std::fs::remove_dir_all(&dir);
    let mut store = qorion_storage::Store::create(&dir, &fix.genesis).map_err(|e| e.to_string())?;
    let seal = vec![0u8; 3_400];
    let mut samples = Vec::new();
    for b in blocks {
        let t0 = Instant::now();
        store.append(b, &seal).map_err(|e| e.to_string())?;
        samples.push(ns(t0.elapsed()));
    }
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
    summarize(&samples).ok_or_else(|| "no samples".into())
}

fn cmd_run(profile_name: &str, out: &Path, nodes_dir: Option<&Path>) -> Result<(), String> {
    let profile = Profile::by_name(profile_name).ok_or("unknown profile")?;
    if cfg!(debug_assertions) {
        return Err("refusing to benchmark a debug build: use `cargo run --release`".into());
    }
    if out.exists() && out.read_dir().map_err(|e| e.to_string())?.next().is_some() {
        return Err(format!("{} is not empty", out.display()));
    }
    for d in ["summary", "raw"] {
        std::fs::create_dir_all(out.join(d)).map_err(|e| e.to_string())?;
    }
    let tmp = nodes_dir
        .map_or_else(std::env::temp_dir, Path::to_path_buf)
        .join(format!("exp007-{}", std::process::id()));
    write_json(
        &out.join("nodes_dir.json"),
        &tmp.parent().map(|p| p.display().to_string()),
    )?;
    let environment = env::collect(vec![
        ("aws-lc".into(), "aws-lc-rs 1.19.0".into()),
        (
            "tls".into(),
            "rustls 0.23.48 (aws-lc-rs, X25519MLKEM768 only)".into(),
        ),
    ]);
    write_json(&out.join("environment.json"), &environment)?;
    write_json(&out.join("profile.json"), &profile)?;
    println!("[exp007] keys and genesis ({TXS_PER_BLOCK} ML-DSA-65 senders)");
    let fix = Fixture::new(TXS_PER_BLOCK)?;
    let limits = Limits::new(fix.genesis.params.max_block_bytes);
    let mut monitor = cpufreq::Monitor::start();

    println!("[exp007] connect ({} reps)", profile.connect_reps);
    monitor.begin("connect".into());
    let connect = series_connect(&fix, profile.connect_reps, &tmp)?;
    monitor.end();

    let mut raw = Vec::new();
    let mut propagate = Vec::new();
    let mut sample_blocks = Vec::new();
    for &n in profile.propagate_nodes {
        println!(
            "[exp007] propagate: {n} nodes, {} blocks",
            profile.propagate_blocks
        );
        monitor.begin(format!("propagate_{n}"));
        let (p, blocks) = series_propagate(&fix, n, profile.propagate_blocks, &tmp, &mut raw)?;
        monitor.end();
        propagate.push(p);
        sample_blocks = blocks;
    }
    write_csv(
        &out.join("raw").join("propagate.csv"),
        "nodes,height,follower,ns",
        &raw,
    )?;

    println!(
        "[exp007] append (diagnostic, {} blocks)",
        sample_blocks.len()
    );
    monitor.begin("append".into());
    let append = series_append(&fix, &sample_blocks, &tmp)?;
    monitor.end();
    let block = sample_blocks.last().ok_or("no block")?.clone();
    let frame = net::block_frame(&fix, &block, limits)?;
    println!(
        "[exp007] stream ({} x {} frames of {} bytes)",
        profile.stream_reps,
        profile.stream_frames,
        frame.len()
    );
    monitor.begin("stream".into());
    let stream = series_stream(&frame, profile.stream_reps, profile.stream_frames)?;
    let decode = series_decode(&frame, limits)?;
    monitor.end();

    println!("[exp007] tx_hop ({} reps)", profile.tx_hops);
    monitor.begin("tx_hop".into());
    let tx_hop = series_tx_hop(&fix, profile.tx_hops, &tmp)?;
    monitor.end();

    println!("[exp007] sync ({} blocks)", profile.sync_blocks);
    monitor.begin("sync".into());
    let sync = series_sync(&fix, profile.sync_blocks, &tmp)?;
    monitor.end();

    let freq = monitor
        .finish(&out.join("raw").join("cpufreq.csv"))
        .map_err(|e| e.to_string())?;
    write_json(&out.join("summary").join("cpufreq.json"), &freq)?;
    let mut sorted = stream.clone();
    sorted.sort_by(f64::total_cmp);
    let results = Results {
        connect,
        stream_mb_per_s_median: sorted[sorted.len() / 2],
        stream_mb_per_s: stream,
        block_frame_bytes: frame.len(),
        block_frame_decode: decode,
        propagate,
        tx_hop,
        sync,
        append,
    };
    write_json(&out.join("summary").join("results.json"), &results)?;
    let _ = std::fs::remove_dir_all(&tmp);
    print_report(&results);
    Ok(())
}

fn ms(x: f64) -> String {
    format!("{:.2}", x / 1e6)
}

fn print_report(r: &Results) {
    println!(
        "connect median {} ms (p95 {:?} ns)",
        ms(r.connect.median_ns),
        r.connect.p95_ns
    );
    println!(
        "stream median {:.0} MB/s ({:?}); block frame {} B, decode {} ms",
        r.stream_mb_per_s_median,
        r.stream_mb_per_s,
        r.block_frame_bytes,
        ms(r.block_frame_decode.median_ns)
    );
    for p in &r.propagate {
        println!(
            "propagate {} nodes: to last {} ms, to each {} ms, execute {} ms, overhead {:.2} ms; {} threads executing at once: slowest {} ms",
            p.nodes,
            ms(p.to_last.median_ns),
            ms(p.to_each.median_ns),
            ms(p.execute.median_ns),
            p.overhead_last_ms,
            p.nodes - 1,
            ms(p.execute_parallel_slowest.median_ns)
        );
    }
    println!("tx_hop median {} ms", ms(r.tx_hop.median_ns));
    println!(
        "append (diagnostic) median {} ms, max {} ms",
        ms(r.append.median_ns),
        ms(r.append.max_ns as f64)
    );
    println!(
        "sync {} blocks: {:.0} ms; execute median {} ms, sum {:.0} ms; ratio {:.3} (to median), {:.3} (to sum)",
        r.sync.blocks,
        r.sync.sync_ms,
        ms(r.sync.execute.median_ns),
        r.sync.execute_sum_ms,
        r.sync.ratio_to_median,
        r.sync.ratio_to_sum
    );
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let get = |k: &str| {
        argv.iter()
            .position(|a| a == k)
            .and_then(|i| argv.get(i + 1))
            .cloned()
    };
    let r = match argv.first().map(String::as_str) {
        Some("run") => match get("--out") {
            Some(out) => cmd_run(
                get("--profile").as_deref().unwrap_or("smoke"),
                &PathBuf::from(out),
                get("--nodes-dir").map(PathBuf::from).as_deref(),
            ),
            None => Err("--out DIR required".into()),
        },
        _ => Err(
            "usage: exp007 run --profile smoke|full|followup --out DIR [--nodes-dir DIR]".into(),
        ),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("exp007: {e}");
            ExitCode::FAILURE
        }
    }
}
