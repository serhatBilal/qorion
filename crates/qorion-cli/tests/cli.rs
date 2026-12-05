//! End-to-end tests through the `qorion` binary, including repeated SIGKILL of a block-producing
//! process and recovery.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stdout,
    missing_docs
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_qorion");

struct Out {
    ok: bool,
    kv: BTreeMap<String, String>,
    stdout: String,
    stderr: String,
}

fn q(args: &[&str]) -> Out {
    let o = Command::new(BIN).args(args).output().unwrap();
    let stdout = String::from_utf8(o.stdout).unwrap();
    let kv = stdout
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    Out {
        ok: o.status.success(),
        kv,
        stdout,
        stderr: String::from_utf8(o.stderr).unwrap(),
    }
}

fn ok(args: &[&str]) -> BTreeMap<String, String> {
    let o = q(args);
    assert!(o.ok, "qorion {args:?} failed: {}", o.stderr);
    o.kv
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("qorion-cli-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn end_to_end_with_rotation_and_both_providers() {
    let t = tmpdir("e2e");
    let f = |n: &str| t.join(n);
    let alice = ok(&[
        "key",
        "generate",
        "--policy",
        "ed25519",
        "--out",
        s(&f("alice")),
    ])["account"]
        .clone();
    let bob = ok(&[
        "key",
        "generate",
        "--policy",
        "ml-dsa-65",
        "--out",
        s(&f("bob")),
    ])["account"]
        .clone();
    ok(&[
        "key",
        "generate",
        "--policy",
        "ml-dsa-65",
        "--out",
        s(&f("alice2")),
    ]);
    // the secret key file is private
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(f("alice")).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let alice_pub = format!("{}=1000", s(&f("alice.pub")));
    ok(&[
        "genesis",
        "--chain-id",
        "3",
        "--account",
        &alice_pub,
        "--out",
        s(&f("genesis.bin")),
    ]);
    let dir = f("chain");
    ok(&[
        "init",
        "--dir",
        s(&dir),
        "--genesis",
        s(&f("genesis.bin")),
        "--snapshot-interval",
        "2",
    ]);
    let tx = |name: &str, extra: &[&str]| {
        let mut a = vec!["tx"];
        a.extend_from_slice(extra);
        a.extend_from_slice(&["--chain-id", "3", "--valid-until", "100", "--out"]);
        let out = s(&f(name)).to_owned();
        a.push(&out);
        ok(&a);
        out
    };
    let create = tx(
        "t1",
        &[
            "create-account",
            "--key",
            s(&f("alice")),
            "--nonce",
            "0",
            "--new-key",
            s(&f("bob.pub")),
        ],
    );
    let pay = tx(
        "t2",
        &[
            "transfer",
            "--key",
            s(&f("alice")),
            "--nonce",
            "1",
            "--to",
            &bob,
            "--amount",
            "250",
        ],
    );
    let p = ok(&["produce", "--dir", s(&dir), &create, &pay]);
    assert_eq!((p["height"].as_str(), p["included"].as_str()), ("1", "2"));
    // replaying the same transfer is rejected, the block is empty
    let o = q(&["produce", "--dir", s(&dir), &pay]);
    assert!(
        o.ok && o.stdout.contains("rejected: nonce 1 but account expects 2"),
        "{}",
        o.stdout
    );
    // rotate alice to an ML-DSA key, then pay with the new key as alice
    let rot = tx(
        "t3",
        &[
            "rotate-key",
            "--key",
            s(&f("alice")),
            "--nonce",
            "2",
            "--new-key",
            s(&f("alice2.pub")),
        ],
    );
    ok(&["produce", "--dir", s(&dir), &rot]);
    let old = tx(
        "t4",
        &[
            "transfer",
            "--key",
            s(&f("alice")),
            "--nonce",
            "3",
            "--to",
            &bob,
            "--amount",
            "1",
        ],
    );
    let new = tx(
        "t5",
        &[
            "transfer",
            "--key",
            s(&f("alice2")),
            "--sender",
            &alice,
            "--nonce",
            "3",
            "--to",
            &bob,
            "--amount",
            "50",
        ],
    );
    let o = q(&["produce", "--dir", s(&dir), &old, &new]);
    assert!(
        o.ok && o.stdout.contains("included=1")
            && o.stdout.contains("rejected: signature policy mismatch"),
        "{}",
        o.stdout
    );
    let a = ok(&["account", "--dir", s(&dir), "--id", &alice]);
    assert_eq!(
        (
            a["balance"].as_str(),
            a["nonce"].as_str(),
            a["policy"].as_str()
        ),
        ("700", "4", "ML-DSA-65")
    );
    assert_ne!(a["key_commitment"], alice);
    assert_eq!(
        ok(&["account", "--dir", s(&dir), "--id", &bob])["balance"],
        "300"
    );
    // both providers replay the chain from genesis to the same state
    for provider in ["rust", "aws-lc"] {
        let v = ok(&["verify", "--dir", s(&dir), "--provider", provider]);
        assert_eq!(
            (
                v["height"].as_str(),
                v["supply"].as_str(),
                v["verified"].as_str()
            ),
            ("4", "1000", "true")
        );
    }
    let h = ok(&["head", "--dir", s(&dir)]);
    // the snapshot interval is a per-run setting; the produce runs above used the default (100),
    // so this open replays all four blocks
    assert_eq!(
        (h["snapshot_used"].as_str(), h["replayed"].as_str()),
        ("None", "4")
    );
    fs::remove_dir_all(&t).unwrap();
}

#[test]
fn repeated_sigkill_during_block_production_recovers() {
    // A process producing blocks (one transfer each, snapshot every 7 blocks) is killed with
    // SIGKILL at varying times. After every kill the chain must open, replay from genesis to
    // the same state, conserve the supply, and never lose a block that a previous run had
    // already reported (heights only grow).
    let t = tmpdir("kill");
    let f = |n: &str| t.join(n);
    ok(&[
        "key",
        "generate",
        "--policy",
        "ed25519",
        "--out",
        s(&f("alice")),
    ]);
    let bob = ok(&[
        "key",
        "generate",
        "--policy",
        "ed25519",
        "--out",
        s(&f("bob")),
    ])["account"]
        .clone();
    let a = format!("{}=1000000000", s(&f("alice.pub")));
    let b = format!("{}=0", s(&f("bob.pub")));
    ok(&[
        "genesis",
        "--chain-id",
        "4",
        "--account",
        &a,
        "--account",
        &b,
        "--out",
        s(&f("g.bin")),
    ]);
    let dir = f("chain");
    ok(&[
        "init",
        "--dir",
        s(&dir),
        "--genesis",
        s(&f("g.bin")),
        "--snapshot-interval",
        "7",
    ]);
    let mut last_height = 0u64;
    let mut recovered_tails = 0;
    for (i, ms) in [40u64, 90, 150, 230, 310, 70, 400, 120, 260, 55]
        .into_iter()
        .enumerate()
    {
        let mut child = Command::new(BIN)
            .args([
                "load",
                "--dir",
                s(&dir),
                "--key",
                s(&f("alice")),
                "--to",
                &bob,
                "--blocks",
                "1000000",
                "--snapshot-interval",
                "7",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(ms));
        child.kill().unwrap(); // SIGKILL
        child.wait().unwrap();
        let v = q(&["verify", "--dir", s(&dir), "--snapshot-interval", "7"]);
        assert!(v.ok, "run {i}: {}", v.stderr);
        if v.stderr.contains("recovery:") {
            recovered_tails += 1;
        }
        let h: u64 = v.kv["height"].parse().unwrap();
        assert!(
            h >= last_height,
            "run {i}: height went from {last_height} to {h}"
        );
        assert_eq!(v.kv["supply"], "1000000000");
        let bal: u64 = ok(&["account", "--dir", s(&dir), "--id", &bob])["balance"]
            .parse()
            .unwrap();
        assert_eq!(bal, h, "one unit per block");
        last_height = h;
    }
    println!(
        "10 kills, final height {last_height}, runs that needed tail repair: {recovered_tails}"
    );
    assert!(
        last_height > 20,
        "the producer made too little progress to test anything"
    );
    fs::remove_dir_all(&t).unwrap();
}

/// Lines a child process prints, collected by a thread.
fn collect(child: &mut std::process::Child) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    use std::io::BufRead;
    let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let out = child.stdout.take().unwrap();
    let sink = lines.clone();
    std::thread::spawn(move || {
        for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            sink.lock().unwrap().push(l);
        }
    });
    lines
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !f() {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn three_process_devnet_propagates_a_submitted_transaction() {
    let d = tmpdir("devnet");
    let mut ids = Vec::new();
    for i in 0..3 {
        let key = d.join(format!("node{i}.key"));
        ids.push(
            ok(&["key", "generate", "--policy", "hybrid", "--out", s(&key)])["account"].clone(),
        );
    }
    let alice = d.join("alice.key");
    let bob = d.join("bob.key");
    ok(&["key", "generate", "--policy", "ed25519", "--out", s(&alice)]);
    let bob_id =
        ok(&["key", "generate", "--policy", "ed25519", "--out", s(&bob)])["account"].clone();
    let genesis = d.join("genesis.bin");
    let alice_pub = format!("{}.pub=1000", s(&alice));
    let bob_pub = format!("{}.pub=10", s(&bob));
    ok(&[
        "genesis",
        "--chain-id",
        "9",
        "--account",
        &alice_pub,
        "--account",
        &bob_pub,
        "--out",
        s(&genesis),
    ]);
    // free ports: bind, note, release
    let ports: Vec<u16> = (0..3)
        .map(|_| {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        })
        .collect();
    let mut net = format!("authority {}\n", ids[0]);
    for i in 0..3 {
        net.push_str(&format!(
            "peer {} 127.0.0.1:{} node{i}.key.pub\n",
            ids[i], ports[i]
        ));
    }
    let net_file = d.join("devnet.net");
    fs::write(&net_file, net).unwrap();
    let dirs: Vec<PathBuf> = (0..3).map(|i| d.join(format!("n{i}"))).collect();
    for dir in &dirs {
        ok(&["init", "--dir", s(dir), "--genesis", s(&genesis)]);
    }
    let mut children = Vec::new();
    let mut outputs = Vec::new();
    for (i, dir) in dirs.iter().enumerate() {
        let key = d.join(format!("node{i}.key"));
        let mut args = vec![
            "run",
            "--dir",
            s(dir),
            "--net",
            s(&net_file),
            "--key",
            s(&key),
            "--provider",
            "aws-lc",
        ];
        if i == 0 {
            args.extend(["--block-interval-ms", "100"]);
        }
        let mut c = Command::new(BIN)
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        outputs.push(collect(&mut c));
        children.push(c);
    }
    let count = |i: usize, pat: &str| {
        outputs[i]
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(pat))
            .count()
    };
    for i in 0..3 {
        wait_for("full mesh", || count(i, "peer_connected") >= 2);
    }
    let tx = d.join("t0.tx");
    ok(&[
        "tx",
        "transfer",
        "--key",
        s(&alice),
        "--chain-id",
        "9",
        "--nonce",
        "0",
        "--valid-until",
        "1000",
        "--to",
        &bob_id,
        "--amount",
        "5",
        "--out",
        s(&tx),
    ]);
    ok(&["submit", "--dir", s(&dirs[2]), s(&tx)]);
    wait_for("block 1 produced", || {
        count(0, "produced height=1 txs=1") == 1
    });
    for i in 1..3 {
        wait_for("block 1 imported", || count(i, "imported height=1") == 1);
    }
    for c in &mut children {
        c.kill().unwrap();
        c.wait().unwrap();
    }
    let heads: Vec<_> = dirs
        .iter()
        .map(|dir| ok(&["head", "--dir", s(dir)]))
        .collect();
    for h in &heads {
        assert_eq!(h["height"], "1");
        assert_eq!(h["block_id"], heads[0]["block_id"]);
    }
    for dir in &dirs {
        assert_eq!(ok(&["verify", "--dir", s(dir)])["verified"], "true");
        assert_eq!(
            ok(&["account", "--dir", s(dir), "--id", &bob_id])["balance"],
            "15"
        );
    }
    for i in 0..3 {
        assert_eq!(count(i, "violation"), 0);
    }
    fs::remove_dir_all(&d).unwrap();
}
