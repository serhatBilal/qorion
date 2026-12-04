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
