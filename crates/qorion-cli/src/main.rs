//! `qorion`: keys, genesis, transactions, a single-node chain and a networked devnet node
//! (RFC-0005). Devnet use only: secret key files are not encrypted, and there is no
//! consensus (one authority seals blocks).
//!
//! ```text
//! qorion key generate --policy <ed25519|ml-dsa-65|slh-dsa-192s|slh-dsa-192f|hybrid> --out FILE
//! qorion key show --pub FILE
//! qorion genesis --chain-id N [--allow-experimental] [--max-block-bytes N]
//!                --account PUBFILE=BALANCE ... --out FILE
//! qorion init --dir DIR --genesis FILE [--snapshot-interval N]
//! qorion tx transfer       --key FILE --chain-id N --nonce N --valid-until H --to ID --amount N --out FILE
//! qorion tx create-account --key FILE --chain-id N --nonce N --valid-until H --new-key PUBFILE --out FILE
//! qorion tx rotate-key     --key FILE --chain-id N --nonce N --valid-until H --new-key PUBFILE --out FILE
//!        (tx: --sender ID when the key is not the one the account was created with)
//! qorion produce --dir DIR [TXFILE ...]
//! qorion head --dir DIR
//! qorion account --dir DIR --id ID
//! qorion verify --dir DIR
//! qorion load --dir DIR --key FILE --to ID --blocks N     (one transfer per block; tests)
//! qorion run --dir DIR --net FILE --key FILE [--listen ADDR] [--block-interval-ms N]
//! qorion submit --dir DIR TXFILE ...                      (to a running node's inbox)
//! node commands accept --provider rust|aws-lc (default rust) and --snapshot-interval N
//! ```

// Writing to stdout/stderr is this binary's interface.
#![allow(clippy::print_stdout, clippy::print_stderr)]

mod args;
mod devnet;
mod keyfile;

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use args::Args;
use qorion_codec::{decode_exact, encode_to_vec};
use qorion_crypto::{PolicySecretKey, SignaturePolicy, SignatureProvider};
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_crypto_provider_rust::RustCryptoProvider;
use qorion_node::{Node, NodeConfig};
use qorion_primitives::{AccountId, Amount, ChainId, Height, Nonce};
use qorion_runtime::{ChainParams, Genesis, GenesisAccount};
use qorion_transaction::{Payload, SignedTransaction, TX_VERSION, TransactionBody};

pub(crate) type Result<T> = std::result::Result<T, String>;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse_id(s: &str) -> Result<AccountId> {
    let bad = || format!("not a 32-byte hex account id: {s}");
    if s.len() != 64 {
        return Err(bad());
    }
    let mut id = [0u8; 32];
    for (b, pair) in id.iter_mut().zip(s.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| bad())?;
        *b = u8::from_str_radix(pair, 16).map_err(|_| bad())?;
    }
    Ok(AccountId(id))
}

fn parse_policy(s: &str) -> Result<SignaturePolicy> {
    Ok(match s {
        "ed25519" => SignaturePolicy::Ed25519,
        "ml-dsa-65" => SignaturePolicy::MlDsa65,
        "slh-dsa-192s" => SignaturePolicy::SlhDsaSha2_192s,
        "slh-dsa-192f" => SignaturePolicy::SlhDsaSha2_192f,
        "hybrid" => SignaturePolicy::HybridEd25519MlDsa65,
        _ => return Err(format!("unknown policy {s}")),
    })
}

fn key(a: &[String]) -> Result<()> {
    let (sub, rest) = a.split_first().ok_or("key: generate | show")?;
    let args = Args::parse(rest, &[])?;
    match sub.as_str() {
        "generate" => {
            let policy = parse_policy(args.req("policy")?)?;
            let out = Path::new(args.req("out")?);
            let (sk, pk) = PolicySecretKey::generate(&RustCryptoProvider, policy)
                .map_err(|e| e.to_string())?;
            keyfile::write_secret(out, &sk)?;
            let pub_path = format!("{}.pub", out.display());
            keyfile::write_public(Path::new(&pub_path), &pk)?;
            println!("account={}", hex(&AccountId::of(&pk).0));
            println!("policy={}", policy.name());
            println!("public={pub_path}");
            Ok(())
        }
        "show" => {
            let pk = keyfile::read_public(Path::new(args.req("pub")?))?;
            println!("account={}", hex(&AccountId::of(&pk).0));
            println!("policy={}", pk.policy().name());
            Ok(())
        }
        other => Err(format!("unknown key command {other}")),
    }
}

fn genesis_cmd(a: &[String]) -> Result<()> {
    let args = Args::parse(a, &["allow-experimental"])?;
    let mut accounts = Vec::new();
    for spec in args.all("account") {
        let (file, bal) = spec
            .split_once('=')
            .ok_or(format!("--account {spec}: expected PUBFILE=BALANCE"))?;
        accounts.push(GenesisAccount {
            key: keyfile::read_public(Path::new(file))?,
            balance: Amount(bal.parse().map_err(|_| format!("bad balance {bal}"))?),
        });
    }
    let g = Genesis {
        params: ChainParams {
            chain_id: ChainId(args.num("chain-id")?),
            allow_experimental: args.has("allow-experimental"),
            max_block_bytes: args.num_or("max-block-bytes", 1 << 20)?,
        },
        accounts,
    };
    // validate now rather than at init
    let (block, _) = qorion_runtime::genesis(&RustCryptoProvider, &g).map_err(|e| e.to_string())?;
    let out = args.req("out")?;
    fs::write(out, encode_to_vec(&g).map_err(|e| e.to_string())?)
        .map_err(|e| format!("{out}: {e}"))?;
    println!(
        "genesis_id={}",
        hex(block.id().map_err(|e| e.to_string())?.as_bytes())
    );
    Ok(())
}

fn tx(a: &[String]) -> Result<()> {
    let (sub, rest) = a
        .split_first()
        .ok_or("tx: transfer | create-account | rotate-key")?;
    let args = Args::parse(rest, &[])?;
    let signer = keyfile::signer(Path::new(args.req("key")?))?;
    let payload = match sub.as_str() {
        "transfer" => Payload::Transfer {
            recipient: parse_id(args.req("to")?)?,
            amount: Amount(args.num("amount")?),
        },
        "create-account" => Payload::CreateAccount {
            public_key: keyfile::read_public(Path::new(args.req("new-key")?))?,
        },
        "rotate-key" => Payload::RotateKey {
            new_key: keyfile::read_public(Path::new(args.req("new-key")?))?,
        },
        other => return Err(format!("unknown tx command {other}")),
    };
    let sender = match args.get("sender") {
        Some(s) => parse_id(s)?,
        None => AccountId::of(signer.public_key()),
    };
    let signed = TransactionBody {
        version: TX_VERSION,
        chain_id: ChainId(args.num("chain-id")?),
        sender,
        policy: signer.public_key().policy(),
        nonce: Nonce(args.num("nonce")?),
        valid_until: Height(args.num("valid-until")?),
        payload,
    }
    .sign(&signer)
    .map_err(|e| e.to_string())?;
    let bytes = signed.to_bytes().map_err(|e| e.to_string())?;
    let out = args.req("out")?;
    fs::write(out, &bytes).map_err(|e| format!("{out}: {e}"))?;
    println!(
        "tx_id={}",
        hex(signed.body.id().map_err(|e| e.to_string())?.as_bytes())
    );
    println!("bytes={}", bytes.len());
    Ok(())
}

pub(crate) fn config(args: &Args) -> Result<NodeConfig> {
    Ok(NodeConfig {
        snapshot_interval: args
            .num_or("snapshot-interval", NodeConfig::default().snapshot_interval)?,
    })
}

/// Node commands, generic over the provider.
fn node_cmd<P: SignatureProvider>(cmd: &str, args: &Args, provider: P) -> Result<()> {
    let dir = Path::new(args.req("dir")?);
    let cfg = config(args)?;
    if cmd == "init" {
        let path = args.req("genesis")?;
        let bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let g = decode_exact::<Genesis>(&bytes).map_err(|e| format!("{path}: {e}"))?;
        let node = Node::init(dir, &g, provider, cfg).map_err(|e| e.to_string())?;
        println!(
            "genesis_id={}",
            hex(node.head().id().map_err(|e| e.to_string())?.as_bytes())
        );
        return Ok(());
    }
    let (mut node, report) = Node::open(dir, provider, cfg).map_err(|e| e.to_string())?;
    if report.recovery.truncated_bytes > 0 || report.recovery.removed_temporary_files > 0 {
        eprintln!(
            "recovery: truncated {} bytes of the log, removed {} temporary files",
            report.recovery.truncated_bytes, report.recovery.removed_temporary_files
        );
    }
    match cmd {
        "produce" => {
            let mut txs = Vec::new();
            for f in &args.positional {
                let b = fs::read(f).map_err(|e| format!("{f}: {e}"))?;
                txs.push(SignedTransaction::from_bytes(&b).map_err(|e| format!("{f}: {e}"))?);
            }
            let (block, rejected) = node.produce(txs).map_err(|e| e.to_string())?;
            println!("height={}", block.header.height.0);
            println!(
                "block_id={}",
                hex(block.id().map_err(|e| e.to_string())?.as_bytes())
            );
            println!("included={}", block.txs.len());
            for r in rejected {
                let why = r
                    .rejection
                    .map_or("does not fit".to_owned(), |x| x.to_string());
                println!("rejected: {why}");
            }
        }
        "head" => {
            let h = node.head();
            println!("height={}", h.height.0);
            println!(
                "block_id={}",
                hex(h.id().map_err(|e| e.to_string())?.as_bytes())
            );
            println!("state_root={}", hex(h.state_root.as_bytes()));
            println!("accounts={}", node.state().len());
            println!("snapshot_used={:?}", report.snapshot_used);
            println!("replayed={}", report.replayed);
        }
        "account" => {
            let id = parse_id(args.req("id")?)?;
            let a = node.state().get(&id).ok_or("no such account")?;
            println!("balance={}", a.balance.0);
            println!("nonce={}", a.nonce.0);
            println!("policy={}", a.key.policy().name());
            println!("key_commitment={}", hex(&AccountId::of(&a.key).0));
        }
        "verify" => {
            let ok = node.verify_from_genesis().map_err(|e| e.to_string())?;
            let supply = node
                .state()
                .total_balance()
                .ok_or("total supply overflows")?;
            println!("height={}", node.head().height.0);
            println!("supply={}", supply.0);
            if !ok {
                return Err("replay from genesis does not reach the current state".into());
            }
            println!("verified=true");
        }
        "load" => {
            let signer = keyfile::signer(Path::new(args.req("key")?))?;
            let to = parse_id(args.req("to")?)?;
            let sender = AccountId::of(signer.public_key());
            let blocks: u64 = args.num("blocks")?;
            for _ in 0..blocks {
                let nonce = node
                    .state()
                    .get(&sender)
                    .ok_or("sender has no account")?
                    .nonce;
                let t = TransactionBody {
                    version: TX_VERSION,
                    chain_id: node.params().chain_id,
                    sender,
                    policy: signer.public_key().policy(),
                    nonce,
                    valid_until: Height(u64::MAX),
                    payload: Payload::Transfer {
                        recipient: to,
                        amount: Amount(1),
                    },
                }
                .sign(&signer)
                .map_err(|e| e.to_string())?;
                let (_, rejected) = node.produce([t]).map_err(|e| e.to_string())?;
                if let Some(r) = rejected.first() {
                    return Err(format!("load transaction rejected: {:?}", r.rejection));
                }
            }
            println!("height={}", node.head().height.0);
        }
        other => return Err(format!("unknown command {other}")),
    }
    Ok(())
}

fn run(argv: &[String]) -> Result<()> {
    let (cmd, rest) = argv.split_first().ok_or("usage: see `qorion help`")?;
    match cmd.as_str() {
        "key" => key(rest),
        "genesis" => genesis_cmd(rest),
        "tx" => tx(rest),
        "init" | "produce" | "head" | "account" | "verify" | "load" => {
            let args = Args::parse(rest, &[])?;
            match args.get("provider").unwrap_or("rust") {
                "rust" => node_cmd(cmd, &args, RustCryptoProvider),
                "aws-lc" => node_cmd(cmd, &args, AwsLcProvider),
                p => Err(format!("unknown provider {p}")),
            }
        }
        "run" => {
            let args = Args::parse(rest, &[])?;
            match args.get("provider").unwrap_or("rust") {
                "rust" => devnet::run_node(&args, RustCryptoProvider),
                "aws-lc" => devnet::run_node(&args, AwsLcProvider),
                p => Err(format!("unknown provider {p}")),
            }
        }
        "submit" => devnet::submit(&Args::parse(rest, &[])?),
        "help" | "--help" => {
            println!("{}", include_str!("usage.txt"));
            Ok(())
        }
        other => Err(format!("unknown command {other}; see `qorion help`")),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
