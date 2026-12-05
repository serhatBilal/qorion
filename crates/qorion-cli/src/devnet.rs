//! `qorion run` (a networked devnet node, RFC-0005) and `qorion submit`.
//!
//! A running node takes transactions from `<dir>/inbox/*.tx`: `qorion submit` writes them
//! there atomically (temporary name, then rename), and the node admits each file to its
//! mempool, relays it and deletes it. It prints one line per event and runs until it is
//! killed. Storage makes that safe at any instant (`docs/development/storage.md`).

use std::fs;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use qorion_crypto::SignatureProvider;
use qorion_network::config::hex;
use qorion_network::{NetworkConfig, Observation, ServiceConfig};
use qorion_node::Node;
use qorion_transaction::SignedTransaction;

use crate::args::Args;
use crate::{Result, config, keyfile};

const INBOX: &str = "inbox";
const POLL: Duration = Duration::from_millis(100);

fn short(id: &[u8; 32]) -> String {
    hex(id.get(..8).unwrap_or_default())
}

fn describe(o: &Observation) -> String {
    match o {
        Observation::PeerConnected { peer, .. } => format!("peer_connected peer={}", short(peer)),
        Observation::PeerDisconnected { peer, reason } => format!(
            "peer_disconnected peer={} reason={}",
            short(peer),
            reason.as_deref().unwrap_or("closed")
        ),
        Observation::HandshakeFailed { reason } => format!("handshake_failed reason={reason}"),
        Observation::Violation { peer, reason } => {
            format!("violation peer={} reason={reason}", short(peer))
        }
        Observation::TxAdmitted { id, from, .. } => format!(
            "tx_admitted id={} from={}",
            hex(id.as_bytes()),
            from.as_ref().map_or("local".into(), short)
        ),
        Observation::BlockProduced {
            height, id, txs, ..
        } => format!(
            "produced height={height} txs={txs} id={}",
            hex(id.as_bytes())
        ),
        Observation::BlockImported {
            height, id, from, ..
        } => format!(
            "imported height={height} id={} from={}",
            hex(id.as_bytes()),
            short(from)
        ),
        Observation::Conflict {
            height,
            ours,
            theirs,
            from,
        } => format!(
            "conflict height={height} ours={} theirs={} from={}",
            hex(ours.as_bytes()),
            hex(theirs.as_bytes()),
            short(from)
        ),
        Observation::Fault { reason } => format!("fault reason={reason}"),
        _ => format!("{o:?}"),
    }
}

/// `qorion run --dir DIR --net FILE --key FILE [--listen ADDR] [--block-interval-ms N]`
pub(crate) fn run_node<P>(args: &Args, provider: P) -> Result<()>
where
    P: SignatureProvider + Clone + Send + Sync + 'static,
{
    let dir = Path::new(args.req("dir")?);
    let net_path = Path::new(args.req("net")?);
    let text = fs::read_to_string(net_path).map_err(|e| format!("{}: {e}", net_path.display()))?;
    let base = net_path.parent().unwrap_or_else(|| Path::new("."));
    let net = NetworkConfig::parse(&text, base).map_err(|e| e.to_string())?;
    let signer = keyfile::signer(Path::new(args.req("key")?))?;
    let (node, _) = Node::open(dir, provider, config(args)?).map_err(|e| e.to_string())?;
    let block_interval = match args.get("block-interval-ms") {
        Some(ms) => Some(Duration::from_millis(
            ms.parse()
                .map_err(|_| format!("bad --block-interval-ms {ms}"))?,
        )),
        None => None,
    };
    let id = *signer.public_key().commitment();
    let role = if net.authority() == id {
        "authority"
    } else {
        "follower"
    };
    let (tx, rx) = mpsc::channel();
    let handle = qorion_network::spawn(
        node,
        signer,
        net,
        ServiceConfig {
            listen: args.get("listen").map(str::to_owned),
            block_interval,
        },
        Some(tx),
    )
    .map_err(|e| e.to_string())?;
    let inbox = dir.join(INBOX);
    fs::create_dir_all(&inbox).map_err(|e| format!("{}: {e}", inbox.display()))?;
    println!("id={}", hex(&id));
    println!("role={role}");
    println!("listening={}", handle.local_addr());
    loop {
        match rx.recv_timeout(POLL) {
            Ok(o) => println!("{}", describe(&o)),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err("service stopped".into()),
        }
        let entries = fs::read_dir(&inbox).map_err(|e| format!("{}: {e}", inbox.display()))?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|e| e != "tx") {
                continue;
            }
            let result = fs::read(&path)
                .map_err(|e| e.to_string())
                .and_then(|b| SignedTransaction::from_bytes(&b).map_err(|e| e.to_string()))
                .and_then(|t| handle.submit(t));
            match result {
                Ok(id) => println!(
                    "submitted id={} file={}",
                    hex(id.as_bytes()),
                    path.display()
                ),
                Err(e) => println!("not_admitted file={} reason={e}", path.display()),
            }
            fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
}

/// `qorion submit --dir DIR TXFILE ...`: hand transactions to the node running in `DIR`.
pub(crate) fn submit(args: &Args) -> Result<()> {
    let inbox = Path::new(args.req("dir")?).join(INBOX);
    if !inbox.is_dir() {
        return Err(format!(
            "{}: no inbox (is `qorion run` running there?)",
            inbox.display()
        ));
    }
    for f in &args.positional {
        let bytes = fs::read(f).map_err(|e| format!("{f}: {e}"))?;
        let tx = SignedTransaction::from_bytes(&bytes).map_err(|e| format!("{f}: {e}"))?;
        let id = hex(tx.body.id().map_err(|e| e.to_string())?.as_bytes());
        let tmp = inbox.join(format!("{id}.tmp"));
        let dst = inbox.join(format!("{id}.tx"));
        fs::write(&tmp, &bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
        fs::rename(&tmp, &dst).map_err(|e| format!("{}: {e}", dst.display()))?;
        println!("queued id={id}");
    }
    Ok(())
}
