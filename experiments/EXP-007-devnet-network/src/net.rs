//! Fixture and in-process devnet for the EXP-007 series.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use qorion_block::Block;
use qorion_crypto::{PolicyPublicKey, PolicySecretKey, PolicySigner, SecretKey, SignaturePolicy};
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_hashing::Hash32;
use qorion_network::conn::Local;
use qorion_network::message::{Limits, Message, SealedBlock};
use qorion_network::tls::TlsContext;
use qorion_network::{NetworkConfig, Observation, PeerEntry, PeerId, ServiceConfig, ServiceHandle};
use qorion_node::{Node, NodeConfig};
use qorion_primitives::{AccountId, Amount, ChainId, Height, Nonce};
use qorion_runtime::{ChainParams, Genesis, GenesisAccount};
use qorion_transaction::{Payload, SignedTransaction, TX_VERSION, TransactionBody};

pub const P: AwsLcProvider = AwsLcProvider;
const WAIT: Duration = Duration::from_secs(120);
/// No snapshots: the series measure the network, not snapshot writes.
const NODE: NodeConfig = NodeConfig {
    snapshot_interval: 0,
};

/// ML-DSA-65 sender accounts; sender i pays sender i + 1.
pub struct Fixture {
    pub senders: Vec<PolicySigner>,
    ids: Vec<AccountId>,
    pub genesis: Genesis,
}

impl Fixture {
    pub fn new(n: usize) -> Result<Self, String> {
        let mut senders = Vec::with_capacity(n);
        for _ in 0..n {
            let (sk, pk) = PolicySecretKey::generate(&P, SignaturePolicy::MlDsa65)
                .map_err(|e| e.to_string())?;
            senders.push(PolicySigner::new(&P, &sk, &pk).map_err(|e| e.to_string())?);
        }
        let ids = senders
            .iter()
            .map(|s| AccountId::of(s.public_key()))
            .collect();
        let genesis = Genesis {
            params: ChainParams {
                chain_id: ChainId(7),
                allow_experimental: false,
                max_block_bytes: 1 << 20,
            },
            accounts: senders
                .iter()
                .map(|s| GenesisAccount {
                    key: s.public_key().clone(),
                    balance: Amount(1_000_000_000_000),
                })
                .collect(),
        };
        Ok(Self {
            senders,
            ids,
            genesis,
        })
    }

    pub fn single_tx(&self, i: usize, nonce: u64) -> SignedTransaction {
        let n = self.senders.len();
        TransactionBody {
            version: TX_VERSION,
            chain_id: self.genesis.params.chain_id,
            sender: self.ids[i],
            policy: SignaturePolicy::MlDsa65,
            nonce: Nonce(nonce),
            valid_until: Height(u64::MAX),
            payload: Payload::Transfer {
                recipient: self.ids[(i + 1) % n],
                amount: Amount(1),
            },
        }
        .sign(&self.senders[i])
        .expect("sign")
    }

    /// One transfer per sender, all with `nonce`: a full block.
    pub fn block_txs(&self, nonce: u64) -> Vec<SignedTransaction> {
        (0..self.senders.len())
            .map(|i| self.single_tx(i, nonce))
            .collect()
    }
}

/// A node identity whose signer can be rebuilt (a service consumes its signer).
pub struct Identity {
    sk: PolicySecretKey,
    pk: PolicyPublicKey,
}

impl Identity {
    pub fn generate() -> Result<Self, String> {
        let (sk, pk) = PolicySecretKey::generate(&P, SignaturePolicy::HybridEd25519MlDsa65)
            .map_err(|e| e.to_string())?;
        Ok(Self { sk, pk })
    }

    pub fn signer(&self) -> PolicySigner {
        let keys = self
            .sk
            .keys()
            .iter()
            .map(|k| {
                SecretKey::from_raw(
                    k.algorithm(),
                    zeroize::Zeroizing::new(k.expose_secret().to_vec()),
                )
                .expect("secret key")
            })
            .collect();
        let sk = PolicySecretKey::new(self.sk.policy(), keys).expect("secret key");
        PolicySigner::new(&P, &sk, &self.pk).expect("signer")
    }
}

pub type Running = (ServiceHandle<AwsLcProvider>, Receiver<Observation>);

/// `n` nodes; node 0 is the authority.
pub struct Net<'a> {
    fix: &'a Fixture,
    keys: Vec<Identity>,
    config: NetworkConfig,
    addrs: Vec<String>,
    dirs: Vec<PathBuf>,
    listeners: Vec<Option<TcpListener>>,
    root: PathBuf,
}

impl<'a> Net<'a> {
    pub fn new(fix: &'a Fixture, n: usize, root: &Path) -> Result<Self, String> {
        let _ = std::fs::remove_dir_all(root);
        let keys = (0..n)
            .map(|_| Identity::generate())
            .collect::<Result<Vec<_>, _>>()?;
        let listeners = (0..n)
            .map(|_| TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let addrs = listeners
            .iter()
            .map(|l| {
                l.local_addr()
                    .map(|a| a.to_string())
                    .map_err(|e| e.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let entries = keys
            .iter()
            .zip(&addrs)
            .map(|(k, a)| PeerEntry {
                id: *k.pk.commitment(),
                addr: a.clone(),
                key: k.pk.clone(),
            })
            .collect();
        let config =
            NetworkConfig::new(*keys[0].pk.commitment(), entries).map_err(|e| e.to_string())?;
        let dirs = (0..n).map(|i| root.join(format!("n{i}"))).collect();
        Ok(Self {
            fix,
            keys,
            config,
            addrs,
            dirs,
            listeners: listeners.into_iter().map(Some).collect(),
            root: root.to_path_buf(),
        })
    }

    pub fn id(&self, i: usize) -> PeerId {
        *self.keys[i].pk.commitment()
    }

    pub fn entry(&self, i: usize) -> PeerEntry {
        self.config.peer(&self.id(i)).expect("configured").clone()
    }

    pub fn local(&self, i: usize) -> Local<AwsLcProvider> {
        let chain = qorion_runtime::genesis(&P, &self.fix.genesis)
            .expect("genesis")
            .0
            .header
            .id()
            .expect("id");
        Local {
            provider: P,
            signer: self.keys[i].signer(),
            id: self.id(i),
            chain,
            config: self.config.clone(),
            tls: TlsContext::new().expect("tls"),
            limits: Limits::new(self.fix.genesis.params.max_block_bytes),
        }
    }

    pub fn start(&mut self, i: usize) -> Result<Running, String> {
        let node = if self.dirs[i].join("genesis.bin").exists() {
            Node::open(&self.dirs[i], P, NODE)
                .map_err(|e| e.to_string())?
                .0
        } else {
            Node::init(&self.dirs[i], &self.fix.genesis, P, NODE).map_err(|e| e.to_string())?
        };
        let listener = match self.listeners[i].take() {
            Some(l) => l,
            None => TcpListener::bind(&self.addrs[i]).map_err(|e| e.to_string())?,
        };
        let (tx, rx) = mpsc::channel();
        let h = qorion_network::spawn_on(
            listener,
            node,
            self.keys[i].signer(),
            self.config.clone(),
            ServiceConfig::default(),
            Some(tx),
        )
        .map_err(|e| e.to_string())?;
        Ok((h, rx))
    }

    pub fn start_all(&mut self) -> Result<Vec<Running>, String> {
        (0..self.keys.len()).map(|i| self.start(i)).collect()
    }

    pub fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn poll(what: &str, mut f: impl FnMut() -> Result<bool, String>) -> Result<(), String> {
    let start = Instant::now();
    while !f()? {
        if start.elapsed() > WAIT {
            return Err(format!("timed out waiting for {what}"));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}

pub fn wait_mesh(running: &[Running], peers: usize) -> Result<(), String> {
    for (h, _) in running {
        poll("full mesh", || Ok(h.status()?.peers.len() == peers))?;
    }
    Ok(())
}

pub fn wait_mempools(running: &[Running], k: usize) -> Result<(), String> {
    for (h, _) in running {
        poll("mempools", || Ok(h.status()?.mempool == k))?;
    }
    Ok(())
}

fn find<T>(
    rx: &Receiver<Observation>,
    within: Duration,
    mut pick: impl FnMut(&Observation) -> Option<T>,
) -> Result<T, String> {
    let deadline = Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(o) => {
                if let Some(t) = pick(&o) {
                    return Ok(t);
                }
            }
            Err(_) => return Err("expected observation did not arrive".into()),
        }
    }
}

pub fn produced_at(rx: &Receiver<Observation>, height: u64) -> Result<Instant, String> {
    find(rx, WAIT, |o| match o {
        Observation::BlockProduced { height: h, at, .. } if *h == height => Some(*at),
        _ => None,
    })
}

pub fn imported_at(rx: &Receiver<Observation>, height: u64) -> Result<Instant, String> {
    imported_at_within(rx, height, WAIT)
}

pub fn imported_at_within(
    rx: &Receiver<Observation>,
    height: u64,
    within: Duration,
) -> Result<Instant, String> {
    find(rx, within, |o| match o {
        Observation::BlockImported { height: h, at, .. } if *h == height => Some(*at),
        _ => None,
    })
}

pub fn admitted_at(
    rx: &Receiver<Observation>,
    id: Hash32,
    from: PeerId,
) -> Result<Instant, String> {
    find(rx, WAIT, |o| match o {
        Observation::TxAdmitted {
            id: i,
            from: Some(f),
            at,
        } if *i == id && *f == from => Some(*at),
        _ => None,
    })
}

/// A Block frame for `block` with a seal of the real size (any hybrid key).
pub fn block_frame(fix: &Fixture, block: &Block, limits: Limits) -> Result<Vec<u8>, String> {
    let chain = qorion_runtime::genesis(&P, &fix.genesis)
        .map_err(|e| e.to_string())?
        .0
        .header
        .id()
        .map_err(|e| e.to_string())?;
    let signer = Identity::generate()?.signer();
    let seal = qorion_network::auth::seal(&signer, &chain, block).map_err(|e| e.to_string())?;
    Message::Block(SealedBlock {
        block: block.clone(),
        seal,
    })
    .to_frame(&limits)
    .map_err(|e| e.to_string())
}
