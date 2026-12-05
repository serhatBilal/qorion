//! Fixture and in-process devnet for the EXP-008 scenarios (adapted from EXP-007).

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use qorion_crypto::{PolicyPublicKey, PolicySecretKey, PolicySigner, SecretKey, SignaturePolicy};
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_hashing::Hash32;
use qorion_network::message::Limits;
use qorion_network::{NetworkConfig, Observation, PeerEntry, ServiceConfig, ServiceHandle};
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

/// ML-DSA-65 sender accounts (sender i pays sender i + 1), and one funded account that the
/// attacker controls (S4).
pub struct Fixture {
    pub senders: Vec<PolicySigner>,
    ids: Vec<AccountId>,
    attacker: PolicySigner,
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
        let (ask, apk) =
            PolicySecretKey::generate(&P, SignaturePolicy::MlDsa65).map_err(|e| e.to_string())?;
        let attacker = PolicySigner::new(&P, &ask, &apk).map_err(|e| e.to_string())?;
        let genesis = Genesis {
            params: ChainParams {
                chain_id: ChainId(7),
                allow_experimental: false,
                max_block_bytes: 1 << 20,
            },
            accounts: senders
                .iter()
                .chain(core::iter::once(&attacker))
                .map(|s| GenesisAccount {
                    key: s.public_key().clone(),
                    balance: Amount(1_000_000_000_000),
                })
                .collect(),
        };
        Ok(Self {
            senders,
            ids,
            attacker,
            genesis,
        })
    }

    fn body(
        &self,
        sender: AccountId,
        nonce: u64,
        recipient: AccountId,
        amount: u64,
    ) -> TransactionBody {
        TransactionBody {
            version: TX_VERSION,
            chain_id: self.genesis.params.chain_id,
            sender,
            policy: SignaturePolicy::MlDsa65,
            nonce: Nonce(nonce),
            valid_until: Height(u64::MAX),
            payload: Payload::Transfer {
                recipient,
                amount: Amount(u128::from(amount)),
            },
        }
    }

    pub fn single_tx(&self, i: usize, nonce: u64) -> SignedTransaction {
        let n = self.senders.len();
        self.body(self.ids[i], nonce, self.ids[(i + 1) % n], 1)
            .sign(&self.senders[i])
            .expect("sign")
    }

    /// S1: sender `i`'s transaction signed with sender `i + 1`'s key. Well formed, in the nonce
    /// window, a signature of the right length, but it does not verify.
    pub fn forged_tx(&self, i: usize, nonce: u64, amount: u64) -> SignedTransaction {
        let n = self.senders.len();
        self.body(self.ids[i], nonce, self.ids[(i + 1) % n], amount)
            .sign(&self.senders[(i + 1) % n])
            .expect("sign")
    }

    /// S4: a correctly signed transfer from the attacker's own account.
    pub fn attacker_tx(&self, nonce: u64, amount: u64) -> SignedTransaction {
        let sender = AccountId::of(self.attacker.public_key());
        self.body(sender, nonce, self.ids[0], amount)
            .sign(&self.attacker)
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
    pub pk: PolicyPublicKey,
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

/// `n` nodes; node 0 is the authority. With an attacker, its admitted identity has a smaller
/// id than node 1 (the victim), so that it is the attacker who dials the victim (RFC-0005 §2).
pub struct Net<'a> {
    fix: &'a Fixture,
    keys: Vec<Identity>,
    pub attacker: Option<Identity>,
    config: NetworkConfig,
    addrs: Vec<String>,
    dirs: Vec<PathBuf>,
    listeners: Vec<Option<TcpListener>>,
    root: PathBuf,
}

impl<'a> Net<'a> {
    pub fn new(fix: &'a Fixture, n: usize, root: &Path, attacker: bool) -> Result<Self, String> {
        let _ = std::fs::remove_dir_all(root);
        let keys = (0..n)
            .map(|_| Identity::generate())
            .collect::<Result<Vec<_>, _>>()?;
        let attacker = if attacker {
            loop {
                let a = Identity::generate()?;
                if a.pk.commitment() < keys[1].pk.commitment() {
                    break Some(a);
                }
            }
        } else {
            None
        };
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
        let mut entries: Vec<PeerEntry> = keys
            .iter()
            .zip(&addrs)
            .map(|(k, a)| PeerEntry {
                id: *k.pk.commitment(),
                addr: a.clone(),
                key: k.pk.clone(),
            })
            .collect();
        if let Some(a) = &attacker {
            // an address nobody listens on: nodes that would dial the attacker are refused
            let closed = TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map_err(|e| e.to_string())?;
            entries.push(PeerEntry {
                id: *a.pk.commitment(),
                addr: closed.to_string(),
                key: a.pk.clone(),
            });
        }
        let config =
            NetworkConfig::new(*keys[0].pk.commitment(), entries).map_err(|e| e.to_string())?;
        let dirs = (0..n).map(|i| root.join(format!("n{i}"))).collect();
        Ok(Self {
            fix,
            keys,
            attacker,
            config,
            addrs,
            dirs,
            listeners: listeners.into_iter().map(Some).collect(),
            root: root.to_path_buf(),
        })
    }

    pub fn addr(&self, i: usize) -> &str {
        &self.addrs[i]
    }

    pub fn chain(&self) -> Hash32 {
        qorion_runtime::genesis(&P, &self.fix.genesis)
            .expect("genesis")
            .0
            .header
            .id()
            .expect("id")
    }

    pub fn limits(&self) -> Limits {
        Limits::new(self.fix.genesis.params.max_block_bytes)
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

/// `id` admitted from the network (not submitted locally) within `within`.
pub fn relayed_within(rx: &Receiver<Observation>, id: Hash32, within: Duration) -> bool {
    find(rx, within, |o| match o {
        Observation::TxAdmitted {
            id: i,
            from: Some(_),
            ..
        } if *i == id => Some(()),
        _ => None,
    })
    .is_ok()
}
