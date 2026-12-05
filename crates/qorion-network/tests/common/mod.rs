//! A devnet of in-process nodes on loopback, for tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    dead_code,
    missing_docs,
    unreachable_pub
)]

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use qorion_crypto::{PolicyPublicKey, PolicySecretKey, PolicySigner, SecretKey, SignaturePolicy};
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_network::{NetworkConfig, Observation, PeerEntry, ServiceConfig, ServiceHandle};
use qorion_node::{Node, NodeConfig};
use qorion_primitives::{AccountId, Amount, ChainId, Height, Nonce};
use qorion_runtime::{ChainParams, Genesis, GenesisAccount};
use qorion_transaction::{Payload, SignedTransaction, TX_VERSION, TransactionBody};

pub const P: AwsLcProvider = AwsLcProvider;
pub const PARAMS: ChainParams = ChainParams {
    chain_id: ChainId(77),
    allow_experimental: false,
    max_block_bytes: 1 << 20,
};

pub fn signer(policy: SignaturePolicy) -> PolicySigner {
    let (sk, pk) = PolicySecretKey::generate(&P, policy).unwrap();
    PolicySigner::new(&P, &sk, &pk).unwrap()
}

/// A node identity whose signer can be rebuilt (a service consumes its signer).
pub struct Identity {
    pub sk: PolicySecretKey,
    pub pk: PolicyPublicKey,
}

impl Identity {
    pub fn generate() -> Self {
        let (sk, pk) =
            PolicySecretKey::generate(&P, SignaturePolicy::HybridEd25519MlDsa65).unwrap();
        Self { sk, pk }
    }
    pub fn id(&self) -> [u8; 32] {
        *self.pk.commitment()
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
                .unwrap()
            })
            .collect();
        let sk = PolicySecretKey::new(self.sk.policy(), keys).unwrap();
        PolicySigner::new(&P, &sk, &self.pk).unwrap()
    }
    pub fn entry(&self, addr: &str) -> PeerEntry {
        PeerEntry {
            id: self.id(),
            addr: addr.to_string(),
            key: self.pk.clone(),
        }
    }
}

pub fn wait_until(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < timeout, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `n` nodes; node 0 is the authority. Two Ed25519 user accounts with funds.
pub struct Net {
    pub keys: Vec<Identity>,
    pub config: NetworkConfig,
    pub genesis: Genesis,
    pub users: Vec<PolicySigner>,
    pub addrs: Vec<String>,
    pub dirs: Vec<PathBuf>,
    listeners: Vec<Option<TcpListener>>,
}

impl Net {
    pub fn new(name: &str, n: usize) -> Self {
        let keys: Vec<Identity> = (0..n).map(|_| Identity::generate()).collect();
        let listeners: Vec<TcpListener> = (0..n)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let addrs: Vec<String> = listeners
            .iter()
            .map(|l| l.local_addr().unwrap().to_string())
            .collect();
        let entries = keys.iter().zip(&addrs).map(|(k, a)| k.entry(a)).collect();
        let config = NetworkConfig::new(keys[0].id(), entries).unwrap();
        let users: Vec<PolicySigner> = (0..2).map(|_| signer(SignaturePolicy::Ed25519)).collect();
        let genesis = Genesis {
            params: PARAMS,
            accounts: users
                .iter()
                .map(|u| GenesisAccount {
                    key: u.public_key().clone(),
                    balance: Amount(1_000_000_000),
                })
                .collect(),
        };
        let dirs = (0..n)
            .map(|i| {
                let d = std::env::temp_dir()
                    .join(format!("qorion-net-{}-{name}-{i}", std::process::id()));
                let _ = std::fs::remove_dir_all(&d);
                d
            })
            .collect();
        Self {
            keys,
            config,
            genesis,
            users,
            addrs,
            dirs,
            listeners: listeners.into_iter().map(Some).collect(),
        }
    }

    pub fn id(&self, i: usize) -> [u8; 32] {
        self.keys[i].id()
    }

    /// Start node `i` (creating its chain on first start).
    pub fn start(&mut self, i: usize) -> (ServiceHandle<AwsLcProvider>, Receiver<Observation>) {
        let node = if self.dirs[i].join("genesis.bin").exists() {
            Node::open(&self.dirs[i], P, NodeConfig::default())
                .unwrap()
                .0
        } else {
            Node::init(&self.dirs[i], &self.genesis, P, NodeConfig::default()).unwrap()
        };
        let listener = self.listeners[i]
            .take()
            .unwrap_or_else(|| TcpListener::bind(&self.addrs[i]).unwrap());
        let (tx, rx) = mpsc::channel();
        let handle = qorion_network::spawn_on(
            listener,
            node,
            self.keys[i].signer(),
            self.config.clone(),
            ServiceConfig::default(),
            Some(tx),
        )
        .unwrap();
        (handle, rx)
    }

    /// A transfer from user `from` (nonce `nonce`) to the other user.
    pub fn transfer(&self, from: usize, nonce: u64, amount: u128) -> SignedTransaction {
        TransactionBody {
            version: TX_VERSION,
            chain_id: PARAMS.chain_id,
            sender: AccountId::of(self.users[from].public_key()),
            policy: SignaturePolicy::Ed25519,
            nonce: Nonce(nonce),
            valid_until: Height(u64::MAX),
            payload: Payload::Transfer {
                recipient: AccountId::of(self.users[1 - from].public_key()),
                amount: Amount(amount),
            },
        }
        .sign(&self.users[from])
        .unwrap()
    }

    pub fn cleanup(&self) {
        for d in &self.dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}
