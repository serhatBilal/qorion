//! Hello and seal checks (RFC-0005 §3, §5) without sockets: every rejection path, and the
//! attacks the exporter binding and the role byte are there to stop.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Identity, P};
use qorion_block::Block;
use qorion_crypto::SignaturePolicy;
use qorion_hashing::Hash32;
use qorion_network::auth::{Admission, check_hello, make_hello, seal, verify_seal};
use qorion_network::message::{Hello, Role};
use qorion_network::{NetError, NetworkConfig};

const CHAIN: Hash32 = Hash32([7; 32]);

struct Pair {
    lo: Identity,
    hi: Identity,
    cfg: NetworkConfig,
}

/// Two configured peers, `lo.id() < hi.id()`: `lo` dials, `hi` accepts.
fn pair() -> Pair {
    let (a, b) = (Identity::generate(), Identity::generate());
    let (lo, hi) = if a.id() < b.id() { (a, b) } else { (b, a) };
    let cfg = NetworkConfig::new(lo.id(), vec![lo.entry("x:1"), hi.entry("y:2")]).unwrap();
    Pair { lo, hi, cfg }
}

impl Pair {
    /// `hi` (accepting, TLS server) checks a Hello from `lo`.
    fn at_hi(&self, hello: &Hello, exporter: &[u8; 32]) -> Result<[u8; 32], NetError> {
        check_hello(
            &P,
            hello,
            exporter,
            &Admission {
                chain: CHAIN,
                own_role: Role::Server,
                own_id: self.hi.id(),
                peers: &self.cfg,
                dialled: None,
            },
        )
    }
    /// `lo` (dialling `hi`, TLS client) checks a Hello from `hi`.
    fn at_lo(&self, hello: &Hello, exporter: &[u8; 32]) -> Result<[u8; 32], NetError> {
        check_hello(
            &P,
            hello,
            exporter,
            &Admission {
                chain: CHAIN,
                own_role: Role::Client,
                own_id: self.lo.id(),
                peers: &self.cfg,
                dialled: Some(self.hi.id()),
            },
        )
    }
}

fn auth_err(r: Result<[u8; 32], NetError>) -> &'static str {
    match r {
        Err(NetError::Auth(m)) => m,
        other => panic!("expected an authentication failure, got {other:?}"),
    }
}

#[test]
fn both_directions_authenticate() {
    let p = pair();
    let ex = [1u8; 32];
    let from_lo = make_hello(&p.lo.signer(), &ex, CHAIN, Role::Client).unwrap();
    let from_hi = make_hello(&p.hi.signer(), &ex, CHAIN, Role::Server).unwrap();
    assert_eq!(p.at_hi(&from_lo, &ex).unwrap(), p.lo.id());
    assert_eq!(p.at_lo(&from_hi, &ex).unwrap(), p.hi.id());
}

#[test]
fn a_hello_relayed_into_another_session_fails() {
    // a man in the middle holds two TLS sessions; their exporters differ
    let p = pair();
    let (session_a, session_b) = ([1u8; 32], [2u8; 32]);
    let hello = make_hello(&p.lo.signer(), &session_a, CHAIN, Role::Client).unwrap();
    assert_eq!(
        auth_err(p.at_hi(&hello, &session_b)),
        "signature does not verify"
    );
}

#[test]
fn a_reflected_hello_fails() {
    // hi's own Hello sent back to it (role Server, received by a Server)
    let p = pair();
    let ex = [3u8; 32];
    let own = make_hello(&p.hi.signer(), &ex, CHAIN, Role::Server).unwrap();
    assert!(auth_err(p.at_hi(&own, &ex)).contains("role"));
    // and relabelling the role breaks the signature
    let mut relabelled = make_hello(&p.lo.signer(), &ex, CHAIN, Role::Server).unwrap();
    relabelled.role = Role::Client;
    assert_eq!(
        auth_err(p.at_hi(&relabelled, &ex)),
        "signature does not verify"
    );
}

#[test]
fn chain_version_key_and_direction_are_checked() {
    let p = pair();
    let ex = [4u8; 32];
    let good = make_hello(&p.lo.signer(), &ex, CHAIN, Role::Client).unwrap();

    let other_chain = make_hello(&p.lo.signer(), &ex, Hash32([8; 32]), Role::Client).unwrap();
    assert!(auth_err(p.at_hi(&other_chain, &ex)).contains("chain"));

    let mut v2 = good.clone();
    v2.version = 2;
    assert!(auth_err(p.at_hi(&v2, &ex)).contains("version"));

    let stranger = Identity::generate();
    let s = make_hello(&stranger.signer(), &ex, CHAIN, Role::Client).unwrap();
    assert!(auth_err(p.at_hi(&s, &ex)).contains("not a configured peer"));

    // a configured peer's key with a stranger's signature
    let mut swapped = s.clone();
    swapped.key = p.lo.pk.clone();
    assert_eq!(
        auth_err(p.at_hi(&swapped, &ex)),
        "signature does not verify"
    );

    // one tampered byte in the signature
    let mut sig = good.signature.encode().unwrap();
    let last = sig.len() - 1;
    sig[last] ^= 1;
    let mut tampered = good.clone();
    tampered.signature = qorion_crypto::SignatureEnvelope::decode(&sig).unwrap();
    assert_eq!(
        auth_err(p.at_hi(&tampered, &ex)),
        "signature does not verify"
    );

    // hi may not be accepted by lo: lo must dial it (and lo's dial expects hi only)
    let from_hi_as_client = make_hello(&p.hi.signer(), &ex, CHAIN, Role::Client).unwrap();
    let r = check_hello(
        &P,
        &from_hi_as_client,
        &ex,
        &Admission {
            chain: CHAIN,
            own_role: Role::Server,
            own_id: p.lo.id(),
            peers: &p.cfg,
            dialled: None,
        },
    );
    assert!(auth_err(r).contains("dialled, not accepted"));
    // a dialler that reaches a different configured peer than the one it dialled
    let from_lo_as_server = make_hello(&p.lo.signer(), &ex, CHAIN, Role::Server).unwrap();
    assert!(auth_err(p.at_lo(&from_lo_as_server, &ex)).contains("dialled"));
}

#[test]
fn only_hybrid_keys_may_be_peers() {
    let ed = common::signer(SignaturePolicy::Ed25519);
    let id = *ed.public_key().commitment();
    let r = NetworkConfig::new(
        id,
        vec![qorion_network::PeerEntry {
            id,
            addr: "x:1".into(),
            key: ed.public_key().clone(),
        }],
    );
    assert!(matches!(r, Err(NetError::Config(m)) if m.contains("policy")));
}

#[test]
fn seals_bind_the_block_the_chain_and_the_authority() {
    let p = pair();
    let block = Block {
        header: qorion_block::BlockHeader {
            version: 1,
            chain_id: qorion_primitives::ChainId(1),
            height: qorion_primitives::Height(1),
            parent: Hash32([0; 32]),
            tx_count: 0,
            tx_root: Hash32([0; 32]),
            state_root: Hash32([0; 32]),
        },
        txs: vec![],
    };
    let s = seal(&p.lo.signer(), &CHAIN, &block).unwrap();
    verify_seal(&P, &p.lo.pk, &CHAIN, &block, &s).unwrap();
    // another key, another chain, another block
    assert!(matches!(
        verify_seal(&P, &p.hi.pk, &CHAIN, &block, &s),
        Err(NetError::Seal)
    ));
    assert!(matches!(
        verify_seal(&P, &p.lo.pk, &Hash32([9; 32]), &block, &s),
        Err(NetError::Seal)
    ));
    let mut other = block.clone();
    other.header.height = qorion_primitives::Height(2);
    assert!(matches!(
        verify_seal(&P, &p.lo.pk, &CHAIN, &other, &s),
        Err(NetError::Seal)
    ));
}
