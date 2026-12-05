//! End-to-end tests of the devnet network: nodes in one process over loopback TLS.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

mod common;

use std::io::Read;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use common::{Identity, Net, P, wait_until};
use qorion_crypto::SignatureEnvelope;
use qorion_crypto_provider_aws_lc::AwsLcProvider;
use qorion_network::conn::{self, Inbound, Local};
use qorion_network::message::{Limits, Message, SealedBlock};
use qorion_network::tls::TlsContext;
use qorion_network::{NetworkConfig, Observation, ServiceHandle};

const T: Duration = Duration::from_secs(20);

fn connected(h: &ServiceHandle<AwsLcProvider>, n: usize) -> bool {
    h.status().unwrap().peers.len() == n
}

fn violations(rx: &Receiver<Observation>) -> Vec<String> {
    rx.try_iter()
        .filter_map(|o| match o {
            Observation::Violation { reason, .. } => Some(reason),
            _ => None,
        })
        .collect()
}

#[test]
fn four_nodes_propagate_transactions_and_sealed_blocks() {
    let mut net = Net::new("four", 4);
    let nodes: Vec<_> = (0..4).map(|i| net.start(i)).collect();
    for (h, _) in &nodes {
        wait_until("full mesh", T, || connected(h, 3));
    }
    // a transaction submitted at a follower reaches the authority's mempool
    nodes[3].0.submit(net.transfer(0, 0, 5)).unwrap();
    wait_until("tx at the authority", T, || {
        nodes[0].0.status().unwrap().mempool == 1
    });
    // resubmitting is a duplicate
    assert!(nodes[3].0.submit(net.transfer(0, 0, 5)).is_err());
    let produced = nodes[0].0.produce().unwrap();
    assert_eq!((produced.height, produced.txs), (1, 1));
    // two more blocks, the second carrying two transactions of one sender
    nodes[1].0.submit(net.transfer(1, 0, 7)).unwrap();
    wait_until("tx", T, || nodes[0].0.status().unwrap().mempool == 1);
    nodes[0].0.produce().unwrap();
    nodes[2].0.submit(net.transfer(0, 1, 1)).unwrap();
    nodes[2].0.submit(net.transfer(0, 2, 1)).unwrap();
    wait_until("txs", T, || nodes[0].0.status().unwrap().mempool == 2);
    assert_eq!(nodes[0].0.produce().unwrap().txs, 2);
    let tip = nodes[0].0.status().unwrap().tip;
    for (h, _) in &nodes {
        wait_until("all at height 3", T, || {
            let s = h.status().unwrap();
            s.height == 3 && s.tip == tip && s.mempool == 0
        });
    }
    // only the authority produces
    assert!(nodes[1].0.produce().is_err());
    let states: Vec<_> = nodes
        .into_iter()
        .map(|(h, rx)| {
            assert!(violations(&rx).is_empty());
            h.shutdown().unwrap().state().clone()
        })
        .collect();
    assert!(states.windows(2).all(|w| w[0] == w[1]));
    net.cleanup();
}

#[test]
fn a_restarted_follower_syncs_the_blocks_it_missed() {
    let mut net = Net::new("sync", 3);
    let (auth, _ra) = net.start(0);
    let (f1, _r1) = net.start(1);
    let (f2, _r2) = net.start(2);
    for h in [&auth, &f1, &f2] {
        wait_until("mesh", T, || connected(h, 2));
    }
    let f2_node = f2.shutdown().unwrap();
    drop(f2_node);
    // 40 blocks while follower 2 is down: more than two GetBlocks batches of 16
    for nonce in 0..40 {
        auth.submit(net.transfer(0, nonce, 1)).unwrap();
        auth.produce().unwrap();
    }
    let tip = auth.status().unwrap().tip;
    wait_until("follower 1 at 40", T, || f1.status().unwrap().height == 40);
    let (f2, r2) = net.start(2);
    wait_until("follower 2 caught up", T, || {
        let s = f2.status().unwrap();
        s.height == 40 && s.tip == tip
    });
    assert!(violations(&r2).is_empty());
    let a = auth.shutdown().unwrap();
    let mut b = f2.shutdown().unwrap();
    assert_eq!(a.state(), b.state());
    // blocks were stored with their seals and replay from genesis
    assert!(b.verify_from_genesis().unwrap());
    assert!(!b.block_with_certificate(40).unwrap().1.is_empty());
    drop(f1);
    net.cleanup();
}

fn local_for(net: &Net, who: &Identity, config: NetworkConfig) -> Local<AwsLcProvider> {
    let chain = qorion_runtime::genesis(&P, &net.genesis)
        .unwrap()
        .0
        .header
        .id()
        .unwrap();
    Local {
        provider: P,
        signer: who.signer(),
        id: who.id(),
        chain,
        config,
        tls: TlsContext::new().unwrap(),
        limits: Limits::new(net.genesis.params.max_block_bytes),
    }
}

/// Whether the peer refuses us. The dialler returns once it has verified the peer's Hello; the
/// peer may still reject ours, which it shows by closing the connection.
fn refused(local: &Local<AwsLcProvider>, peer: &qorion_network::PeerEntry) -> bool {
    let Ok(est) = conn::dial(local, peer) else {
        return true;
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let link = est
        .start(move |i| {
            if matches!(i, Inbound::Closed(_)) {
                let _ = tx.send(());
            }
        })
        .unwrap();
    let closed = rx.recv_timeout(Duration::from_secs(10)).is_ok();
    drop(link);
    closed
}

#[test]
fn strangers_and_other_chains_are_refused() {
    let mut net = Net::new("refuse", 2);
    let (n0, r0) = net.start(0);
    let (n1, _r1) = net.start(1);
    wait_until("pair", T, || connected(&n0, 1));
    let target = net.config.peer(&net.id(0)).unwrap().clone();

    // a key that is not configured: it knows the target, the target does not know it
    let stranger = Identity::generate();
    let mut entries = net.config.peers().to_vec();
    entries.push(stranger.entry("127.0.0.1:1"));
    let wider = NetworkConfig::new(net.id(0), entries).unwrap();
    let local = local_for(&net, &stranger, wider);
    assert!(refused(&local, &target));

    // a configured key on another chain: our Hello names a different genesis
    let mut other = local_for(&net, &net.keys[1], net.config.clone());
    other.chain.0[0] ^= 1;
    assert!(refused(&other, &target));

    // dialling the wrong direction: the smaller id dials, the greater accepts (RFC-0005 §2)
    let (lo, hi) = if net.id(0) < net.id(1) {
        (0, 1)
    } else {
        (1, 0)
    };
    let wrong = local_for(&net, &net.keys[hi], net.config.clone());
    let lo_entry = net.config.peer(&net.id(lo)).unwrap().clone();
    assert!(refused(&wrong, &lo_entry));

    std::thread::sleep(Duration::from_millis(200));
    let failures = r0
        .try_iter()
        .filter(|o| matches!(o, Observation::HandshakeFailed { .. }))
        .count();
    assert!(failures >= 2, "node 0 saw {failures} failed handshakes");
    // the wrong-direction attempt was rejected by whichever node had the smaller id
    assert_eq!(n0.status().unwrap().peers, vec![net.id(1)]);
    drop((n0, n1));
    net.cleanup();
}

#[test]
fn a_follower_cannot_inject_a_block_with_a_forged_seal() {
    let mut net = Net::new("forge", 3);
    // of the two followers, the one with the smaller id dials the other (RFC-0005 §2): run
    // the greater one, and act as the smaller one by hand
    let (me, target) = if net.id(1) < net.id(2) {
        (1, 2)
    } else {
        (2, 1)
    };
    let (n, r) = net.start(target);
    let local = local_for(&net, &net.keys[me], net.config.clone());
    let entry = net.config.peer(&net.id(target)).unwrap().clone();
    let est = conn::dial(&local, &entry).unwrap();
    send_forged(&net, &local, est);
    wait_until("violation", T, || {
        r.try_iter().any(
            |o| matches!(o, Observation::Violation { ref reason, .. } if reason.contains("seal")),
        )
    });
    assert_eq!(n.status().unwrap().height, 0);
    drop(n);
    net.cleanup();
}

/// Build a valid block 1 and seal it with a follower's key instead of the authority's.
fn send_forged(net: &Net, me: &Local<AwsLcProvider>, est: conn::Established) {
    let dir = std::env::temp_dir().join(format!("qorion-net-forge-src-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut node =
        qorion_node::Node::init(&dir, &net.genesis, P, qorion_node::NodeConfig::default()).unwrap();
    let (block, _) = node.produce([net.transfer(0, 0, 3)]).unwrap();
    let forged: SignatureEnvelope =
        qorion_network::auth::seal(&me.signer, &me.chain, &block).unwrap();
    let frame = Message::Block(SealedBlock {
        block,
        seal: forged,
    })
    .to_frame(&me.limits)
    .unwrap();
    let link = est.start(|_: Inbound| {}).unwrap();
    link.send(Arc::from(frame)).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    drop(link);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_classical_only_tls_client_is_refused() {
    let mut net = Net::new("classical", 1);
    let (n0, r0) = net.start(0);
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    #[derive(Debug)]
    struct AnyServer;
    impl rustls::client::danger::ServerCertVerifier for AnyServer {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::ED25519]
        }
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"qorion/1".to_vec()];
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), "x".try_into().unwrap()).unwrap();
    let mut sock = TcpStream::connect(n0.local_addr()).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let r = conn.complete_io(&mut sock);
    assert!(r.is_err(), "the handshake must fail");
    let mut rest = Vec::new();
    let _ = sock.read_to_end(&mut rest);
    wait_until("handshake failure observed", T, || {
        r0.try_iter().any(|o| {
            matches!(o, Observation::HandshakeFailed { ref reason } if reason.contains("NoKxGroupsInCommon") || reason.contains("tls"))
        })
    });
    drop(n0);
    net.cleanup();
}
