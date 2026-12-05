// Feasibility check: TLS 1.3 over std TCP, X25519MLKEM768 only, RFC 7250 raw Ed25519 keys
// (no certificate generator), accept-any identity at TLS level, exporter for channel binding.
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{
        CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs as p,
        verify_tls13_signature_with_raw_key,
    },
    pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
        UnixTime,
    },
    server::AlwaysResolvesServerRawPublicKeys,
    sign::CertifiedKey,
};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    time::Instant,
};

/// RFC 5705 §4: labels for private use begin with "EXPERIMENTAL".
const LABEL: &[u8] = b"EXPERIMENTAL-QORION/p2p-auth/v1";

fn provider() -> CryptoProvider {
    let mut pr = p::default_provider();
    pr.kx_groups = vec![p::kx_group::X25519MLKEM768];
    pr
}

#[derive(Debug)]
struct RawKeyOnly(WebPkiSupportedAlgorithms);
impl ServerCertVerifier for RawKeyOnly {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion()) // identity is proven above TLS, bound to the exporter
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls1.2".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_with_raw_key(
            m,
            &SubjectPublicKeyInfoDer::from(c.as_ref()),
            d,
            &self.0,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

fn main() {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pr = Arc::new(provider());
    let key = pr
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pkcs8.as_ref().to_vec(),
        )))
        .unwrap();
    let spki = key.public_key().unwrap().as_ref().to_vec();
    let ck = Arc::new(CertifiedKey::new(vec![CertificateDer::from(spki)], key));
    let scfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(pr.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(ck))),
    );
    let ccfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(pr.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RawKeyOnly(
                pr.signature_verification_algorithms,
            )))
            .with_no_client_auth(),
    );

    let n: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    let scfg_downgrade = scfg.clone();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let mut out = Vec::new();
        for s in l.incoming().take(n) {
            let mut s = s.unwrap();
            s.set_nodelay(true).unwrap();
            let mut c = rustls::ServerConnection::new(scfg.clone()).unwrap();
            let mut t = rustls::Stream::new(&mut c, &mut s);
            let mut b = [0u8; 1];
            t.read_exact(&mut b).unwrap();
            t.write_all(&b).unwrap();
            let mut e = [0u8; 32];
            c.export_keying_material(&mut e, LABEL, None).unwrap();
            out.push(e);
        }
        out
    });
    let mut times = Vec::new();
    let mut cl = Vec::new();
    let mut info = String::new();
    for _ in 0..n {
        let t0 = Instant::now();
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_nodelay(true).unwrap();
        let mut c =
            rustls::ClientConnection::new(ccfg.clone(), ServerName::try_from("peer").unwrap())
                .unwrap();
        {
            let mut t = rustls::Stream::new(&mut c, &mut s);
            t.write_all(&[7]).unwrap();
            let mut b = [0u8; 1];
            t.read_exact(&mut b).unwrap();
        }
        times.push(t0.elapsed().as_secs_f64() * 1e6);
        let mut e = [0u8; 32];
        c.export_keying_material(&mut e, LABEL, None).unwrap();
        cl.push(e);
        info = format!(
            "{:?} {:?} {:?}",
            c.protocol_version(),
            c.negotiated_cipher_suite().map(|s| s.suite()),
            c.negotiated_key_exchange_group().map(|g| g.name())
        );
    }
    let sv = srv.join().unwrap();
    let distinct: std::collections::BTreeSet<_> = cl.iter().collect();
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!("negotiated: {info}");
    println!(
        "exporters equal on both sides: {}; distinct across {} connections: {}",
        cl == sv,
        n,
        distinct.len()
    );
    println!(
        "full handshake + 1-byte echo, loopback, both ends one process: median {:.0} us, p10 {:.0}, p90 {:.0}",
        times[n / 2],
        times[n / 10],
        times[n * 9 / 10]
    );

    // A client that offers only classical key exchange must be refused, not served.
    let mut classical = p::default_provider();
    classical.kx_groups = vec![p::kx_group::X25519];
    let classical = Arc::new(classical);
    let ccfg_classical = Arc::new(
        rustls::ClientConfig::builder_with_provider(classical.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RawKeyOnly(
                classical.signature_verification_algorithms,
            )))
            .with_no_client_auth(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut c = rustls::ServerConnection::new(scfg_downgrade).unwrap();
        c.complete_io(&mut s).map(|_| ()).map_err(|e| e.to_string())
    });
    let mut s = TcpStream::connect(addr).unwrap();
    let mut c =
        rustls::ClientConnection::new(ccfg_classical, ServerName::try_from("peer").unwrap())
            .unwrap();
    let client = c.complete_io(&mut s).map(|_| ()).map_err(|e| e.to_string());
    println!(
        "classical-only client: client {:?}, server {:?}",
        client,
        srv.join().unwrap()
    );
}
