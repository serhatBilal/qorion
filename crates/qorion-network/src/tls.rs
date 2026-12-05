//! TLS 1.3 configuration (ADR-0013, RFC-0005 §3).
//!
//! * Key exchange: only X25519MLKEM768. A peer offering only classical groups is refused.
//! * Both ends present an Ed25519 key generated at start-up as an RFC 7250 raw public key. The
//!   client checks the server's handshake signature against that key and **accepts any key**:
//!   identity is established by the Hello, bound to the exporter, not by TLS. This is why the
//!   `dangerous()` verifier API is used. No connection exposes message I/O before its Hello
//!   is verified (`conn.rs`).
//! * No session resumption, no tickets, no SNI, ALPN `qorion/1`.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature_with_raw_key,
};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};

use crate::NetError;

/// ALPN protocol id.
pub const ALPN: &[u8] = b"qorion/1";
/// Name passed to rustls for the server. SNI is disabled, so it is never sent, and the
/// verifier does not check it.
const SERVER_NAME: &str = "qorion-peer";

/// The rustls provider: aws-lc-rs with X25519MLKEM768 as the only key-exchange group.
#[must_use]
pub fn provider() -> CryptoProvider {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    p
}

/// Accepts the server's raw public key without identifying it (see the module docs), but
/// verifies its handshake signature with it.
#[derive(Debug)]
struct RawKeyAnyIdentity(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for RawKeyAnyIdentity {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not offered".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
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

/// Client and server configurations sharing one ephemeral TLS key.
#[derive(Clone, Debug)]
pub struct TlsContext {
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
}

impl TlsContext {
    /// Generate an ephemeral Ed25519 key and build both configurations.
    ///
    /// # Errors
    /// [`NetError::Tls`] if key generation or configuration fails.
    pub fn new() -> Result<Self, NetError> {
        let tls_err = |m: &str| NetError::Tls(rustls::Error::General(m.into()));
        let provider = Arc::new(provider());
        let rng = ::aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = ::aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| tls_err("TLS key generation"))?;
        let key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                pkcs8.as_ref().to_vec(),
            )))?;
        let spki = key
            .public_key()
            .ok_or_else(|| tls_err("TLS key has no public key"))?
            .as_ref()
            .to_vec();
        let certified = Arc::new(CertifiedKey::new(vec![CertificateDer::from(spki)], key));

        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(certified)));
        server.alpn_protocols = vec![ALPN.to_vec()];
        server.send_tls13_tickets = 0;
        server.max_early_data_size = 0;

        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RawKeyAnyIdentity(
                provider.signature_verification_algorithms,
            )))
            .with_no_client_auth();
        client.alpn_protocols = vec![ALPN.to_vec()];
        client.enable_sni = false;
        client.resumption = rustls::client::Resumption::disabled();

        Ok(Self {
            server: Arc::new(server),
            client: Arc::new(client),
        })
    }

    /// A new server-side connection.
    ///
    /// # Errors
    /// rustls failures.
    pub fn server(&self) -> Result<rustls::Connection, NetError> {
        Ok(rustls::Connection::Server(rustls::ServerConnection::new(
            self.server.clone(),
        )?))
    }

    /// A new client-side connection.
    ///
    /// # Errors
    /// rustls failures.
    pub fn client(&self) -> Result<rustls::Connection, NetError> {
        let name = ServerName::try_from(SERVER_NAME)
            .map_err(|_| NetError::Tls(rustls::Error::General("server name".into())))?;
        Ok(rustls::Connection::Client(rustls::ClientConnection::new(
            self.client.clone(),
            name,
        )?))
    }
}
