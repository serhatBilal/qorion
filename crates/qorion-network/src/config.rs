//! The network file (RFC-0005 §2).
//!
//! ```text
//! authority <key-commitment hex>
//! peer <key-commitment hex> <host:port> <public key file>
//! ```
//!
//! One entry per line, `#` starts a comment. Key file paths are relative to the network
//! file's directory. Every key must use `HybridEd25519MlDsa65`, and the commitment written
//! in the file must be the key's.

use std::path::Path;

use qorion_crypto::{PolicyPublicKey, SignaturePolicy};

use crate::NetError;

/// A peer's identity: the commitment of its key (as for account ids, RFC-0001).
pub type PeerId = [u8; 32];

/// The only policy a peer key may have.
pub const PEER_POLICY: SignaturePolicy = SignaturePolicy::HybridEd25519MlDsa65;

/// One configured peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerEntry {
    /// Its key commitment.
    pub id: PeerId,
    /// `host:port` it listens on.
    pub addr: String,
    /// Its key.
    pub key: PolicyPublicKey,
}

/// The permissioned peer set and the authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkConfig {
    authority: PeerId,
    /// Sorted by id, distinct.
    peers: Vec<PeerEntry>,
}

/// Lowercase hex of `b`.
#[must_use]
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Parse a 32-byte value from 64 hex digits.
///
/// # Errors
/// [`NetError::Config`].
pub fn parse_id(s: &str) -> Result<PeerId, NetError> {
    let bad = || NetError::Config(format!("not a 32-byte hex value: {s}"));
    if s.len() != 64 || !s.is_ascii() {
        return Err(bad());
    }
    let mut id = [0u8; 32];
    for (b, pair) in id.iter_mut().zip(s.as_bytes().chunks(2)) {
        let pair = core::str::from_utf8(pair).map_err(|_| bad())?;
        *b = u8::from_str_radix(pair, 16).map_err(|_| bad())?;
    }
    Ok(id)
}

impl NetworkConfig {
    /// A peer set. Checks: every key uses [`PEER_POLICY`]; ids are the keys' commitments and
    /// distinct; the authority is one of the peers.
    ///
    /// # Errors
    /// [`NetError::Config`].
    pub fn new(authority: PeerId, mut peers: Vec<PeerEntry>) -> Result<Self, NetError> {
        for p in &peers {
            if p.key.policy() != PEER_POLICY {
                return Err(NetError::Config(format!(
                    "peer {}: key policy {} (must be {})",
                    hex(&p.id),
                    p.key.policy().name(),
                    PEER_POLICY.name()
                )));
            }
            if *p.key.commitment() != p.id {
                return Err(NetError::Config(format!(
                    "peer {}: the key file holds key {}",
                    hex(&p.id),
                    hex(p.key.commitment())
                )));
            }
        }
        peers.sort_by_key(|p| p.id);
        if peers
            .windows(2)
            .any(|w| matches!(w, [a, b] if a.id == b.id))
        {
            return Err(NetError::Config("a peer is listed twice".into()));
        }
        let cfg = Self { authority, peers };
        if cfg.peer(&authority).is_none() {
            return Err(NetError::Config("the authority is not a peer".into()));
        }
        Ok(cfg)
    }

    /// Parse a network file; key files are read relative to `base`.
    ///
    /// # Errors
    /// [`NetError::Config`] for syntax errors, unreadable key files and [`Self::new`]'s
    /// checks.
    pub fn parse(text: &str, base: &Path) -> Result<Self, NetError> {
        let mut authority = None;
        let mut peers = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or_default().trim();
            let at = |m: &str| NetError::Config(format!("line {}: {m}", n.saturating_add(1)));
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                [] => {}
                ["authority", id] => {
                    if authority.replace(parse_id(id)?).is_some() {
                        return Err(at("second authority line"));
                    }
                }
                ["peer", id, addr, file] => {
                    let path = base.join(file);
                    let bytes = std::fs::read(&path)
                        .map_err(|e| at(&format!("{}: {e}", path.display())))?;
                    let key = PolicyPublicKey::decode(&bytes)
                        .map_err(|e| at(&format!("{}: {e}", path.display())))?;
                    peers.push(PeerEntry {
                        id: parse_id(id)?,
                        addr: (*addr).to_string(),
                        key,
                    });
                }
                _ => {
                    return Err(at("expected `authority ID` or `peer ID HOST:PORT KEYFILE`"));
                }
            }
        }
        let authority = authority.ok_or(NetError::Config("no authority line".into()))?;
        Self::new(authority, peers)
    }

    /// The configured peer with commitment `id`.
    #[must_use]
    pub fn peer(&self, id: &PeerId) -> Option<&PeerEntry> {
        self.peers
            .binary_search_by_key(id, |p| p.id)
            .ok()
            .and_then(|i| self.peers.get(i))
    }

    /// All peers, sorted by id.
    #[must_use]
    pub fn peers(&self) -> &[PeerEntry] {
        &self.peers
    }

    /// The authority's id.
    #[must_use]
    pub fn authority(&self) -> PeerId {
        self.authority
    }

    /// The authority's entry.
    ///
    /// # Errors
    /// Never for a value built by [`Self::new`]; [`NetError::Config`] otherwise.
    pub fn authority_entry(&self) -> Result<&PeerEntry, NetError> {
        self.peer(&self.authority)
            .ok_or(NetError::Config("the authority is not a peer".into()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use qorion_crypto::PolicySecretKey;
    use qorion_crypto_provider_rust::RustCryptoProvider;

    fn key() -> PolicyPublicKey {
        PolicySecretKey::generate(&RustCryptoProvider, PEER_POLICY)
            .unwrap()
            .1
    }

    #[test]
    fn parses_and_checks_a_network_file() {
        let dir = std::env::temp_dir().join(format!("qorion-netcfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (key(), key());
        std::fs::write(dir.join("a.pub"), a.encode().unwrap()).unwrap();
        std::fs::write(dir.join("b.pub"), b.encode().unwrap()).unwrap();
        let (ha, hb) = (hex(a.commitment()), hex(b.commitment()));
        let text = format!(
            "# devnet\nauthority {ha}\npeer {ha} 127.0.0.1:7001 a.pub\n\npeer {hb} 127.0.0.1:7002 b.pub # second\n"
        );
        let cfg = NetworkConfig::parse(&text, &dir).unwrap();
        assert_eq!(cfg.authority(), *a.commitment());
        assert_eq!(cfg.peers().len(), 2);
        assert_eq!(cfg.peer(b.commitment()).unwrap().addr, "127.0.0.1:7002");

        let bad = |t: String| NetworkConfig::parse(&t, &dir).unwrap_err().to_string();
        assert!(bad(format!("peer {ha} h:1 a.pub")).contains("no authority"));
        assert!(bad(format!("authority {hb}\npeer {ha} h:1 a.pub")).contains("not a peer"));
        assert!(bad(format!("authority {ha}\nauthority {ha}")).contains("second authority"));
        assert!(bad(format!("authority {ha}\npeer {hb} h:1 a.pub")).contains("holds key"));
        assert!(
            bad(format!(
                "authority {ha}\npeer {ha} h:1 a.pub\npeer {ha} h:2 a.pub"
            ))
            .contains("twice")
        );
        assert!(bad(format!("authority {ha}\npeer {ha} h:1")).contains("line 2"));
        assert!(bad("authority 00".into()).contains("32-byte"));
        assert!(bad(format!("authority {ha}\npeer {ha} h:1 missing.pub")).contains("missing.pub"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
