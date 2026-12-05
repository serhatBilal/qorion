//! Peer authentication (RFC-0005 §3) and block seals (§5), independent of sockets.

use qorion_block::Block;
use qorion_crypto::verify_with_policy;
use qorion_crypto::{PolicyPublicKey, PolicySigner, SignatureEnvelope, SignatureProvider};
use qorion_hashing::{Domain, Hash32, hash};

use crate::NetError;
use crate::config::{NetworkConfig, PEER_POLICY, PeerId};
use crate::message::{Hello, PROTOCOL_VERSION, Role};

/// TLS exporter label (RFC 5705 §4: labels for private use begin with "EXPERIMENTAL").
pub const EXPORTER_LABEL: &[u8] = b"EXPERIMENTAL-QORION/p2p-auth/v1";
/// Exporter output length.
pub const EXPORTER_LEN: usize = 32;

/// `H(p2p-auth, exporter | version | chain | role)`: what a Hello's signature covers.
#[must_use]
pub fn auth_message(
    exporter: &[u8; EXPORTER_LEN],
    version: u16,
    chain: &Hash32,
    role: Role,
) -> Hash32 {
    hash(
        Domain::P2pAuth,
        &[
            exporter,
            &version.to_be_bytes(),
            chain.as_bytes(),
            &[role.to_u8()],
        ],
    )
}

/// This node's Hello for a session with `exporter`.
///
/// # Errors
/// Signing failures.
pub fn make_hello(
    signer: &PolicySigner,
    exporter: &[u8; EXPORTER_LEN],
    chain: Hash32,
    role: Role,
) -> Result<Hello, NetError> {
    let msg = auth_message(exporter, PROTOCOL_VERSION, &chain, role);
    Ok(Hello {
        version: PROTOCOL_VERSION,
        chain,
        role,
        key: signer.public_key().clone(),
        signature: signer.sign(msg.as_bytes())?,
    })
}

/// What the receiver of a Hello knows (RFC-0005 §3, checks 2 to 6).
#[derive(Clone, Copy, Debug)]
pub struct Admission<'a> {
    /// Its genesis block id.
    pub chain: Hash32,
    /// Its own end of the connection.
    pub own_role: Role,
    /// Its own id.
    pub own_id: PeerId,
    /// The peer set.
    pub peers: &'a NetworkConfig,
    /// The peer it dialled (`None` on the accepting side).
    pub dialled: Option<PeerId>,
}

/// Check a peer's Hello against this session's `exporter`; returns the peer's id.
///
/// # Errors
/// [`NetError::Auth`] naming the first failed check.
pub fn check_hello<P: SignatureProvider + ?Sized>(
    provider: &P,
    hello: &Hello,
    exporter: &[u8; EXPORTER_LEN],
    adm: &Admission<'_>,
) -> Result<PeerId, NetError> {
    if hello.version != PROTOCOL_VERSION {
        return Err(NetError::Auth("unsupported protocol version"));
    }
    if hello.chain != adm.chain {
        return Err(NetError::Auth("peer is on another chain"));
    }
    if hello.role != adm.own_role.opposite() {
        return Err(NetError::Auth("wrong role (reflected Hello?)"));
    }
    let id = *hello.key.commitment();
    let entry = adm
        .peers
        .peer(&id)
        .ok_or(NetError::Auth("key is not a configured peer"))?;
    // The entry was found by the key's commitment, so a different key here would need a
    // SHA3-256 collision; kept as defence in depth (mutation testing: equivalent mutant).
    if entry.key != hello.key {
        return Err(NetError::Auth("key differs from the configured one"));
    }
    match adm.dialled {
        Some(d) if d != id => return Err(NetError::Auth("not the peer that was dialled")),
        Some(_) => {}
        None if id >= adm.own_id => {
            return Err(NetError::Auth("this peer must be dialled, not accepted"));
        }
        None => {}
    }
    let msg = auth_message(exporter, hello.version, &hello.chain, hello.role);
    verify_with_policy(
        provider,
        PEER_POLICY,
        &entry.key,
        msg.as_bytes(),
        &hello.signature,
    )
    .map_err(|_| NetError::Auth("signature does not verify"))?;
    Ok(id)
}

/// `H(block-seal, chain | block id)`: what the authority signs.
#[must_use]
pub fn seal_message(chain: &Hash32, block_id: &Hash32) -> Hash32 {
    hash(Domain::BlockSeal, &[chain.as_bytes(), block_id.as_bytes()])
}

/// The authority's seal over `block`.
///
/// # Errors
/// Encoding or signing failures.
pub fn seal(
    signer: &PolicySigner,
    chain: &Hash32,
    block: &Block,
) -> Result<SignatureEnvelope, NetError> {
    Ok(signer.sign(seal_message(chain, &block.id()?).as_bytes())?)
}

/// Check `seal` over `block` against the authority's key.
///
/// # Errors
/// [`NetError::Seal`]; encoding failures.
pub fn verify_seal<P: SignatureProvider + ?Sized>(
    provider: &P,
    authority: &PolicyPublicKey,
    chain: &Hash32,
    block: &Block,
    seal: &SignatureEnvelope,
) -> Result<(), NetError> {
    let msg = seal_message(chain, &block.id()?);
    verify_with_policy(provider, PEER_POLICY, authority, msg.as_bytes(), seal)
        .map_err(|_| NetError::Seal)
}
