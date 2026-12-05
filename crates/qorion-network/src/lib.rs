//! QORION permissioned devnet network (RFC-0005; transport decision ADR-0013).
//!
//! * [`tls`]: TLS 1.3 over TCP with rustls on aws-lc-rs. X25519MLKEM768 is the only
//!   key-exchange group; ephemeral raw public keys.
//! * [`auth`]: the Hello, a hybrid Ed25519 + ML-DSA-65 signature over the TLS exporter that
//!   admits a configured peer, and the authority's block seal.
//! * [`message`]: frames with per-type maximums checked before buffering; canonical payloads.
//! * [`conn`]: authenticated connections. No message I/O before the peer's Hello verifies.
//! * [`limits`]: per-peer inbound rates and credit, outbound caps (RFC-0005 §7).
//! * [`mempool`] and [`service`]: a [`qorion_node::Node`] driven by its peers.
//!
//! The authentication protocol is this project's own, unreviewed outside it (threat model).
//! Nothing here is consensus: one authority seals blocks, and if it stops the chain stops
//! (RFC-0005 §1).

pub mod auth;
pub mod config;
pub mod conn;
mod error;
pub mod limits;
pub mod mempool;
pub mod message;
pub mod service;
pub mod tls;

pub use config::{NetworkConfig, PeerEntry, PeerId};
pub use error::NetError;
pub use message::{Limits, Message, SealedBlock};
pub use service::{
    NodeStatus, Observation, Produced, ServiceConfig, ServiceHandle, spawn, spawn_on,
};
