//! A single-node chain on top of the state transition (`qorion-runtime`) and the file store
//! (`qorion-storage`); `docs/development/storage.md`.
//!
//! Order of operations for a new block: build or validate it against the in-memory state,
//! **append it to the log and sync**, then apply it in memory, then (every
//! `snapshot_interval` blocks) write a snapshot. A crash at any point leaves either the old
//! chain or the new one on disk, never a mixture:
//!
//! * before the append is durable: the block is cut off as a torn tail (or was never written)
//!   and is lost; it was never reported as committed;
//! * after: recovery replays it from the log.
//!
//! Recovery ([`Node::open`]): rebuild genesis from the stored configuration, take the newest
//! snapshot that is consistent with the log (its block id and state root match the stored
//! block at its height), and replay every later block with full validation.

use std::path::Path;

use qorion_block::{Block, BlockHeader};
use qorion_crypto::SignatureProvider;
use qorion_runtime::{ChainParams, Genesis, Rejected, RuntimeError, apply_block, build_block};
use qorion_state::State;
use qorion_storage::{RecoveryReport, Snapshot, StorageError, Store};
use qorion_transaction::SignedTransaction;

/// Node configuration.
#[derive(Clone, Copy, Debug)]
pub struct NodeConfig {
    /// Write a snapshot after every block whose height is a multiple of this (0: never).
    pub snapshot_interval: u64,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            snapshot_interval: 100,
        }
    }
}

/// Why a node operation failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum NodeError {
    /// Storage failure.
    Storage(StorageError),
    /// The stored genesis configuration is invalid.
    Genesis(RuntimeError),
    /// A stored block does not validate on replay (corruption, or a protocol change).
    InvalidStoredBlock {
        /// Its height.
        height: u64,
        /// Why.
        error: RuntimeError,
    },
    /// A block to import (or a built block) is invalid.
    InvalidBlock(RuntimeError),
    /// The certificate callback of [`Node::produce_certified`] failed.
    Certificate(String),
}

impl From<StorageError> for NodeError {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}

impl core::fmt::Display for NodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "storage: {e}"),
            Self::Genesis(e) => write!(f, "stored genesis: {e}"),
            Self::InvalidStoredBlock { height, error } => {
                write!(f, "stored block {height} does not validate: {error}")
            }
            Self::InvalidBlock(e) => write!(f, "invalid block: {e}"),
            Self::Certificate(e) => write!(f, "block certificate: {e}"),
        }
    }
}

impl std::error::Error for NodeError {}

/// What [`Node::open`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenReport {
    /// File-level repairs.
    pub recovery: RecoveryReport,
    /// Height of the snapshot recovery started from; `None`: genesis.
    pub snapshot_used: Option<u64>,
    /// Snapshots found unusable (unreadable, ahead of the log, or inconsistent with it).
    pub snapshots_skipped: Vec<u64>,
    /// Blocks replayed from the log.
    pub replayed: u64,
}

/// A single-node chain.
pub struct Node<P: SignatureProvider> {
    provider: P,
    config: NodeConfig,
    params: ChainParams,
    genesis: Genesis,
    store: Store,
    state: State,
    genesis_header: BlockHeader,
    head: BlockHeader,
}

impl<P: SignatureProvider> core::fmt::Debug for Node<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Node")
            .field("params", &self.params)
            .field("head", &self.head)
            .field("accounts", &self.state.len())
            .finish_non_exhaustive()
    }
}

impl<P: SignatureProvider> Node<P> {
    /// Create a chain in `dir` from `genesis`.
    ///
    /// # Errors
    /// Invalid genesis; storage failures (including an existing store).
    pub fn init(
        dir: &Path,
        genesis: &Genesis,
        provider: P,
        config: NodeConfig,
    ) -> Result<Self, NodeError> {
        // validate before writing anything
        qorion_runtime::genesis(&provider, genesis).map_err(NodeError::Genesis)?;
        drop(Store::create(dir, genesis)?);
        Ok(Self::open(dir, provider, config)?.0)
    }

    /// Open the chain in `dir` and recover its state (see the crate docs).
    ///
    /// # Errors
    /// Storage failures; [`NodeError::Genesis`]; [`NodeError::InvalidStoredBlock`].
    pub fn open(
        dir: &Path,
        provider: P,
        config: NodeConfig,
    ) -> Result<(Self, OpenReport), NodeError> {
        let (mut store, genesis, recovery) = Store::open(dir)?;
        let mut report = OpenReport {
            recovery,
            ..OpenReport::default()
        };
        let (gblock, gstate) =
            qorion_runtime::genesis(&provider, &genesis).map_err(NodeError::Genesis)?;
        let (mut state, mut head) = (gstate, gblock.header);
        for h in store.snapshot_heights()? {
            match Self::usable_snapshot(&mut store, h, &gblock.header) {
                Some((snap, header)) => {
                    state = snap.state;
                    head = header;
                    report.snapshot_used = Some(h);
                    break;
                }
                None => report.snapshots_skipped.push(h),
            }
        }
        let start = head.height.0.saturating_add(1);
        for height in start..=store.height() {
            let block = store.block(height)?;
            apply_block(&provider, &genesis.params, &mut state, &head, &block)
                .map_err(|error| NodeError::InvalidStoredBlock { height, error })?;
            head = block.header;
            report.replayed = report.replayed.saturating_add(1);
        }
        Ok((
            Self {
                provider,
                config,
                params: genesis.params,
                genesis,
                store,
                state,
                genesis_header: gblock.header,
                head,
            },
            report,
        ))
    }

    /// The snapshot at `h` and the header of its block, if the snapshot is readable, not
    /// ahead of the log, and matches the stored block (id and state root).
    fn usable_snapshot(
        store: &mut Store,
        h: u64,
        genesis: &BlockHeader,
    ) -> Option<(Snapshot, BlockHeader)> {
        let snap = store.snapshot(h).ok()?;
        let header = if h == 0 {
            *genesis
        } else {
            store.block(h).ok()?.header
        };
        let consistent =
            header.id().ok()? == snap.block_id && snap.state.root() == header.state_root;
        consistent.then_some((snap, header))
    }

    /// Build the next block from `candidates`, make it durable and apply it.
    ///
    /// # Errors
    /// Storage failures; [`NodeError::InvalidBlock`] only if the height is exhausted or an
    /// encoding fails.
    pub fn produce(
        &mut self,
        candidates: impl IntoIterator<Item = SignedTransaction>,
    ) -> Result<(Block, Vec<Rejected>), NodeError> {
        let (block, _, rejected) =
            self.produce_certified(candidates, |_| Ok::<_, NodeError>(Vec::new()))?;
        Ok((block, rejected))
    }

    /// As [`Self::produce`], storing the certificate `certify` returns for the built block
    /// (the devnet authority's seal, RFC-0005 §5) durably with it. Returns the block, the
    /// certificate and the rejected candidates.
    ///
    /// # Errors
    /// As [`Self::produce`]; [`NodeError::Certificate`] if `certify` fails (nothing is
    /// stored).
    pub fn produce_certified<E: core::fmt::Display>(
        &mut self,
        candidates: impl IntoIterator<Item = SignedTransaction>,
        certify: impl FnOnce(&Block) -> Result<Vec<u8>, E>,
    ) -> Result<(Block, Vec<u8>, Vec<Rejected>), NodeError> {
        let built = build_block(
            &self.provider,
            &self.params,
            &self.state,
            &self.head,
            candidates,
        )
        .map_err(NodeError::InvalidBlock)?;
        let certificate =
            certify(&built.block).map_err(|e| NodeError::Certificate(e.to_string()))?;
        self.store.append(&built.block, &certificate)?;
        self.state.apply(built.changes);
        self.head = built.block.header;
        self.maybe_snapshot()?;
        Ok((built.block, certificate, built.rejected))
    }

    /// Validate `block` as the next block, make it durable and apply it.
    ///
    /// # Errors
    /// [`NodeError::InvalidBlock`] (nothing is stored); storage failures.
    pub fn import(&mut self, block: &Block) -> Result<(), NodeError> {
        self.import_certified(block, &[])
    }

    /// As [`Self::import`], storing `certificate` durably with the block. The caller has
    /// checked the certificate (the node does not interpret it).
    ///
    /// # Errors
    /// As [`Self::import`].
    pub fn import_certified(&mut self, block: &Block, certificate: &[u8]) -> Result<(), NodeError> {
        let changes = qorion_runtime::execute_block(
            &self.provider,
            &self.params,
            &self.state,
            &self.head,
            block,
        )
        .map_err(NodeError::InvalidBlock)?;
        self.store.append(block, certificate)?;
        self.state.apply(changes);
        self.head = block.header;
        self.maybe_snapshot()
    }

    fn maybe_snapshot(&mut self) -> Result<(), NodeError> {
        let i = self.config.snapshot_interval;
        if i != 0 && self.head.height.0.is_multiple_of(i) {
            self.snapshot()?;
        }
        Ok(())
    }

    /// Write a snapshot of the current state now.
    ///
    /// # Errors
    /// Storage failures.
    pub fn snapshot(&self) -> Result<(), NodeError> {
        let block_id = self
            .head
            .id()
            .map_err(|e| NodeError::Storage(StorageError::Codec(e)))?;
        self.store.write_snapshot(&Snapshot {
            height: self.head.height.0,
            block_id,
            state: self.state.clone(),
        })?;
        Ok(())
    }

    /// Replay the whole log from genesis, ignoring snapshots, and check that it reaches the
    /// current state (an audit of the snapshots and the in-memory state).
    ///
    /// # Errors
    /// Storage failures; [`NodeError::InvalidStoredBlock`]; `Ok(false)` if the states differ.
    pub fn verify_from_genesis(&mut self) -> Result<bool, NodeError> {
        let (gblock, mut state) =
            qorion_runtime::genesis(&self.provider, &self.genesis).map_err(NodeError::Genesis)?;
        let mut head = gblock.header;
        for height in 1..=self.store.height() {
            let block = self.store.block(height)?;
            apply_block(&self.provider, &self.params, &mut state, &head, &block)
                .map_err(|error| NodeError::InvalidStoredBlock { height, error })?;
            head = block.header;
        }
        Ok(state == self.state && head == self.head)
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The last block's header.
    #[must_use]
    pub fn head(&self) -> &BlockHeader {
        &self.head
    }

    /// The genesis block's header.
    #[must_use]
    pub fn genesis_header(&self) -> &BlockHeader {
        &self.genesis_header
    }

    /// The chain parameters.
    #[must_use]
    pub fn params(&self) -> &ChainParams {
        &self.params
    }

    /// The stored block at `height` (1 ..= head height).
    ///
    /// # Errors
    /// Storage failures.
    pub fn block(&mut self, height: u64) -> Result<Block, NodeError> {
        Ok(self.store.block(height)?)
    }

    /// The stored block at `height` (1 ..= head height) and its certificate.
    ///
    /// # Errors
    /// Storage failures.
    pub fn block_with_certificate(&mut self, height: u64) -> Result<(Block, Vec<u8>), NodeError> {
        Ok(self.store.block_with_certificate(height)?)
    }

    /// The provider the node validates with.
    #[must_use]
    pub fn provider(&self) -> &P {
        &self.provider
    }
}
