//! The deterministic state transition function (RFC-0003 §6, `docs/protocol/state-transition.md`).
//!
//! `apply(state, parent, block) -> state'` is a pure function of its inputs: no clock, no
//! randomness, no floating point, no iteration over unordered collections, checked integer
//! arithmetic. Every node that executes the same block on the same state with a conforming
//! provider computes the same post-state root.
//!
//! A block is valid only if every transaction in it is valid: there are no failed-but-included
//! transactions (there are no fees to charge for them). An invalid block changes nothing.

mod error;
mod execute;
mod genesis;

pub use error::{RuntimeError, TxRejection};
pub use execute::{BuiltBlock, Rejected, apply_block, build_block, execute_block, execute_tx};
pub use genesis::{
    ChainParams, Genesis, GenesisAccount, MAX_BLOCK_BYTES_LIMIT, MAX_GENESIS_ACCOUNTS, genesis,
};
