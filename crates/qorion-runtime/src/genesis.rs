//! Chain parameters and the genesis block.

use std::collections::BTreeSet;

use qorion_block::{BLOCK_VERSION, Block, BlockHeader};
use qorion_codec::{CodecError, Decode, Encode, Reader, Writer, encode_to_vec};
use qorion_crypto::{PolicyPublicKey, SignatureProvider, validate_policy_public_key};
use qorion_hashing::{Domain, hash};
use qorion_primitives::{AccountId, Amount, ChainId, Height};
use qorion_state::{Account, Overlay, State};
use qorion_transaction::{MAX_POLICY_PUBLIC_KEY_BYTES, ValidationConfig};

use crate::RuntimeError;

/// Upper bound accepted for `max_block_bytes` (64 MiB).
pub const MAX_BLOCK_BYTES_LIMIT: u32 = 64 << 20;

/// Decoder bound on the number of genesis accounts.
pub const MAX_GENESIS_ACCOUNTS: usize = 1 << 16;

/// Parameters fixed at genesis.
///
/// `ChainParams = chain_id:u64 | allow_experimental:bool | max_block_bytes:u32`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainParams {
    /// The chain id (must not be shared with any other chain).
    pub chain_id: ChainId,
    /// Whether experimental signature policies (the hybrid, RFC-0001) may be used.
    pub allow_experimental: bool,
    /// Limit on a block's encoded size, header included.
    pub max_block_bytes: u32,
}

impl ChainParams {
    /// The transaction validation configuration these parameters imply.
    #[must_use]
    pub fn validation(&self) -> ValidationConfig {
        ValidationConfig {
            chain_id: self.chain_id,
            allow_experimental: self.allow_experimental,
        }
    }
}

impl Encode for ChainParams {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        self.chain_id.encode(w)?;
        self.allow_experimental.encode(w)?;
        w.u32(self.max_block_bytes);
        Ok(())
    }
}

impl Decode for ChainParams {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            chain_id: ChainId::decode(r)?,
            allow_experimental: bool::decode(r)?,
            max_block_bytes: r.u32()?,
        })
    }
}

/// An account that exists at genesis.
///
/// `GenesisAccount = bytes(≤ MAX_POLICY_PUBLIC_KEY_BYTES): PolicyPublicKey | balance:u128`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisAccount {
    /// Its key (the account id is the key's commitment).
    pub key: PolicyPublicKey,
    /// Initial balance.
    pub balance: Amount,
}

impl Encode for GenesisAccount {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        let key = self
            .key
            .encode()
            .map_err(|_| CodecError::InvalidValue("policy public key"))?;
        w.bytes(&key, MAX_POLICY_PUBLIC_KEY_BYTES)?;
        self.balance.encode(w)
    }
}

impl Decode for GenesisAccount {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let key = PolicyPublicKey::decode(r.bytes(MAX_POLICY_PUBLIC_KEY_BYTES)?)
            .map_err(|_| CodecError::InvalidValue("policy public key"))?;
        Ok(Self {
            key,
            balance: Amount::decode(r)?,
        })
    }
}

/// The genesis configuration.
///
/// `Genesis = ChainParams | count:u32 (≤ MAX_GENESIS_ACCOUNTS) | GenesisAccount*`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Genesis {
    /// Chain parameters.
    pub params: ChainParams,
    /// Initial accounts, in any order (state order is by account id).
    pub accounts: Vec<GenesisAccount>,
}

impl Encode for Genesis {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        self.params.encode(w)?;
        qorion_codec::encode_seq(w, &self.accounts, MAX_GENESIS_ACCOUNTS)
    }
}

impl Decode for Genesis {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            params: ChainParams::decode(r)?,
            accounts: qorion_codec::decode_seq(r, MAX_GENESIS_ACCOUNTS)?,
        })
    }
}

/// Build the genesis block and state.
///
/// Rules: `max_block_bytes` between an empty block's size and [`MAX_BLOCK_BYTES_LIMIT`];
/// every key valid for `provider` ([`validate_policy_public_key`]) and allowed by the
/// experimental-policy rule; no two accounts with the same id; total supply fits in `u128`
/// (so no later balance can overflow). The genesis header has height 0, no transactions,
/// and `parent = H(Genesis, configuration encoding)`, so the genesis id commits to the
/// parameters and the initial accounts.
///
/// # Errors
/// [`RuntimeError::Genesis`], [`RuntimeError::GenesisKey`], encoding failures.
pub fn genesis<P: SignatureProvider + ?Sized>(
    provider: &P,
    g: &Genesis,
) -> Result<(Block, State), RuntimeError> {
    let min = BlockHeader::ENCODED_LEN.saturating_add(4);
    let max = usize::try_from(g.params.max_block_bytes).unwrap_or(usize::MAX);
    if max < min || g.params.max_block_bytes > MAX_BLOCK_BYTES_LIMIT {
        return Err(RuntimeError::Genesis("max_block_bytes out of range"));
    }
    let base = State::new();
    let mut overlay = Overlay::new(&base);
    let mut seen = BTreeSet::new();
    let mut supply = Amount(0);
    for (index, a) in g.accounts.iter().enumerate() {
        validate_policy_public_key(provider, &a.key)
            .map_err(|error| RuntimeError::GenesisKey { index, error })?;
        if a.key.policy().is_experimental() && !g.params.allow_experimental {
            return Err(RuntimeError::Genesis("experimental policy not allowed"));
        }
        let id = AccountId::of(&a.key);
        if !seen.insert(id) {
            return Err(RuntimeError::Genesis("duplicate account"));
        }
        supply = supply
            .checked_add(a.balance)
            .ok_or(RuntimeError::Genesis("total supply overflows"))?;
        overlay.put(id, Account::new(a.key.clone(), a.balance));
    }
    let state_root = overlay.root()?;
    let header = BlockHeader {
        version: BLOCK_VERSION,
        chain_id: g.params.chain_id,
        height: Height(0),
        parent: hash(Domain::Genesis, &[&encode_to_vec(g)?]),
        tx_count: 0,
        tx_root: qorion_block::tx_root(&[])?,
        state_root,
    };
    let changes = overlay.into_changes();
    let mut state = State::new();
    state.apply(changes);
    Ok((
        Block {
            header,
            txs: Vec::new(),
        },
        state,
    ))
}
