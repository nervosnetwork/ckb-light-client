//! Persisted record types and key encoders for [`super::StorageEngine`].

use std::collections::BTreeMap;

use ckb_types::{
    packed,
    prelude::{Entity, Pack},
    U256,
};
use serde::{Deserialize, Serialize};

use crate::{
    error::{Error, Result},
    storage::{Key, ScriptType},
};

/// Current on-disk schema version for [`ChainIndexMeta`].
pub const CHAIN_INDEX_FORMAT_VERSION: u32 = 1;

pub(crate) const CHAIN_INDEX_META_KEY: &str = "CHAIN_INDEX_META";
pub(crate) const WATCHED_SCRIPT_PREFIX: &str = "WATCHED_SCRIPT:";
pub(crate) const PENDING_RANGE_PREFIX: &str = "PENDING_RANGE:";
pub(crate) const CANONICAL_MEMBER_PREFIX: &str = "CANONICAL_MEMBER:";
pub(crate) const CANONICAL_TX_PREFIX: &str = "CANONICAL_TX:";
pub(crate) const ORDINAL_BODY_PREFIX: &str = "ORDINAL_BODY:";

/// Encoded `(script, script_type)` key identifying one watched script scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScriptKey {
    bytes: Vec<u8>,
}

impl ScriptKey {
    /// Construct a [`ScriptKey`] from a packed [`packed::Script`] and [`ScriptType`].
    pub fn new(script: &packed::Script, script_type: ScriptType) -> Self {
        let mut bytes = Vec::with_capacity(script.as_slice().len() + 1);
        bytes.extend_from_slice(script.as_slice());
        bytes.push(match script_type {
            ScriptType::Lock => 0,
            ScriptType::Type => 1,
        });
        Self { bytes }
    }

    /// Construct a [`ScriptKey`] from raw encoded scope bytes (`[script_bytes][0|1]`).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        let key = Self { bytes };
        let _ = key.decode()?;
        Ok(key)
    }

    /// Borrow the raw encoded scope bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume and return the raw encoded scope bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Decode back into `(packed::Script, ScriptType)`.
    pub fn decode(&self) -> Result<(packed::Script, ScriptType)> {
        let Some((kind, script_bytes)) = self.bytes.split_last() else {
            return Err(Error::runtime("empty watched script key"));
        };
        let script = packed::Script::from_slice(script_bytes)
            .map_err(|_| Error::runtime("invalid watched script bytes"))?;
        let script_type = match kind {
            0 => ScriptType::Lock,
            1 => ScriptType::Type,
            _ => return Err(Error::runtime("invalid watched script type tag")),
        };
        Ok((script, script_type))
    }
}

/// Lifecycle state of the derived watched-script index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IndexState {
    /// All watched scripts are consistent with the accepted chain; queries may be
    /// served from a single native [`crate::storage::ReadSnapshot`].
    Ready,
    /// Derived coverage was rolled back directly (`rollback_to_block`) while leaving
    /// the accepted tip unchanged: cell/tx queries return `RepairPending`, while
    /// capacity queries may still serve a certified retained prefix.
    RolledBack,
    /// Derived coverage is being rebuilt in place until every remaining script in
    /// `targets` reaches at least its recorded target height and no pending ranges remain.
    Repairing {
        /// Encoded [`ScriptKey`] bytes -> target block number.
        targets: BTreeMap<Vec<u8>, u64>,
        /// True when derived cell/tx prefixes must be cleared before rebuilding.
        needs_clear: bool,
    },
}

/// Single versioned index control record persisted under `Meta("CHAIN_INDEX_META")`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainIndexMeta {
    /// Schema format version.
    pub format_version: u32,
    /// Hash of the current accepted tip header.
    pub accepted_tip_hash: [u8; 32],
    /// Block number of the current accepted tip header.
    pub accepted_tip_number: u64,
    /// Little-endian 256-bit total difficulty of the accepted tip.
    pub accepted_total_difficulty: [u8; 32],
    /// Blake2b-256 hash of the atomically bound `LAST_N_HEADERS` window bytes (`None` if unbound).
    pub recent_window_hash: Option<[u8; 32]>,
    /// Monotonic revision bumped on every index or chain-state transition.
    pub index_revision: u64,
    /// Monotonic revision bumped on every watched-script catalog change.
    pub scripts_revision: u64,
    /// Current lifecycle state (`Ready` vs `Repairing`).
    pub state: IndexState,
}

impl ChainIndexMeta {
    /// Return the accepted tip hash as [`packed::Byte32`].
    pub fn tip_hash(&self) -> packed::Byte32 {
        self.accepted_tip_hash.pack()
    }

    /// Return the accepted total difficulty as [`U256`].
    pub fn total_difficulty(&self) -> U256 {
        U256::from_le_bytes(&self.accepted_total_difficulty)
    }

    /// Increment `index_revision`, returning an error on overflow.
    pub fn bump_index_revision(&mut self) -> Result<()> {
        self.index_revision = self
            .index_revision
            .checked_add(1)
            .ok_or_else(|| Error::runtime("index revision overflow"))?;
        Ok(())
    }

    /// Increment `scripts_revision`, returning an error on overflow.
    pub fn bump_scripts_revision(&mut self) -> Result<()> {
        self.scripts_revision = self
            .scripts_revision
            .checked_add(1)
            .ok_or_else(|| Error::runtime("scripts revision overflow"))?;
        Ok(())
    }

    /// Returns `true` when `state` is [`IndexState::Repairing`].
    pub fn is_repairing(&self) -> bool {
        matches!(self.state, IndexState::Repairing { .. })
    }
}

/// First-class persisted state for a single watched `(script, script_type)`.
///
/// Explicitly separates the registration start height (`start_block`) from the
/// contiguous verified high-water mark (`scanned_block`), preventing historical
/// replay from mutating caught-up scripts (#308) and preventing silent forward
/// cursor clamping (#315/#322).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchedScriptState {
    /// Lower bound of the watched interval.
    ///
    /// - `start_block == 0`: genesis block 0 is included once indexed, followed by blocks `>= 1`.
    /// - `start_block > 0`: scanning begins strictly after `start_block` (blocks `> start_block`),
    ///   matching CKB light-client RPC `set_scripts` semantics.
    pub start_block: u64,
    /// Contiguous verified high-water mark (`None` until first verified block/genesis is indexed).
    pub scanned_block: Option<u64>,
}

impl WatchedScriptState {
    /// Effective cursor height exposed by `get_scripts` (`scanned_block.unwrap_or(start_block)`).
    pub fn effective_cursor(&self) -> u64 {
        self.scanned_block.unwrap_or(self.start_block)
    }

    /// Whether indexing `block_number` should mutate this script's derived rows.
    ///
    /// - Block 0 (genesis): only when `start_block == 0` and `scanned_block.is_none()`.
    /// - Block `n > 0`: only when `effective_cursor() < n`.
    pub fn needs_block(&self, block_number: u64) -> bool {
        if block_number == 0 {
            self.start_block == 0 && self.scanned_block.is_none()
        } else {
            self.effective_cursor() < block_number
        }
    }
}

/// One matched block entry inside a [`PendingRange`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMatch {
    /// Block height within the range.
    pub block_number: u64,
    /// Expected block hash from the validated block filter.
    pub block_hash: [u8; 32],
    /// Whether this block's body has been verified and atomically indexed.
    pub indexed: bool,
}

/// Persisted pending filter coverage range awaiting block proof & body indexing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRange {
    /// Inclusive starting block number (`>= 1`).
    pub start_number: u64,
    /// Number of blocks covered (`>= 1`).
    pub blocks_count: u64,
    /// Accepted tip header bytes to which this range is anchored.
    pub anchor_header: Vec<u8>,
    /// `ChainIndexMeta::scripts_revision` captured before matching filters.
    pub scripts_revision: u64,
    /// Matched blocks in strictly ascending block-number order.
    pub matches: Vec<PendingMatch>,
}

impl PendingRange {
    /// Inclusive ending block number of this range.
    pub fn end_number(&self) -> Result<u64> {
        range_end(self.start_number, self.blocks_count)
    }
}

/// Durable canonical inclusion provenance for a transaction (`CANONICAL_TX:<tx_hash>`).
///
/// Anchored directly to `CANONICAL_MEMBER:<block_number>` and `ChainIndexMeta`,
/// providing a clean foundation for #300 durable inclusion receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalTxProvenance {
    /// Whether inclusion was authenticated by a verified header/block proof.
    pub verified: bool,
    /// Containing block number.
    pub block_number: u64,
    /// Containing block hash.
    pub block_hash: [u8; 32],
    /// Transaction ordinal within the block (`u32::MAX` when only inclusion-proved without body).
    pub tx_index: u32,
}

/// Verified transaction bound to a canonical accepted-chain header.
#[derive(Debug, Clone)]
pub struct CanonicalTransaction {
    /// Decoded transaction.
    pub transaction: packed::Transaction,
    /// Containing canonical block header.
    pub header: packed::Header,
    /// Containing block number.
    pub number: u64,
    /// Transaction ordinal within the block (`u32::MAX` if unknown).
    pub index: u32,
}

/// Error returned when validating proved headers against pending filter positions.
#[derive(Debug, thiserror::Error)]
pub enum HeaderCheckError {
    /// Underlying storage error.
    #[error(transparent)]
    Storage(#[from] Error),
    /// Proved headers disagreed with saved filter positions; refilter has been scheduled.
    #[error("proof does not match saved filter positions; refilter required")]
    Mismatch,
}

pub(crate) fn range_end(start: u64, count: u64) -> Result<u64> {
    if start == 0 || count == 0 {
        return Err(Error::runtime("invalid pending range bounds"));
    }
    start
        .checked_add(count - 1)
        .ok_or_else(|| Error::runtime("pending range overflow"))
}

pub fn meta_key(name: &str) -> Vec<u8> {
    Key::Meta(name).into_vec()
}

pub fn chain_index_meta_key() -> Vec<u8> {
    meta_key(CHAIN_INDEX_META_KEY)
}

pub fn watched_script_prefix() -> Vec<u8> {
    meta_key(WATCHED_SCRIPT_PREFIX)
}

pub fn watched_script_key(scope: &ScriptKey) -> Vec<u8> {
    let mut key = watched_script_prefix();
    key.extend_from_slice(scope.as_bytes());
    key
}

pub fn pending_range_prefix() -> Vec<u8> {
    meta_key(PENDING_RANGE_PREFIX)
}

pub fn pending_range_key(start_number: u64) -> Vec<u8> {
    let mut key = pending_range_prefix();
    key.extend_from_slice(&start_number.to_be_bytes());
    key
}

pub fn canonical_member_prefix() -> Vec<u8> {
    meta_key(CANONICAL_MEMBER_PREFIX)
}

pub fn canonical_member_key(block_number: u64) -> Vec<u8> {
    let mut key = canonical_member_prefix();
    key.extend_from_slice(&block_number.to_be_bytes());
    key
}

pub fn canonical_tx_key(tx_hash: &packed::Byte32) -> Vec<u8> {
    let mut key = meta_key(CANONICAL_TX_PREFIX);
    key.extend_from_slice(tx_hash.as_slice());
    key
}

pub fn ordinal_body_prefix() -> Vec<u8> {
    meta_key(ORDINAL_BODY_PREFIX)
}

pub fn ordinal_body_key(block_hash: &packed::Byte32) -> Vec<u8> {
    let mut key = ordinal_body_prefix();
    key.extend_from_slice(block_hash.as_slice());
    key
}

pub fn encode_record<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    bincode::serialize(value).map_err(|err| Error::runtime(format!("engine encode error: {err}")))
}

pub fn decode_record<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    bincode::deserialize(bytes).map_err(|err| Error::runtime(format!("engine decode error: {err}")))
}

/// Classify cellbase from its raw input (not witness bytes) when ordinal is unknown.
pub fn resolver_index(tx: &packed::Transaction, index: u32) -> u32 {
    if index == u32::MAX
        && tx.raw().inputs().len() == 1
        && tx
            .raw()
            .inputs()
            .get(0)
            .is_some_and(|input| input.previous_output().is_null())
    {
        0
    } else {
        index
    }
}
