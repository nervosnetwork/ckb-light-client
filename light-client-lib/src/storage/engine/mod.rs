//! Unified, fallible, snapshot-backed storage engine for `ckb-light-client`.
//!
//! Consolidates consensus state, the single typed [`ChainIndexMeta`] control record,
//! first-class [`WatchedScriptState`] rows, bounded per-block atomic indexing, and
//! native [`ReadSnapshot`] queries behind one deep module.
//!
//! # Concurrency & Backend Lease Invariants
//!
//! - All mutating transitions acquire [`StorageEngine`]'s internal write mutex so
//!   read-modify-write updates to [`ChainIndexMeta`] cannot race across RPC/Wasm
//!   and protocol threads.
//! - Mutating methods always drop their [`ReadSnapshot`] **before** committing a
//!   [`BatchWriter`] or calling [`StorageBackend::delete_prefix`], preserving the
//!   short-lived synchronous `db-worker` lease contract on browser IndexedDB.

mod chain;
mod indexing;
mod queries;
mod scripts;
pub mod types;
mod upgrade;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Mutex, MutexGuard},
};

use ckb_types::{
    core::{BlockNumber, HeaderView},
    packed,
    prelude::{Builder, Entity, IntoBlockView, Pack, PackVec, Unpack},
    utilities::{build_filter_data, calc_filter_hash},
    U256,
};

use crate::{
    error::{Error, Result},
    storage::{
        BatchWriter, CellIndex, CellType, HeaderWithExtension, IteratorDirection, IteratorStart,
        Key, KeyPrefix, OutputIndex, ReadSnapshot, ScanControl, ScriptType, StorageBackend,
        TxIndex, Value, WrappedBlockView, GENESIS_BLOCK_KEY, LAST_N_HEADERS_KEY, LAST_STATE_KEY,
        MAX_CHECK_POINT_INDEX, MIN_FILTERED_BLOCK_NUMBER,
    },
};

pub use queries::QuerySnapshot;
pub use types::{
    resolver_index, CanonicalTransaction, CanonicalTxProvenance, ChainIndexMeta, HeaderCheckError,
    IndexState, PendingMatch, PendingRange, ScriptKey, WatchedScriptState,
    CHAIN_INDEX_FORMAT_VERSION,
};

/// Unified storage engine wrapping any [`StorageBackend`].
///
/// Serializes all mutating transitions internally while serving consistent queries
/// over native point-in-time [`ReadSnapshot`]s.
pub struct StorageEngine<S: StorageBackend> {
    backend: S,
    fallback_write_lock: Mutex<()>,
}

impl<S: StorageBackend> StorageEngine<S> {
    /// Open the storage engine over `backend`.
    ///
    /// - Fresh DB (no `CHAIN_INDEX_META` and no legacy `LAST_STATE`/`FILTER_SCRIPTS`):
    ///   ready for [`Self::init_genesis`].
    /// - Existing unified DB with `CHAIN_INDEX_META`: validates format version and
    ///   resumes any interrupted `IndexState::Repairing { needs_clear: true }` cleanup.
    /// - Legacy pre-`CHAIN_INDEX_META` DB (`v0.5.4`):
    ///   preserves consensus state and watched scripts, clears legacy derived/meta
    ///   rows via native range deletes, and initializes `IndexState::Repairing`.
    pub fn open(backend: S) -> Result<Self> {
        let engine = Self::attached(backend);
        engine.startup_recover()?;
        Ok(engine)
    }

    /// Attach a [`StorageEngine`] handle directly to an already-opened backend
    /// without running startup recovery on every call.
    ///
    /// Shares the backend's [`StorageBackend::engine_write_lock`] when provided so
    /// clones of the same storage handle serialize mutations together.
    pub fn attached(backend: S) -> Self {
        Self {
            backend,
            fallback_write_lock: Mutex::new(()),
        }
    }

    /// Run startup verification, legacy upgrade (if needed), and pending-clear recovery.
    pub fn recover(&self) -> Result<()> {
        self.startup_recover()
    }

    /// Borrow the underlying [`StorageBackend`].
    pub fn backend(&self) -> &S {
        &self.backend
    }

    /// Consume the engine and return the underlying [`StorageBackend`].
    pub fn into_backend(self) -> S {
        self.backend
    }

    pub(crate) fn lock_writer(&self) -> Result<MutexGuard<'_, ()>> {
        let lock = self
            .backend
            .engine_write_lock()
            .unwrap_or(&self.fallback_write_lock);
        lock.lock()
            .map_err(|_| Error::runtime("storage engine write lock poisoned"))
    }

    /// Initialize genesis state in a single atomic batch if not already initialized.
    ///
    /// Idempotent when `GENESIS_BLOCK` and `CHAIN_INDEX_META` already exist.
    pub fn init_genesis(&self, block: &packed::Block) -> Result<()> {
        let _guard = self.lock_writer()?;
        let existing_genesis_and_meta = {
            let snap = self.backend.open_read_snapshot()?;
            let stored_genesis = snap.get(&types::meta_key(GENESIS_BLOCK_KEY))?;
            let has_meta = snap.get(&types::chain_index_meta_key())?.is_some();
            (stored_genesis, has_meta)
        };
        let genesis_hash = block.calc_header_hash();
        if let (Some(stored_genesis), has_meta) = existing_genesis_and_meta {
            if stored_genesis.get(..32) != Some(genesis_hash.as_slice()) {
                return Err(Error::config(format!(
                    "genesis hash mismatch: new={genesis_hash}"
                )));
            }
            if has_meta {
                return Ok(());
            }
            drop(_guard);
            return self.startup_recover();
        }

        let genesis_header = block.header();
        let genesis_number: u64 = genesis_header.raw().number().unpack();
        if genesis_number != 0 {
            return Err(Error::config(format!(
                "genesis block number must be 0, got {genesis_number}"
            )));
        }

        let genesis_filter_hash: packed::Byte32 = {
            let block_view = block.clone().into_view();
            let provider = WrappedBlockView::new(&block_view);
            let parent_filter_hash = packed::Byte32::zero();
            let (filter_vec, missing_out_points) =
                build_filter_data(provider, &block_view.transactions());
            if !missing_out_points.is_empty() {
                return Err(Error::runtime(
                    "genesis block must not have missing input out_points",
                ));
            }
            let filter_data = filter_vec.pack();
            calc_filter_hash(&parent_filter_hash, &filter_data).pack()
        };

        let mut batch = self.backend.batch();
        let hwe = HeaderWithExtension {
            header: genesis_header.clone(),
            extension: block.extension(),
        };
        batch.put(&Key::BlockHash(&genesis_hash).into_vec(), &hwe.to_vec());
        batch.put(&Key::BlockNumber(0).into_vec(), genesis_hash.as_slice());
        write_canonical_member(&mut batch, &genesis_header);

        let mut genesis_hash_and_txs = genesis_hash.as_slice().to_vec();
        for (tx_index, tx) in block.transactions().into_iter().enumerate() {
            let tx_hash = tx.calc_tx_hash();
            genesis_hash_and_txs.extend_from_slice(tx_hash.as_slice());
            let tx_value: Vec<u8> = Value::Transaction(0, tx_index as TxIndex, &tx).into();
            batch.put(&Key::TxHash(&tx_hash).into_vec(), &tx_value);
            write_tx_provenance(&mut batch, &tx_hash, &genesis_header, true, tx_index as u32)?;
        }
        batch.put(&types::meta_key(GENESIS_BLOCK_KEY), &genesis_hash_and_txs);

        let zero_difficulty = U256::zero();
        let window_hash = write_last_state(&mut batch, &zero_difficulty, &genesis_header, &[]);
        batch.put(&types::meta_key(MAX_CHECK_POINT_INDEX), &0u32.to_be_bytes());
        batch.put(
            &Key::CheckPointIndex(0).into_vec(),
            genesis_filter_hash.as_slice(),
        );
        batch.put(
            &types::meta_key(MIN_FILTERED_BLOCK_NUMBER),
            &0u64.to_le_bytes(),
        );

        let meta = ChainIndexMeta {
            format_version: CHAIN_INDEX_FORMAT_VERSION,
            accepted_tip_hash: genesis_hash.unpack(),
            accepted_tip_number: 0,
            accepted_total_difficulty: zero_difficulty.to_le_bytes(),
            recent_window_hash: Some(window_hash),
            index_revision: 1,
            scripts_revision: 0,
            state: IndexState::Ready,
        };
        write_meta(&mut batch, &meta)?;
        batch.commit()
    }

    /// Read the current [`ChainIndexMeta`] from a fresh snapshot.
    pub fn meta(&self) -> Result<Option<ChainIndexMeta>> {
        let snap = self.backend.open_read_snapshot()?;
        read_meta_opt(snap.as_ref())
    }

    /// Read the genesis block from a single snapshot.
    pub fn genesis_block(&self) -> Result<packed::Block> {
        let snap = self.backend.open_read_snapshot()?;
        read_genesis_block_in_snapshot(snap.as_ref())
    }

    /// Read the accepted `(total_difficulty, tip_header)` from a single snapshot.
    pub fn last_state(&self) -> Result<(U256, packed::Header)> {
        let snap = self.backend.open_read_snapshot()?;
        read_last_state_in_snapshot(snap.as_ref())
    }

    /// Read the minimum filtered block number from a single snapshot.
    pub fn min_filtered_block_number(&self) -> Result<BlockNumber> {
        let snap = self.backend.open_read_snapshot()?;
        read_min_filtered_in_snapshot(snap.as_ref())
    }

    /// Read checkpoints starting from `start_index` up to `limit` entries.
    pub fn check_points(&self, start_index: u32, limit: usize) -> Result<Vec<packed::Byte32>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let snap = self.backend.open_read_snapshot()?;
        let prefix = [KeyPrefix::CheckPointIndex as u8];
        let start = IteratorStart::From(Key::CheckPointIndex(start_index).into_vec());
        let mut points = Vec::new();
        snap.scan(
            &start,
            IteratorDirection::Forward,
            Some(&prefix),
            &mut |_key, value| {
                let hash = packed::Byte32::from_slice(value)
                    .map_err(|_| Error::runtime("invalid stored checkpoint filter hash"))?;
                points.push(hash);
                if points.len() >= limit {
                    Ok(ScanControl::Break)
                } else {
                    Ok(ScanControl::Continue)
                }
            },
        )?;
        Ok(points)
    }

    /// Persist a contiguous run of checkpoint filter hashes atomically.
    pub fn update_check_points(
        &self,
        start_index: u32,
        filter_hashes: &[packed::Byte32],
    ) -> Result<()> {
        let _guard = self.lock_writer()?;
        let mut batch = self.backend.batch();
        for (offset, hash) in filter_hashes.iter().enumerate() {
            let index = start_index
                .checked_add(offset as u32)
                .ok_or_else(|| Error::runtime("checkpoint index overflow"))?;
            batch.put(&Key::CheckPointIndex(index).into_vec(), hash.as_slice());
        }
        batch.commit()
    }

    /// Read or update the max checkpoint index.
    pub fn max_check_point_index(&self) -> Result<u32> {
        let snap = self.backend.open_read_snapshot()?;
        match snap.get(&types::meta_key(MAX_CHECK_POINT_INDEX))? {
            Some(bytes) => bytes
                .as_slice()
                .try_into()
                .map(u32::from_be_bytes)
                .map_err(|_| Error::runtime("invalid max checkpoint index")),
            None => Ok(0),
        }
    }

    /// Update the max checkpoint index atomically.
    pub fn update_max_check_point_index(&self, index: u32) -> Result<()> {
        let _guard = self.lock_writer()?;
        self.backend.put(
            types::meta_key(MAX_CHECK_POINT_INDEX),
            index.to_be_bytes().to_vec(),
        )
    }

    /// Write `LAST_N_HEADERS` out of band without binding it to the accepted tip.
    pub fn write_unbound_recent_headers(&self, headers: &[HeaderView]) -> Result<()> {
        let _guard = self.lock_writer()?;
        let meta_opt = {
            let snap = self.backend.open_read_snapshot()?;
            read_meta_opt(snap.as_ref())?
        };
        let mut window_bytes = Vec::with_capacity(headers.len() * 40);
        for header in headers {
            window_bytes.extend_from_slice(&header.number().to_le_bytes());
            window_bytes.extend_from_slice(header.hash().as_slice());
        }
        let mut batch = self.backend.batch();
        batch.put(&types::meta_key(LAST_N_HEADERS_KEY), &window_bytes);
        if let Some(mut meta) = meta_opt {
            meta.recent_window_hash = None;
            write_meta(&mut batch, &meta)?;
        }
        batch.commit()
    }

    /// Resume any pending clear-and-reinit step for `IndexState::Repairing { needs_clear: true }`.
    pub(crate) fn finish_pending_clear_locked(&self) -> Result<()> {
        let needs_clear = {
            let snap = self.backend.open_read_snapshot()?;
            matches!(
                read_meta_opt(snap.as_ref())?,
                Some(ChainIndexMeta {
                    state: IndexState::Repairing {
                        needs_clear: true,
                        ..
                    },
                    ..
                })
            )
        };
        if !needs_clear {
            return Ok(());
        }

        // Snapshot is dropped before calling native range deletes.
        for prefix in [
            [KeyPrefix::CellLockScript as u8],
            [KeyPrefix::CellTypeScript as u8],
            [KeyPrefix::TxLockScript as u8],
            [KeyPrefix::TxTypeScript as u8],
        ] {
            self.backend.delete_prefix(&prefix)?;
        }
        for legacy_prefix in upgrade::LEGACY_PREFIX_META_KEYS {
            self.backend
                .delete_prefix(&types::meta_key(legacy_prefix))?;
        }

        // After wiping all derived prefixes, every watched script's scanned progress is reset
        // to its start_block and scripts starting at 0 are re-indexed from genesis.
        let (mut meta, scripts, genesis_block_opt) = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            let scripts = read_all_watched_scripts_in_snapshot(snap.as_ref())?;
            let needs_genesis = scripts.values().any(|state| state.start_block == 0);
            let genesis_block_opt = if needs_genesis {
                Some(read_genesis_block_in_snapshot(snap.as_ref())?)
            } else {
                None
            };
            (meta, scripts, genesis_block_opt)
        };

        let mut batch = self.backend.batch();
        let mut updated_map = BTreeMap::new();
        let mut genesis_scripts: Vec<(ScriptKey, packed::Script, ScriptType)> = Vec::new();
        let mut min_start: Option<u64> = None;

        for (scope, state) in &scripts {
            let reset = WatchedScriptState {
                start_block: state.start_block,
                scanned_block: None,
            };
            min_start = Some(min_start.map_or(state.start_block, |m| m.min(state.start_block)));
            if state.start_block == 0 {
                let (script, script_type) = scope.decode()?;
                genesis_scripts.push((scope.clone(), script, script_type));
            } else {
                write_watched_script(&mut batch, scope, &reset)?;
                updated_map.insert(scope.clone(), reset);
            }
        }

        if let Some(genesis_block) = genesis_block_opt.as_ref() {
            if !genesis_scripts.is_empty() {
                // Re-index genesis block outputs for scripts starting at 0 in the same batch.
                index_block_rows_for_scripts_without_inputs(
                    &mut batch,
                    genesis_block,
                    &genesis_scripts,
                )?;
                for (scope, _, _) in &genesis_scripts {
                    let updated = WatchedScriptState {
                        start_block: 0,
                        scanned_block: Some(0),
                    };
                    write_watched_script(&mut batch, scope, &updated)?;
                    updated_map.insert(scope.clone(), updated);
                }
            }
        }
        if let Some(min_start) = min_start {
            batch.put(
                &types::meta_key(MIN_FILTERED_BLOCK_NUMBER),
                &min_start.to_le_bytes(),
            );
        }

        if let IndexState::Repairing {
            targets,
            needs_clear,
        } = &mut meta.state
        {
            *needs_clear = false;
            // If all targets are already satisfied (e.g. target == 0) and no pending ranges exist,
            // transition straight back to Ready.
            let snap_has_pending = {
                let snap = self.backend.open_read_snapshot()?;
                has_pending_ranges_in_snapshot(snap.as_ref())?
            };
            if !snap_has_pending && repair_targets_satisfied(targets, &updated_map) {
                meta.state = IndexState::Ready;
            }
        }
        meta.bump_index_revision()?;
        write_meta(&mut batch, &meta)?;
        batch.commit()
    }
}

// ============================================================================
// Shared internal snapshot readers and batch writers
// ============================================================================

pub(crate) fn read_meta_opt(snap: &dyn ReadSnapshot) -> Result<Option<ChainIndexMeta>> {
    match snap.get(&types::chain_index_meta_key())? {
        Some(bytes) => {
            let meta: ChainIndexMeta = types::decode_record(&bytes)?;
            if meta.format_version != CHAIN_INDEX_FORMAT_VERSION {
                return Err(Error::canonical_state_rebuild_required(format!(
                    "unsupported chain index format version: {}",
                    meta.format_version
                )));
            }
            Ok(Some(meta))
        }
        None => Ok(None),
    }
}

pub(crate) fn require_meta_in_snapshot(snap: &dyn ReadSnapshot) -> Result<ChainIndexMeta> {
    read_meta_opt(snap)?.ok_or_else(|| {
        Error::canonical_state_rebuild_required(
            "watched index metadata missing; initialize or repair storage in-place before querying",
        )
    })
}

pub(crate) fn write_meta<B: BatchWriter>(batch: &mut B, meta: &ChainIndexMeta) -> Result<()> {
    let encoded = types::encode_record(meta)?;
    batch.put(&types::chain_index_meta_key(), &encoded);
    Ok(())
}

pub(crate) fn write_watched_script<B: BatchWriter>(
    batch: &mut B,
    scope: &ScriptKey,
    state: &WatchedScriptState,
) -> Result<()> {
    let encoded = types::encode_record(state)?;
    batch.put(&types::watched_script_key(scope), &encoded);
    Ok(())
}

pub(crate) fn read_watched_script_in_snapshot(
    snap: &dyn ReadSnapshot,
    scope: &ScriptKey,
) -> Result<Option<WatchedScriptState>> {
    match snap.get(&types::watched_script_key(scope))? {
        Some(bytes) => Ok(Some(types::decode_record(&bytes)?)),
        None => Ok(None),
    }
}

pub(crate) fn read_all_watched_scripts_in_snapshot(
    snap: &dyn ReadSnapshot,
) -> Result<BTreeMap<ScriptKey, WatchedScriptState>> {
    let prefix = types::watched_script_prefix();
    let mut scripts = BTreeMap::new();
    snap.scan(
        &IteratorStart::From(prefix.clone()),
        IteratorDirection::Forward,
        Some(&prefix),
        &mut |key, value| {
            let scope = ScriptKey::from_bytes(key[prefix.len()..].to_vec())?;
            let state: WatchedScriptState = types::decode_record(value)?;
            scripts.insert(scope, state);
            Ok(ScanControl::Continue)
        },
    )?;
    Ok(scripts)
}

pub(crate) fn read_pending_ranges_in_snapshot(
    snap: &dyn ReadSnapshot,
) -> Result<Vec<PendingRange>> {
    let prefix = types::pending_range_prefix();
    let mut ranges = Vec::new();
    snap.scan(
        &IteratorStart::From(prefix.clone()),
        IteratorDirection::Forward,
        Some(&prefix),
        &mut |_key, value| {
            let range: PendingRange = types::decode_record(value)?;
            ranges.push(range);
            Ok(ScanControl::Continue)
        },
    )?;
    Ok(ranges)
}

pub(crate) fn has_pending_ranges_in_snapshot(snap: &dyn ReadSnapshot) -> Result<bool> {
    let prefix = types::pending_range_prefix();
    let mut found = false;
    snap.scan(
        &IteratorStart::From(prefix.clone()),
        IteratorDirection::Forward,
        Some(&prefix),
        &mut |_key, _value| {
            found = true;
            Ok(ScanControl::Break)
        },
    )?;
    Ok(found)
}

pub(crate) fn read_min_filtered_in_snapshot(snap: &dyn ReadSnapshot) -> Result<u64> {
    match snap.get(&types::meta_key(MIN_FILTERED_BLOCK_NUMBER))? {
        Some(bytes) => bytes
            .as_slice()
            .try_into()
            .map(u64::from_le_bytes)
            .map_err(|_| Error::runtime("invalid min filtered block number")),
        None => Ok(0),
    }
}

pub(crate) fn read_last_state_in_snapshot(
    snap: &dyn ReadSnapshot,
) -> Result<(U256, packed::Header)> {
    let data = snap
        .get(&types::meta_key(LAST_STATE_KEY))?
        .ok_or_else(|| Error::runtime("missing accepted state"))?;
    parse_last_state(&data)
}

pub(crate) fn parse_last_state(data: &[u8]) -> Result<(U256, packed::Header)> {
    let diff_bytes: [u8; 32] = data
        .get(..32)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| Error::runtime("invalid accepted total difficulty"))?;
    let total_difficulty = U256::from_le_bytes(&diff_bytes);
    let header = data
        .get(32..)
        .and_then(|slice| packed::Header::from_slice(slice).ok())
        .ok_or_else(|| Error::runtime("invalid accepted tip header"))?;
    Ok((total_difficulty, header))
}

pub(crate) fn read_bound_recent_window_in_snapshot(
    snap: &dyn ReadSnapshot,
    meta: &ChainIndexMeta,
) -> Result<Option<Vec<(u64, packed::Byte32)>>> {
    let Some(expected_hash) = meta.recent_window_hash else {
        return Ok(None);
    };
    let Some(window) = snap.get(&types::meta_key(LAST_N_HEADERS_KEY))? else {
        return Ok(None);
    };
    if ckb_hash::blake2b_256(&window) != expected_hash {
        return Ok(None);
    }
    if !window.len().is_multiple_of(40) {
        return Err(Error::runtime("invalid recent header window length"));
    }
    let mut parsed = Vec::with_capacity(window.len() / 40);
    for chunk in window.chunks_exact(40) {
        let number = u64::from_le_bytes(
            chunk[..8]
                .try_into()
                .map_err(|_| Error::runtime("invalid recent window height"))?,
        );
        let hash = packed::Byte32::from_slice(&chunk[8..])
            .map_err(|_| Error::runtime("invalid recent window hash"))?;
        parsed.push((number, hash));
    }
    Ok(Some(parsed))
}

pub(crate) fn write_last_state<B: BatchWriter>(
    batch: &mut B,
    total_difficulty: &U256,
    tip_header: &packed::Header,
    recent: &[HeaderView],
) -> [u8; 32] {
    let mut state_bytes = total_difficulty.to_le_bytes().to_vec();
    state_bytes.extend_from_slice(tip_header.as_slice());
    batch.put(&types::meta_key(LAST_STATE_KEY), &state_bytes);

    let mut window_bytes = Vec::with_capacity(recent.len() * 40);
    for header in recent {
        window_bytes.extend_from_slice(&header.number().to_le_bytes());
        window_bytes.extend_from_slice(header.hash().as_slice());
    }
    let window_hash = ckb_hash::blake2b_256(&window_bytes);
    batch.put(&types::meta_key(LAST_N_HEADERS_KEY), &window_bytes);
    window_hash
}

pub(crate) fn write_canonical_member<B: BatchWriter>(batch: &mut B, header: &packed::Header) {
    let number: u64 = header.raw().number().unpack();
    let hash = header.calc_header_hash();
    batch.put(&types::canonical_member_key(number), hash.as_slice());
}

pub(crate) fn write_tx_provenance<B: BatchWriter>(
    batch: &mut B,
    tx_hash: &packed::Byte32,
    header: &packed::Header,
    verified: bool,
    tx_index: u32,
) -> Result<()> {
    let prov = CanonicalTxProvenance {
        verified,
        block_number: header.raw().number().unpack(),
        block_hash: header.calc_header_hash().unpack(),
        tx_index,
    };
    let encoded = types::encode_record(&prov)?;
    batch.put(&types::canonical_tx_key(tx_hash), &encoded);
    Ok(())
}

pub(crate) fn read_genesis_block_in_snapshot(snap: &dyn ReadSnapshot) -> Result<packed::Block> {
    let genesis_data = snap
        .get(&types::meta_key(GENESIS_BLOCK_KEY))?
        .ok_or_else(|| Error::runtime("genesis block not initialized"))?;
    let genesis_hash = genesis_data
        .get(..32)
        .and_then(|slice| packed::Byte32::from_slice(slice).ok())
        .ok_or_else(|| Error::runtime("invalid stored genesis block hash"))?;
    let header_bytes = snap
        .get(&Key::BlockHash(&genesis_hash).into_vec())?
        .ok_or_else(|| Error::runtime("missing stored genesis header"))?;
    let genesis_header = header_bytes
        .get(..packed::Header::TOTAL_SIZE)
        .and_then(|slice| packed::Header::from_slice(slice).ok())
        .ok_or_else(|| Error::runtime("invalid stored genesis header"))?;

    let tx_hashes_bytes = &genesis_data[32..];
    if !tx_hashes_bytes.len().is_multiple_of(32) {
        return Err(Error::runtime("invalid stored genesis tx hashes"));
    }
    let mut transactions = Vec::with_capacity(tx_hashes_bytes.len() / 32);
    for chunk in tx_hashes_bytes.chunks_exact(32) {
        let tx_hash = packed::Byte32::from_slice(chunk)
            .map_err(|_| Error::runtime("invalid genesis tx hash"))?;
        let tx_bytes = snap
            .get(&Key::TxHash(&tx_hash).into_vec())?
            .ok_or_else(|| Error::runtime("missing stored genesis transaction"))?;
        let tx = tx_bytes
            .get(12..)
            .and_then(|slice| packed::Transaction::from_slice(slice).ok())
            .ok_or_else(|| Error::runtime("invalid stored genesis transaction"))?;
        transactions.push(tx);
    }
    Ok(packed::Block::new_builder()
        .header(genesis_header)
        .transactions(transactions.pack())
        .build())
}

pub(crate) fn repair_targets_satisfied(
    targets: &BTreeMap<Vec<u8>, u64>,
    scripts: &BTreeMap<ScriptKey, WatchedScriptState>,
) -> bool {
    for (scope_bytes, target) in targets {
        let Ok(scope) = ScriptKey::from_bytes(scope_bytes.clone()) else {
            continue;
        };
        let Some(state) = scripts.get(&scope) else {
            // Deleted scripts no longer block repair completion.
            continue;
        };
        if state.effective_cursor() < *target {
            return false;
        }
    }
    true
}

/// Index genesis block outputs (block 0 has no prior-block inputs) for the given scripts.
pub(crate) fn index_block_rows_for_scripts_without_inputs<B: BatchWriter>(
    batch: &mut B,
    block: &packed::Block,
    target_scripts: &[(ScriptKey, packed::Script, ScriptType)],
) -> Result<()> {
    let header = block.header();
    let block_number: u64 = header.raw().number().unpack();
    let mut lock_set = HashMap::new();
    let mut type_set = HashMap::new();
    for (_, script, script_type) in target_scripts {
        match script_type {
            ScriptType::Lock => {
                lock_set.insert(script.as_slice().to_vec(), script.clone());
            }
            ScriptType::Type => {
                type_set.insert(script.as_slice().to_vec(), script.clone());
            }
        }
    }
    let mut matched_any = false;
    for (tx_index, tx) in block.transactions().into_iter().enumerate() {
        let tx_hash = tx.calc_tx_hash();
        let mut tx_matched = false;
        for (output_index, output) in tx.raw().outputs().into_iter().enumerate() {
            let lock_script = output.lock();
            if lock_set.contains_key(lock_script.as_slice()) {
                tx_matched = true;
                batch.put(
                    &Key::CellLockScript(
                        &lock_script,
                        block_number,
                        tx_index as TxIndex,
                        output_index as OutputIndex,
                    )
                    .into_vec(),
                    tx_hash.as_slice(),
                );
                batch.put(
                    &Key::TxLockScript(
                        &lock_script,
                        block_number,
                        tx_index as TxIndex,
                        output_index as CellIndex,
                        CellType::Output,
                    )
                    .into_vec(),
                    tx_hash.as_slice(),
                );
            }
            if let Some(type_script) = output.type_().to_opt() {
                if type_set.contains_key(type_script.as_slice()) {
                    tx_matched = true;
                    batch.put(
                        &Key::CellTypeScript(
                            &type_script,
                            block_number,
                            tx_index as TxIndex,
                            output_index as OutputIndex,
                        )
                        .into_vec(),
                        tx_hash.as_slice(),
                    );
                    batch.put(
                        &Key::TxTypeScript(
                            &type_script,
                            block_number,
                            tx_index as TxIndex,
                            output_index as CellIndex,
                            CellType::Output,
                        )
                        .into_vec(),
                        tx_hash.as_slice(),
                    );
                }
            }
        }
        if tx_matched {
            matched_any = true;
            let value: Vec<u8> = Value::Transaction(block_number, tx_index as TxIndex, &tx).into();
            batch.put(&Key::TxHash(&tx_hash).into_vec(), &value);
            write_tx_provenance(batch, &tx_hash, &header, true, tx_index as u32)?;
        }
    }
    if matched_any {
        write_canonical_member(batch, &header);
    }
    Ok(())
}
