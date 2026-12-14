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
mod store;
pub mod types;
mod upgrade;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard},
};

use ckb_types::{
    core::{
        cell::{CellMeta, CellStatus},
        BlockNumber, HeaderView, TransactionInfo,
    },
    packed,
    prelude::{Entity, IntoBlockView, IntoHeaderView, IntoTransactionView, Pack, Unpack},
    utilities::{build_filter_data, calc_filter_hash},
    U256,
};

use crate::{
    error::{Error, Result},
    storage::{
        BatchWriter, HeaderWithExtension, IteratorDirection, IteratorStart, Key, KeyPrefix,
        ScanControl, ScriptType, StorageBackend, TxIndex, Value, WrappedBlockView,
        GENESIS_BLOCK_KEY, LAST_N_HEADERS_KEY, MAX_CHECK_POINT_INDEX, MIN_FILTERED_BLOCK_NUMBER,
    },
};

pub use queries::{IndexedCellEntry, IndexedTxEntry, QuerySnapshot};
pub(crate) use store::*;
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

    /// Read the recent header window (`LAST_N_HEADERS`) from a single snapshot.
    pub fn last_n_headers(&self) -> Result<Vec<(u64, packed::Byte32)>> {
        let snap = self.backend.open_read_snapshot()?;
        let data = snap
            .get(&types::meta_key(LAST_N_HEADERS_KEY))?
            .ok_or_else(|| Error::runtime("last n headers not initialized"))?;
        parse_recent_window(&data)
    }

    /// Read the minimum filtered block number from a single snapshot.
    pub fn min_filtered_block_number(&self) -> Result<BlockNumber> {
        let snap = self.backend.open_read_snapshot()?;
        read_min_filtered_in_snapshot(snap.as_ref())
    }

    /// Update the minimum filtered block number atomically under the engine write lock.
    pub fn set_min_filtered_block_number(&self, block_number: BlockNumber) -> Result<()> {
        let _guard = self.lock_writer()?;
        self.backend.put(
            types::meta_key(MIN_FILTERED_BLOCK_NUMBER),
            block_number.to_le_bytes().to_vec(),
        )
    }

    /// Persist a fetched header in the historical availability cache.
    pub fn save_fetched_header(&self, hwe: &HeaderWithExtension) -> Result<()> {
        let _guard = self.lock_writer()?;
        let mut batch = self.backend.batch();
        let block_hash = hwe.header.calc_header_hash();
        batch.put(&Key::BlockHash(&block_hash).into_vec(), &hwe.to_vec());
        batch.put(
            &Key::BlockNumber(hwe.header.raw().number().unpack()).into_vec(),
            block_hash.as_slice(),
        );
        batch.commit()
    }

    /// Persist a fetched transaction in the unverified availability cache (never certifies membership).
    pub fn save_fetched_tx(
        &self,
        tx: &packed::Transaction,
        hwe: &HeaderWithExtension,
    ) -> Result<()> {
        let _guard = self.lock_writer()?;
        let mut batch = self.backend.batch();
        let block_hash = hwe.header.calc_header_hash();
        let block_number: u64 = hwe.header.raw().number().unpack();
        batch.put(&Key::BlockHash(&block_hash).into_vec(), &hwe.to_vec());
        batch.put(
            &Key::BlockNumber(block_number).into_vec(),
            block_hash.as_slice(),
        );
        let tx_hash = tx.calc_tx_hash();
        let tx_index = u32::MAX;
        let key = Key::TxHash(&tx_hash).into_vec();
        let value: Vec<u8> = Value::Transaction(block_number, tx_index as TxIndex, tx).into();
        batch.put(&key, &value);
        write_tx_provenance(&mut batch, &tx_hash, &hwe.header, false, u32::MAX)?;
        batch.commit()
    }

    /// Persist an unbound pending range record (used by legacy/test fixtures).
    pub fn save_unbound_pending_range(
        &self,
        start_number: u64,
        blocks_count: u64,
        matched_blocks: Vec<(packed::Byte32, bool)>,
    ) -> Result<()> {
        if matched_blocks.is_empty() {
            return Err(Error::config("matched blocks must not be empty"));
        }
        let _guard = self.lock_writer()?;
        let range = PendingRange {
            start_number,
            blocks_count,
            anchor_header: Vec::new(),
            scripts_revision: 0,
            matches: matched_blocks
                .into_iter()
                .enumerate()
                .map(|(offset, (hash, proved))| PendingMatch {
                    block_number: start_number.saturating_add(offset as u64),
                    block_hash: hash.unpack(),
                    indexed: proved,
                })
                .collect(),
        };
        let encoded = types::encode_record(&range)?;
        self.backend
            .put(types::pending_range_key(start_number), encoded)
    }

    /// Delete a pending range record by its starting block number.
    pub fn delete_pending_range(&self, start_number: u64) -> Result<()> {
        let _guard = self.lock_writer()?;
        self.backend.delete(&types::pending_range_key(start_number))
    }

    /// Read a cached header by hash (verifying its hash matches).
    pub fn cached_header(&self, hash: &packed::Byte32) -> Result<Option<HeaderView>> {
        let snap = self.backend.open_read_snapshot()?;
        let Some(bytes) = snap.get(&Key::BlockHash(hash).into_vec())? else {
            return Ok(None);
        };
        let Some(header) = bytes
            .get(..packed::Header::TOTAL_SIZE)
            .and_then(|slice| packed::Header::from_slice(slice).ok())
            .map(IntoHeaderView::into_view)
        else {
            return Ok(None);
        };
        Ok((header.hash() == *hash).then_some(header))
    }

    /// Read an optional block extension attached to a stored header.
    pub fn block_extension(&self, hash: &packed::Byte32) -> Result<Option<packed::Bytes>> {
        let snap = self.backend.open_read_snapshot()?;
        let Some(bytes) = snap.get(&Key::BlockHash(hash).into_vec())? else {
            return Ok(None);
        };
        if bytes.len() > packed::Header::TOTAL_SIZE {
            let ext = packed::Bytes::from_slice(&bytes[packed::Header::TOTAL_SIZE..])
                .map_err(|_| Error::runtime("invalid stored block extension"))?;
            Ok(Some(ext))
        } else {
            Ok(None)
        }
    }

    /// Read the historical height-to-hash cache (does not assert accepted-chain membership).
    pub fn historical_block_hash(
        &self,
        block_number: BlockNumber,
    ) -> Result<Option<packed::Byte32>> {
        let snap = self.backend.open_read_snapshot()?;
        Ok(snap
            .get(&Key::BlockNumber(block_number).into_vec())?
            .and_then(|bytes| packed::Byte32::from_slice(&bytes).ok()))
    }

    /// Resolve a live cell's metadata from canonical transaction storage (shared across all backends).
    pub fn cell_status(&self, out_point: &packed::OutPoint) -> CellStatus {
        if let Ok(Some(stored)) = self.canonical_transaction(&out_point.tx_hash()) {
            let block_number = stored.number;
            let tx_index = stored.index;
            let tx = stored.transaction;
            let header = stored.header.into_view();
            let block_hash = header.hash();
            let output_index = out_point.index().unpack();
            let tx_index = resolver_index(&tx, tx_index);
            let tx = tx.into_view();
            if let Some(cell_output) = tx.outputs().get(output_index) {
                let output_data = tx
                    .outputs_data()
                    .get(output_index)
                    .expect("output_data's index should be same as output")
                    .raw_data();
                let output_data_data_hash = packed::CellOutput::calc_data_hash(&output_data);
                let cell_meta = CellMeta {
                    out_point: out_point.clone(),
                    cell_output,
                    transaction_info: Some(TransactionInfo {
                        block_hash,
                        block_epoch: header.epoch(),
                        block_number,
                        index: tx_index as usize,
                    }),
                    data_bytes: output_data.len() as u64,
                    mem_cell_data: Some(output_data),
                    mem_cell_data_hash: Some(output_data_data_hash),
                };
                return CellStatus::Live(cell_meta);
            }
        }
        CellStatus::Unknown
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
                // Re-index genesis block outputs and intra-genesis spends in the same batch.
                index_genesis_block_rows_for_scripts(&mut batch, genesis_block, &genesis_scripts)?;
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
