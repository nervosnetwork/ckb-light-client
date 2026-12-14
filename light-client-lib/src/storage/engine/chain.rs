//! Consensus tip acceptance, proof binding, reorg rollback, and ordinal body recovery.

use std::collections::BTreeMap;

use ckb_types::{
    core::HeaderView,
    packed,
    prelude::{Entity, IntoHeaderView, Unpack},
    U256,
};

use super::{
    queries::canonical_transaction_in_snapshot, read_all_watched_scripts_in_snapshot,
    read_bound_recent_window_in_snapshot, read_last_state_in_snapshot, read_meta_opt,
    read_min_filtered_in_snapshot, read_pending_ranges_in_snapshot, require_meta_in_snapshot,
    types, write_canonical_member, write_last_state, write_meta, write_tx_provenance,
    write_watched_script, ChainIndexMeta, IndexState, StorageEngine, WatchedScriptState,
};
use crate::{
    error::{Error, Result},
    storage::{
        extract_raw_data, BatchWriter, CellIndex, HeaderWithExtension, IteratorDirection,
        IteratorStart, Key, KeyPrefix, OutputIndex, ReadSnapshot, ScanControl, ScriptType,
        StorageBackend, TxIndex, Value, MIN_FILTERED_BLOCK_NUMBER,
    },
};

const TX_KEY_SUFFIX_LEN: usize = 17;

impl<S: StorageBackend> StorageEngine<S> {
    /// Returns `true` when `anchor` is verified to lie on the current accepted chain.
    pub fn anchor_current(&self, anchor: &packed::Header) -> Result<bool> {
        let snap = self.backend.open_read_snapshot()?;
        let Some(meta) = read_meta_opt(snap.as_ref())? else {
            return Ok(false);
        };
        anchor_current_in_snapshot(snap.as_ref(), &meta, anchor)
    }

    /// Return the accepted recent-header window only when bound to `expected_tip`.
    pub fn accepted_recent_window(
        &self,
        expected_tip: &packed::Header,
    ) -> Result<Option<Vec<(u64, packed::Byte32)>>> {
        let snap = self.backend.open_read_snapshot()?;
        let Some(meta) = read_meta_opt(snap.as_ref())? else {
            return Ok(None);
        };
        let (_, tip) = read_last_state_in_snapshot(snap.as_ref())?;
        let tip_view = tip.into_view();
        if tip_view.data().as_slice() != expected_tip.as_slice()
            || meta.accepted_tip_hash != Unpack::<[u8; 32]>::unpack(&tip_view.hash())
        {
            return Ok(None);
        }
        let Some(parsed) = read_bound_recent_window_in_snapshot(snap.as_ref(), &meta)? else {
            return Ok(None);
        };
        for pair in parsed.windows(2) {
            if pair[0].0.checked_add(1) != Some(pair[1].0) {
                return Ok(None);
            }
        }
        if let Some((last_num, last_hash)) = parsed.last() {
            if last_num.checked_add(1) != Some(tip_view.number())
                || *last_hash != tip_view.parent_hash()
            {
                return Ok(None);
            }
        }
        Ok(Some(parsed))
    }

    /// Accept a new tip that linearly extends the previous accepted tip.
    ///
    /// If continuity from the previous tip cannot be established via `recent`,
    /// safely falls back to a full reorg reset (`fork_height = 0`) so unverified
    /// derived rows can never be served against an unknown chain.
    pub fn accept_linear_tip(
        &self,
        total_difficulty: &U256,
        tip: &packed::Header,
        recent: &[HeaderView],
    ) -> Result<()> {
        self.accept_linear_tip_inner(total_difficulty, tip, recent, false)
    }

    /// Accept a continuity-proved linear extension of the previous accepted tip,
    /// even when the new tip jumps further ahead than the `recent` window length.
    pub fn accept_proven_extension(
        &self,
        total_difficulty: &U256,
        tip: &packed::Header,
        recent: &[HeaderView],
    ) -> Result<()> {
        self.accept_linear_tip_inner(total_difficulty, tip, recent, true)
    }

    fn accept_linear_tip_inner(
        &self,
        total_difficulty: &U256,
        tip: &packed::Header,
        recent: &[HeaderView],
        proven_extension: bool,
    ) -> Result<()> {
        let _guard = self.lock_writer()?;
        self.finish_pending_clear_locked()?;

        let (meta_opt, previous_tip_opt, pending_ranges) = {
            let snap = self.backend.open_read_snapshot()?;
            let meta_opt = read_meta_opt(snap.as_ref())?;
            let prev_tip_opt = if meta_opt.is_some() {
                Some(read_last_state_in_snapshot(snap.as_ref())?.1)
            } else {
                None
            };
            let pending_ranges = read_pending_ranges_in_snapshot(snap.as_ref())?;
            (meta_opt, prev_tip_opt, pending_ranges)
        };

        let tip_hash = tip.calc_header_hash();
        let tip_number: u64 = tip.raw().number().unpack();

        let mut meta = match (meta_opt, previous_tip_opt) {
            (Some(meta), Some(previous_tip)) => {
                let prev_number: u64 = previous_tip.raw().number().unpack();
                if !proven_extension
                    && prev_number > 0
                    && !headers_extend(&previous_tip, tip, recent)
                {
                    drop(_guard);
                    return self.accept_reorg(total_difficulty, tip, recent, 0);
                }
                meta
            }
            _ => ChainIndexMeta {
                format_version: super::CHAIN_INDEX_FORMAT_VERSION,
                accepted_tip_hash: tip_hash.unpack(),
                accepted_tip_number: tip_number,
                accepted_total_difficulty: total_difficulty.to_le_bytes(),
                recent_window_hash: None,
                index_revision: 0,
                scripts_revision: 0,
                state: IndexState::Ready,
            },
        };

        let mut batch = self.backend.batch();
        let window_hash = write_last_state(&mut batch, total_difficulty, tip, recent);

        // Advance anchors on all current pending ranges so they remain valid on the linear extension.
        for mut range in pending_ranges {
            if range.scripts_revision == meta.scripts_revision
                && range.end_number().is_ok_and(|end| end <= tip_number)
            {
                range.anchor_header = tip.as_slice().to_vec();
                let encoded = types::encode_record(&range)?;
                batch.put(&types::pending_range_key(range.start_number), &encoded);
            }
        }

        meta.accepted_tip_hash = tip_hash.unpack();
        meta.accepted_tip_number = tip_number;
        meta.accepted_total_difficulty = total_difficulty.to_le_bytes();
        meta.recent_window_hash = Some(window_hash);
        meta.bump_index_revision()?;
        write_meta(&mut batch, &meta)?;
        batch.commit()
    }

    /// Accept a chain transition anchored at `fork_height`, rolling back all
    /// canonical membership, pending filter ranges, and derived cell/tx rows
    /// strictly above `fork_height`.
    ///
    /// - When `fork_height > 0`: rolls back derived rows, canonical members,
    ///   overlapping pending ranges, script cursors, and tip metadata in **one
    ///   single atomic `WriteBatch`**.
    /// - When `fork_height == 0`: commits `IndexState::Repairing { needs_clear: true }`
    ///   atomically with the new tip, then clears derived prefixes via native
    ///   `delete_prefix` and re-indexes genesis.
    pub fn accept_reorg(
        &self,
        total_difficulty: &U256,
        tip: &packed::Header,
        recent: &[HeaderView],
        fork_height: u64,
    ) -> Result<()> {
        let _guard = self.lock_writer()?;
        self.finish_pending_clear_locked()?;

        let tip_hash = tip.calc_header_hash();
        let tip_number: u64 = tip.raw().number().unpack();

        let (mut meta, scripts, pending_ranges, old_min_filtered, stale_members, rollback_ops) = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            let scripts = read_all_watched_scripts_in_snapshot(snap.as_ref())?;
            let pending_ranges = read_pending_ranges_in_snapshot(snap.as_ref())?;
            let old_min_filtered = read_min_filtered_in_snapshot(snap.as_ref())?;
            let stale_members =
                collect_canonical_member_keys_from(snap.as_ref(), fork_height.saturating_add(1))?;

            let rollback_ops = if fork_height == 0 {
                RollbackPlan::FullReset
            } else {
                build_shallow_rollback_plan(snap.as_ref(), &scripts, fork_height)?
            };
            (
                meta,
                scripts,
                pending_ranges,
                old_min_filtered,
                stale_members,
                rollback_ops,
            )
        };

        // Snapshot is now dropped; build the atomic commit batch.
        let mut batch = self.backend.batch();
        for member_key in &stale_members {
            batch.delete(member_key);
        }

        match rollback_ops {
            RollbackPlan::FullReset => {
                // Save existing script cursors (clamped to new tip) as repair targets.
                let mut targets = match &meta.state {
                    IndexState::Repairing { targets, .. } => targets.clone(),
                    IndexState::Ready | IndexState::RolledBack => BTreeMap::new(),
                };
                for (scope, state) in &scripts {
                    let target = state.effective_cursor().min(tip_number);
                    targets
                        .entry(scope.as_bytes().to_vec())
                        .and_modify(|existing| *existing = (*existing).max(target).min(tip_number))
                        .or_insert(target);
                }
                for target in targets.values_mut() {
                    *target = (*target).min(tip_number);
                }

                // Delete all pending ranges and rewind all script cursors.
                for range in &pending_ranges {
                    batch.delete(&types::pending_range_key(range.start_number));
                }
                for (scope, state) in &scripts {
                    let reset = WatchedScriptState {
                        start_block: state.start_block,
                        scanned_block: None,
                    };
                    write_watched_script(&mut batch, scope, &reset)?;
                }

                batch.put(
                    &types::meta_key(MIN_FILTERED_BLOCK_NUMBER),
                    &0u64.to_le_bytes(),
                );
                let window_hash = write_last_state(&mut batch, total_difficulty, tip, recent);
                meta.accepted_tip_hash = tip_hash.unpack();
                meta.accepted_tip_number = tip_number;
                meta.accepted_total_difficulty = total_difficulty.to_le_bytes();
                meta.recent_window_hash = Some(window_hash);
                meta.state = IndexState::Repairing {
                    targets,
                    needs_clear: true,
                };
                meta.bump_index_revision()?;
                write_meta(&mut batch, &meta)?;
                batch.commit()?;

                // Complete range-delete + genesis re-indexing cleanly.
                self.finish_pending_clear_locked()
            }
            RollbackPlan::Shallow {
                deletes,
                restores,
                updated_scripts,
            } => {
                for key in &deletes {
                    batch.delete(key);
                }
                for (key, value) in &restores {
                    batch.put(key, value);
                }
                for (scope, state) in &updated_scripts {
                    write_watched_script(&mut batch, scope, state)?;
                }

                let mut new_min_filtered = old_min_filtered.min(fork_height);
                let mut partially_indexed_overlap = false;
                for mut range in pending_ranges {
                    let end = range.end_number()?;
                    if end > fork_height {
                        if range.matches.iter().any(|m| m.indexed) {
                            partially_indexed_overlap = true;
                        }
                        new_min_filtered =
                            new_min_filtered.min(range.start_number.saturating_sub(1));
                        batch.delete(&types::pending_range_key(range.start_number));
                    } else if range.scripts_revision == meta.scripts_revision && end <= tip_number {
                        // Retained range strictly within the common prefix; re-anchor to new tip.
                        range.anchor_header = tip.as_slice().to_vec();
                        let encoded = types::encode_record(&range)?;
                        batch.put(&types::pending_range_key(range.start_number), &encoded);
                    }
                }

                batch.put(
                    &types::meta_key(MIN_FILTERED_BLOCK_NUMBER),
                    &new_min_filtered.to_le_bytes(),
                );

                // Clamp existing repair targets to the new tip height; enter Repairing if
                // a partially indexed range overlapped the fork boundary.
                match &mut meta.state {
                    IndexState::Repairing { targets, .. } => {
                        for target in targets.values_mut() {
                            *target = (*target).min(tip_number);
                        }
                    }
                    IndexState::Ready | IndexState::RolledBack
                        if partially_indexed_overlap && !scripts.is_empty() =>
                    {
                        let mut targets = BTreeMap::new();
                        for (scope, state) in &scripts {
                            let target = state.effective_cursor().min(tip_number);
                            targets.insert(scope.as_bytes().to_vec(), target);
                        }
                        meta.state = IndexState::Repairing {
                            targets,
                            needs_clear: false,
                        };
                    }
                    IndexState::Ready | IndexState::RolledBack => {
                        meta.state = IndexState::Ready;
                    }
                }

                let window_hash = write_last_state(&mut batch, total_difficulty, tip, recent);
                meta.accepted_tip_hash = tip_hash.unpack();
                meta.accepted_tip_number = tip_number;
                meta.accepted_total_difficulty = total_difficulty.to_le_bytes();
                meta.recent_window_hash = Some(window_hash);
                meta.bump_index_revision()?;
                write_meta(&mut batch, &meta)?;
                batch.commit()
            }
        }
    }

    /// Roll back derived cell/tx rows, canonical membership, and script cursors
    /// starting at inclusive `to_number` without changing the accepted tip header.
    pub fn rollback_to_block(&self, to_number: u64) -> Result<()> {
        let _guard = self.lock_writer()?;
        self.finish_pending_clear_locked()?;
        let fork_height = to_number.saturating_sub(1);

        let (mut meta, old_min_filtered, stale_members, rollback_ops) = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            let scripts = read_all_watched_scripts_in_snapshot(snap.as_ref())?;
            let old_min_filtered = read_min_filtered_in_snapshot(snap.as_ref())?;
            let stale_members = collect_canonical_member_keys_from(snap.as_ref(), to_number)?;
            let rollback_ops = build_shallow_rollback_plan(snap.as_ref(), &scripts, fork_height)?;
            (meta, old_min_filtered, stale_members, rollback_ops)
        };

        let RollbackPlan::Shallow {
            deletes,
            restores,
            updated_scripts,
        } = rollback_ops
        else {
            unreachable!("build_shallow_rollback_plan always returns Shallow");
        };

        let mut batch = self.backend.batch();
        for member_key in &stale_members {
            batch.delete(member_key);
        }
        for key in &deletes {
            batch.delete(key);
        }
        for (key, value) in &restores {
            batch.put(key, value);
        }
        for (scope, state) in &updated_scripts {
            write_watched_script(&mut batch, scope, state)?;
        }
        if old_min_filtered >= to_number {
            batch.put(
                &types::meta_key(MIN_FILTERED_BLOCK_NUMBER),
                &fork_height.to_le_bytes(),
            );
        }
        if matches!(meta.state, IndexState::Ready) {
            meta.state = IndexState::RolledBack;
        }
        meta.bump_index_revision()?;
        write_meta(&mut batch, &meta)?;
        batch.commit()
    }

    /// Persist a proved header bound to `anchor` in a single atomic batch.
    pub fn store_proved_header(
        &self,
        hwe: &HeaderWithExtension,
        anchor: &packed::Header,
    ) -> Result<()> {
        let _guard = self.lock_writer()?;
        let is_current = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            anchor_current_in_snapshot(snap.as_ref(), &meta, anchor)?
        };
        if !is_current {
            return Err(Error::runtime("obsolete proof anchor"));
        }

        let mut batch = self.backend.batch();
        let hash = hwe.header.calc_header_hash();
        let number: u64 = hwe.header.raw().number().unpack();
        batch.put(
            &Key::BlockHash(&hash).into_vec(),
            &Vec::<u8>::from(Value::HeaderWithExtension(hwe)),
        );
        batch.put(&Key::BlockNumber(number).into_vec(), hash.as_slice());
        write_canonical_member(&mut batch, &hwe.header);
        batch.commit()
    }

    /// Persist a proved transaction bound to `anchor` in a single atomic batch.
    ///
    /// Preserves an existing body-established transaction ordinal when `index == u32::MAX`
    /// and the stored canonical transaction already belongs to the same block hash (#308).
    pub fn store_proved_transaction(
        &self,
        tx: &packed::Transaction,
        index: u32,
        hwe: &HeaderWithExtension,
        anchor: &packed::Header,
    ) -> Result<()> {
        let _guard = self.lock_writer()?;
        let tx_hash = tx.calc_tx_hash();
        let block_hash = hwe.header.calc_header_hash();

        let effective_index = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            if !anchor_current_in_snapshot(snap.as_ref(), &meta, anchor)? {
                return Err(Error::runtime("obsolete proof anchor"));
            }
            if index == u32::MAX {
                canonical_transaction_in_snapshot(snap.as_ref(), &meta, &tx_hash)?
                    .filter(|old| old.header.calc_header_hash() == block_hash)
                    .map_or(index, |old| old.index)
            } else {
                index
            }
        };

        let block_number: u64 = hwe.header.raw().number().unpack();
        let mut batch = self.backend.batch();
        batch.put(
            &Key::TxHash(&tx_hash).into_vec(),
            &Vec::<u8>::from(Value::Transaction(block_number, effective_index, tx)),
        );
        batch.put(
            &Key::BlockHash(&block_hash).into_vec(),
            &Vec::<u8>::from(Value::HeaderWithExtension(hwe)),
        );
        batch.put(
            &Key::BlockNumber(block_number).into_vec(),
            block_hash.as_slice(),
        );
        write_tx_provenance(&mut batch, &tx_hash, &hwe.header, true, effective_index)?;
        write_canonical_member(&mut batch, &hwe.header);
        batch.commit()
    }

    /// Queue a block header whose full body is needed to recover unknown transaction ordinals.
    pub fn queue_ordinal_body(&self, header: &packed::Header) -> Result<()> {
        let _guard = self.lock_writer()?;
        let is_current = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            anchor_current_in_snapshot(snap.as_ref(), &meta, header)?
        };
        if !is_current {
            return Err(Error::runtime(
                "ordinal body inclusion is no longer current",
            ));
        }
        self.backend.put(
            types::ordinal_body_key(&header.calc_header_hash()),
            header.as_slice().to_vec(),
        )
    }

    /// Return all pending ordinal-body block hashes still on the accepted chain,
    /// pruning any stale entries atomically.
    pub fn ordinal_bodies(&self) -> Result<Vec<packed::Byte32>> {
        let _guard = self.lock_writer()?;
        let (pending, stale_keys) = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            let prefix = types::ordinal_body_prefix();
            let mut pending = Vec::new();
            let mut stale = Vec::new();
            snap.scan(
                &IteratorStart::From(prefix.clone()),
                IteratorDirection::Forward,
                Some(&prefix),
                &mut |key, value| {
                    let header = packed::Header::from_slice(value)
                        .map_err(|_| Error::runtime("invalid pending ordinal header"))?;
                    if anchor_current_in_snapshot(snap.as_ref(), &meta, &header)? {
                        pending.push(header.calc_header_hash());
                    } else {
                        stale.push(key.to_vec());
                    }
                    Ok(ScanControl::Continue)
                },
            )?;
            (pending, stale)
        };

        if !stale_keys.is_empty() {
            let mut batch = self.backend.batch();
            for key in &stale_keys {
                batch.delete(key);
            }
            batch.commit()?;
        }
        Ok(pending)
    }

    /// Returns `true` if `block_hash` is queued for ordinal body recovery.
    pub fn needs_ordinal_body(&self, block_hash: &packed::Byte32) -> Result<bool> {
        let snap = self.backend.open_read_snapshot()?;
        Ok(snap.get(&types::ordinal_body_key(block_hash))?.is_some())
    }

    /// Read a historical (possibly unverified) transaction stored under `Key::TxHash`.
    pub fn historical_transaction(
        &self,
        tx_hash: &packed::Byte32,
    ) -> Result<Option<(u64, u32, packed::Transaction)>> {
        let snap = self.backend.open_read_snapshot()?;
        read_historical_tx_in_snapshot(snap.as_ref(), tx_hash)
    }

    /// Recover exact transaction ordinals from a validated full block body.
    ///
    /// Binds positions only — never filters historical outputs here (avoiding spend resurrection).
    pub fn recover_ordinals(&self, block: &packed::Block) -> Result<()> {
        let _guard = self.lock_writer()?;
        let hash = block.calc_header_hash();
        let header = block.header();
        let block_number: u64 = header.raw().number().unpack();

        let matches: Vec<(u32, packed::Transaction)> = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            let Some(stored_header) = snap.get(&types::ordinal_body_key(&hash))? else {
                return Ok(());
            };
            if stored_header.as_slice() != header.as_slice()
                || !anchor_current_in_snapshot(snap.as_ref(), &meta, &header)?
            {
                return Err(Error::runtime("stale ordinal body"));
            }
            let mut to_update = Vec::new();
            for (index, tx) in block.transactions().into_iter().enumerate() {
                let tx_hash = tx.calc_tx_hash();
                if let Some(old) =
                    canonical_transaction_in_snapshot(snap.as_ref(), &meta, &tx_hash)?
                {
                    if old.header.calc_header_hash() == hash {
                        to_update.push((index as u32, tx));
                    }
                }
            }
            to_update
        };

        let mut batch = self.backend.batch();
        for (index, tx) in &matches {
            let tx_hash = tx.calc_tx_hash();
            batch.put(
                &Key::TxHash(&tx_hash).into_vec(),
                &Vec::<u8>::from(Value::Transaction(block_number, *index, tx)),
            );
            write_tx_provenance(&mut batch, &tx_hash, &header, true, *index)?;
        }
        batch.delete(&types::ordinal_body_key(&hash));
        batch.commit()
    }
}

/// Check whether `anchor` is currently on the accepted chain inside an open snapshot.
pub(crate) fn anchor_current_in_snapshot(
    snap: &dyn ReadSnapshot,
    meta: &ChainIndexMeta,
    anchor: &packed::Header,
) -> Result<bool> {
    let hash = anchor.calc_header_hash();
    let number: u64 = anchor.raw().number().unpack();

    if number > meta.accepted_tip_number {
        return Ok(false);
    }
    if hash.as_slice() == meta.accepted_tip_hash.as_slice() && number == meta.accepted_tip_number {
        return Ok(true);
    }
    if snap.get(&types::canonical_member_key(number))?.as_deref() == Some(hash.as_slice()) {
        return Ok(true);
    }
    let Some(window) = read_bound_recent_window_in_snapshot(snap, meta)? else {
        return Ok(false);
    };
    Ok(window
        .iter()
        .any(|(win_num, win_hash)| *win_num == number && *win_hash == hash))
}

pub(crate) fn headers_extend(
    previous: &packed::Header,
    tip: &packed::Header,
    recent: &[HeaderView],
) -> bool {
    let previous = previous.clone().into_view();
    let tip = tip.clone().into_view();
    if previous.hash() == tip.hash() {
        return true;
    }
    let mut next = tip;
    for header in recent.iter().rev() {
        if next.parent_hash() == previous.hash()
            && previous.number().checked_add(1) == Some(next.number())
        {
            return true;
        }
        if header.hash() != next.parent_hash()
            || header.number().checked_add(1) != Some(next.number())
        {
            return false;
        }
        next = header.clone();
    }
    next.parent_hash() == previous.hash() && previous.number().checked_add(1) == Some(next.number())
}

fn collect_canonical_member_keys_from(
    snap: &dyn ReadSnapshot,
    from_height: u64,
) -> Result<Vec<Vec<u8>>> {
    let prefix = types::canonical_member_prefix();
    let start = IteratorStart::From(types::canonical_member_key(from_height.max(1)));
    let mut keys = Vec::new();
    snap.scan(
        &start,
        IteratorDirection::Forward,
        Some(&prefix),
        &mut |key, _value| {
            keys.push(key.to_vec());
            Ok(ScanControl::Continue)
        },
    )?;
    Ok(keys)
}

enum RollbackPlan {
    FullReset,
    Shallow {
        deletes: Vec<Vec<u8>>,
        restores: Vec<(Vec<u8>, Vec<u8>)>,
        updated_scripts: Vec<(super::ScriptKey, WatchedScriptState)>,
    },
}

fn build_shallow_rollback_plan(
    snap: &dyn ReadSnapshot,
    scripts: &BTreeMap<super::ScriptKey, WatchedScriptState>,
    fork_height: u64,
) -> Result<RollbackPlan> {
    let to_number = fork_height
        .checked_add(1)
        .ok_or_else(|| Error::runtime("fork height overflow"))?;

    let mut deletes = Vec::new();
    let mut restores = Vec::new();
    let mut updated_scripts = Vec::new();

    for (scope, state) in scripts {
        if state.effective_cursor() < to_number {
            continue;
        }
        let (script, script_type) = scope.decode()?;
        let raw_script = extract_raw_data(&script);
        let tx_prefix_byte = match script_type {
            ScriptType::Lock => KeyPrefix::TxLockScript as u8,
            ScriptType::Type => KeyPrefix::TxTypeScript as u8,
        };
        let mut key_prefix = Vec::with_capacity(1 + raw_script.len());
        key_prefix.push(tx_prefix_byte);
        key_prefix.extend_from_slice(&raw_script);
        let key_prefix_len = key_prefix.len();
        let expected_key_len = key_prefix_len + TX_KEY_SUFFIX_LEN;

        let mut start_key = key_prefix.clone();
        start_key.extend_from_slice(&u64::MAX.to_be_bytes());
        start_key.extend_from_slice(&u32::MAX.to_be_bytes());
        start_key.extend_from_slice(&u32::MAX.to_be_bytes());
        start_key.push(u8::MAX);

        let mut rolled_rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        snap.scan(
            &IteratorStart::From(start_key),
            IteratorDirection::Reverse,
            Some(&key_prefix),
            &mut |key, value| {
                // Guard against prefix-sharing sibling scripts with longer args.
                if key.len() != expected_key_len {
                    return Ok(ScanControl::Continue);
                }
                let block_number = u64::from_be_bytes(
                    key[key_prefix_len..key_prefix_len + 8]
                        .try_into()
                        .map_err(|_| Error::runtime("invalid tx history block number"))?,
                );
                if block_number < to_number {
                    return Ok(ScanControl::Break);
                }
                rolled_rows.push((key.to_vec(), value.to_vec()));
                Ok(ScanControl::Continue)
            },
        )?;

        for (key, value) in rolled_rows {
            let block_number = u64::from_be_bytes(
                key[key_prefix_len..key_prefix_len + 8]
                    .try_into()
                    .map_err(|_| Error::runtime("invalid tx history block number"))?,
            );
            let tx_index = TxIndex::from_be_bytes(
                key[key_prefix_len + 8..key_prefix_len + 12]
                    .try_into()
                    .map_err(|_| Error::runtime("invalid tx history tx_index"))?,
            );
            let cell_index = CellIndex::from_be_bytes(
                key[key_prefix_len + 12..key_prefix_len + 16]
                    .try_into()
                    .map_err(|_| Error::runtime("invalid tx history cell_index"))?,
            );
            let io_type = key[key_prefix_len + 16];

            if io_type == 0 {
                // Rolled-back input: restore creator UTXO if creator predates the fork.
                let tx_hash = packed::Byte32::from_slice(&value)
                    .map_err(|_| Error::runtime("invalid rolled-back tx hash"))?;
                if let Some((_, _, tx)) = read_historical_tx_in_snapshot(snap, &tx_hash)? {
                    if let Some(input) = tx.raw().inputs().get(cell_index as usize) {
                        let prev_out = input.previous_output();
                        let prev_tx_hash = prev_out.tx_hash();
                        if let Some((gen_block, gen_tx_index, _)) =
                            read_historical_tx_in_snapshot(snap, &prev_tx_hash)?
                        {
                            if gen_block <= fork_height && gen_tx_index != u32::MAX {
                                let out_index: OutputIndex = prev_out.index().unpack();
                                let cell_key = match script_type {
                                    ScriptType::Lock => Key::CellLockScript(
                                        &script,
                                        gen_block,
                                        gen_tx_index,
                                        out_index,
                                    ),
                                    ScriptType::Type => Key::CellTypeScript(
                                        &script,
                                        gen_block,
                                        gen_tx_index,
                                        out_index,
                                    ),
                                }
                                .into_vec();
                                restores.push((cell_key, prev_tx_hash.as_slice().to_vec()));
                            }
                        }
                    }
                }
                deletes.push(key);
            } else {
                // Rolled-back output: delete live UTXO and tx history row.
                let cell_key = match script_type {
                    ScriptType::Lock => {
                        Key::CellLockScript(&script, block_number, tx_index, cell_index)
                    }
                    ScriptType::Type => {
                        Key::CellTypeScript(&script, block_number, tx_index, cell_index)
                    }
                }
                .into_vec();
                deletes.push(cell_key);
                deletes.push(key);
            }
        }

        let new_scanned = if fork_height < state.start_block {
            None
        } else {
            Some(fork_height)
        };
        updated_scripts.push((
            scope.clone(),
            WatchedScriptState {
                start_block: state.start_block,
                scanned_block: new_scanned,
            },
        ));
    }

    Ok(RollbackPlan::Shallow {
        deletes,
        restores,
        updated_scripts,
    })
}

pub(crate) fn read_historical_tx_in_snapshot(
    snap: &dyn ReadSnapshot,
    tx_hash: &packed::Byte32,
) -> Result<Option<(u64, u32, packed::Transaction)>> {
    let Some(bytes) = snap.get(&Key::TxHash(tx_hash).into_vec())? else {
        return Ok(None);
    };
    let number = bytes
        .get(..8)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_be_bytes)
        .ok_or_else(|| Error::runtime("invalid historical transaction height"))?;
    let index = bytes
        .get(8..12)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or_else(|| Error::runtime("invalid historical transaction index"))?;
    let tx = bytes
        .get(12..)
        .and_then(|s| packed::Transaction::from_slice(s).ok())
        .filter(|tx| tx.calc_tx_hash() == *tx_hash)
        .ok_or_else(|| Error::runtime("invalid historical transaction bytes"))?;
    Ok(Some((number, index, tx)))
}
