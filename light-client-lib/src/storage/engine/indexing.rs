//! Pending filter coverage ranges and bounded per-block atomic block indexing.

use std::collections::{BTreeMap, HashMap, HashSet};

use ckb_types::{
    core::{BlockNumber, HeaderView},
    packed,
    prelude::{Entity, IntoBlockView, IntoHeaderView, Pack, Unpack},
};

use super::{
    chain::anchor_current_in_snapshot, queries::canonical_transaction_in_snapshot,
    read_all_watched_scripts_in_snapshot, read_last_state_in_snapshot,
    read_min_filtered_in_snapshot, read_pending_ranges_in_snapshot, repair_targets_satisfied,
    require_meta_in_snapshot, types, write_canonical_member, write_meta, write_tx_provenance,
    write_watched_script, HeaderCheckError, IndexState, PendingMatch, PendingRange, StorageEngine,
    WatchedScriptState,
};
use crate::{
    error::{Error, Result},
    storage::{
        BatchWriter, CellIndex, CellType, HeaderWithExtension, IteratorDirection, IteratorStart,
        Key, MatchedBlock, MatchedBlocks, OutputIndex, ReadSnapshot, ScanControl, ScriptType,
        StorageBackend, TxIndex, Value, MIN_FILTERED_BLOCK_NUMBER,
    },
};

impl<S: StorageBackend> StorageEngine<S> {
    /// Persist validated filter matches for `[start, start + count - 1]` atomically.
    ///
    /// - Rejects stale `expected_scripts_revision`, out-of-range bounds, overlapping
    ///   pending ranges, or unordered/duplicate match heights.
    /// - When `matches` is empty and no earlier pending range exists, advances
    ///   watched script cursors to `end` and completes [`IndexState::Repairing`]
    ///   if all targets are satisfied — all in the same atomic batch.
    pub fn save_filter_range(
        &self,
        start: u64,
        count: u64,
        matches: Vec<(u64, packed::Byte32)>,
        expected_scripts_revision: u64,
    ) -> Result<()> {
        let _guard = self.lock_writer()?;
        self.finish_pending_clear_locked()?;
        let end = types::range_end(start, count)?;

        // Validate match positions are strictly ascending within [start, end] with unique hashes.
        let mut seen_hashes = HashSet::with_capacity(matches.len());
        let mut prev_height: Option<u64> = None;
        let mut pending_matches = Vec::with_capacity(matches.len());
        for (height, hash) in matches {
            if height < start
                || height > end
                || prev_height.is_some_and(|prev| prev >= height)
                || !seen_hashes.insert(hash.clone())
            {
                return Err(Error::runtime(
                    "invalid or duplicate filter match positions",
                ));
            }
            prev_height = Some(height);
            pending_matches.push(PendingMatch {
                block_number: height,
                block_hash: hash.unpack(),
                indexed: false,
            });
        }

        let (mut meta, tip_header, scripts, existing_ranges, replaced_obsolete) = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            if expected_scripts_revision != meta.scripts_revision {
                return Err(Error::runtime("filter script revision changed"));
            }
            if end > meta.accepted_tip_number {
                return Err(Error::runtime(
                    "filter coverage extends beyond accepted tip",
                ));
            }
            let (_, tip_header) = read_last_state_in_snapshot(snap.as_ref())?;
            let existing_ranges = read_pending_ranges_in_snapshot(snap.as_ref())?;
            let mut replaced_obsolete = Vec::new();
            for range in &existing_ranges {
                let r_end = range.end_number()?;
                if !(end < range.start_number || start > r_end) {
                    if pending_range_is_current(snap.as_ref(), &meta, range)? {
                        return Err(Error::runtime(
                            "filter page overlaps an existing pending range",
                        ));
                    }
                    replaced_obsolete.push(range.clone());
                }
            }
            let scripts = read_all_watched_scripts_in_snapshot(snap.as_ref())?;
            (
                meta,
                tip_header,
                scripts,
                existing_ranges,
                replaced_obsolete,
            )
        };

        let replaced_starts: HashSet<u64> = replaced_obsolete
            .iter()
            .map(|range| range.start_number)
            .collect();
        let mut batch = self.backend.batch();
        let mut remainder_added = false;
        for obsolete in &replaced_obsolete {
            batch.delete(&types::pending_range_key(obsolete.start_number));
            let r_end = obsolete.end_number()?;
            if r_end > end {
                let rem_start = end + 1;
                let rem_count = r_end - end;
                let rem_matches = obsolete
                    .matches
                    .iter()
                    .filter(|m| m.block_number > end)
                    .cloned()
                    .collect();
                let remainder = PendingRange {
                    start_number: rem_start,
                    blocks_count: rem_count,
                    anchor_header: Vec::new(),
                    scripts_revision: 0,
                    matches: rem_matches,
                };
                let encoded = types::encode_record(&remainder)?;
                batch.put(&types::pending_range_key(rem_start), &encoded);
                remainder_added = true;
            }
        }

        let surviving_ranges: Vec<&PendingRange> = existing_ranges
            .iter()
            .filter(|r| !replaced_starts.contains(&r.start_number))
            .collect();
        let has_earlier_pending = surviving_ranges.iter().any(|r| r.start_number < start);

        if !pending_matches.is_empty() {
            let range = PendingRange {
                start_number: start,
                blocks_count: count,
                anchor_header: tip_header.as_slice().to_vec(),
                scripts_revision: expected_scripts_revision,
                matches: pending_matches,
            };
            let encoded = types::encode_record(&range)?;
            batch.put(&types::pending_range_key(start), &encoded);
        } else if !has_earlier_pending {
            let mut updated_scripts = scripts.clone();
            for (scope, state) in &mut updated_scripts {
                if state.effective_cursor() < end {
                    state.scanned_block = Some(end);
                    write_watched_script(&mut batch, scope, state)?;
                }
            }
            if surviving_ranges.is_empty() && !remainder_added {
                match &meta.state {
                    IndexState::Repairing {
                        targets,
                        needs_clear: false,
                    } if repair_targets_satisfied(targets, &updated_scripts) => {
                        meta.state = IndexState::Ready;
                    }
                    IndexState::RolledBack if end >= meta.accepted_tip_number => {
                        meta.state = IndexState::Ready;
                    }
                    _ => {}
                }
            }
        }

        batch.put(
            &types::meta_key(MIN_FILTERED_BLOCK_NUMBER),
            &end.to_le_bytes(),
        );
        meta.bump_index_revision()?;
        write_meta(&mut batch, &meta)?;
        batch.commit()
    }

    /// Return the current `scripts_revision` from `CHAIN_INDEX_META`.
    pub fn scripts_revision(&self) -> Result<u64> {
        let snap = self.backend.open_read_snapshot()?;
        Ok(super::read_meta_opt(snap.as_ref())?.map_or(0, |meta| meta.scripts_revision))
    }

    /// Convert a [`PendingRange`] into the legacy [`MatchedBlocks`] view.
    pub fn to_matched_blocks(range: &PendingRange) -> MatchedBlocks {
        MatchedBlocks {
            start_number: range.start_number,
            blocks_count: range.blocks_count,
            blocks: range
                .matches
                .iter()
                .map(|m| MatchedBlock {
                    hash: m.block_hash.pack(),
                    proved: m.indexed,
                })
                .collect(),
        }
    }

    /// Return `(block_hash, proved)` pairs for `range` if it is still current against
    /// the accepted chain and `scripts_revision`; returns `Ok(None)` if obsolete.
    pub fn cached_matches(
        &self,
        range: &PendingRange,
    ) -> Result<Option<Vec<(packed::Byte32, bool)>>> {
        let snap = self.backend.open_read_snapshot()?;
        let meta = require_meta_in_snapshot(snap.as_ref())?;
        if !pending_range_is_current(snap.as_ref(), &meta, range)? {
            return Ok(None);
        }
        let mut blocks = Vec::with_capacity(range.matches.len());
        for entry in &range.matches {
            let hash: packed::Byte32 = entry.block_hash.pack();
            let proved = if entry.indexed
                || (meta.accepted_tip_hash == entry.block_hash
                    && meta.accepted_tip_number == entry.block_number)
            {
                true
            } else if let Some(bytes) = snap.get(&Key::BlockHash(&hash).into_vec())? {
                let header = bytes
                    .get(..packed::Header::TOTAL_SIZE)
                    .and_then(|slice| packed::Header::from_slice(slice).ok());
                if let Some(header) = header {
                    header.calc_header_hash() == hash
                        && Unpack::<u64>::unpack(&header.raw().number()) == entry.block_number
                        && anchor_current_in_snapshot(snap.as_ref(), &meta, &header)?
                } else {
                    false
                }
            } else {
                false
            };
            blocks.push((hash, proved));
        }
        Ok(Some(blocks))
    }

    /// Inspect the earliest pending range; if it is obsolete, schedule a refilter repair
    /// and return `Ok(true)`. Returns `Ok(false)` when no recheck was needed.
    pub fn prepare_earliest_range(&self) -> Result<bool> {
        let _guard = self.lock_writer()?;
        self.finish_pending_clear_locked()?;
        let stale_start = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            let Some(range) =
                read_edge_pending_range_in_snapshot(snap.as_ref(), IteratorDirection::Forward)?
            else {
                return Ok(false);
            };
            if pending_range_is_current(snap.as_ref(), &meta, &range)? {
                None
            } else {
                Some(range.start_number)
            }
        };
        if let Some(start) = stale_start {
            self.schedule_recheck_locked(start)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Validate that `blocks` exactly cover the earliest current [`PendingRange`]
    /// and that every header is proved on the current accepted chain.
    pub fn check_range_bodies(&self, blocks: &[packed::Block]) -> Result<()> {
        let headers: Vec<HeaderView> = blocks.iter().map(|b| b.header().into_view()).collect();
        if !self
            .check_proved_headers(&headers)
            .map_err(|err| Error::runtime(err.to_string()))?
        {
            return Err(Error::runtime("obsolete coverage bodies"));
        }
        let snap = self.backend.open_read_snapshot()?;
        let meta = require_meta_in_snapshot(snap.as_ref())?;
        let range = read_edge_pending_range_in_snapshot(snap.as_ref(), IteratorDirection::Forward)?
            .ok_or_else(|| Error::runtime("missing pending coverage"))?;
        let unique: HashSet<_> = headers.iter().map(|h| h.hash()).collect();
        let mut all_proved = true;
        for h in &headers {
            all_proved &= anchor_current_in_snapshot(snap.as_ref(), &meta, &h.data())?;
        }
        if blocks.len() != range.matches.len() || unique.len() != blocks.len() || !all_proved {
            return Err(Error::runtime("incomplete or unproved coverage bodies"));
        }
        Ok(())
    }

    /// Index a single proved block: if it belongs to the earliest pending range, delegates
    /// to [`Self::index_matched_block`]; otherwise indexes the block atomically directly
    /// against eligible watched scripts (used by direct storage callers and unit fixtures).
    pub fn index_block_direct(&self, block: &packed::Block) -> Result<()> {
        let block_hash_bytes: [u8; 32] = block.calc_header_hash().unpack();
        let in_earliest_range = {
            let snap = self.backend.open_read_snapshot()?;
            read_edge_pending_range_in_snapshot(snap.as_ref(), IteratorDirection::Forward)?
                .is_some_and(|range| {
                    range
                        .matches
                        .iter()
                        .any(|entry| entry.block_hash == block_hash_bytes)
                })
        };
        if in_earliest_range {
            return self.index_matched_block(block);
        }

        let _guard = self.lock_writer()?;
        self.finish_pending_clear_locked()?;

        let header = block.header();
        let block_hash = block.calc_header_hash();
        let block_number: u64 = header.raw().number().unpack();

        if block_number != 0 {
            verify_block_body_integrity(block)?;
        }

        let (mut meta, eligible_scripts, prior_creators) = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            if !anchor_current_in_snapshot(snap.as_ref(), &meta, &header)? {
                return Err(Error::runtime(
                    "block membership must be proved on current accepted chain before indexing",
                ));
            }
            let all_scripts = read_all_watched_scripts_in_snapshot(snap.as_ref())?;
            let mut eligible_scripts = HashSet::new();
            for (scope, state) in &all_scripts {
                if state.needs_block(block_number) {
                    let (script, script_type) = scope.decode()?;
                    eligible_scripts.insert((script, script_type));
                }
            }
            let mut in_block_txs: HashSet<packed::Byte32> = HashSet::new();
            let mut prior_creators: HashMap<packed::Byte32, (u64, u32, packed::Transaction)> =
                HashMap::new();
            for tx in block.transactions().into_iter() {
                for input in tx.raw().inputs().into_iter() {
                    let prev_hash = input.previous_output().tx_hash();
                    if in_block_txs.contains(&prev_hash) || prior_creators.contains_key(&prev_hash)
                    {
                        continue;
                    }
                    if let Some(creator) =
                        canonical_transaction_in_snapshot(snap.as_ref(), &meta, &prev_hash)?
                    {
                        if creator.index != u32::MAX {
                            prior_creators.insert(
                                prev_hash,
                                (creator.number, creator.index, creator.transaction),
                            );
                        }
                    }
                }
                in_block_txs.insert(tx.calc_tx_hash());
            }
            (meta, eligible_scripts, prior_creators)
        };

        let mut batch = self.backend.batch();
        let filter_matched =
            write_block_derived_rows(&mut batch, block, &eligible_scripts, &prior_creators)?;
        write_canonical_member(&mut batch, &header);
        if filter_matched {
            let hwe = HeaderWithExtension {
                header: header.clone(),
                extension: block.extension(),
            };
            batch.put(&Key::BlockHash(&block_hash).into_vec(), &hwe.to_vec());
            batch.put(
                &Key::BlockNumber(block_number).into_vec(),
                block_hash.as_slice(),
            );
        }
        meta.bump_index_revision()?;
        write_meta(&mut batch, &meta)?;
        batch.commit()
    }

    /// Return the earliest pending filter range, if any.
    pub fn earliest_pending_range(&self) -> Result<Option<PendingRange>> {
        let snap = self.backend.open_read_snapshot()?;
        read_edge_pending_range_in_snapshot(snap.as_ref(), IteratorDirection::Forward)
    }

    /// Return the latest pending filter range, if any.
    pub fn latest_pending_range(&self) -> Result<Option<PendingRange>> {
        let snap = self.backend.open_read_snapshot()?;
        read_edge_pending_range_in_snapshot(snap.as_ref(), IteratorDirection::Reverse)
    }

    /// Clamp a requested filter page size starting at `start` so it does not cross
    /// into an existing pending range.
    pub fn recheck_limit(&self, start: u64, mut limit: usize) -> Result<usize> {
        let snap = self.backend.open_read_snapshot()?;
        let prefix = types::pending_range_prefix();
        let mut scanned = 0usize;
        snap.scan(
            &IteratorStart::From(types::pending_range_key(start)),
            IteratorDirection::Forward,
            Some(&prefix),
            &mut |_key, value| {
                let range: PendingRange = types::decode_record(value)?;
                if range.start_number == start {
                    limit = limit.min(usize::try_from(range.blocks_count).unwrap_or(usize::MAX));
                } else {
                    limit = limit.min(
                        usize::try_from(range.start_number.saturating_sub(start))
                            .unwrap_or(usize::MAX),
                    );
                    return Ok(ScanControl::Break);
                }
                scanned += 1;
                if scanned >= 2 {
                    Ok(ScanControl::Break)
                } else {
                    Ok(ScanControl::Continue)
                }
            },
        )?;
        Ok(limit)
    }

    /// Validate proved headers against the earliest [`PendingRange`].
    ///
    /// Returns `Ok(true)` when headers match (or no pending range exists), `Ok(false)`
    /// when the earliest range is obsolete, and `Err(HeaderCheckError::Mismatch)` after
    /// atomically scheduling a refilter repair when headers disagree with saved positions.
    pub fn check_proved_headers(
        &self,
        headers: &[HeaderView],
    ) -> std::result::Result<bool, HeaderCheckError> {
        let _guard = self.lock_writer()?;
        let check = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            let Some(range) =
                read_edge_pending_range_in_snapshot(snap.as_ref(), IteratorDirection::Forward)?
            else {
                return Ok(true);
            };
            if !pending_range_is_current(snap.as_ref(), &meta, &range)? {
                return Ok(false);
            }
            let valid = headers.iter().all(|h| {
                let h_hash: [u8; 32] = h.hash().unpack();
                range
                    .matches
                    .iter()
                    .any(|m| m.block_number == h.number() && m.block_hash == h_hash)
            });
            (range.start_number, valid)
        };

        if !check.1 {
            self.schedule_recheck_locked(check.0)?;
            return Err(HeaderCheckError::Mismatch);
        }
        Ok(true)
    }

    /// Verify and index **one matched block** in a single bounded atomic [`BatchWriter`] commit.
    ///
    /// - Validates that the header is current on the accepted chain, that the full
    ///   block body matches the header's `transactions_root`/`proposals_hash`/`extra_hash`
    ///   and uncle `proposals_hash`, and that the block belongs to the earliest current
    ///   [`PendingRange`].
    /// - Only mutates derived rows for watched scripts where `state.needs_block(block_number)`
    ///   is `true` (preventing #308 historical replay from resurrecting spent cells).
    /// - Marks this block `indexed = true` in the earliest [`PendingRange`]. When every
    ///   matched block in that range is indexed, atomically removes the range, advances
    ///   lagging script cursors to `range.end_number()`, and transitions `Repairing -> Ready`
    ///   if all targets are satisfied.
    pub fn index_matched_block(&self, block: &packed::Block) -> Result<()> {
        let _guard = self.lock_writer()?;
        self.finish_pending_clear_locked()?;

        let header = block.header();
        let block_hash = block.calc_header_hash();
        let block_hash_bytes: [u8; 32] = block_hash.unpack();
        let block_number: u64 = header.raw().number().unpack();

        // Validate full block body commitment against its header (#290/#302).
        verify_block_body_integrity(block)?;

        let (
            mut meta,
            mut earliest,
            has_later_ranges,
            all_scripts,
            eligible_scripts,
            prior_creators,
        ) = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            if !anchor_current_in_snapshot(snap.as_ref(), &meta, &header)? {
                return Err(Error::runtime(
                    "block membership must be proved on current accepted chain before indexing",
                ));
            }

            let all_ranges = read_pending_ranges_in_snapshot(snap.as_ref())?;
            let Some(earliest) = all_ranges.first().cloned() else {
                return Err(Error::runtime("no pending filter range for matched block"));
            };
            if !pending_range_is_current(snap.as_ref(), &meta, &earliest)? {
                return Err(Error::runtime("earliest pending filter range is obsolete"));
            }
            let Some(entry) = earliest
                .matches
                .iter()
                .find(|m| m.block_hash == block_hash_bytes)
            else {
                return Err(Error::runtime(
                    "block hash not present in earliest pending filter range",
                ));
            };
            if entry.block_number != block_number {
                return Err(Error::runtime(
                    "indexed block height differs from saved filter position",
                ));
            }
            let has_later_ranges = all_ranges.len() > 1;

            let all_scripts = read_all_watched_scripts_in_snapshot(snap.as_ref())?;
            let mut eligible_scripts = HashSet::new();
            for (scope, state) in &all_scripts {
                if state.needs_block(block_number) {
                    let (script, script_type) = scope.decode()?;
                    eligible_scripts.insert((script, script_type));
                }
            }

            // Pre-fetch canonical creator transactions needed for inputs in this block
            // from the same pinned ReadSnapshot (so the snapshot can be dropped before commit).
            let mut in_block_txs: HashSet<packed::Byte32> = HashSet::new();
            let mut prior_creators: HashMap<packed::Byte32, (u64, u32, packed::Transaction)> =
                HashMap::new();
            for tx in block.transactions().into_iter() {
                for input in tx.raw().inputs().into_iter() {
                    let prev_hash = input.previous_output().tx_hash();
                    if in_block_txs.contains(&prev_hash) || prior_creators.contains_key(&prev_hash)
                    {
                        continue;
                    }
                    if let Some(creator) =
                        canonical_transaction_in_snapshot(snap.as_ref(), &meta, &prev_hash)?
                    {
                        if creator.index != u32::MAX {
                            prior_creators.insert(
                                prev_hash,
                                (creator.number, creator.index, creator.transaction),
                            );
                        }
                    }
                }
                in_block_txs.insert(tx.calc_tx_hash());
            }

            (
                meta,
                earliest,
                has_later_ranges,
                all_scripts,
                eligible_scripts,
                prior_creators,
            )
        };

        // Snapshot is now dropped; build the single bounded atomic batch for this block.
        let mut batch = self.backend.batch();
        let filter_matched =
            write_block_derived_rows(&mut batch, block, &eligible_scripts, &prior_creators)?;

        // Persist canonical header membership for this proved block.
        write_canonical_member(&mut batch, &header);
        if filter_matched {
            let hwe = HeaderWithExtension {
                header: header.clone(),
                extension: block.extension(),
            };
            batch.put(&Key::BlockHash(&block_hash).into_vec(), &hwe.to_vec());
            batch.put(
                &Key::BlockNumber(block_number).into_vec(),
                block_hash.as_slice(),
            );
        }

        // Mark this block indexed in the earliest PendingRange.
        for entry in &mut earliest.matches {
            if entry.block_hash == block_hash_bytes {
                entry.indexed = true;
            }
        }

        let all_indexed = earliest.matches.iter().all(|m| m.indexed);
        if all_indexed {
            let range_end = earliest.end_number()?;
            batch.delete(&types::pending_range_key(earliest.start_number));

            let mut updated_scripts = all_scripts;
            for (scope, state) in &mut updated_scripts {
                if state.effective_cursor() < range_end {
                    state.scanned_block = Some(range_end);
                    write_watched_script(&mut batch, scope, state)?;
                }
            }

            if !has_later_ranges {
                match &meta.state {
                    IndexState::Repairing {
                        targets,
                        needs_clear: false,
                    } if repair_targets_satisfied(targets, &updated_scripts) => {
                        meta.state = IndexState::Ready;
                    }
                    IndexState::RolledBack if range_end >= meta.accepted_tip_number => {
                        meta.state = IndexState::Ready;
                    }
                    _ => {}
                }
            }
        } else {
            let encoded = types::encode_record(&earliest)?;
            batch.put(&types::pending_range_key(earliest.start_number), &encoded);
        }

        meta.bump_index_revision()?;
        write_meta(&mut batch, &meta)?;
        batch.commit()
    }

    /// Advance lagging watched script cursors to `block_number` when no pending
    /// filter ranges exist, completing [`IndexState::Repairing`] if all targets
    /// are reached — all in one atomic batch.
    pub fn advance_scanned_block_if_idle(&self, block_number: BlockNumber) -> Result<()> {
        let _guard = self.lock_writer()?;
        self.finish_pending_clear_locked()?;

        let (mut meta, mut scripts) = {
            let snap = self.backend.open_read_snapshot()?;
            if super::has_pending_ranges_in_snapshot(snap.as_ref())? {
                return Ok(());
            }
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            let scripts = read_all_watched_scripts_in_snapshot(snap.as_ref())?;
            (meta, scripts)
        };

        let mut batch = self.backend.batch();
        let mut changed = false;
        for (scope, state) in &mut scripts {
            if state.effective_cursor() < block_number {
                state.scanned_block = Some(block_number);
                write_watched_script(&mut batch, scope, state)?;
                changed = true;
            }
        }
        match &meta.state {
            IndexState::Repairing {
                targets,
                needs_clear: false,
            } if repair_targets_satisfied(targets, &scripts) => {
                meta.state = IndexState::Ready;
                changed = true;
            }
            IndexState::RolledBack if block_number >= meta.accepted_tip_number => {
                meta.state = IndexState::Ready;
                changed = true;
            }
            _ => {}
        }
        if !changed {
            return Ok(());
        }
        meta.bump_index_revision()?;
        write_meta(&mut batch, &meta)?;
        batch.commit()
    }

    /// Schedule an atomic refilter repair starting at `start` (saving existing cursors as targets).
    pub fn schedule_recheck(&self, start: u64) -> Result<()> {
        let _guard = self.lock_writer()?;
        self.finish_pending_clear_locked()?;
        self.schedule_recheck_locked(start)
    }

    pub(crate) fn schedule_recheck_locked(&self, start: u64) -> Result<()> {
        let (mut meta, scripts, ranges, old_min_filtered) = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            let scripts = read_all_watched_scripts_in_snapshot(snap.as_ref())?;
            let ranges = read_pending_ranges_in_snapshot(snap.as_ref())?;
            let old_min_filtered = read_min_filtered_in_snapshot(snap.as_ref())?;
            (meta, scripts, ranges, old_min_filtered)
        };

        let rewind_to = start.saturating_sub(1);
        let mut targets = match &meta.state {
            IndexState::Repairing { targets, .. } => targets.clone(),
            IndexState::Ready | IndexState::RolledBack => BTreeMap::new(),
        };
        let mut batch = self.backend.batch();
        for (scope, state) in &scripts {
            let cur = state.effective_cursor();
            targets
                .entry(scope.as_bytes().to_vec())
                .and_modify(|existing| *existing = (*existing).max(cur))
                .or_insert(cur);
            if cur >= start {
                let rewound = WatchedScriptState {
                    start_block: state.start_block,
                    scanned_block: if rewind_to < state.start_block {
                        None
                    } else {
                        Some(rewind_to)
                    },
                };
                write_watched_script(&mut batch, scope, &rewound)?;
            }
        }
        // Mark affected pending ranges obsolete in place (clearing anchor & revision)
        // so in-flight proofs see them as obsolete and fresh filter pages replace them.
        for mut range in ranges {
            if range.start_number >= start
                && (!range.anchor_header.is_empty() || range.scripts_revision != 0)
            {
                range.anchor_header.clear();
                range.scripts_revision = 0;
                let encoded = types::encode_record(&range)?;
                batch.put(&types::pending_range_key(range.start_number), &encoded);
            }
        }
        let new_min_filtered = old_min_filtered.min(rewind_to);
        batch.put(
            &types::meta_key(MIN_FILTERED_BLOCK_NUMBER),
            &new_min_filtered.to_le_bytes(),
        );
        if !targets.is_empty() || matches!(meta.state, IndexState::Repairing { .. }) {
            meta.state = IndexState::Repairing {
                targets,
                needs_clear: false,
            };
        }
        meta.bump_index_revision()?;
        write_meta(&mut batch, &meta)?;
        batch.commit()
    }
}

pub(crate) fn verify_block_body_integrity(block: &packed::Block) -> Result<()> {
    let view = block.clone().into_view_without_reset_header();
    if view.transactions_root() != view.calc_transactions_root()
        || view.proposals_hash() != view.calc_proposals_hash()
        || view.extra_hash() != view.calc_extra_hash().extra_hash()
        || view
            .uncles()
            .into_iter()
            .any(|u| u.proposals_hash() != u.calc_proposals_hash())
    {
        return Err(Error::runtime("indexed body differs from proved header"));
    }
    Ok(())
}

pub(crate) fn write_block_derived_rows<B: BatchWriter>(
    batch: &mut B,
    block: &packed::Block,
    eligible_scripts: &HashSet<(packed::Script, ScriptType)>,
    prior_creators: &HashMap<packed::Byte32, (u64, u32, packed::Transaction)>,
) -> Result<bool> {
    let header = block.header();
    let block_number: u64 = header.raw().number().unpack();
    let mut in_block_txs: HashMap<packed::Byte32, (u32, packed::Transaction)> = HashMap::new();
    let mut filter_matched = false;

    for (tx_index, tx) in block.transactions().into_iter().enumerate() {
        let tx_idx = tx_index as TxIndex;
        let tx_hash = tx.calc_tx_hash();
        let mut tx_matched = false;

        for (input_index, input) in tx.raw().inputs().into_iter().enumerate() {
            let prev_out = input.previous_output();
            let prev_hash = prev_out.tx_hash();
            let creator_info = prior_creators.get(&prev_hash).cloned().or_else(|| {
                in_block_txs
                    .get(&prev_hash)
                    .map(|(idx, prev_tx)| (block_number, *idx, prev_tx.clone()))
            });
            let Some((gen_block, gen_tx_idx, prev_tx)) = creator_info else {
                continue;
            };
            let prev_out_idx: u32 = prev_out.index().unpack();
            let Some(prev_output) = prev_tx.raw().outputs().get(prev_out_idx as usize) else {
                continue;
            };

            let lock_script = prev_output.lock();
            if eligible_scripts.contains(&(lock_script.clone(), ScriptType::Lock)) {
                tx_matched = true;
                batch.delete(
                    &Key::CellLockScript(
                        &lock_script,
                        gen_block,
                        gen_tx_idx,
                        prev_out_idx as OutputIndex,
                    )
                    .into_vec(),
                );
                batch.put(
                    &Key::TxLockScript(
                        &lock_script,
                        block_number,
                        tx_idx,
                        input_index as CellIndex,
                        CellType::Input,
                    )
                    .into_vec(),
                    tx_hash.as_slice(),
                );
            }

            if let Some(type_script) = prev_output.type_().to_opt() {
                if eligible_scripts.contains(&(type_script.clone(), ScriptType::Type)) {
                    tx_matched = true;
                    batch.delete(
                        &Key::CellTypeScript(
                            &type_script,
                            gen_block,
                            gen_tx_idx,
                            prev_out_idx as OutputIndex,
                        )
                        .into_vec(),
                    );
                    batch.put(
                        &Key::TxTypeScript(
                            &type_script,
                            block_number,
                            tx_idx,
                            input_index as CellIndex,
                            CellType::Input,
                        )
                        .into_vec(),
                        tx_hash.as_slice(),
                    );
                }
            }
        }

        for (output_index, output) in tx.raw().outputs().into_iter().enumerate() {
            let lock_script = output.lock();
            if eligible_scripts.contains(&(lock_script.clone(), ScriptType::Lock)) {
                tx_matched = true;
                batch.put(
                    &Key::CellLockScript(
                        &lock_script,
                        block_number,
                        tx_idx,
                        output_index as OutputIndex,
                    )
                    .into_vec(),
                    tx_hash.as_slice(),
                );
                batch.put(
                    &Key::TxLockScript(
                        &lock_script,
                        block_number,
                        tx_idx,
                        output_index as CellIndex,
                        CellType::Output,
                    )
                    .into_vec(),
                    tx_hash.as_slice(),
                );
            }

            if let Some(type_script) = output.type_().to_opt() {
                if eligible_scripts.contains(&(type_script.clone(), ScriptType::Type)) {
                    tx_matched = true;
                    batch.put(
                        &Key::CellTypeScript(
                            &type_script,
                            block_number,
                            tx_idx,
                            output_index as OutputIndex,
                        )
                        .into_vec(),
                        tx_hash.as_slice(),
                    );
                    batch.put(
                        &Key::TxTypeScript(
                            &type_script,
                            block_number,
                            tx_idx,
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
            filter_matched = true;
            let tx_value: Vec<u8> = Value::Transaction(block_number, tx_idx, &tx).into();
            batch.put(&Key::TxHash(&tx_hash).into_vec(), &tx_value);
            write_tx_provenance(batch, &tx_hash, &header, true, tx_idx)?;
        }

        in_block_txs.insert(tx_hash, (tx_idx, tx));
    }

    Ok(filter_matched)
}

pub(crate) fn pending_range_is_current(
    snap: &dyn ReadSnapshot,
    meta: &super::ChainIndexMeta,
    range: &PendingRange,
) -> Result<bool> {
    let end = range.end_number()?;
    if range.scripts_revision != meta.scripts_revision || range.anchor_header.is_empty() {
        return Ok(false);
    }
    let anchor = packed::Header::from_slice(&range.anchor_header)
        .map_err(|_| Error::runtime("invalid pending range anchor header"))?;
    let anchor_num: u64 = anchor.raw().number().unpack();
    if end > anchor_num || !anchor_current_in_snapshot(snap, meta, &anchor)? {
        return Ok(false);
    }
    Ok(true)
}

fn read_edge_pending_range_in_snapshot(
    snap: &dyn ReadSnapshot,
    direction: IteratorDirection,
) -> Result<Option<PendingRange>> {
    let prefix = types::pending_range_prefix();
    let start = match direction {
        IteratorDirection::Forward => IteratorStart::From(prefix.clone()),
        IteratorDirection::Reverse => {
            let mut key = prefix.clone();
            key.extend_from_slice(&u64::MAX.to_be_bytes());
            IteratorStart::From(key)
        }
    };
    let mut found = None;
    snap.scan(&start, direction, Some(&prefix), &mut |_key, value| {
        let range: PendingRange = types::decode_record(value)?;
        found = Some(range);
        Ok(ScanControl::Break)
    })?;
    Ok(found)
}
