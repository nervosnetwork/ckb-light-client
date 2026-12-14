//! Startup recovery and upgrade from released `v0.5.4` databases (pre-`CHAIN_INDEX_META`)
//! to the unified `v0.6.0` storage engine schema.

use std::collections::BTreeMap;

use ckb_types::prelude::Unpack;

use super::{
    indexing::pending_range_is_current, read_genesis_block_in_snapshot,
    read_last_state_in_snapshot, read_meta_opt, read_min_filtered_in_snapshot,
    read_pending_ranges_in_snapshot, types, write_canonical_member, write_meta,
    write_tx_provenance, write_watched_script, ChainIndexMeta, IndexState, ScriptKey,
    StorageEngine, WatchedScriptState, CHAIN_INDEX_FORMAT_VERSION,
};
use crate::{
    error::{Error, Result},
    storage::{
        BatchWriter, IteratorDirection, IteratorStart, ReadSnapshot, ScanControl, StorageBackend,
        FILTER_SCRIPTS_KEY, LAST_STATE_KEY, MATCHED_FILTER_BLOCKS_KEY, MIN_FILTERED_BLOCK_NUMBER,
    },
};

/// Legacy `v0.5.4` prefixed metadata namespaces removed cleanly during upgrade.
pub(crate) const LEGACY_PREFIX_META_KEYS: &[&str] =
    &[MATCHED_FILTER_BLOCKS_KEY, FILTER_SCRIPTS_KEY];

impl<S: StorageBackend> StorageEngine<S> {
    /// Run startup verification, `v0.5.4` upgrade (if needed), and pending-clear recovery.
    pub(crate) fn startup_recover(&self) -> Result<()> {
        let _guard = self.lock_writer()?;

        let state = {
            let snap = self.backend.open_read_snapshot()?;
            if read_meta_opt(snap.as_ref())?.is_some() {
                StartupAction::Existing
            } else if snap.get(&types::meta_key(LAST_STATE_KEY))?.is_some() {
                StartupAction::UpgradeLegacy
            } else {
                StartupAction::Fresh
            }
        };

        match state {
            StartupAction::Fresh => return Ok(()),
            StartupAction::Existing => {
                self.finish_pending_clear_locked()?;
            }
            StartupAction::UpgradeLegacy => {
                self.upgrade_legacy_locked()?;
                self.finish_pending_clear_locked()?;
            }
        }

        // If an obsolete pending range exists (e.g. unbound range awaiting positional
        // refiltering) and `MIN_FILTERED_NUMBER` has not yet been rewound before it,
        // schedule a recheck so filtering revisits from that range's start height.
        let stale_start = {
            let snap = self.backend.open_read_snapshot()?;
            let Some(meta) = read_meta_opt(snap.as_ref())? else {
                return Ok(());
            };
            let ranges = read_pending_ranges_in_snapshot(snap.as_ref())?;
            let min_filtered = read_min_filtered_in_snapshot(snap.as_ref())?;
            ranges
                .first()
                .filter(|range| {
                    min_filtered >= range.start_number
                        && !pending_range_is_current(snap.as_ref(), &meta, range).unwrap_or(false)
                })
                .map(|range| range.start_number)
        };
        if let Some(start) = stale_start {
            self.schedule_recheck_locked(start)?;
        }

        Ok(())
    }

    fn upgrade_legacy_locked(&self) -> Result<()> {
        let (total_difficulty, tip_header, genesis_block, legacy_scripts, legacy_matched_max_end) = {
            let snap = self.backend.open_read_snapshot()?;
            let (diff, tip) = read_last_state_in_snapshot(snap.as_ref())?;
            let genesis = read_genesis_block_in_snapshot(snap.as_ref())?;
            let scripts = read_legacy_filter_scripts(snap.as_ref())?;
            let matched_max_end = read_legacy_matched_blocks_max_end(snap.as_ref())?;
            (diff, tip, genesis, scripts, matched_max_end)
        };

        let tip_hash = tip_header.calc_header_hash();
        let tip_number: u64 = tip_header.raw().number().unpack();

        // Snapshot is dropped before native prefix deletes and batch commit.
        let mut batch = self.backend.batch();

        // Re-bind genesis canonical membership & transaction provenance.
        let genesis_header = genesis_block.header();
        write_canonical_member(&mut batch, &genesis_header);
        for (tx_index, tx) in genesis_block.transactions().into_iter().enumerate() {
            write_tx_provenance(
                &mut batch,
                &tx.calc_tx_hash(),
                &genesis_header,
                true,
                tx_index as u32,
            )?;
        }

        // Convert v0.5.4 FILTER_SCRIPTS into first-class WatchedScriptState entries
        // and preserve previous cursors (and any pending MATCHED_BLOCKS end height) as repair targets.
        let mut targets = BTreeMap::new();
        for (scope, legacy_cursor) in &legacy_scripts {
            let watched = WatchedScriptState {
                start_block: 0,
                scanned_block: None,
            };
            write_watched_script(&mut batch, scope, &watched)?;
            let target = (*legacy_cursor).max(legacy_matched_max_end).min(tip_number);
            targets.insert(scope.as_bytes().to_vec(), target);
        }

        batch.put(
            &types::meta_key(MIN_FILTERED_BLOCK_NUMBER),
            &0u64.to_le_bytes(),
        );

        let meta = ChainIndexMeta {
            format_version: CHAIN_INDEX_FORMAT_VERSION,
            accepted_tip_hash: tip_hash.unpack(),
            accepted_tip_number: tip_number,
            accepted_total_difficulty: total_difficulty.to_le_bytes(),
            recent_window_hash: None,
            index_revision: 1,
            scripts_revision: 1,
            state: IndexState::Repairing {
                targets,
                needs_clear: true,
            },
        };
        write_meta(&mut batch, &meta)?;
        batch.commit()
    }
}

enum StartupAction {
    Fresh,
    Existing,
    UpgradeLegacy,
}

fn read_legacy_filter_scripts(snap: &dyn ReadSnapshot) -> Result<Vec<(ScriptKey, u64)>> {
    let prefix = types::meta_key(FILTER_SCRIPTS_KEY);
    let mut scripts = Vec::new();
    snap.scan(
        &IteratorStart::From(prefix.clone()),
        IteratorDirection::Forward,
        Some(&prefix),
        &mut |key, value| {
            let scope = ScriptKey::from_bytes(key[prefix.len()..].to_vec())?;
            let cursor = value
                .try_into()
                .map(u64::from_be_bytes)
                .map_err(|_| Error::runtime("invalid legacy filter script cursor"))?;
            scripts.push((scope, cursor));
            Ok(ScanControl::Continue)
        },
    )?;
    Ok(scripts)
}

fn read_legacy_matched_blocks_max_end(snap: &dyn ReadSnapshot) -> Result<u64> {
    let prefix = types::meta_key(MATCHED_FILTER_BLOCKS_KEY);
    let mut max_end = 0u64;
    snap.scan(
        &IteratorStart::From(prefix.clone()),
        IteratorDirection::Forward,
        Some(&prefix),
        &mut |key, value| {
            if let (Some(start_bytes), Some(count_bytes)) = (
                key.get(prefix.len()..prefix.len() + 8)
                    .and_then(|s| s.try_into().ok()),
                value.get(..8).and_then(|s| s.try_into().ok()),
            ) {
                let start = u64::from_be_bytes(start_bytes);
                let count = u64::from_le_bytes(count_bytes);
                if count > 0 {
                    let end = start.saturating_add(count - 1);
                    max_end = max_end.max(end);
                }
            }
            Ok(ScanControl::Continue)
        },
    )?;
    Ok(max_end)
}
