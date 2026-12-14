//! Startup recovery and upgrade from legacy pre-`CHAIN_INDEX_META` databases
//! (`v0.5.4`, `v0.5.5`, or pre-engine `develop` schemas).

use std::collections::BTreeMap;

use ckb_types::prelude::Unpack;

use super::{
    read_genesis_block_in_snapshot, read_last_state_in_snapshot, read_meta_opt, types,
    write_canonical_member, write_meta, write_tx_provenance, write_watched_script, ChainIndexMeta,
    IndexState, ScriptKey, StorageEngine, WatchedScriptState, CHAIN_INDEX_FORMAT_VERSION,
};
use crate::{
    error::{Error, Result},
    storage::{
        BatchWriter, IteratorDirection, IteratorStart, ReadSnapshot, ScanControl, StorageBackend,
        FILTER_SCRIPTS_KEY, FILTER_SCRIPT_STARTS_KEY, LAST_STATE_KEY, MATCHED_FILTER_BLOCKS_KEY,
        MIN_FILTERED_BLOCK_NUMBER,
    },
};

/// Legacy single-key `_V1`/`_V2` metadata keys removed cleanly during upgrade.
const LEGACY_SINGLE_META_KEYS: &[&str] = &[
    "CHAIN_CONTEXT_V1",
    "CHAIN_TRANSITION_V1",
    "INDEX_UNCERTAIN_V1",
    "INDEX_ASSOCIATIONS_V1",
    "INDEX_RECOVERY_V2",
    "INDEX_WRITING_V1",
    "INDEX_REVISION_V1",
    "FILTER_SCRIPT_REVISION_V1",
    "INDEX_REGISTRATION_V2",
    "INDEX_REPAIR_V2",
    "CHAIN_ACCEPT_V2",
];

/// Legacy prefixed `_V1`/`_V2` metadata namespaces removed cleanly during upgrade.
pub(crate) const LEGACY_PREFIX_META_KEYS: &[&str] = &[
    "TX_BLOCK_V1:",
    "CHAIN_BLOCK_V1:",
    "ORDINAL_BODY_V2:",
    MATCHED_FILTER_BLOCKS_KEY,
    FILTER_SCRIPTS_KEY,
    FILTER_SCRIPT_STARTS_KEY,
];

impl<S: StorageBackend> StorageEngine<S> {
    /// Run startup verification, legacy upgrade (if needed), and pending-clear recovery.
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
            StartupAction::Fresh => Ok(()),
            StartupAction::Existing => self.finish_pending_clear_locked(),
            StartupAction::UpgradeLegacy => {
                self.upgrade_legacy_locked()?;
                self.finish_pending_clear_locked()
            }
        }
    }

    fn upgrade_legacy_locked(&self) -> Result<()> {
        let (total_difficulty, tip_header, genesis_block, legacy_scripts, legacy_starts) = {
            let snap = self.backend.open_read_snapshot()?;
            let (diff, tip) = read_last_state_in_snapshot(snap.as_ref())?;
            let genesis = read_genesis_block_in_snapshot(snap.as_ref())?;
            let scripts = read_legacy_filter_scripts(snap.as_ref())?;
            let starts = read_legacy_filter_script_starts(snap.as_ref())?;
            (diff, tip, genesis, scripts, starts)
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

        // Convert legacy FILTER_SCRIPTS into first-class WatchedScriptState entries
        // and preserve previous cursors as repair targets.
        let mut targets = BTreeMap::new();
        let mut min_start: Option<u64> = None;
        for (scope, legacy_cursor) in &legacy_scripts {
            let start_block = legacy_starts
                .get(scope)
                .copied()
                .unwrap_or(0)
                .min(*legacy_cursor);
            min_start = Some(min_start.map_or(start_block, |m| m.min(start_block)));
            let watched = WatchedScriptState {
                start_block,
                scanned_block: None,
            };
            write_watched_script(&mut batch, scope, &watched)?;
            targets.insert(scope.as_bytes().to_vec(), (*legacy_cursor).min(tip_number));
        }

        for single_key in LEGACY_SINGLE_META_KEYS {
            batch.delete(&types::meta_key(single_key));
        }

        let new_min_filtered = min_start.unwrap_or(0);
        batch.put(
            &types::meta_key(MIN_FILTERED_BLOCK_NUMBER),
            &new_min_filtered.to_le_bytes(),
        );

        let meta = ChainIndexMeta {
            format_version: CHAIN_INDEX_FORMAT_VERSION,
            accepted_tip_hash: tip_hash.unpack(),
            accepted_tip_number: tip_number,
            accepted_total_difficulty: total_difficulty.to_le_bytes(),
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

fn read_legacy_filter_script_starts(snap: &dyn ReadSnapshot) -> Result<BTreeMap<ScriptKey, u64>> {
    let prefix = types::meta_key(FILTER_SCRIPT_STARTS_KEY);
    let mut starts = BTreeMap::new();
    snap.scan(
        &IteratorStart::From(prefix.clone()),
        IteratorDirection::Forward,
        Some(&prefix),
        &mut |key, value| {
            let scope = ScriptKey::from_bytes(key[prefix.len()..].to_vec())?;
            let start = value
                .try_into()
                .map(u64::from_be_bytes)
                .map_err(|_| Error::runtime("invalid legacy filter script start"))?;
            starts.insert(scope, start);
            Ok(ScanControl::Continue)
        },
    )?;
    Ok(starts)
}
