//! First-class watched-script catalog management (`WatchedScriptState`).

use std::collections::{BTreeMap, HashSet};

use ckb_types::{core::BlockNumber, packed};

use super::{
    index_block_rows_for_scripts_without_inputs, read_all_watched_scripts_in_snapshot,
    read_genesis_block_in_snapshot, read_min_filtered_in_snapshot, read_pending_ranges_in_snapshot,
    repair_targets_satisfied, require_meta_in_snapshot, types, write_meta, write_watched_script,
    IndexState, ScriptKey, StorageEngine, WatchedScriptState,
};
use crate::{
    error::{Error, Result},
    storage::{
        extract_raw_data, BatchWriter, IteratorDirection, IteratorStart, KeyPrefix, ReadSnapshot,
        ScanControl, ScriptStatus, ScriptType, SetScriptsCommand, StorageBackend,
        MIN_FILTERED_BLOCK_NUMBER,
    },
};

const CELL_KEY_SUFFIX_LEN: usize = 16;
const TX_KEY_SUFFIX_LEN: usize = 17;

impl<S: StorageBackend> StorageEngine<S> {
    /// Returns `true` if no scripts are currently watched.
    pub fn is_scripts_empty(&self) -> Result<bool> {
        let snap = self.backend.open_read_snapshot()?;
        let prefix = types::watched_script_prefix();
        let mut empty = true;
        snap.scan(
            &IteratorStart::From(prefix.clone()),
            IteratorDirection::Forward,
            Some(&prefix),
            &mut |_key, _value| {
                empty = false;
                Ok(ScanControl::Break)
            },
        )?;
        Ok(empty)
    }

    /// Return all watched scripts in the public [`ScriptStatus`] wire representation
    /// (`block_number = state.effective_cursor()`).
    pub fn get_scripts(&self) -> Result<Vec<ScriptStatus>> {
        let snap = self.backend.open_read_snapshot()?;
        let scripts = read_all_watched_scripts_in_snapshot(snap.as_ref())?;
        scripts
            .into_iter()
            .map(|(scope, state)| {
                let (script, script_type) = scope.decode()?;
                Ok(ScriptStatus {
                    script,
                    script_type,
                    block_number: state.effective_cursor(),
                })
            })
            .collect()
    }

    /// Return the full structured [`WatchedScriptState`] catalog.
    pub fn watched_scripts(&self) -> Result<BTreeMap<ScriptKey, WatchedScriptState>> {
        let snap = self.backend.open_read_snapshot()?;
        read_all_watched_scripts_in_snapshot(snap.as_ref())
    }

    /// Return script hashes whose effective cursor is strictly below `block_number`.
    pub fn get_scripts_hash(&self, block_number: BlockNumber) -> Result<Vec<packed::Byte32>> {
        let snap = self.backend.open_read_snapshot()?;
        let scripts = read_all_watched_scripts_in_snapshot(snap.as_ref())?;
        let mut hashes = Vec::new();
        for (scope, state) in scripts {
            if state.effective_cursor() < block_number {
                let (script, _) = scope.decode()?;
                hashes.push(script.calc_script_hash());
            }
        }
        Ok(hashes)
    }

    /// Update the watched script catalog atomically in a single [`BatchWriter`] commit.
    ///
    /// Enforces strict #315/#322 validation before any mutation:
    /// - Rejects duplicate `(script, script_type)` entries with conflicting heights (`Error::Config`).
    /// - Rejects moving an existing script's block number forward past its `effective_cursor()`
    ///   (`Error::Config`); callers must explicitly `Delete` and re-register to reset forward.
    /// - Rewinding an existing script enters [`IndexState::Repairing`] with the script's
    ///   pre-rewind cursor preserved as its repair target.
    /// - Deleting a script removes only exact-length derived rows so prefix-sharing sibling
    ///   scripts are never affected.
    pub fn set_scripts(
        &self,
        scripts: Vec<ScriptStatus>,
        command: SetScriptsCommand,
    ) -> Result<()> {
        let _guard = self.lock_writer()?;
        self.finish_pending_clear_locked()?;

        // Validate and deduplicate caller inputs before opening a write batch.
        let mut requested_map: BTreeMap<ScriptKey, (packed::Script, ScriptType, u64)> =
            BTreeMap::new();
        for ss in scripts {
            let scope = ScriptKey::new(&ss.script, ss.script_type.clone_type());
            match requested_map.get(&scope) {
                Some((_, _, existing_block))
                    if !matches!(command, SetScriptsCommand::Delete)
                        && *existing_block != ss.block_number =>
                {
                    return Err(Error::config(format!(
                        "conflicting block numbers ({existing_block} vs {}) for duplicate script in set_scripts",
                        ss.block_number
                    )));
                }
                Some(_) => {}
                None => {
                    requested_map.insert(scope, (ss.script, ss.script_type, ss.block_number));
                }
            }
        }

        // Read all required state in a single ReadSnapshot and plan exact mutations.
        let (
            mut meta,
            existing_scripts,
            pending_ranges,
            old_min_filtered,
            derived_keys_to_delete,
            genesis_block_opt,
        ) = {
            let snap = self.backend.open_read_snapshot()?;
            let meta = require_meta_in_snapshot(snap.as_ref())?;
            let existing_scripts = read_all_watched_scripts_in_snapshot(snap.as_ref())?;
            let pending_ranges = read_pending_ranges_in_snapshot(snap.as_ref())?;
            let old_min_filtered = read_min_filtered_in_snapshot(snap.as_ref())?;

            // Validate no forward cursor move on already-registered scripts (#315/#322).
            if matches!(command, SetScriptsCommand::All | SetScriptsCommand::Partial) {
                for (scope, (_, _, req_block)) in &requested_map {
                    if let Some(existing) = existing_scripts.get(scope) {
                        let current = existing.effective_cursor();
                        if *req_block > current {
                            return Err(Error::config(format!(
                                "cannot advance registered script cursor from {current} to {req_block}; delete and re-register the script instead"
                            )));
                        }
                    }
                }
            }

            // Determine removed scripts and collect their exact-length derived row keys.
            let removed_scopes: Vec<ScriptKey> = match command {
                SetScriptsCommand::All => existing_scripts
                    .keys()
                    .filter(|scope| !requested_map.contains_key(*scope))
                    .cloned()
                    .collect(),
                SetScriptsCommand::Partial => Vec::new(),
                SetScriptsCommand::Delete => requested_map
                    .keys()
                    .filter(|scope| existing_scripts.contains_key(*scope))
                    .cloned()
                    .collect(),
            };

            let mut derived_deletes = Vec::new();
            for scope in &removed_scopes {
                let (script, script_type) = scope.decode()?;
                collect_exact_script_derived_keys(
                    snap.as_ref(),
                    &script,
                    script_type,
                    &mut derived_deletes,
                )?;
            }

            let needs_genesis =
                matches!(command, SetScriptsCommand::All | SetScriptsCommand::Partial)
                    && requested_map.iter().any(|(scope, (_, _, req_block))| {
                        *req_block == 0
                            && existing_scripts.get(scope).is_none_or(|state| {
                                state.needs_block(0) || state.effective_cursor() > 0
                            })
                    });
            let genesis_block_opt = if needs_genesis {
                Some(read_genesis_block_in_snapshot(snap.as_ref())?)
            } else {
                None
            };

            (
                meta,
                existing_scripts,
                pending_ranges,
                old_min_filtered,
                derived_deletes,
                genesis_block_opt,
            )
        };

        // Compute new script catalog, rewind targets, and whether anything actually changed.
        let mut new_scripts = existing_scripts.clone();
        let mut removed_set: HashSet<ScriptKey> = HashSet::new();
        let mut rewound_targets: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
        let mut added_or_rewound_min: Option<u64> = None;
        let mut catalog_changed = false;

        match command {
            SetScriptsCommand::All => {
                for scope in existing_scripts.keys() {
                    if !requested_map.contains_key(scope) {
                        new_scripts.remove(scope);
                        removed_set.insert(scope.clone());
                        catalog_changed = true;
                    }
                }
                for (scope, (_, _, req_block)) in &requested_map {
                    apply_upsert_script(
                        scope,
                        *req_block,
                        &existing_scripts,
                        meta.accepted_tip_number,
                        &mut new_scripts,
                        &mut rewound_targets,
                        &mut added_or_rewound_min,
                        &mut catalog_changed,
                    );
                }
            }
            SetScriptsCommand::Partial => {
                for (scope, (_, _, req_block)) in &requested_map {
                    apply_upsert_script(
                        scope,
                        *req_block,
                        &existing_scripts,
                        meta.accepted_tip_number,
                        &mut new_scripts,
                        &mut rewound_targets,
                        &mut added_or_rewound_min,
                        &mut catalog_changed,
                    );
                }
            }
            SetScriptsCommand::Delete => {
                for scope in requested_map.keys() {
                    if new_scripts.remove(scope).is_some() {
                        removed_set.insert(scope.clone());
                        catalog_changed = true;
                    }
                }
            }
        }

        if !catalog_changed {
            return Ok(());
        }

        // Snapshot is dropped; commit the entire catalog transition in 1 atomic WriteBatch.
        let mut batch = self.backend.batch();
        for key in &derived_keys_to_delete {
            batch.delete(key);
        }
        for scope in &removed_set {
            batch.delete(&types::watched_script_key(scope));
        }

        // Index genesis outputs for any added/rewound script starting at block 0.
        let mut genesis_scripts_to_index = Vec::new();
        for (scope, state) in &new_scripts {
            if state.needs_block(0) {
                let (script, script_type) = scope.decode()?;
                genesis_scripts_to_index.push((scope.clone(), script, script_type));
            }
        }
        if !genesis_scripts_to_index.is_empty() {
            if let Some(genesis_block) = &genesis_block_opt {
                index_block_rows_for_scripts_without_inputs(
                    &mut batch,
                    genesis_block,
                    &genesis_scripts_to_index,
                )?;
                for (scope, _, _) in &genesis_scripts_to_index {
                    if let Some(state) = new_scripts.get_mut(scope) {
                        state.scanned_block = Some(0);
                    }
                }
            }
        }

        for (scope, state) in &new_scripts {
            if existing_scripts.get(scope) != Some(state) {
                write_watched_script(&mut batch, scope, state)?;
            }
        }

        // Invalidate pending ranges matched against the old scripts_revision and rewind
        // MIN_FILTERED_NUMBER so no block is skipped when refiltering.
        let mut new_min_filtered = old_min_filtered;
        for range in &pending_ranges {
            new_min_filtered = new_min_filtered.min(range.start_number.saturating_sub(1));
            batch.delete(&types::pending_range_key(range.start_number));
        }
        if new_scripts.is_empty() {
            new_min_filtered = 0;
        } else {
            if let Some(req_min) = added_or_rewound_min {
                new_min_filtered = new_min_filtered.min(req_min);
            }
            if let Some(min_cursor) = new_scripts.values().map(|s| s.effective_cursor()).min() {
                if !pending_ranges.is_empty() {
                    new_min_filtered = new_min_filtered.min(min_cursor);
                }
            }
        }
        batch.put(
            &types::meta_key(MIN_FILTERED_BLOCK_NUMBER),
            &new_min_filtered.to_le_bytes(),
        );

        // Update IndexState repair targets.
        let mut merged_targets = match &meta.state {
            IndexState::Repairing { targets, .. } => targets.clone(),
            IndexState::Ready => BTreeMap::new(),
        };
        for removed in &removed_set {
            merged_targets.remove(removed.as_bytes());
        }
        for (scope_bytes, target) in rewound_targets {
            merged_targets
                .entry(scope_bytes)
                .and_modify(|existing| *existing = (*existing).max(target))
                .or_insert(target);
        }
        if !merged_targets.is_empty() && !repair_targets_satisfied(&merged_targets, &new_scripts) {
            meta.state = IndexState::Repairing {
                targets: merged_targets,
                needs_clear: false,
            };
        } else {
            meta.state = IndexState::Ready;
        }

        meta.bump_scripts_revision()?;
        meta.bump_index_revision()?;
        write_meta(&mut batch, &meta)?;
        batch.commit()
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_upsert_script(
    scope: &ScriptKey,
    req_block: u64,
    existing_scripts: &BTreeMap<ScriptKey, WatchedScriptState>,
    accepted_tip: u64,
    new_scripts: &mut BTreeMap<ScriptKey, WatchedScriptState>,
    rewound_targets: &mut BTreeMap<Vec<u8>, u64>,
    added_or_rewound_min: &mut Option<u64>,
    catalog_changed: &mut bool,
) {
    match existing_scripts.get(scope) {
        Some(existing) => {
            let current = existing.effective_cursor();
            if req_block < current {
                // Valid rewind: preserve pre-rewind cursor as repair target.
                let target = current.min(accepted_tip);
                rewound_targets
                    .entry(scope.as_bytes().to_vec())
                    .and_modify(|t| *t = (*t).max(target))
                    .or_insert(target);
                let updated = WatchedScriptState {
                    start_block: existing.start_block.min(req_block),
                    scanned_block: if req_block == 0 {
                        None
                    } else {
                        Some(req_block)
                    },
                };
                new_scripts.insert(scope.clone(), updated);
                *added_or_rewound_min =
                    Some(added_or_rewound_min.map_or(req_block, |min_b| min_b.min(req_block)));
                *catalog_changed = true;
            }
        }
        None => {
            new_scripts.insert(
                scope.clone(),
                WatchedScriptState {
                    start_block: req_block,
                    scanned_block: None,
                },
            );
            *added_or_rewound_min =
                Some(added_or_rewound_min.map_or(req_block, |min_b| min_b.min(req_block)));
            *catalog_changed = true;
        }
    }
}

fn collect_exact_script_derived_keys(
    snap: &dyn ReadSnapshot,
    script: &packed::Script,
    script_type: ScriptType,
    out: &mut Vec<Vec<u8>>,
) -> Result<()> {
    let raw = extract_raw_data(script);
    let (cell_prefix, tx_prefix) = match script_type {
        ScriptType::Lock => (
            KeyPrefix::CellLockScript as u8,
            KeyPrefix::TxLockScript as u8,
        ),
        ScriptType::Type => (
            KeyPrefix::CellTypeScript as u8,
            KeyPrefix::TxTypeScript as u8,
        ),
    };
    for (prefix_byte, suffix_len) in [
        (cell_prefix, CELL_KEY_SUFFIX_LEN),
        (tx_prefix, TX_KEY_SUFFIX_LEN),
    ] {
        let mut prefix = Vec::with_capacity(1 + raw.len());
        prefix.push(prefix_byte);
        prefix.extend_from_slice(&raw);
        let expected_len = prefix.len() + suffix_len;
        snap.scan(
            &IteratorStart::From(prefix.clone()),
            IteratorDirection::Forward,
            Some(&prefix),
            &mut |key, _value| {
                // Only delete exact-length rows for this script so sibling scripts
                // whose raw bytes share this prefix are untouched.
                if key.len() == expected_len {
                    out.push(key.to_vec());
                }
                Ok(ScanControl::Continue)
            },
        )?;
    }
    Ok(())
}

/// Small internal helper so we don't require `ScriptType: Clone` in `storage/mod.rs`
/// (preserving zero changes to existing public types in PR 2).
trait ScriptTypeExt {
    fn clone_type(&self) -> ScriptType;
}

impl ScriptTypeExt for ScriptType {
    fn clone_type(&self) -> ScriptType {
        match self {
            ScriptType::Lock => ScriptType::Lock,
            ScriptType::Type => ScriptType::Type,
        }
    }
}
