//! Single-snapshot query guards, canonical transaction resolution, and inclusion provenance.

use ckb_types::{
    packed,
    prelude::{Entity, Pack, Unpack},
};

use super::{
    chain::anchor_current_in_snapshot, indexing::pending_range_is_current,
    read_all_watched_scripts_in_snapshot, read_last_state_in_snapshot,
    read_pending_ranges_in_snapshot, read_watched_script_in_snapshot, require_meta_in_snapshot,
    types, CanonicalTransaction, CanonicalTxProvenance, ChainIndexMeta, IndexState, PendingRange,
    ScriptKey, StorageEngine, WatchedScriptState,
};
use crate::{
    error::{Error, Result},
    storage::{
        decode_cell_key_suffix, decode_tx_key_suffix, extract_raw_data, CellType,
        IteratorDirection, IteratorStart, Key, KeyPrefix, ReadSnapshot, ScanControl, ScriptType,
        StorageBackend, CELL_KEY_TAIL_LEN, TX_KEY_TAIL_LEN,
    },
};

const REPAIR_IN_PROGRESS_MESSAGE: &str = "watched coverage is being reindexed in place";
const MAX_PREFIX_SEARCH_SIZE: usize = u16::MAX as usize;

/// Borrowed view of a single live cell index row yielded by [`QuerySnapshot::scan_cells`].
pub struct IndexedCellEntry<'a> {
    pub raw_key: &'a [u8],
    pub block_number: u64,
    pub tx_index: u32,
    pub output_index: u32,
    pub tx_hash: packed::Byte32,
}

/// Borrowed view of a single transaction history index row yielded by [`QuerySnapshot::scan_transactions`].
pub struct IndexedTxEntry<'a> {
    pub raw_key: &'a [u8],
    pub block_number: u64,
    pub tx_index: u32,
    pub io_index: u32,
    pub io_type: CellType,
    pub tx_hash: packed::Byte32,
}

/// Validated point-in-time query handle backed by a single native [`ReadSnapshot`].
///
/// Every scan and point read issued through [`Self::snapshot`] observes the exact
/// consistent state validated at open time — concurrent background writes commit
/// cleanly without blocking native readers or invalidating this view.
pub struct QuerySnapshot<'a> {
    snapshot: Box<dyn ReadSnapshot + 'a>,
    meta: ChainIndexMeta,
    tip_header: packed::Header,
    certified_header: packed::Header,
}

impl QuerySnapshot<'_> {
    /// Borrow the underlying pinned [`ReadSnapshot`].
    pub fn snapshot(&self) -> &dyn ReadSnapshot {
        self.snapshot.as_ref()
    }

    /// The validated [`ChainIndexMeta`] pinned in this snapshot.
    pub fn meta(&self) -> &ChainIndexMeta {
        &self.meta
    }

    /// The accepted tip header pinned in this snapshot.
    pub fn tip_header(&self) -> &packed::Header {
        &self.tip_header
    }

    /// The highest canonical header certifying this query's result
    /// (equals `tip_header` for caught-up queries, or the certified prefix header
    /// for lagging capacity queries).
    pub fn certified_header(&self) -> &packed::Header {
        &self.certified_header
    }

    /// Read and validate a canonical transaction on this same pinned snapshot.
    pub fn canonical_transaction(
        &self,
        tx_hash: &packed::Byte32,
    ) -> Result<Option<CanonicalTransaction>> {
        canonical_transaction_in_snapshot(self.snapshot.as_ref(), &self.meta, tx_hash)
    }

    /// Read and validate an indexed transaction at its exact `(number, index)` position.
    pub fn indexed_transaction(
        &self,
        tx_hash: &packed::Byte32,
        number: u64,
        index: u32,
    ) -> Result<packed::Transaction> {
        let tx = self.canonical_transaction(tx_hash)?.ok_or_else(|| {
            Error::canonical_state_rebuild_required(
                "indexed transaction needs authenticated inclusion and in-place coverage repair",
            )
        })?;
        if tx.number != number || tx.index != index {
            return Err(Error::canonical_state_rebuild_required(
                "indexed position differs from verified inclusion",
            ));
        }
        Ok(tx.transaction)
    }

    /// Read durable canonical inclusion provenance anchored to this snapshot's accepted chain.
    pub fn tx_provenance(&self, tx_hash: &packed::Byte32) -> Result<Option<CanonicalTxProvenance>> {
        tx_provenance_in_snapshot(self.snapshot.as_ref(), &self.meta, tx_hash)
    }

    /// Return `true` when `scope` is an exact registered watched script with no
    /// strictly longer registered sibling sharing its raw script prefix.
    ///
    /// When `true`, every derived cell/tx key under `scope`'s prefix has a fixed
    /// script prefix length followed immediately by big-endian `block_number`,
    /// enabling direct `block_range` key seeking and early stop.
    pub fn is_exact_script_match(&self, scope: &ScriptKey) -> Result<bool> {
        let (query_script, query_type) = scope.decode()?;
        let raw_prefix = extract_raw_data(&query_script);
        let all_scripts = read_all_watched_scripts_in_snapshot(self.snapshot.as_ref())?;
        let mut exact_found = false;
        for registered_scope in all_scripts.keys() {
            let (reg_script, reg_type) = registered_scope.decode()?;
            if reg_type != query_type {
                continue;
            }
            let reg_raw = extract_raw_data(&reg_script);
            if reg_raw.as_slice() == raw_prefix.as_slice() {
                exact_found = true;
            } else if reg_raw.starts_with(&raw_prefix) {
                return Ok(false);
            }
        }
        Ok(exact_found)
    }

    /// Stream live cell rows for `scope` (prefix-based) with optional `after_cursor`
    /// and half-open `block_range` (`[start, end)`), using direct key seeking and early
    /// break whenever `scope` is an exact registered watched script.
    pub fn scan_cells<F>(
        &self,
        scope: &ScriptKey,
        direction: IteratorDirection,
        after_cursor: Option<&[u8]>,
        block_range: Option<[u64; 2]>,
        mut visitor: F,
    ) -> Result<()>
    where
        F: FnMut(IndexedCellEntry<'_>) -> Result<ScanControl>,
    {
        if matches!(block_range, Some([r0, r1]) if r0 >= r1) {
            return Ok(());
        }
        let (prefix, iter_start) = build_script_scan_options(
            scope,
            KeyPrefix::CellLockScript,
            KeyPrefix::CellTypeScript,
            direction,
            after_cursor,
        )?;
        let exact_script = if block_range.is_some() {
            self.is_exact_script_match(scope)?
        } else {
            false
        };
        let iter_start = narrow_iter_start_for_block_range(
            iter_start,
            direction,
            &prefix,
            CELL_KEY_TAIL_LEN,
            after_cursor.is_some(),
            exact_script,
            block_range,
        );
        self.snapshot
            .scan(&iter_start, direction, Some(&prefix), &mut |key, value| {
                let (block_number, tx_index, output_index) = decode_cell_key_suffix(key)
                    .ok_or_else(|| Error::runtime("invalid watched cell key"))?;
                if let Some(control) =
                    check_block_range(block_number, direction, exact_script, block_range)
                {
                    return Ok(control);
                }
                let tx_hash = packed::Byte32::from_slice(value)
                    .map_err(|_| Error::runtime("invalid watched transaction hash"))?;
                visitor(IndexedCellEntry {
                    raw_key: key,
                    block_number,
                    tx_index,
                    output_index,
                    tx_hash,
                })
            })
    }

    /// Stream transaction history rows for `scope` (prefix-based) with optional
    /// `after_cursor` and half-open `block_range` (`[start, end)`), using direct key
    /// seeking and early break whenever `scope` is an exact registered watched script.
    pub fn scan_transactions<F>(
        &self,
        scope: &ScriptKey,
        direction: IteratorDirection,
        after_cursor: Option<&[u8]>,
        block_range: Option<[u64; 2]>,
        mut visitor: F,
    ) -> Result<()>
    where
        F: FnMut(IndexedTxEntry<'_>) -> Result<ScanControl>,
    {
        if matches!(block_range, Some([r0, r1]) if r0 >= r1) {
            return Ok(());
        }
        let (prefix, iter_start) = build_script_scan_options(
            scope,
            KeyPrefix::TxLockScript,
            KeyPrefix::TxTypeScript,
            direction,
            after_cursor,
        )?;
        let exact_script = if block_range.is_some() {
            self.is_exact_script_match(scope)?
        } else {
            false
        };
        let iter_start = narrow_iter_start_for_block_range(
            iter_start,
            direction,
            &prefix,
            TX_KEY_TAIL_LEN,
            after_cursor.is_some(),
            exact_script,
            block_range,
        );
        self.snapshot
            .scan(&iter_start, direction, Some(&prefix), &mut |key, value| {
                let (block_number, tx_index, io_index, io_type) = decode_tx_key_suffix(key)
                    .ok_or_else(|| Error::runtime("invalid watched transaction key"))?;
                if let Some(control) =
                    check_block_range(block_number, direction, exact_script, block_range)
                {
                    return Ok(control);
                }
                let tx_hash = packed::Byte32::from_slice(value)
                    .map_err(|_| Error::runtime("invalid watched transaction hash"))?;
                visitor(IndexedTxEntry {
                    raw_key: key,
                    block_number,
                    tx_index,
                    io_index,
                    io_type,
                    tx_hash,
                })
            })
    }

    /// Return `true` when `(script, script_type)` is indexed at the given
    /// `(block_number, tx_index, io_index, io_type)` position on this snapshot.
    pub fn tx_script_matches(
        &self,
        script: &packed::Script,
        script_type: ScriptType,
        block_number: u64,
        tx_index: u32,
        io_index: u32,
        io_type: CellType,
    ) -> Result<bool> {
        let key = match script_type {
            ScriptType::Lock => {
                Key::TxLockScript(script, block_number, tx_index, io_index, io_type).into_vec()
            }
            ScriptType::Type => {
                Key::TxTypeScript(script, block_number, tx_index, io_index, io_type).into_vec()
            }
        };
        Ok(self.snapshot.get(&key)?.is_some())
    }
}

fn build_script_scan_options(
    scope: &ScriptKey,
    lock_prefix: KeyPrefix,
    type_prefix: KeyPrefix,
    direction: IteratorDirection,
    after_cursor: Option<&[u8]>,
) -> Result<(Vec<u8>, IteratorStart)> {
    let (script, script_type) = scope.decode()?;
    let args_len = script.args().len();
    if args_len > MAX_PREFIX_SEARCH_SIZE {
        return Err(Error::config(format!(
            "search_key.script.args len should be less than {MAX_PREFIX_SEARCH_SIZE}"
        )));
    }
    let mut prefix = vec![match script_type {
        ScriptType::Lock => lock_prefix as u8,
        ScriptType::Type => type_prefix as u8,
    }];
    prefix.extend_from_slice(&extract_raw_data(&script));

    let start = match (direction, after_cursor) {
        (_, Some(cursor)) => IteratorStart::After(cursor.to_vec()),
        (IteratorDirection::Forward, None) => IteratorStart::From(prefix.clone()),
        (IteratorDirection::Reverse, None) => {
            let mut end = Vec::with_capacity(prefix.len() + (MAX_PREFIX_SEARCH_SIZE - args_len));
            end.extend_from_slice(&prefix);
            end.resize(prefix.len() + (MAX_PREFIX_SEARCH_SIZE - args_len), 0xff);
            IteratorStart::From(end)
        }
    };
    Ok((prefix, start))
}

fn narrow_iter_start_for_block_range(
    iter_start: IteratorStart,
    direction: IteratorDirection,
    prefix: &[u8],
    tail_len: usize,
    has_after_cursor: bool,
    exact_script: bool,
    block_range: Option<[u64; 2]>,
) -> IteratorStart {
    let Some([r0, r1]) = block_range else {
        return iter_start;
    };
    if !exact_script || r0 >= r1 {
        return iter_start;
    }
    match direction {
        IteratorDirection::Forward => {
            let mut min_key = Vec::with_capacity(prefix.len() + 8);
            min_key.extend_from_slice(prefix);
            min_key.extend_from_slice(&r0.to_be_bytes());
            if !has_after_cursor {
                return IteratorStart::From(min_key);
            }
            match iter_start {
                IteratorStart::After(cursor) if cursor < min_key => IteratorStart::From(min_key),
                other => other,
            }
        }
        IteratorDirection::Reverse => {
            let mut max_key = Vec::with_capacity(prefix.len() + 8 + tail_len);
            max_key.extend_from_slice(prefix);
            max_key.extend_from_slice(&(r1 - 1).to_be_bytes());
            max_key.resize(prefix.len() + 8 + tail_len, 0xff);
            if !has_after_cursor {
                return IteratorStart::From(max_key);
            }
            match iter_start {
                IteratorStart::After(cursor) if cursor > max_key => IteratorStart::From(max_key),
                other => other,
            }
        }
    }
}

fn check_block_range(
    block_number: u64,
    direction: IteratorDirection,
    exact_script: bool,
    block_range: Option<[u64; 2]>,
) -> Option<ScanControl> {
    let [r0, r1] = block_range?;
    if block_number < r0 {
        if exact_script && direction == IteratorDirection::Reverse {
            Some(ScanControl::Break)
        } else {
            Some(ScanControl::Continue)
        }
    } else if block_number >= r1 {
        if exact_script && direction == IteratorDirection::Forward {
            Some(ScanControl::Break)
        } else {
            Some(ScanControl::Continue)
        }
    } else {
        None
    }
}

impl<S: StorageBackend> StorageEngine<S> {
    /// Open a validated [`QuerySnapshot`] for `scope` (or global scope when `None`).
    ///
    /// - Validates `CHAIN_INDEX_META` (1 key read) and ensures `state == IndexState::Ready`.
    /// - When `allow_capacity_prefix` is `false`: rejects if any pending range reaches the
    ///   queried scope or if the queried script lags behind the accepted tip without certified
    ///   prefix availability.
    /// - When `allow_capacity_prefix` is `true`: allows querying a certified prefix balance
    ///   across all registered scripts matching `scope`'s raw prefix, binding `certified_header`
    ///   to the aligned indexed header rather than fabricating the newer accepted tip.
    pub fn open_query_snapshot(
        &self,
        scope: Option<&ScriptKey>,
        allow_capacity_prefix: bool,
    ) -> Result<QuerySnapshot<'_>> {
        let snap = self.backend.open_read_snapshot()?;
        let meta = require_meta_in_snapshot(snap.as_ref())?;
        let (_, tip_header) = read_last_state_in_snapshot(snap.as_ref()).map_err(|err| {
            Error::canonical_state_rebuild_required(format!(
                "accepted state missing or corrupted: {err}"
            ))
        })?;
        if tip_header.calc_header_hash().as_slice() != meta.accepted_tip_hash.as_slice() {
            return Err(Error::canonical_state_rebuild_required(
                "accepted state and chain index meta disagree",
            ));
        }

        match meta.state {
            IndexState::Repairing { .. } => {
                return Err(Error::canonical_state_repair_pending(
                    REPAIR_IN_PROGRESS_MESSAGE,
                ));
            }
            IndexState::RolledBack if !allow_capacity_prefix => {
                return Err(Error::canonical_state_repair_pending(
                    "watched coverage was rolled back",
                ));
            }
            IndexState::Ready | IndexState::RolledBack => {}
        }

        let pending_ranges = read_pending_ranges_in_snapshot(snap.as_ref())?;
        let certified_header = match (allow_capacity_prefix, scope) {
            (true, Some(scope)) => validate_capacity_prefix_query(
                snap.as_ref(),
                &meta,
                &tip_header,
                scope,
                &pending_ranges,
            )?,
            (false, Some(scope)) => {
                validate_scope_query(snap.as_ref(), &meta, scope, &pending_ranges)?;
                tip_header.clone()
            }
            (_, None) => {
                if ranges_affect_global_index(snap.as_ref(), &meta, &pending_ranges)? {
                    return Err(Error::canonical_state_repair_pending(
                        REPAIR_IN_PROGRESS_MESSAGE,
                    ));
                }
                tip_header.clone()
            }
        };

        Ok(QuerySnapshot {
            snapshot: snap,
            meta,
            tip_header,
            certified_header,
        })
    }

    /// Resolve a canonical transaction against the current accepted chain using one snapshot.
    pub fn canonical_transaction(
        &self,
        tx_hash: &packed::Byte32,
    ) -> Result<Option<CanonicalTransaction>> {
        let snap = self.backend.open_read_snapshot()?;
        let Some(meta) = super::read_meta_opt(snap.as_ref())? else {
            return Ok(None);
        };
        if !last_state_matches_meta(snap.as_ref(), &meta) {
            return Ok(None);
        }
        canonical_transaction_in_snapshot(snap.as_ref(), &meta, tx_hash)
    }

    /// Read canonical inclusion provenance for `tx_hash` (only when still on the accepted chain).
    pub fn tx_provenance(&self, tx_hash: &packed::Byte32) -> Result<Option<CanonicalTxProvenance>> {
        let snap = self.backend.open_read_snapshot()?;
        let Some(meta) = super::read_meta_opt(snap.as_ref())? else {
            return Ok(None);
        };
        if !last_state_matches_meta(snap.as_ref(), &meta) {
            return Ok(None);
        }
        tx_provenance_in_snapshot(snap.as_ref(), &meta, tx_hash)
    }
}

fn last_state_matches_meta(snap: &dyn ReadSnapshot, meta: &ChainIndexMeta) -> bool {
    match read_last_state_in_snapshot(snap) {
        Ok((_, tip_header)) => {
            tip_header.calc_header_hash().as_slice() == meta.accepted_tip_hash.as_slice()
        }
        Err(_) => false,
    }
}

pub(crate) fn tx_provenance_in_snapshot(
    snap: &dyn ReadSnapshot,
    meta: &ChainIndexMeta,
    tx_hash: &packed::Byte32,
) -> Result<Option<CanonicalTxProvenance>> {
    let Some(bytes) = snap.get(&types::canonical_tx_key(tx_hash))? else {
        return Ok(None);
    };
    let prov: CanonicalTxProvenance = types::decode_record(&bytes)?;
    if !prov.verified {
        return Ok(None);
    }
    if prov.block_number > meta.accepted_tip_number
        || (prov.block_number == meta.accepted_tip_number
            && prov.block_hash != meta.accepted_tip_hash)
    {
        return Ok(None);
    }
    if snap
        .get(&types::canonical_member_key(prov.block_number))?
        .as_deref()
        != Some(prov.block_hash.as_slice())
    {
        return Ok(None);
    }
    Ok(Some(prov))
}

pub(crate) fn canonical_transaction_in_snapshot(
    snap: &dyn ReadSnapshot,
    meta: &ChainIndexMeta,
    tx_hash: &packed::Byte32,
) -> Result<Option<CanonicalTransaction>> {
    let Some(prov) = tx_provenance_in_snapshot(snap, meta, tx_hash)? else {
        return Ok(None);
    };
    let block_hash: packed::Byte32 = prov.block_hash.pack();
    let Some(tx_bytes) = snap.get(&Key::TxHash(tx_hash).into_vec())? else {
        return Ok(None);
    };
    let stored_number = tx_bytes
        .get(..8)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_be_bytes)
        .ok_or_else(|| Error::runtime("invalid transaction height"))?;
    let stored_index = tx_bytes
        .get(8..12)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or_else(|| Error::runtime("invalid transaction index"))?;
    let tx = tx_bytes
        .get(12..)
        .and_then(|s| packed::Transaction::from_slice(s).ok())
        .ok_or_else(|| Error::runtime("invalid transaction bytes"))?;
    let header_bytes = snap
        .get(&Key::BlockHash(&block_hash).into_vec())?
        .ok_or_else(|| Error::runtime("missing canonical inclusion header"))?;
    let header = header_bytes
        .get(..packed::Header::TOTAL_SIZE)
        .and_then(|s| packed::Header::from_slice(s).ok())
        .ok_or_else(|| Error::runtime("invalid canonical inclusion header"))?;

    if tx.calc_tx_hash() != *tx_hash
        || stored_number != prov.block_number
        || stored_index != prov.tx_index
        || Unpack::<u64>::unpack(&header.raw().number()) != prov.block_number
        || header.calc_header_hash() != block_hash
    {
        return Err(Error::runtime(
            "inconsistent canonical transaction provenance",
        ));
    }

    Ok(Some(CanonicalTransaction {
        transaction: tx,
        header,
        number: prov.block_number,
        index: prov.tx_index,
    }))
}

fn ranges_affect_global_index(
    snap: &dyn ReadSnapshot,
    meta: &ChainIndexMeta,
    ranges: &[PendingRange],
) -> Result<bool> {
    if ranges.is_empty() {
        return Ok(false);
    }
    let scripts = read_all_watched_scripts_in_snapshot(snap)?;
    let max_cursor = scripts
        .values()
        .map(|s| s.effective_cursor())
        .max()
        .unwrap_or(0);
    for range in ranges {
        if range.start_number <= max_cursor
            || range.matches.iter().any(|m| m.indexed)
            || !pending_range_is_current(snap, meta, range)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_scope_query(
    snap: &dyn ReadSnapshot,
    meta: &ChainIndexMeta,
    scope: &ScriptKey,
    ranges: &[PendingRange],
) -> Result<()> {
    let Some(state) = read_watched_script_in_snapshot(snap, scope)? else {
        if ranges_affect_global_index(snap, meta, ranges)? {
            return Err(Error::canonical_state_repair_pending(
                REPAIR_IN_PROGRESS_MESSAGE,
            ));
        }
        return Ok(());
    };
    let cursor = state.effective_cursor();
    if cursor != meta.accepted_tip_number {
        if !script_prefix_available(snap, meta, &state, ranges)? {
            return Err(Error::canonical_state_repair_pending(
                REPAIR_IN_PROGRESS_MESSAGE,
            ));
        }
        return Ok(());
    }
    // Script is caught up to accepted tip; ensure no current pending range exceeds/overlaps it.
    if ranges.is_empty() {
        return Ok(());
    }
    let scripts = read_all_watched_scripts_in_snapshot(snap)?;
    let diverged = scripts.values().next().is_some_and(|first| {
        scripts
            .values()
            .any(|s| s.effective_cursor() != first.effective_cursor())
    });
    if !diverged {
        if ranges_affect_global_index(snap, meta, ranges)? {
            return Err(Error::canonical_state_repair_pending(
                REPAIR_IN_PROGRESS_MESSAGE,
            ));
        }
        return Ok(());
    }
    for range in ranges {
        if !pending_range_is_current(snap, meta, range)? || range.end_number()? > cursor {
            return Err(Error::canonical_state_repair_pending(
                REPAIR_IN_PROGRESS_MESSAGE,
            ));
        }
    }
    Ok(())
}

fn script_prefix_available(
    snap: &dyn ReadSnapshot,
    meta: &ChainIndexMeta,
    state: &WatchedScriptState,
    ranges: &[PendingRange],
) -> Result<bool> {
    let cursor = state.effective_cursor();
    if cursor >= meta.accepted_tip_number || state.start_block > cursor {
        return Ok(false);
    }
    for range in ranges {
        if range.start_number <= cursor
            || range.matches.iter().any(|m| m.indexed)
            || !pending_range_is_current(snap, meta, range)?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn validate_capacity_prefix_query(
    snap: &dyn ReadSnapshot,
    meta: &ChainIndexMeta,
    tip_header: &packed::Header,
    scope: &ScriptKey,
    ranges: &[PendingRange],
) -> Result<packed::Header> {
    let (query_script, query_type) = scope.decode()?;
    let raw_prefix = extract_raw_data(&query_script);
    let all_scripts = read_all_watched_scripts_in_snapshot(snap)?;

    let mut common_height: Option<u64> = None;
    let mut matched_exact_scope: Option<(&ScriptKey, &WatchedScriptState)> = None;
    let mut found_any = false;

    for (registered_scope, state) in &all_scripts {
        let (reg_script, reg_type) = registered_scope.decode()?;
        if reg_type != query_type {
            continue;
        }
        if !extract_raw_data(&reg_script).starts_with(&raw_prefix) {
            continue;
        }
        found_any = true;
        if registered_scope == scope {
            matched_exact_scope = Some((registered_scope, state));
        }
        let cursor = state.effective_cursor();
        if common_height.is_some_and(|h| h != cursor) {
            return Err(Error::canonical_state_repair_pending(
                REPAIR_IN_PROGRESS_MESSAGE,
            ));
        }
        if cursor == meta.accepted_tip_number {
            validate_scope_query(snap, meta, registered_scope, ranges)?;
        } else if !script_prefix_available(snap, meta, state, ranges)? {
            return Err(Error::canonical_state_repair_pending(
                REPAIR_IN_PROGRESS_MESSAGE,
            ));
        }
        common_height = Some(cursor);
    }

    if !found_any {
        if ranges_affect_global_index(snap, meta, ranges)? {
            return Err(Error::canonical_state_repair_pending(
                REPAIR_IN_PROGRESS_MESSAGE,
            ));
        }
        return Ok(tip_header.clone());
    }

    let height = common_height.unwrap_or(0);
    if height == meta.accepted_tip_number {
        return Ok(tip_header.clone());
    }
    indexed_header_at_or_before_in_snapshot(
        snap,
        meta,
        height,
        matched_exact_scope.map(|(s, st)| (s, st.start_block)),
    )
}

fn indexed_header_at_or_before_in_snapshot(
    snap: &dyn ReadSnapshot,
    meta: &ChainIndexMeta,
    number: u64,
    exact_scope: Option<(&ScriptKey, u64)>,
) -> Result<packed::Header> {
    let prefix = [KeyPrefix::BlockNumber as u8];
    let start = IteratorStart::From(Key::BlockNumber(number).into_vec());
    let mut found_hash: Option<packed::Byte32> = None;
    snap.scan(
        &start,
        IteratorDirection::Reverse,
        Some(&prefix),
        &mut |key, value| {
            let height = key
                .get(1..)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_be_bytes)
                .ok_or_else(|| Error::runtime("invalid block number index key"))?;
            if height <= number {
                found_hash = Some(
                    packed::Byte32::from_slice(value)
                        .map_err(|_| Error::runtime("invalid indexed block hash"))?,
                );
                return Ok(ScanControl::Break);
            }
            Ok(ScanControl::Continue)
        },
    )?;

    let hash = found_hash
        .ok_or_else(|| Error::canonical_state_retry("indexed header is not available"))?;
    let header_bytes = snap
        .get(&Key::BlockHash(&hash).into_vec())?
        .ok_or_else(|| Error::canonical_state_retry("indexed header is not available"))?;
    let header = header_bytes
        .get(..packed::Header::TOTAL_SIZE)
        .and_then(|s| packed::Header::from_slice(s).ok())
        .ok_or_else(|| Error::runtime("invalid indexed header"))?;
    let header_number: u64 = header.raw().number().unpack();
    if header.calc_header_hash() != hash
        || header_number > number
        || !anchor_current_in_snapshot(snap, meta, &header)?
    {
        return Err(Error::canonical_state_retry(
            "indexed header is not current",
        ));
    }

    if let Some((scope, start_block)) = exact_scope {
        if header_number < start_block {
            return Err(Error::canonical_state_retry(
                "indexed header predates watched registration",
            ));
        }
        if header_number < number
            && has_indexed_activity_after_in_snapshot(snap, scope, header_number, number)?
        {
            return Err(Error::canonical_state_retry(
                "indexed header does not cover the watched prefix",
            ));
        }
    } else if header_number < number {
        return Err(Error::canonical_state_retry(
            "indexed header is not available",
        ));
    }

    Ok(header)
}

fn has_indexed_activity_after_in_snapshot(
    snap: &dyn ReadSnapshot,
    scope: &ScriptKey,
    after: u64,
    through: u64,
) -> Result<bool> {
    let (script, script_type) = scope.decode()?;
    let mut prefix = vec![match script_type {
        ScriptType::Lock => KeyPrefix::TxLockScript as u8,
        ScriptType::Type => KeyPrefix::TxTypeScript as u8,
    }];
    prefix.extend_from_slice(&extract_raw_data(&script));
    let next_block = after
        .checked_add(1)
        .ok_or_else(|| Error::runtime("indexed height overflow"))?;
    let mut start = prefix.clone();
    start.extend_from_slice(&next_block.to_be_bytes());
    let expected_len = prefix.len() + 17;

    let mut found = false;
    snap.scan(
        &IteratorStart::From(start),
        IteratorDirection::Forward,
        Some(&prefix),
        &mut |key, _value| {
            if key.len() != expected_len {
                return Ok(ScanControl::Continue);
            }
            let height = u64::from_be_bytes(
                key[prefix.len()..prefix.len() + 8]
                    .try_into()
                    .map_err(|_| Error::runtime("invalid tx history block number"))?,
            );
            if height <= through {
                found = true;
                return Ok(ScanControl::Break);
            }
            Ok(ScanControl::Break)
        },
    )?;
    Ok(found)
}
