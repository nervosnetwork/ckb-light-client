//! Internal snapshot readers, batch writers, and shared persistence helpers for [`super::StorageEngine`].

use std::collections::{BTreeMap, HashMap, HashSet};

use ckb_types::{
    core::HeaderView,
    packed,
    prelude::{Builder, Entity, PackVec, Unpack},
    U256,
};

use super::{
    indexing, types, CanonicalTxProvenance, ChainIndexMeta, PendingRange, ScriptKey,
    WatchedScriptState, CHAIN_INDEX_FORMAT_VERSION,
};
use crate::{
    error::{Error, Result},
    storage::{
        BatchWriter, IteratorDirection, IteratorStart, Key, ReadSnapshot, ScanControl, ScriptType,
        GENESIS_BLOCK_KEY, LAST_N_HEADERS_KEY, LAST_STATE_KEY, MIN_FILTERED_BLOCK_NUMBER,
    },
};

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

pub(crate) fn parse_recent_window(window: &[u8]) -> Result<Vec<(u64, packed::Byte32)>> {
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
    Ok(parsed)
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
    Ok(Some(parse_recent_window(&window)?))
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

/// Index genesis block outputs and intra-genesis spends for the given scripts.
pub(crate) fn index_genesis_block_rows_for_scripts<B: BatchWriter>(
    batch: &mut B,
    block: &packed::Block,
    target_scripts: &[(ScriptKey, packed::Script, ScriptType)],
) -> Result<()> {
    let eligible_scripts: HashSet<(packed::Script, ScriptType)> = target_scripts
        .iter()
        .map(|(_, script, script_type)| {
            let st = match script_type {
                ScriptType::Lock => ScriptType::Lock,
                ScriptType::Type => ScriptType::Type,
            };
            (script.clone(), st)
        })
        .collect();
    let matched_any =
        indexing::write_block_derived_rows(batch, block, &eligible_scripts, &HashMap::new())?;
    if matched_any {
        write_canonical_member(batch, &block.header());
    }
    Ok(())
}
