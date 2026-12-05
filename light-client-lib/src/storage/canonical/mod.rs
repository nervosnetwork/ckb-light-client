//! Sparse accepted-chain membership, separate from historical bytes/height caches.
//! Writers are trusted local code; this is not an authenticated database format.
//! Proof anchor checks and commits require the existing single accepting protocol
//! handler. They are synchronous and do not form a database compare-and-swap.
//! Acceptance and watched indexing also share the matched-block write lock.
use ckb_types::{
    core::HeaderView,
    packed,
    prelude::{Entity, IntoHeaderView, Unpack},
    U256,
};

use super::{
    extract_raw_data, BatchWriter, HeaderWithExtension, IteratorDirection, IteratorStart, Key,
    KeyPrefix, StorageBackend, Value, LAST_STATE_KEY,
};
use crate::error::{Error, Result};

pub(crate) mod coverage;
mod ordinals;
pub(crate) use ordinals::{
    needs_ordinal_body, ordinal_bodies, queue_ordinal_body, recover_ordinals,
};
mod recovery;
pub(crate) use recovery::{accept_with_rollback, complete_repair, recover, register};

const ASSOCIATION: &str = "TX_BLOCK_V1:";
const MEMBERS: &str = "CHAIN_BLOCK_V1:";
const CONTEXT: &str = "CHAIN_CONTEXT_V1";
const TRANSITION: &str = "CHAIN_TRANSITION_V1";
pub(super) const INDEX_UNCERTAIN: &str = "INDEX_UNCERTAIN_V1";
const INDEX_FORMAT: &str = "INDEX_ASSOCIATIONS_V1";
const RECOVERY_FORMAT: &str = "INDEX_RECOVERY_V2";
const INDEX_WRITING: &str = "INDEX_WRITING_V1";
pub(super) const INDEX_WRITING_BLOCK: u8 = 1;
pub(super) const INDEX_WRITING_REGISTRATION: u8 = 2;
const INDEX_REVISION: &str = "INDEX_REVISION_V1";
const UNVERIFIED_INDEX_MESSAGE: &str =
    "watched index coverage is unverified; resume in-place repair before querying";
const REPAIR_IN_PROGRESS_MESSAGE: &str = "watched coverage is being reindexed in place";

fn meta(name: &str) -> Vec<u8> {
    Key::Meta(name).into_vec()
}

pub(crate) fn initialize_index_format<B: BatchWriter>(batch: &mut B) {
    batch.put(&meta(INDEX_FORMAT), &[1]);
    batch.put(&meta(RECOVERY_FORMAT), &[2]);
}
pub(crate) fn association_key(hash: &packed::Byte32) -> Vec<u8> {
    let mut key = meta(ASSOCIATION);
    key.extend_from_slice(hash.as_slice());
    key
}
pub(crate) fn member_key(number: u64) -> Vec<u8> {
    let mut key = meta(MEMBERS);
    key.extend_from_slice(&number.to_be_bytes());
    key
}
pub(crate) fn bind<B: BatchWriter>(
    batch: &mut B,
    tx: &packed::Transaction,
    header: &packed::Header,
    verified: bool,
    index: u32,
) {
    let mut value = vec![u8::from(verified)];
    value.extend_from_slice(&Unpack::<u64>::unpack(&header.raw().number()).to_be_bytes());
    value.extend_from_slice(&index.to_be_bytes());
    value.extend_from_slice(header.calc_header_hash().as_slice());
    batch.put(&association_key(&tx.calc_tx_hash()), &value);
}
pub(crate) fn member<B: BatchWriter>(batch: &mut B, header: &packed::Header) {
    batch.put(
        &member_key(header.raw().number().unpack()),
        header.calc_header_hash().as_slice(),
    );
}
fn parse_tip(bytes: Option<&[u8]>) -> Option<HeaderView> {
    packed::Header::from_slice(bytes?.get(32..)?)
        .ok()
        .map(|h| h.into_view())
}
pub(crate) fn extends(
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

/// Return the accepted recent-header window only when it was written with this
/// exact accepted tip and is still bound to that tip by the canonical context.
pub(crate) fn accepted_recent_window<S: StorageBackend + ?Sized>(
    storage: &S,
    expected_tip: &packed::Header,
) -> Result<Option<Vec<(u64, packed::Byte32)>>> {
    if storage.get(meta(TRANSITION))?.is_some() {
        return Ok(None);
    }
    let Some(last_state) = storage.get(meta(LAST_STATE_KEY))? else {
        return Ok(None);
    };
    let Some(tip) = parse_tip(Some(&last_state)) else {
        return Ok(None);
    };
    if tip.data().as_slice() != expected_tip.as_slice()
        || storage.get(meta(CONTEXT))?.as_deref() != Some(tip.hash().as_slice())
    {
        return Ok(None);
    }
    let Some(window) = storage.get(meta(super::LAST_N_HEADERS_KEY))? else {
        return Ok(None);
    };
    if window.len() % 40 != 0 {
        return Ok(None);
    }
    let mut parsed = Vec::with_capacity(window.len() / 40);
    for row in window.chunks_exact(40) {
        let number = u64::from_le_bytes(row[..8].try_into().expect("eight-byte height"));
        let Ok(hash) = packed::Byte32::from_slice(&row[8..]) else {
            return Ok(None);
        };
        if parsed
            .last()
            .is_some_and(|(previous, _): &(u64, packed::Byte32)| {
                previous.checked_add(1) != Some(number)
            })
        {
            return Ok(None);
        }
        parsed.push((number, hash));
    }
    if parsed
        .last()
        .is_some_and(|(number, _)| number.checked_add(1) != Some(tip.number()))
    {
        return Ok(None);
    }
    let parent_hash = tip.parent_hash();
    if parsed.last().is_some_and(|(_, hash)| hash != &parent_hash) {
        return Ok(None);
    }
    Ok(Some(parsed))
}

pub(crate) fn invalidate<S: StorageBackend + ?Sized>(
    storage: &S,
    batch: &mut S::Batch,
    from: u64,
) -> Result<()> {
    let prefix = meta(MEMBERS);
    let rows = storage.try_collect_iterator(
        IteratorStart::From(member_key(from.max(1))),
        IteratorDirection::Forward,
        Box::new(move |key| key.starts_with(&prefix)),
        Box::new(|_, value| Some(value.to_vec())),
        usize::MAX,
    )?;
    for row in rows {
        batch.delete(&row.key);
    }
    Ok(())
}
pub(crate) fn update_state<S: StorageBackend + ?Sized>(
    storage: &S,
    work: &U256,
    tip: &packed::Header,
    recent: &[HeaderView],
    fork: Option<u64>,
) -> Result<()> {
    let old = storage.get(meta(LAST_STATE_KEY))?;
    let previous = parse_tip(old.as_deref());
    if old.is_some() && previous.is_none() {
        return Err(Error::runtime("invalid previous accepted state"));
    }
    // A legacy/crash-mismatched recent window cannot authenticate a fork prefix.
    // Only windows atomically bound to the previous accepted header may retain it.
    let context = storage.get(meta(CONTEXT))?;
    let fork = fork.filter(|_| {
        previous
            .as_ref()
            .is_some_and(|header| context.as_deref() == Some(header.hash().as_slice()))
    });
    let interrupted = storage.get(meta(TRANSITION))?.is_some();
    let uncertain = (interrupted
        || previous
            .as_ref()
            .is_some_and(|old| old.number() > 0 && !extends(&old.data(), tip, recent)))
        && fork.is_none();
    let mut batch = storage.batch();
    if let Some(fork) = fork {
        // The continuity-proof path supplies the exact previous tip as its
        // retained prefix. It is a proven extension even beyond the window.
        if !interrupted && previous.as_ref().is_some_and(|old| fork == old.number()) {
            coverage::advance_anchors(storage, &mut batch, tip)?;
        }
        invalidate(storage, &mut batch, fork.saturating_add(1))?;
        if storage.get(meta(INDEX_WRITING))?.is_some()
            && previous.as_ref().is_some_and(|old| fork < old.number())
        {
            // The old cursor cannot describe partially indexed writes after a crash.
            batch.put(&meta(INDEX_UNCERTAIN), &[1]);
        }
    } else if uncertain {
        invalidate(storage, &mut batch, 1)?;
        batch.put(&meta(INDEX_UNCERTAIN), &[1]);
    } else {
        coverage::advance_anchors(storage, &mut batch, tip)?;
    }
    super::storage_trait::write_last_state(&mut batch, work, tip, recent);
    batch.put(&meta(CONTEXT), tip.calc_header_hash().as_slice());
    batch.delete(&meta(TRANSITION));
    recovery::finish_acceptance_journal(&mut batch);
    batch.commit()
}

/// An old response is usable only if its actual anchor is still known on our chain.
/// A hash in the atomically bound verified recent window is sufficient; height alone is not.
pub(crate) fn anchor_current<S: StorageBackend + ?Sized>(
    storage: &S,
    anchor: &packed::Header,
) -> Result<bool> {
    let rows = storage.get_many(&[
        meta(LAST_STATE_KEY),
        meta(super::LAST_N_HEADERS_KEY),
        meta(CONTEXT),
        meta(TRANSITION),
        member_key(anchor.raw().number().unpack()),
    ])?;
    if rows.len() != 5 {
        return Err(Error::runtime("incomplete chain snapshot"));
    }
    if rows[3].is_some() {
        return Ok(false);
    }
    let tip =
        parse_tip(rows[0].as_deref()).ok_or_else(|| Error::runtime("invalid accepted state"))?;
    if rows[2]
        .as_deref()
        .is_some_and(|context| context != tip.hash().as_slice())
    {
        return Err(Error::runtime("accepted state and chain context disagree"));
    }
    let hash = anchor.calc_header_hash();
    if hash == tip.hash() {
        return Ok(true);
    }
    if rows[4].as_deref() == Some(hash.as_slice()) {
        return Ok(true);
    }
    if rows[2].as_deref() != Some(tip.hash().as_slice()) {
        return Ok(false);
    }
    let Some(window) = rows[1].as_deref() else {
        return Ok(false);
    };
    if window.len() % 40 != 0 {
        return Err(Error::runtime("invalid recent window"));
    }
    let number: u64 = anchor.raw().number().unpack();
    Ok(window
        .chunks_exact(40)
        .any(|row| row[..8] == number.to_le_bytes() && &row[8..] == hash.as_slice()))
}

pub(crate) fn store_proved_header<S: StorageBackend + ?Sized>(
    storage: &S,
    hwe: &HeaderWithExtension,
    anchor: &packed::Header,
) -> Result<()> {
    if !anchor_current(storage, anchor)? {
        return Err(Error::runtime("obsolete proof anchor"));
    }
    let mut batch = storage.batch();
    batch.put(
        &Key::BlockHash(&hwe.header.calc_header_hash()).into_vec(),
        &Vec::<u8>::from(Value::HeaderWithExtension(hwe)),
    );
    // Preserve the legacy availability cache; canonical readers never trust it.
    batch.put(
        &Key::BlockNumber(hwe.header.raw().number().unpack()).into_vec(),
        hwe.header.calc_header_hash().as_slice(),
    );
    member(&mut batch, &hwe.header);
    batch.commit()
}
pub(crate) fn store_proved_transaction<S: StorageBackend + ?Sized>(
    storage: &S,
    tx: &packed::Transaction,
    index: u32,
    hwe: &HeaderWithExtension,
    anchor: &packed::Header,
) -> Result<()> {
    if !anchor_current(storage, anchor)? {
        return Err(Error::runtime("obsolete proof anchor"));
    }
    // A proof can refresh membership without discarding a body-established ordinal.
    let index = if index == u32::MAX {
        transaction(storage, &tx.calc_tx_hash())?
            .filter(|old| old.header.calc_header_hash() == hwe.header.calc_header_hash())
            .map_or(index, |old| old.index)
    } else {
        index
    };
    let mut batch = storage.batch();
    batch.put(
        &Key::TxHash(&tx.calc_tx_hash()).into_vec(),
        &Vec::<u8>::from(Value::Transaction(
            hwe.header.raw().number().unpack(),
            index,
            tx,
        )),
    );
    batch.put(
        &Key::BlockHash(&hwe.header.calc_header_hash()).into_vec(),
        &Vec::<u8>::from(Value::HeaderWithExtension(hwe)),
    );
    batch.put(
        &Key::BlockNumber(hwe.header.raw().number().unpack()).into_vec(),
        hwe.header.calc_header_hash().as_slice(),
    );
    bind(&mut batch, tx, &hwe.header, true, index);
    member(&mut batch, &hwe.header);
    batch.commit()
}

// Witness bytes are not independently authenticated by a transaction inclusion proof.
// Classify cellbase from its included raw input, not the optional witness vector.
pub(crate) fn resolver_index(tx: &packed::Transaction, index: u32) -> u32 {
    if index == u32::MAX
        && tx.raw().inputs().len() == 1
        && tx
            .raw()
            .inputs()
            .get(0)
            .expect("one input")
            .previous_output()
            .is_null()
    {
        0
    } else {
        index
    }
}

pub(crate) struct CanonicalTransaction {
    pub transaction: packed::Transaction,
    pub header: packed::Header,
    pub number: u64,
    pub index: u32,
}

pub(crate) fn historical_transaction<S: StorageBackend + ?Sized>(
    storage: &S,
    hash: &packed::Byte32,
) -> Result<Option<(u64, u32, packed::Transaction)>> {
    let Some(bytes) = storage.get(Key::TxHash(hash).into_vec())? else {
        return Ok(None);
    };
    let number = bytes
        .get(..8)
        .and_then(|n| n.try_into().ok())
        .map(u64::from_be_bytes)
        .ok_or_else(|| Error::runtime("invalid historical transaction height"))?;
    let index = bytes
        .get(8..12)
        .and_then(|n| n.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or_else(|| Error::runtime("invalid historical transaction position"))?;
    let tx = bytes
        .get(12..)
        .and_then(|b| packed::Transaction::from_slice(b).ok())
        .filter(|tx| tx.calc_tx_hash() == *hash)
        .ok_or_else(|| Error::runtime("invalid historical transaction bytes"))?;
    Ok(Some((number, index, tx)))
}
pub(crate) fn transaction<S: StorageBackend + ?Sized>(
    storage: &S,
    hash: &packed::Byte32,
) -> Result<Option<CanonicalTransaction>> {
    // Retry local key-selection races before treating membership as unavailable.
    for _ in 0..3 {
        let key = association_key(hash);
        let preview = storage.get(key.clone())?;
        let Some(binding) = preview.as_deref().filter(|v| v.len() == 45 && v[0] == 1) else {
            return Ok(None);
        };
        let number = u64::from_be_bytes(binding[1..9].try_into().expect("checked length"));
        let block_hash = packed::Byte32::from_slice(&binding[13..])
            .map_err(|_| Error::runtime("invalid inclusion hash"))?;
        let rows = storage.get_many(&[
            Key::TxHash(hash).into_vec(),
            key,
            member_key(number),
            Key::BlockHash(&block_hash).into_vec(),
            meta(TRANSITION),
            meta(LAST_STATE_KEY),
            meta(CONTEXT),
        ])?;
        if rows.len() != 7 {
            return Err(Error::runtime("incomplete transaction snapshot"));
        }
        if rows[1] != preview {
            continue;
        }
        if rows[4].is_some() || rows[2].as_deref() != Some(block_hash.as_slice()) {
            return Ok(None);
        }
        let accepted = parse_tip(rows[5].as_deref())
            .ok_or_else(|| Error::runtime("invalid accepted state in transaction snapshot"))?;
        if rows[6]
            .as_deref()
            .is_some_and(|context| context != accepted.hash().as_slice())
        {
            return Err(Error::runtime("accepted state and chain context disagree"));
        }
        if number > accepted.number()
            || (number == accepted.number() && block_hash != accepted.hash())
        {
            return Err(Error::runtime("inclusion is above accepted state"));
        }
        let Some(bytes) = rows[0].as_deref() else {
            return Ok(None);
        };
        let stored_number = bytes
            .get(..8)
            .and_then(|v| v.try_into().ok())
            .map(u64::from_be_bytes)
            .ok_or_else(|| Error::runtime("invalid transaction height"))?;
        let index = bytes
            .get(8..12)
            .and_then(|v| v.try_into().ok())
            .map(u32::from_be_bytes)
            .ok_or_else(|| Error::runtime("invalid transaction index"))?;
        let tx = bytes
            .get(12..)
            .and_then(|v| packed::Transaction::from_slice(v).ok())
            .ok_or_else(|| Error::runtime("invalid transaction bytes"))?;
        let header = rows[3]
            .as_deref()
            .and_then(|v| v.get(..packed::Header::TOTAL_SIZE))
            .and_then(|v| packed::Header::from_slice(v).ok())
            .ok_or_else(|| Error::runtime("invalid inclusion header"))?;
        if tx.calc_tx_hash() != *hash
            || stored_number != number
            || binding[9..13] != index.to_be_bytes()
            || Unpack::<u64>::unpack(&header.raw().number()) != number
            || header.calc_header_hash() != block_hash
        {
            return Err(Error::runtime("inconsistent transaction association"));
        }
        return Ok(Some(CanonicalTransaction {
            transaction: tx,
            header,
            number,
            index,
        }));
    }
    Err(Error::canonical_state_retry(
        "transaction observation changed",
    ))
}
pub(crate) fn indexed_transaction<S: StorageBackend + ?Sized>(
    storage: &S,
    hash: &packed::Byte32,
    number: u64,
    index: u32,
) -> Result<packed::Transaction> {
    let tx = transaction(storage, hash)?.ok_or_else(|| {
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
pub(crate) fn index_ready<S: StorageBackend + ?Sized>(storage: &S) -> Result<()> {
    let rows = storage.get_many(&[meta(TRANSITION), meta(INDEX_UNCERTAIN), meta(INDEX_WRITING)])?;
    let uncertainty = rows.get(1).and_then(Option::as_deref);
    if rows.len() != 3
        || rows[0].is_some()
        || (uncertainty.is_some() && uncertainty != Some(&[2]))
        || rows[2].as_deref() == Some(&[INDEX_WRITING_REGISTRATION])
    {
        return Err(Error::canonical_state_rebuild_required(
            "watched index interrupted or chain continuity unknown; resume in-place repair before querying",
        ));
    }
    Ok(())
}

pub(crate) fn mark_legacy_rollback<S: StorageBackend + ?Sized>(
    storage: &S,
    batch: &mut S::Batch,
) -> Result<()> {
    if storage.get(meta(recovery::ACCEPT))?.is_none()
        && storage.get(meta(TRANSITION))?.is_none()
        && !recovery::repair_pending(storage)?
    {
        batch.put(&meta(INDEX_UNCERTAIN), &[2]);
    }
    Ok(())
}
#[cfg(test)]
pub(crate) fn query_context<S: StorageBackend + ?Sized>(storage: &S) -> Result<Vec<u8>> {
    query_context_inner(storage, None, false)
}

pub(crate) fn query_context_for<S: StorageBackend + ?Sized>(
    storage: &S,
    scope: &[u8],
) -> Result<Vec<u8>> {
    query_context_inner(storage, Some(scope), false)
}

pub(crate) fn query_context_for_capacity<S: StorageBackend + ?Sized>(
    storage: &S,
    scope: &[u8],
) -> Result<Vec<u8>> {
    query_context_inner(storage, Some(scope), true)
}

fn has_pending_matched_blocks<S: StorageBackend + ?Sized>(storage: &S) -> Result<bool> {
    let prefix = meta(super::MATCHED_FILTER_BLOCKS_KEY);
    let select = prefix.clone();
    let rows = storage.try_collect_iterator(
        IteratorStart::From(prefix),
        IteratorDirection::Forward,
        Box::new(move |key| key.starts_with(&select)),
        Box::new(|_, _| Some(Vec::new())),
        1,
    )?;
    Ok(!rows.is_empty())
}

fn is_active_block_write<S: StorageBackend + ?Sized>(
    storage: &S,
    expected_revision: Option<&[u8]>,
) -> Result<bool> {
    if has_pending_matched_blocks(storage)? {
        return Ok(true);
    }
    // `finish_index` atomically clears `INDEX_WRITING_V1`, removes the completed
    // `MATCHED_BLOCKS` range, and increments `INDEX_REVISION_V1`. Re-check both
    // markers so a commit landing between the snapshot and range scan is still
    // classified as transient rather than stranded.
    let rows = storage.get_many(&[meta(INDEX_WRITING), meta(INDEX_REVISION)])?;
    let Ok([writing, revision]): std::result::Result<[Option<Vec<u8>>; 2], _> = rows.try_into()
    else {
        return Ok(false);
    };
    Ok(writing.as_deref() != Some(&[INDEX_WRITING_BLOCK])
        || revision.as_deref() != expected_revision)
}

fn query_context_inner<S: StorageBackend + ?Sized>(
    storage: &S,
    scope: Option<&[u8]>,
    allow_capacity_prefix: bool,
) -> Result<Vec<u8>> {
    let rows = storage.get_many(&[
        meta(LAST_STATE_KEY),
        meta(TRANSITION),
        meta(INDEX_UNCERTAIN),
        meta(INDEX_FORMAT),
        meta(INDEX_WRITING),
        meta(INDEX_REVISION),
        meta(CONTEXT),
        meta(RECOVERY_FORMAT),
        meta(recovery::REGISTRATION),
        meta(recovery::REPAIR),
    ])?;
    let Ok(
        [last_state, transition, index_uncertain, index_format, index_writing, index_revision, context, recovery_format, registration, repair],
    ): std::result::Result<[Option<Vec<u8>>; 10], _> = rows.try_into()
    else {
        return Err(Error::canonical_state_rebuild_required(
            UNVERIFIED_INDEX_MESSAGE,
        ));
    };
    let legacy_rollback = index_uncertain.as_deref() == Some(&[2]);
    let writing_marker = index_writing.as_deref();
    let registration_pending = registration.is_some();
    let repair_pending = repair.is_some();
    // `recovery::initialize_repair` deliberately deletes both format markers while
    // `INDEX_REPAIR_V2` is active and restores them atomically in `complete_repair`.
    let repair_cleared_format =
        repair_pending && index_format.is_none() && recovery_format.is_none();
    let format_unverified = !repair_cleared_format
        && (index_format.as_deref() != Some(&[1]) || recovery_format.as_deref() != Some(&[2]));
    let unrecoverable_write = match writing_marker {
        None | Some(&[INDEX_WRITING_BLOCK]) => false,
        Some(&[INDEX_WRITING_REGISTRATION]) => !registration_pending,
        Some(_) => true,
    };
    if transition.is_some()
        || (index_uncertain.is_some() && !(allow_capacity_prefix && legacy_rollback))
        || format_unverified
        || unrecoverable_write
    {
        return Err(Error::canonical_state_rebuild_required(
            UNVERIFIED_INDEX_MESSAGE,
        ));
    }
    let mut state = last_state.ok_or_else(|| Error::runtime("missing accepted state"))?;
    let tip = parse_tip(Some(&state)).ok_or_else(|| Error::runtime("invalid accepted state"))?;
    if context
        .as_deref()
        .is_some_and(|context| context != tip.hash().as_slice())
    {
        return Err(Error::runtime("accepted state and chain context disagree"));
    }
    if repair_pending {
        return Err(Error::canonical_state_repair_pending(
            REPAIR_IN_PROGRESS_MESSAGE,
        ));
    }
    match writing_marker {
        Some(&[INDEX_WRITING_BLOCK]) => {
            if is_active_block_write(storage, index_revision.as_deref())? {
                return Err(Error::canonical_state_retry(
                    "watched index write in progress; retry query after commit",
                ));
            }
            return Err(Error::canonical_state_rebuild_required(
                UNVERIFIED_INDEX_MESSAGE,
            ));
        }
        Some(&[INDEX_WRITING_REGISTRATION]) => {
            return Err(Error::canonical_state_retry(
                "watched script registration in progress; retry query after commit",
            ));
        }
        Some(_) => {
            return Err(Error::canonical_state_rebuild_required(
                UNVERIFIED_INDEX_MESSAGE,
            ));
        }
        None => {}
    }
    if legacy_rollback && !allow_capacity_prefix {
        return Err(Error::canonical_state_repair_pending(
            "watched coverage was rolled back",
        ));
    }
    let affects_scope = match scope {
        Some(scope) => coverage::affects_scope(storage, scope, tip.number())?,
        None => coverage::affects_index(storage)?,
    };
    let affected = match (allow_capacity_prefix, scope) {
        (true, Some(scope)) => !coverage::prefix_query_available(storage, scope, tip.number())?,
        _ => affects_scope,
    };
    if affected {
        return Err(Error::canonical_state_repair_pending(
            REPAIR_IN_PROGRESS_MESSAGE,
        ));
    }
    if let Some(revision) = &index_revision {
        state.extend_from_slice(revision);
    }
    if let Some(scope) = scope {
        state.extend_from_slice(&(scope.len() as u64).to_be_bytes());
        state.extend_from_slice(scope);
        match coverage::script_cursor(storage, scope)? {
            Some(cursor) => {
                state.push(1);
                state.extend_from_slice(&cursor.to_be_bytes());
            }
            None => state.push(0),
        }
    }
    Ok(state)
}
#[cfg(test)]
pub(crate) fn check_query_context<S: StorageBackend + ?Sized>(
    storage: &S,
    context: &[u8],
) -> Result<()> {
    if query_context(storage)? != context {
        return Err(Error::canonical_state_retry(
            "chain or watched index changed during query",
        ));
    }
    Ok(())
}

pub(crate) fn check_query_context_for<S: StorageBackend + ?Sized>(
    storage: &S,
    context: &[u8],
    scope: &[u8],
) -> Result<()> {
    if query_context_for(storage, scope)? != context {
        return Err(Error::canonical_state_retry(
            "chain or watched index changed during query",
        ));
    }
    Ok(())
}

pub(crate) fn check_query_context_for_capacity<S: StorageBackend + ?Sized>(
    storage: &S,
    context: &[u8],
    scope: &[u8],
) -> Result<()> {
    if query_context_for_capacity(storage, scope)? != context {
        return Err(Error::canonical_state_retry(
            "chain or watched index changed during query",
        ));
    }
    Ok(())
}

/// Forward-work availability must not label a certified-prefix balance with the
/// newer accepted tip. Without a common cursor and authenticated header, retain
/// the conservative capacity-query fence rather than fabricate snapshot metadata.
pub(crate) fn forward_capacity_header<S: StorageBackend + ?Sized>(
    storage: &S,
    accepted: packed::Header,
) -> Result<packed::Header> {
    if !coverage::pending(storage)? {
        return Ok(accepted);
    }
    let prefix = meta(super::FILTER_SCRIPTS_KEY);
    let select = prefix.clone();
    let mut cursor = None;
    for row in storage.try_collect_iterator(
        IteratorStart::From(prefix),
        IteratorDirection::Forward,
        Box::new(move |key| key.starts_with(&select)),
        Box::new(|_, value| Some(value.to_vec())),
        usize::MAX,
    )? {
        let number = row
            .value
            .as_slice()
            .try_into()
            .map(u64::from_be_bytes)
            .map_err(|_| Error::runtime("invalid watched cursor"))?;
        if cursor.is_some_and(|old| old != number) {
            return Err(Error::canonical_state_retry(
                "capacity cursors are not aligned",
            ));
        }
        cursor = Some(number);
    }
    let number = cursor.unwrap_or(0);
    if number == Unpack::<u64>::unpack(&accepted.raw().number()) {
        return Ok(accepted);
    }
    indexed_header_at_or_before(storage, number, None)
}

fn indexed_header_at_or_before<S: StorageBackend + ?Sized>(
    storage: &S,
    number: u64,
    scope: Option<&[u8]>,
) -> Result<packed::Header> {
    let key = Key::BlockNumber(number).into_vec();
    let prefix = vec![KeyPrefix::BlockNumber as u8];
    let select = prefix.clone();
    let rows = storage.try_collect_iterator(
        IteratorStart::From(key),
        IteratorDirection::Reverse,
        Box::new(move |key| key.starts_with(&select)),
        Box::new(move |key, value| {
            let height = key
                .get(1..)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_be_bytes)?;
            (height <= number).then(|| value.to_vec())
        }),
        1,
    )?;
    let hash = rows
        .first()
        .map(|row| packed::Byte32::from_slice(&row.value))
        .transpose()
        .map_err(|_| Error::runtime("invalid indexed block hash"))?
        .ok_or_else(|| Error::canonical_state_retry("indexed header is not available"))?;
    let bytes = storage
        .get(Key::BlockHash(&hash).into_vec())?
        .ok_or_else(|| Error::canonical_state_retry("indexed header is not available"))?;
    let header = bytes
        .get(..packed::Header::TOTAL_SIZE)
        .and_then(|bytes| packed::Header::from_slice(bytes).ok())
        .ok_or_else(|| Error::runtime("invalid indexed header"))?;
    let header_number = Unpack::<u64>::unpack(&header.raw().number());
    if header.calc_header_hash() != hash
        || header_number > number
        || !anchor_current(storage, &header)?
    {
        return Err(Error::canonical_state_retry(
            "indexed header is not current",
        ));
    }
    if let Some(scope) = scope {
        let Some(start) = coverage::script_start(storage, scope)? else {
            return Err(Error::canonical_state_retry(
                "watched registration height is unavailable",
            ));
        };
        if header_number < start {
            return Err(Error::canonical_state_retry(
                "indexed header predates watched registration",
            ));
        }
    }
    if header_number < number {
        let Some(scope) = scope else {
            return Err(Error::canonical_state_retry(
                "indexed header is not available",
            ));
        };
        if has_indexed_activity_after(storage, scope, header_number, number)? {
            return Err(Error::canonical_state_retry(
                "indexed header does not cover the watched prefix",
            ));
        }
    }
    Ok(header)
}

fn has_indexed_activity_after<S: StorageBackend + ?Sized>(
    storage: &S,
    scope: &[u8],
    after: u64,
    through: u64,
) -> Result<bool> {
    let Some((script_type, script_bytes)) = scope.split_last() else {
        return Err(Error::runtime("invalid query scope"));
    };
    let script = packed::Script::from_slice(script_bytes)
        .map_err(|_| Error::runtime("invalid query script scope"))?;
    let mut prefix = vec![match *script_type {
        0 => KeyPrefix::TxLockScript as u8,
        1 => KeyPrefix::TxTypeScript as u8,
        _ => return Err(Error::runtime("invalid query script type")),
    }];
    prefix.extend(extract_raw_data(&script));
    let mut start = prefix.clone();
    start.extend(
        after
            .checked_add(1)
            .ok_or_else(|| Error::runtime("indexed height overflow"))?
            .to_be_bytes(),
    );
    let select = prefix.clone();
    Ok(!storage
        .try_collect_iterator(
            IteratorStart::From(start),
            IteratorDirection::Forward,
            Box::new(move |key| key.starts_with(&select)),
            Box::new(move |key, value| {
                let height = key
                    .get(prefix.len()..prefix.len() + 8)
                    .and_then(|bytes| bytes.try_into().ok())
                    .map(u64::from_be_bytes)?;
                (height <= through).then(|| value.to_vec())
            }),
            1,
        )?
        .is_empty())
}

pub(crate) fn forward_capacity_header_for<S: StorageBackend + ?Sized>(
    storage: &S,
    accepted: packed::Header,
    scope: &[u8],
) -> Result<packed::Header> {
    let tip = Unpack::<u64>::unpack(&accepted.raw().number());
    match coverage::script_cursor(storage, scope)? {
        Some(cursor) if cursor == tip => return Ok(accepted),
        Some(cursor) if coverage::prefix_available(storage, scope, tip)? => {
            return indexed_header_at_or_before(storage, cursor, Some(scope));
        }
        _ => {}
    }
    forward_capacity_header(storage, accepted)
}
pub(crate) fn begin_index<S: StorageBackend + ?Sized>(storage: &S) -> Result<()> {
    storage.put(meta(INDEX_WRITING), vec![INDEX_WRITING_BLOCK])
}

/// Fence registration and report whether genesis indexing is safe.
pub(crate) fn begin_registration<S: StorageBackend + ?Sized>(storage: &S) -> Result<bool> {
    let interrupted = storage.get(meta(TRANSITION))?.is_some();
    let mut batch = storage.batch();
    if interrupted
        || (storage.get(meta(INDEX_WRITING))?.is_some()
            && !recovery::registration_pending(storage)?)
    {
        batch.put(&meta(INDEX_UNCERTAIN), &[1]);
    }
    batch.put(&meta(INDEX_WRITING), &[INDEX_WRITING_REGISTRATION]);
    batch.commit()?;
    Ok(!interrupted)
}
fn bump_revision<S: StorageBackend + ?Sized>(storage: &S, batch: &mut S::Batch) -> Result<()> {
    let previous = storage.get(meta(INDEX_REVISION))?;
    let revision = match previous {
        Some(bytes) => u64::from_be_bytes(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::runtime("invalid index revision"))?,
        ),
        None => 0,
    }
    .checked_add(1)
    .ok_or_else(|| Error::runtime("index revision overflow"))?;
    batch.put(&meta(INDEX_REVISION), &revision.to_be_bytes());
    Ok(())
}
fn finish_revision<S: StorageBackend + ?Sized>(storage: &S, batch: &mut S::Batch) -> Result<()> {
    bump_revision(storage, batch)?;
    batch.delete(&meta(INDEX_WRITING));
    Ok(())
}
pub(crate) fn finish_registration<S: StorageBackend + ?Sized>(storage: &S) -> Result<()> {
    let mut batch = storage.batch();
    finish_revision(storage, &mut batch)?;
    coverage::change_scripts(storage, &mut batch)?;
    recovery::finish_registration_journal(&mut batch);
    batch.commit()
}

/// Finish a replayable range in one batch: cursor, range removal and read fence.
pub(crate) fn finish_index<S: super::LightClientStorage + ?Sized>(
    storage: &S,
    start: u64,
    end: u64,
) -> Result<()> {
    coverage::check_complete(storage, start, end)?;
    let prefix = meta(super::FILTER_SCRIPTS_KEY);
    let select = prefix.clone();
    let rows = storage.try_collect_iterator(
        IteratorStart::From(prefix),
        IteratorDirection::Forward,
        Box::new(move |key| key.starts_with(&select)),
        Box::new(|_, value| Some(value.to_vec())),
        usize::MAX,
    )?;
    let mut batch = storage.batch();
    for row in rows {
        let number = row
            .value
            .as_slice()
            .try_into()
            .map(u64::from_be_bytes)
            .map_err(|_| Error::runtime("invalid script cursor"))?;
        if number < end {
            batch.put(&row.key, &end.to_be_bytes());
        }
    }
    let mut range = meta(super::MATCHED_FILTER_BLOCKS_KEY);
    range.extend_from_slice(&start.to_be_bytes());
    batch.delete(&range);
    finish_revision(storage, &mut batch)?;
    batch.commit()?;
    recovery::complete_repair(storage)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod investigation_index_replay {
    use std::sync::Arc;

    use ckb_chain_spec::consensus::ConsensusBuilder;
    use ckb_types::{
        core, packed,
        prelude::{Builder, Entity, Pack},
        U256,
    };

    use super::{
        begin_index, finish_index, index_ready, member, meta, query_context, INDEX_WRITING,
    };
    use crate::{
        service::{LightClientService, SearchKey},
        storage::{
            BatchWriter, LightClientStorage, ScriptStatus, ScriptType, SetScriptsCommand, Storage,
            StorageBackend,
        },
    };

    #[test]
    fn investigation_index_writing_one_replays_after_reopen_without_registration() {
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::new(directory.path());
        let consensus = ConsensusBuilder::default().build();
        storage.init_genesis_block(consensus.genesis_block().data());
        let script = packed::Script::new_builder()
            .args(b"investigation-replay".as_slice().pack())
            .build();
        storage.update_filter_scripts(
            vec![ScriptStatus {
                script: script.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        );
        let creator = core::TransactionBuilder::default()
            .output(
                packed::CellOutput::new_builder()
                    .lock(script.clone())
                    .capacity(100u64)
                    .build(),
            )
            .output_data(packed::Bytes::default())
            .build();
        let one = core::BlockBuilder::default()
            .number(1u64)
            .epoch(core::EpochNumberWithFraction::new(0, 1, 100))
            .parent_hash(consensus.genesis_block().hash())
            .transaction(creator.clone())
            .build();
        let spend = core::TransactionBuilder::default()
            .input(
                packed::CellInput::new_builder()
                    .previous_output(packed::OutPoint::new(creator.hash(), 0))
                    .build(),
            )
            .output(packed::CellOutput::new_builder().capacity(90u64).build())
            .output_data(packed::Bytes::default())
            .build();
        let two = core::BlockBuilder::default()
            .number(2u64)
            .epoch(core::EpochNumberWithFraction::new(0, 2, 100))
            .parent_hash(one.hash())
            .transaction(spend)
            .build();
        let tip = core::HeaderBuilder::default()
            .number(3u64)
            .epoch(core::EpochNumberWithFraction::new(0, 3, 100))
            .parent_hash(two.hash())
            .build();
        storage.update_last_state(
            &U256::from(4u64),
            &tip.data(),
            &[one.header(), two.header()],
        );
        let mut batch = storage.batch();
        member(&mut batch, &one.header().data());
        member(&mut batch, &two.header().data());
        batch.commit().unwrap();
        storage.add_positioned_matched_blocks(1, 2, vec![(1, one.hash()), (2, two.hash())]);
        begin_index(&storage).unwrap();
        storage.filter_block(one.data());
        // Process disappears between the first block batch and the second.
        drop(storage);
        let storage = Storage::new(directory.path());
        assert_eq!(storage.get(meta(INDEX_WRITING)).unwrap(), Some(vec![1]));
        assert!(query_context(&storage).is_err());
        assert!(index_ready(&storage).is_ok());
        assert!(storage.get_earliest_matched_blocks().is_some());
        begin_index(&storage).unwrap();
        storage.filter_block(one.data());
        storage.filter_block(two.data());
        finish_index(&storage, 1, 2).unwrap();
        assert!(storage.get_earliest_matched_blocks().is_none());
        assert_eq!(storage.get_filter_scripts()[0].block_number, 2);
        assert!(query_context(&storage).is_ok());
        let service = LightClientService::new(Arc::new(storage));
        let capacity = service
            .get_cells_capacity(SearchKey {
                script: script.into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(capacity.capacity.value(), 0);
        eprintln!("INDEX_WRITING=[1]: preserved range replayed after reopen; spent capacity=0, cursor=2, fence cleared");
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::Arc;

    use ckb_types::{
        core, packed,
        prelude::{Builder, Entity},
        U256,
    };

    use super::{
        begin_index, finish_index, member, meta, query_context, recovery, INDEX_FORMAT,
        INDEX_UNCERTAIN, INDEX_WRITING, INDEX_WRITING_BLOCK, INDEX_WRITING_REGISTRATION,
        RECOVERY_FORMAT, TRANSITION,
    };
    use crate::{
        error::{CanonicalStateErrorKind, Error},
        service::{LightClientService, Order, SearchKey},
        storage::{
            BatchWriter, LightClientStorage, ScriptStatus, ScriptType, SetScriptsCommand, Storage,
            StorageBackend,
        },
    };

    #[test]
    fn ordinary_index_write_returns_retry_and_same_queries_succeed_after_commit() {
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::new(directory.path());
        let script = packed::Script::new_builder()
            .args(packed::Bytes::from(vec![0x31, 0x34]))
            .build();
        let genesis = core::BlockBuilder::default().number(0u64).build();
        storage.init_genesis_block(genesis.data());
        storage.update_filter_scripts(
            vec![ScriptStatus {
                script: script.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        );
        let transaction = core::TransactionBuilder::default()
            .output(
                packed::CellOutput::new_builder()
                    .capacity(100u64)
                    .lock(script.clone())
                    .build(),
            )
            .output_data(packed::Bytes::default())
            .build();
        let block_one = core::BlockBuilder::default()
            .number(1u64)
            .epoch(core::EpochNumberWithFraction::new(0, 1, 100))
            .parent_hash(genesis.hash())
            .transaction(transaction.clone())
            .build();
        let block_two = core::BlockBuilder::default()
            .number(2u64)
            .epoch(core::EpochNumberWithFraction::new(0, 2, 100))
            .parent_hash(block_one.hash())
            .build();
        storage.update_last_state(
            &U256::from(3u64),
            &block_two.header().data(),
            &[block_one.header()],
        );
        let mut batch = storage.batch();
        member(&mut batch, &block_one.header().data());
        member(&mut batch, &block_two.header().data());
        batch.commit().unwrap();
        storage.add_positioned_matched_blocks(1, 1, vec![(1, block_one.hash())]);
        begin_index(&storage).unwrap();
        storage.filter_block(block_one.data());
        finish_index(&storage, 1, 1).unwrap();

        // Start a second ordinary background write for block 2 while block 1 is already indexed.
        storage.add_positioned_matched_blocks(2, 1, vec![(2, block_two.hash())]);
        begin_index(&storage).unwrap();
        storage.filter_block(block_two.data());

        let service = LightClientService::new(Arc::new(storage.clone()));
        let make_search_key = || SearchKey {
            script: script.clone().into(),
            group_by_transaction: Some(true),
            ..Default::default()
        };

        let tx_error = service
            .get_transactions(make_search_key(), Order::Asc, 10.into(), None)
            .err()
            .expect("query during active ordinary write must return retry");
        assert!(matches!(
            tx_error,
            Error::CanonicalState {
                kind: CanonicalStateErrorKind::Retry,
                ..
            }
        ));
        assert!(tx_error.to_string().contains("canonical_state:retry:"));

        let cells_error = service
            .get_cells(make_search_key(), Order::Asc, 10.into(), None)
            .err()
            .expect("get_cells during active ordinary write must return retry");
        assert!(matches!(
            cells_error,
            Error::CanonicalState {
                kind: CanonicalStateErrorKind::Retry,
                ..
            }
        ));

        let capacity_error = service
            .get_cells_capacity(make_search_key())
            .err()
            .expect("get_cells_capacity during active ordinary write must return retry");
        assert!(matches!(
            capacity_error,
            Error::CanonicalState {
                kind: CanonicalStateErrorKind::Retry,
                ..
            }
        ));

        // Malformed params still return Error::Config even while a write is active.
        let bad_limit = service
            .get_transactions(make_search_key(), Order::Asc, 0.into(), None)
            .err()
            .expect("limit=0 must fail param validation before canonical state check");
        assert!(matches!(bad_limit, Error::Config(_)));

        // Once the ordinary write commits, the exact same requests succeed unchanged.
        finish_index(&storage, 2, 2).unwrap();
        let txs = service
            .get_transactions(make_search_key(), Order::Asc, 10.into(), None)
            .unwrap();
        assert_eq!(txs.objects.len(), 1);
        let cells = service
            .get_cells(make_search_key(), Order::Asc, 10.into(), None)
            .unwrap();
        assert_eq!(cells.objects.len(), 1);
        let capacity = service.get_cells_capacity(make_search_key()).unwrap();
        assert_eq!(capacity.capacity.value(), 100);
    }

    #[test]
    fn query_context_distinguishes_transient_writes_from_unverified_repair_states() {
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::new(directory.path());
        let genesis = core::BlockBuilder::default().number(0u64).build();
        storage.init_genesis_block(genesis.data());
        let block_one = core::BlockBuilder::default()
            .number(1u64)
            .epoch(core::EpochNumberWithFraction::new(0, 1, 100))
            .parent_hash(genesis.hash())
            .build();
        storage.update_last_state(&U256::from(2u64), &block_one.header().data(), &[]);

        // 1. Ordinary block write marker [1] with pending matched blocks -> Retry.
        storage.add_positioned_matched_blocks(1, 1, vec![(1, block_one.hash())]);
        storage
            .put(meta(INDEX_WRITING), vec![INDEX_WRITING_BLOCK])
            .unwrap();
        assert!(matches!(
            query_context(&storage).unwrap_err(),
            Error::CanonicalState {
                kind: CanonicalStateErrorKind::Retry,
                ..
            }
        ));

        // 2. Orphaned/stranded marker [1] without pending matched blocks -> RebuildRequired.
        let mut range_key = meta(super::super::MATCHED_FILTER_BLOCKS_KEY);
        range_key.extend_from_slice(&1u64.to_be_bytes());
        storage.delete(&range_key).unwrap();
        assert!(matches!(
            query_context(&storage).unwrap_err(),
            Error::CanonicalState {
                kind: CanonicalStateErrorKind::RebuildRequired,
                ..
            }
        ));

        // 3. Journaled registration marker [2] + REGISTRATION -> Retry.
        storage
            .put(meta(INDEX_WRITING), vec![INDEX_WRITING_REGISTRATION])
            .unwrap();
        storage.put(meta(recovery::REGISTRATION), vec![1]).unwrap();
        assert!(matches!(
            query_context(&storage).unwrap_err(),
            Error::CanonicalState {
                kind: CanonicalStateErrorKind::Retry,
                ..
            }
        ));

        // 4. Bare interrupted registration marker [2] without REGISTRATION -> RebuildRequired.
        storage.delete(&meta(recovery::REGISTRATION)).unwrap();
        assert!(matches!(
            query_context(&storage).unwrap_err(),
            Error::CanonicalState {
                kind: CanonicalStateErrorKind::RebuildRequired,
                ..
            }
        ));

        // 5. Genuine INDEX_UNCERTAIN takes precedence over active INDEX_WRITING=[1] -> RebuildRequired.
        storage.delete(&meta(INDEX_WRITING)).unwrap();
        storage.add_positioned_matched_blocks(1, 1, vec![(1, block_one.hash())]);
        storage
            .put(meta(INDEX_WRITING), vec![INDEX_WRITING_BLOCK])
            .unwrap();
        storage.put(meta(INDEX_UNCERTAIN), vec![1]).unwrap();
        assert!(matches!(
            query_context(&storage).unwrap_err(),
            Error::CanonicalState {
                kind: CanonicalStateErrorKind::RebuildRequired,
                ..
            }
        ));

        // 6. Active in-place repair clears both format markers and takes precedence over
        //    transient INDEX_WRITING=[1] -> RepairPending.
        storage.delete(&meta(INDEX_UNCERTAIN)).unwrap();
        storage.delete(&meta(INDEX_FORMAT)).unwrap();
        storage.delete(&meta(RECOVERY_FORMAT)).unwrap();
        storage.put(meta(recovery::REPAIR), vec![1]).unwrap();
        assert!(matches!(
            query_context(&storage).unwrap_err(),
            Error::CanonicalState {
                kind: CanonicalStateErrorKind::RepairPending,
                ..
            }
        ));

        // 7. Unjournaled format loss (missing format markers without REPAIR) -> RebuildRequired.
        storage.delete(&meta(recovery::REPAIR)).unwrap();
        assert!(matches!(
            query_context(&storage).unwrap_err(),
            Error::CanonicalState {
                kind: CanonicalStateErrorKind::RebuildRequired,
                ..
            }
        ));
        storage.put(meta(INDEX_FORMAT), vec![1]).unwrap();
        storage.put(meta(RECOVERY_FORMAT), vec![2]).unwrap();

        // 8. Unknown INDEX_WRITING marker value -> RebuildRequired.
        storage.put(meta(INDEX_WRITING), vec![3]).unwrap();
        assert!(matches!(
            query_context(&storage).unwrap_err(),
            Error::CanonicalState {
                kind: CanonicalStateErrorKind::RebuildRequired,
                ..
            }
        ));

        // 9. Interrupted TRANSITION -> RebuildRequired.
        storage.delete(&meta(INDEX_WRITING)).unwrap();
        storage.put(meta(TRANSITION), vec![1]).unwrap();
        assert!(matches!(
            query_context(&storage).unwrap_err(),
            Error::CanonicalState {
                kind: CanonicalStateErrorKind::RebuildRequired,
                ..
            }
        ));
    }
}
