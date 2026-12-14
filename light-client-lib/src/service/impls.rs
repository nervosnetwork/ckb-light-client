use std::sync::Arc;

use ckb_chain_spec::consensus::Consensus;
use ckb_jsonrpc_types::{JsonBytes, Transaction, Uint32, Uint64};
use ckb_systemtime::unix_time_as_millis;
use ckb_types::{
    core, packed,
    prelude::{Entity, IntoBlockView, IntoHeaderView, IntoTransactionView, Pack, Unpack},
    H256,
};

use crate::{
    error::{Error, Result},
    service::{
        helpers::{build_filter_options, build_query_options},
        Cell, CellType, CellsCapacity, FetchStatus, Order, Pagination, ScriptType, SearchKey,
        Status, TransactionWithStatus, Tx, TxStatus, TxWithCell, TxWithCells,
    },
    storage::{
        engine::{QuerySnapshot, ScriptKey},
        extract_raw_data, IteratorDirection, IteratorStart, Key, KeyPrefix, LightClientStorage,
        ScanControl, StorageWithChainData,
    },
};

const CELL_KEY_TAIL_LEN: usize = 8;
const TX_KEY_TAIL_LEN: usize = 9;
const TX_KEY_SUFFIX_LEN: usize = 8 + TX_KEY_TAIL_LEN;

fn narrow_iter_start_for_block_range(
    iter_start: IteratorStart,
    direction: IteratorDirection,
    prefix: &[u8],
    tail_len: usize,
    has_after_cursor: bool,
    exact_script: bool,
    block_range: Option<[core::BlockNumber; 2]>,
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
    block_range: Option<[core::BlockNumber; 2]>,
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

fn decode_tx_key_suffix(key: &[u8]) -> Option<(u64, u32, u32, crate::storage::CellType)> {
    if key.len() < TX_KEY_SUFFIX_LEN {
        return None;
    }
    let suffix = &key[key.len() - TX_KEY_SUFFIX_LEN..];
    let block_number = u64::from_be_bytes(suffix[0..8].try_into().ok()?);
    let tx_index = u32::from_be_bytes(suffix[8..12].try_into().ok()?);
    let io_index = u32::from_be_bytes(suffix[12..16].try_into().ok()?);
    let io_type = if suffix[16] == 0 {
        crate::storage::CellType::Input
    } else {
        crate::storage::CellType::Output
    };
    Some((block_number, tx_index, io_index, io_type))
}

struct CachedQueryTransaction {
    hash: packed::Byte32,
    number: u64,
    index: u32,
    transaction: packed::Transaction,
}

fn read_indexed_transaction(
    query: &QuerySnapshot<'_>,
    hash: &packed::Byte32,
    number: u64,
    index: u32,
    cache: &mut Option<CachedQueryTransaction>,
) -> Result<packed::Transaction> {
    if let Some(old) = cache.as_ref() {
        if old.hash == *hash && old.number == number && old.index == index {
            return Ok(old.transaction.clone());
        }
    }
    let transaction = query.indexed_transaction(hash, number, index)?;
    *cache = Some(CachedQueryTransaction {
        hash: hash.clone(),
        number,
        index,
        transaction: transaction.clone(),
    });
    Ok(transaction)
}

fn query_scope(search_key: &SearchKey) -> ScriptKey {
    let script: packed::Script = search_key.script.clone().into();
    let script_type = match search_key.script_type {
        ScriptType::Lock => crate::storage::ScriptType::Lock,
        ScriptType::Type => crate::storage::ScriptType::Type,
    };
    ScriptKey::new(&script, script_type)
}

fn decode_output(
    tx: &packed::Transaction,
    index: usize,
) -> Result<(packed::CellOutput, packed::Bytes)> {
    match (
        tx.raw().outputs().get(index),
        tx.raw().outputs_data().get(index),
    ) {
        (Some(output), Some(data)) => Ok((output, data)),
        _ => Err(Error::runtime("invalid watched output index")),
    }
}

/// Unified Service struct that works with any storage backend
pub struct LightClientService<S: LightClientStorage> {
    storage: Arc<S>,
}

impl<S: LightClientStorage + 'static> LightClientService<S> {
    /// Create a new service instance with the given storage backend
    pub fn new(storage: Arc<S>) -> Self {
        Self { storage }
    }

    /// Get cells by search key with pagination
    ///
    /// Streams directly over a single pinned [`QuerySnapshot`] (`O(limit)` memory).
    pub fn get_cells(
        &self,
        search_key: SearchKey,
        order: Order,
        limit: Uint32,
        after_cursor: Option<JsonBytes>,
    ) -> Result<Pagination<Cell>> {
        let scope = query_scope(&search_key);
        let has_after_cursor = after_cursor.is_some();
        let (prefix, iter_start, iter_direction) = build_query_options(
            &search_key,
            KeyPrefix::CellLockScript,
            KeyPrefix::CellTypeScript,
            order,
            after_cursor,
        )?;

        let limit = limit.value() as usize;
        if limit == 0 {
            return Err(Error::config("limit should be greater than 0".to_string()));
        }

        let with_data = search_key.with_data.unwrap_or(true);
        let filter_script_type = match search_key.script_type {
            ScriptType::Lock => ScriptType::Type,
            ScriptType::Type => ScriptType::Lock,
        };

        let (
            filter_prefix,
            filter_script_len_range,
            filter_output_data_len_range,
            filter_output_capacity_range,
            filter_block_range,
        ) = build_filter_options(search_key)?;

        let engine = self.storage.engine();
        let query = engine.open_query_snapshot(Some(&scope), false)?;
        if matches!(filter_block_range, Some([r0, r1]) if r0 >= r1) {
            return Ok(Pagination {
                objects: Vec::new(),
                last_cursor: JsonBytes::default(),
            });
        }
        let exact_script = if filter_block_range.is_some() {
            query.is_exact_script_match(&scope)?
        } else {
            false
        };
        let iter_start = narrow_iter_start_for_block_range(
            iter_start,
            iter_direction,
            &prefix,
            CELL_KEY_TAIL_LEN,
            has_after_cursor,
            exact_script,
            filter_block_range,
        );
        let mut tx_cache = None;
        let mut cells = Vec::with_capacity(limit.min(1024));
        let mut last_key = Vec::new();

        query.snapshot().scan(
            &iter_start,
            iter_direction,
            Some(&prefix),
            &mut |key, value| {
                if key.len() < 16 {
                    return Err(Error::runtime("invalid watched cell key"));
                }
                let output_index = u32::from_be_bytes(
                    key[key.len() - 4..]
                        .try_into()
                        .map_err(|_| Error::runtime("invalid cell output index"))?,
                );
                let tx_index = u32::from_be_bytes(
                    key[key.len() - 8..key.len() - 4]
                        .try_into()
                        .map_err(|_| Error::runtime("invalid cell tx index"))?,
                );
                let block_number = u64::from_be_bytes(
                    key[key.len() - 16..key.len() - 8]
                        .try_into()
                        .map_err(|_| Error::runtime("invalid cell block number"))?,
                );

                if let Some(control) = check_block_range(
                    block_number,
                    iter_direction,
                    exact_script,
                    filter_block_range,
                ) {
                    return Ok(control);
                }

                let tx_hash = packed::Byte32::from_slice(value)
                    .map_err(|_| Error::runtime("invalid watched transaction hash"))?;
                let tx = read_indexed_transaction(
                    &query,
                    &tx_hash,
                    block_number,
                    tx_index,
                    &mut tx_cache,
                )?;
                let (output, output_data) = decode_output(&tx, output_index as usize)?;

                if let Some(filter_prefix) = filter_prefix.as_ref() {
                    match filter_script_type {
                        ScriptType::Lock => {
                            if !extract_raw_data(&output.lock())
                                .as_slice()
                                .starts_with(filter_prefix)
                            {
                                return Ok(ScanControl::Continue);
                            }
                        }
                        ScriptType::Type => {
                            if output.type_().is_none()
                                || !extract_raw_data(&output.type_().to_opt().unwrap())
                                    .as_slice()
                                    .starts_with(filter_prefix)
                            {
                                return Ok(ScanControl::Continue);
                            }
                        }
                    }
                }

                if let Some([r0, r1]) = filter_script_len_range {
                    match filter_script_type {
                        ScriptType::Lock => {
                            let script_len = extract_raw_data(&output.lock()).len();
                            if script_len < r0 || script_len >= r1 {
                                return Ok(ScanControl::Continue);
                            }
                        }
                        ScriptType::Type => {
                            let script_len = output
                                .type_()
                                .to_opt()
                                .map(|script| extract_raw_data(&script).len())
                                .unwrap_or_default();
                            if script_len < r0 || script_len >= r1 {
                                return Ok(ScanControl::Continue);
                            }
                        }
                    }
                }

                if let Some([r0, r1]) = filter_output_data_len_range {
                    if output_data.len() < r0 || output_data.len() >= r1 {
                        return Ok(ScanControl::Continue);
                    }
                }

                if let Some([r0, r1]) = filter_output_capacity_range {
                    let capacity: core::Capacity = output.capacity().unpack();
                    if capacity < r0 || capacity >= r1 {
                        return Ok(ScanControl::Continue);
                    }
                }

                last_key = key.to_vec();
                cells.push(Cell {
                    output: output.into(),
                    output_data: if with_data {
                        Some(output_data.into())
                    } else {
                        None
                    },
                    out_point: packed::OutPoint::new(tx_hash, output_index).into(),
                    block_number: block_number.into(),
                    tx_index: tx_index.into(),
                });

                if cells.len() >= limit {
                    Ok(ScanControl::Break)
                } else {
                    Ok(ScanControl::Continue)
                }
            },
        )?;

        Ok(Pagination {
            objects: cells,
            last_cursor: JsonBytes::from_vec(last_key),
        })
    }

    /// Get transactions by search key with pagination
    ///
    /// Streams over a single pinned [`QuerySnapshot`] (`O(limit)` memory).
    pub fn get_transactions(
        &self,
        search_key: SearchKey,
        order: Order,
        limit: Uint32,
        after_cursor: Option<JsonBytes>,
    ) -> Result<Pagination<Tx>> {
        let scope = query_scope(&search_key);
        let has_after_cursor = after_cursor.is_some();
        let (prefix, iter_start, iter_direction) = build_query_options(
            &search_key,
            KeyPrefix::TxLockScript,
            KeyPrefix::TxTypeScript,
            order,
            after_cursor,
        )?;

        let limit = limit.value() as usize;
        if limit == 0 {
            return Err(Error::config("limit should be greater than 0".to_string()));
        }

        let (filter_script, filter_block_range) = if let Some(filter) = search_key.filter.as_ref() {
            if filter.output_data_len_range.is_some() {
                return Err(Error::config(
                    "doesn't support search_key.filter.output_data_len_range parameter".to_string(),
                ));
            }
            if filter.output_capacity_range.is_some() {
                return Err(Error::config(
                    "doesn't support search_key.filter.output_capacity_range parameter".to_string(),
                ));
            }
            let filter_script: Option<packed::Script> =
                filter.script.as_ref().map(|script| script.clone().into());
            let filter_block_range: Option<[core::BlockNumber; 2]> =
                filter.block_range.map(|r| [r[0].into(), r[1].into()]);
            (filter_script, filter_block_range)
        } else {
            (None, None)
        };

        let filter_script_is_lock = matches!(search_key.script_type, ScriptType::Type);
        let grouped = search_key.group_by_transaction.unwrap_or_default();

        let engine = self.storage.engine();
        let query = engine.open_query_snapshot(Some(&scope), false)?;
        if matches!(filter_block_range, Some([r0, r1]) if r0 >= r1) {
            return Ok(Pagination {
                objects: Vec::new(),
                last_cursor: JsonBytes::default(),
            });
        }
        let exact_script = if filter_block_range.is_some() {
            query.is_exact_script_match(&scope)?
        } else {
            false
        };
        let iter_start = narrow_iter_start_for_block_range(
            iter_start,
            iter_direction,
            &prefix,
            TX_KEY_TAIL_LEN,
            has_after_cursor,
            exact_script,
            filter_block_range,
        );
        let mut tx_cache = None;
        let mut last_key = Vec::new();

        if grouped {
            let mut tx_with_cells: Vec<TxWithCells> = Vec::with_capacity(limit.min(1024));
            query.snapshot().scan(
                &iter_start,
                iter_direction,
                Some(&prefix),
                &mut |key, value| {
                    let tx_hash = packed::Byte32::from_slice(value)
                        .map_err(|_| Error::runtime("invalid watched transaction hash"))?;

                    // Once we have collected `limit` distinct transactions, stop immediately
                    // as soon as we see any key belonging to a different transaction — even
                    // if trailing transactions would be filtered out by `filter.script`.
                    if tx_with_cells.len() == limit
                        && tx_with_cells.last().unwrap().transaction.hash != tx_hash.unpack()
                    {
                        return Ok(ScanControl::Break);
                    }

                    let (block_number, tx_index, io_index, storage_io_type) =
                        decode_tx_key_suffix(key)
                            .ok_or_else(|| Error::runtime("invalid watched transaction key"))?;
                    if let Some(control) = check_block_range(
                        block_number,
                        iter_direction,
                        exact_script,
                        filter_block_range,
                    ) {
                        return Ok(control);
                    }

                    if let Some(filter_script) = filter_script.as_ref() {
                        let filter_key = if filter_script_is_lock {
                            Key::TxLockScript(
                                filter_script,
                                block_number,
                                tx_index,
                                io_index,
                                storage_io_type,
                            )
                            .into_vec()
                        } else {
                            Key::TxTypeScript(
                                filter_script,
                                block_number,
                                tx_index,
                                io_index,
                                storage_io_type,
                            )
                            .into_vec()
                        };
                        if query.snapshot().get(&filter_key)?.is_none() {
                            return Ok(ScanControl::Continue);
                        }
                    }

                    let tx = read_indexed_transaction(
                        &query,
                        &tx_hash,
                        block_number,
                        tx_index,
                        &mut tx_cache,
                    )?;
                    let io_type: CellType = storage_io_type.into();

                    let same_as_last = tx_with_cells
                        .last_mut()
                        .map(|last| {
                            if last.transaction.hash == tx_hash.unpack() {
                                last.cells.push((io_type.clone(), io_index.into()));
                                true
                            } else {
                                false
                            }
                        })
                        .unwrap_or(false);

                    if !same_as_last {
                        tx_with_cells.push(TxWithCells {
                            transaction: tx.into_view().into(),
                            block_number: block_number.into(),
                            tx_index: tx_index.into(),
                            cells: vec![(io_type, io_index.into())],
                        });
                    }
                    last_key = key.to_vec();
                    Ok(ScanControl::Continue)
                },
            )?;

            Ok(Pagination {
                objects: tx_with_cells.into_iter().map(Tx::Grouped).collect(),
                last_cursor: JsonBytes::from_vec(last_key),
            })
        } else {
            let mut txs: Vec<Tx> = Vec::with_capacity(limit.min(1024));
            query.snapshot().scan(
                &iter_start,
                iter_direction,
                Some(&prefix),
                &mut |key, value| {
                    let (block_number, tx_index, io_index, storage_io_type) =
                        decode_tx_key_suffix(key)
                            .ok_or_else(|| Error::runtime("invalid watched transaction key"))?;
                    if let Some(control) = check_block_range(
                        block_number,
                        iter_direction,
                        exact_script,
                        filter_block_range,
                    ) {
                        return Ok(control);
                    }

                    if let Some(filter_script) = filter_script.as_ref() {
                        let filter_key = if filter_script_is_lock {
                            Key::TxLockScript(
                                filter_script,
                                block_number,
                                tx_index,
                                io_index,
                                storage_io_type,
                            )
                            .into_vec()
                        } else {
                            Key::TxTypeScript(
                                filter_script,
                                block_number,
                                tx_index,
                                io_index,
                                storage_io_type,
                            )
                            .into_vec()
                        };
                        if query.snapshot().get(&filter_key)?.is_none() {
                            return Ok(ScanControl::Continue);
                        }
                    }

                    let tx_hash = packed::Byte32::from_slice(value)
                        .map_err(|_| Error::runtime("invalid watched transaction hash"))?;
                    let tx = read_indexed_transaction(
                        &query,
                        &tx_hash,
                        block_number,
                        tx_index,
                        &mut tx_cache,
                    )?;
                    last_key = key.to_vec();
                    txs.push(Tx::Ungrouped(TxWithCell {
                        transaction: tx.into_view().into(),
                        block_number: block_number.into(),
                        tx_index: tx_index.into(),
                        io_index: io_index.into(),
                        io_type: storage_io_type.into(),
                    }));

                    if txs.len() >= limit {
                        Ok(ScanControl::Break)
                    } else {
                        Ok(ScanControl::Continue)
                    }
                },
            )?;

            Ok(Pagination {
                objects: txs,
                last_cursor: JsonBytes::from_vec(last_key),
            })
        }
    }

    /// Get total capacity of cells matching the search key
    ///
    /// Streams in `O(1)` memory over a single pinned [`QuerySnapshot`] (no `usize::MAX`
    /// collection) and binds the response to the certified header.
    pub fn get_cells_capacity(&self, search_key: SearchKey) -> Result<CellsCapacity> {
        let scope = query_scope(&search_key);
        let (prefix, iter_start, iter_direction) = build_query_options(
            &search_key,
            KeyPrefix::CellLockScript,
            KeyPrefix::CellTypeScript,
            Order::Asc,
            None,
        )?;

        let filter_script_type = match search_key.script_type {
            ScriptType::Lock => ScriptType::Type,
            ScriptType::Type => ScriptType::Lock,
        };

        let (
            filter_prefix,
            filter_script_len_range,
            filter_output_data_len_range,
            filter_output_capacity_range,
            filter_block_range,
        ) = build_filter_options(search_key)?;

        let engine = self.storage.engine();
        let query = engine.open_query_snapshot(Some(&scope), true)?;
        if matches!(filter_block_range, Some([r0, r1]) if r0 >= r1) {
            let certified = query.certified_header();
            return Ok(CellsCapacity {
                capacity: 0u64.into(),
                block_hash: certified.calc_header_hash().unpack(),
                block_number: certified.raw().number().unpack(),
            });
        }
        let exact_script = if filter_block_range.is_some() {
            query.is_exact_script_match(&scope)?
        } else {
            false
        };
        let iter_start = narrow_iter_start_for_block_range(
            iter_start,
            iter_direction,
            &prefix,
            CELL_KEY_TAIL_LEN,
            false,
            exact_script,
            filter_block_range,
        );
        let mut tx_cache = None;
        let mut total_capacity: u64 = 0;

        query.snapshot().scan(
            &iter_start,
            iter_direction,
            Some(&prefix),
            &mut |key, value| {
                if key.len() < 16 {
                    return Err(Error::runtime("invalid watched cell key"));
                }
                let output_index = u32::from_be_bytes(
                    key[key.len() - 4..]
                        .try_into()
                        .map_err(|_| Error::runtime("invalid cell output index"))?,
                );
                let tx_index = u32::from_be_bytes(
                    key[key.len() - 8..key.len() - 4]
                        .try_into()
                        .map_err(|_| Error::runtime("invalid cell tx index"))?,
                );
                let block_number = u64::from_be_bytes(
                    key[key.len() - 16..key.len() - 8]
                        .try_into()
                        .map_err(|_| Error::runtime("invalid cell block number"))?,
                );

                if let Some(control) = check_block_range(
                    block_number,
                    iter_direction,
                    exact_script,
                    filter_block_range,
                ) {
                    return Ok(control);
                }

                let tx_hash = packed::Byte32::from_slice(value)
                    .map_err(|_| Error::runtime("invalid watched transaction hash"))?;
                let tx = read_indexed_transaction(
                    &query,
                    &tx_hash,
                    block_number,
                    tx_index,
                    &mut tx_cache,
                )?;
                let (output, output_data) = decode_output(&tx, output_index as usize)?;

                if let Some(filter_prefix) = filter_prefix.as_ref() {
                    match filter_script_type {
                        ScriptType::Lock => {
                            if !extract_raw_data(&output.lock())
                                .as_slice()
                                .starts_with(filter_prefix)
                            {
                                return Ok(ScanControl::Continue);
                            }
                        }
                        ScriptType::Type => {
                            if output.type_().is_none()
                                || !extract_raw_data(&output.type_().to_opt().unwrap())
                                    .as_slice()
                                    .starts_with(filter_prefix)
                            {
                                return Ok(ScanControl::Continue);
                            }
                        }
                    }
                }

                if let Some([r0, r1]) = filter_script_len_range {
                    match filter_script_type {
                        ScriptType::Lock => {
                            let script_len = extract_raw_data(&output.lock()).len();
                            if script_len < r0 || script_len >= r1 {
                                return Ok(ScanControl::Continue);
                            }
                        }
                        ScriptType::Type => {
                            let script_len = output
                                .type_()
                                .to_opt()
                                .map(|script| extract_raw_data(&script).len())
                                .unwrap_or_default();
                            if script_len < r0 || script_len >= r1 {
                                return Ok(ScanControl::Continue);
                            }
                        }
                    }
                }

                if let Some([r0, r1]) = filter_output_data_len_range {
                    if output_data.len() < r0 || output_data.len() >= r1 {
                        return Ok(ScanControl::Continue);
                    }
                }

                let capacity: core::Capacity = output.capacity().unpack();
                if let Some([r0, r1]) = filter_output_capacity_range {
                    if capacity < r0 || capacity >= r1 {
                        return Ok(ScanControl::Continue);
                    }
                }

                total_capacity = total_capacity.saturating_add(capacity.as_u64());
                Ok(ScanControl::Continue)
            },
        )?;

        let certified = query.certified_header();
        Ok(CellsCapacity {
            capacity: total_capacity.into(),
            block_hash: certified.calc_header_hash().unpack(),
            block_number: certified.raw().number().unpack(),
        })
    }
}

/// Extended Service Layer for Chain Data Operations
///
/// This service provides business logic for operations that require access to
/// StorageWithChainData (storage + peers + pending_txs), such as:
/// - Transaction operations (send, get, fetch)
/// - Header operations (get_tip, get_genesis, get, fetch)
/// - Cycle estimation
#[derive(Clone)]
pub struct LightClientChainService {
    swc: StorageWithChainData,
    consensus: Arc<Consensus>,
}

impl LightClientChainService {
    /// Create a new chain service instance
    pub fn new(swc: StorageWithChainData, consensus: Arc<Consensus>) -> Self {
        Self { swc, consensus }
    }

    /// Get tip header
    pub fn get_tip_header(&self) -> ckb_jsonrpc_types::HeaderView {
        self.swc.storage().get_tip_header().into_view().into()
    }

    /// Get genesis block
    pub fn get_genesis_block(&self) -> ckb_jsonrpc_types::BlockView {
        self.swc.storage().get_genesis_block().into_view().into()
    }

    /// Get header by block hash
    pub fn get_header(&self, block_hash: &H256) -> Option<ckb_jsonrpc_types::HeaderView> {
        self.swc
            .get_cached_header(&block_hash.pack())
            .map(Into::into)
    }

    /// Fetch header by block hash (with fetch status tracking)
    pub fn fetch_header(&self, block_hash: &H256) -> FetchStatus<ckb_jsonrpc_types::HeaderView> {
        if let Some(value) = self.swc.get_cached_header(&block_hash.pack()) {
            return FetchStatus::Fetched { data: value.into() };
        }

        let now = unix_time_as_millis();
        if let Some((added_ts, first_sent, missing)) = self.swc.get_header_fetch_info(block_hash) {
            if missing {
                // re-fetch the header
                self.swc.add_fetch_header(block_hash.clone(), now);
                return FetchStatus::NotFound;
            } else if first_sent > 0 {
                return FetchStatus::Fetching {
                    first_sent: first_sent.into(),
                };
            } else {
                return FetchStatus::Added {
                    timestamp: added_ts.into(),
                };
            }
        } else {
            self.swc.add_fetch_header(block_hash.clone(), now);
        }
        FetchStatus::Added {
            timestamp: now.into(),
        }
    }

    /// Send transaction
    pub fn send_transaction(&self, tx: Transaction) -> Result<H256> {
        let tx: packed::Transaction = tx.into();
        let tx = tx.into_view();
        let cycles = crate::verify::verify_tx(
            tx.clone(),
            &self.swc,
            Arc::clone(&self.consensus),
            &self.swc.storage().get_last_state().1.into_view(),
        )
        .map_err(|e| Error::runtime(format!("invalid transaction: {:?}", e)))?;

        // Platform-specific pending_txs access
        #[cfg(target_arch = "wasm32")]
        self.swc
            .pending_txs()
            .blocking_write()
            .push(tx.clone(), cycles);
        #[cfg(not(target_arch = "wasm32"))]
        self.swc
            .pending_txs()
            .write()
            .expect("pending_txs lock is poisoned")
            .push(tx.clone(), cycles);

        Ok(tx.hash().unpack())
    }

    /// Get transaction by tx hash
    pub fn get_transaction(&self, tx_hash: &H256) -> TransactionWithStatus {
        // Check storage first
        if let Some((transaction, header)) = self
            .swc
            .storage()
            .get_transaction_with_header(&tx_hash.pack())
        {
            return TransactionWithStatus {
                transaction: Some(transaction.into_view().into()),
                cycles: None,
                tx_status: TxStatus {
                    block_hash: Some(header.into_view().hash().unpack()),
                    status: Status::Committed,
                },
            };
        }

        // Check pending transactions
        #[cfg(target_arch = "wasm32")]
        let pending_result = self.swc.pending_txs().blocking_read().get(&tx_hash.pack());
        #[cfg(not(target_arch = "wasm32"))]
        let pending_result = self
            .swc
            .pending_txs()
            .read()
            .expect("pending_txs lock is poisoned")
            .get(&tx_hash.pack());

        if let Some((transaction, cycles, _)) = pending_result {
            return TransactionWithStatus {
                transaction: Some(transaction.into_view().into()),
                cycles: Some(cycles.into()),
                tx_status: TxStatus {
                    block_hash: None,
                    status: Status::Pending,
                },
            };
        }

        // Historical/legacy bytes remain available without a membership assertion.
        TransactionWithStatus {
            transaction: self
                .swc
                .storage()
                .get_transaction(&tx_hash.pack())
                .map(|(_, _, tx)| tx.into_view().into()),
            cycles: None,
            tx_status: TxStatus {
                block_hash: None,
                status: Status::Unknown,
            },
        }
    }

    /// Fetch transaction by tx hash (with fetch status tracking)
    pub fn fetch_transaction(&self, tx_hash: &H256) -> FetchStatus<TransactionWithStatus> {
        let tws = self.get_transaction(tx_hash);
        if matches!(tws.tx_status.status, Status::Committed | Status::Pending) {
            return FetchStatus::Fetched { data: tws };
        }

        let now = unix_time_as_millis();
        if let Some((added_ts, first_sent, missing)) = self.swc.get_tx_fetch_info(tx_hash) {
            if missing {
                // re-fetch the transaction
                self.swc.add_fetch_tx(tx_hash.clone(), now);
                return FetchStatus::NotFound;
            } else if first_sent > 0 {
                return FetchStatus::Fetching {
                    first_sent: first_sent.into(),
                };
            } else {
                return FetchStatus::Added {
                    timestamp: added_ts.into(),
                };
            }
        } else {
            self.swc.add_fetch_tx(tx_hash.clone(), now);
        }
        FetchStatus::Added {
            timestamp: now.into(),
        }
    }

    /// Estimate cycles for a transaction
    pub fn estimate_cycles(&self, tx: Transaction) -> Result<Uint64> {
        let tx: packed::Transaction = tx.into();
        let tx = tx.into_view();
        let cycles = crate::verify::verify_tx(
            tx.clone(),
            &self.swc,
            Arc::clone(&self.consensus),
            &self.swc.storage().get_last_state().1.into_view(),
        )
        .map_err(|e| Error::runtime(format!("invalid transaction: {:?}", e)))?;
        Ok(cycles.into())
    }

    /// Fallibly set filter scripts with strict #315/#322 validation.
    pub fn try_set_scripts(
        &self,
        scripts: Vec<crate::service::ScriptStatus>,
        command: Option<crate::service::SetScriptsCommand>,
    ) -> Result<()> {
        // Platform-specific matched_blocks access
        // On native, use block_in_place to allow blocking operations within an async runtime context.
        // This is necessary because set_scripts may be called from RPC handlers running
        // inside a tokio runtime, where blocking_write() would panic.
        // On wasm, blocking_write() can be called directly since it's single-threaded.
        #[cfg(target_arch = "wasm32")]
        let mut matched_blocks = self.swc.matched_blocks().blocking_write();
        #[cfg(not(target_arch = "wasm32"))]
        let mut matched_blocks =
            tokio::task::block_in_place(|| self.swc.matched_blocks().blocking_write());

        let scripts = scripts.into_iter().map(Into::into).collect();
        self.swc
            .storage()
            .try_update_filter_scripts(scripts, command.map(Into::into).unwrap_or_default())?;
        matched_blocks.clear();
        Ok(())
    }

    /// Set filter scripts
    pub fn set_scripts(
        &self,
        scripts: Vec<crate::service::ScriptStatus>,
        command: Option<crate::service::SetScriptsCommand>,
    ) {
        self.try_set_scripts(scripts, command)
            .expect("recover and register watched scripts");
    }

    /// Get filter scripts
    pub fn get_scripts(&self) -> Vec<crate::service::ScriptStatus> {
        let scripts = self.swc.storage().get_filter_scripts();
        scripts.into_iter().map(Into::into).collect()
    }
}

/// Network Service Layer
///
/// This service provides business logic for network operations that require access to
/// NetworkController and Peers, such as:
/// - Local node info
/// - Peer information
pub struct LightClientNetworkService {
    network_controller: ckb_network::NetworkController,
    peers: Arc<crate::protocols::Peers>,
}

impl LightClientNetworkService {
    /// Create a new network service instance
    pub fn new(
        network_controller: ckb_network::NetworkController,
        peers: Arc<crate::protocols::Peers>,
    ) -> Self {
        Self {
            network_controller,
            peers,
        }
    }

    /// Get local node info
    pub fn local_node_info(&self, max_addrs: usize) -> crate::service::LocalNode {
        crate::service::LocalNode {
            version: self.network_controller.version().to_owned(),
            node_id: self.network_controller.node_id(),
            active: self.network_controller.is_active(),
            addresses: self
                .network_controller
                .public_urls(max_addrs)
                .into_iter()
                .map(|(address, score)| ckb_jsonrpc_types::NodeAddress {
                    address,
                    score: u64::from(score).into(),
                })
                .collect(),
            protocols: self
                .network_controller
                .protocols()
                .into_iter()
                .map(
                    |(protocol_id, name, support_versions)| crate::service::LocalNodeProtocol {
                        id: (protocol_id.value() as u64).into(),
                        name,
                        support_versions,
                    },
                )
                .collect::<Vec<_>>(),
            connections: (self.network_controller.connected_peers().len() as u64).into(),
        }
    }

    /// Get peers
    pub fn get_peers(&self) -> Vec<crate::service::RemoteNode> {
        self.network_controller
            .connected_peers()
            .iter()
            .map(|(peer_index, peer)| {
                let mut addresses = vec![&peer.connected_addr];
                addresses.extend(peer.listened_addrs.iter());

                let node_addresses = addresses
                    .iter()
                    .map(|addr| {
                        let score = self
                            .network_controller
                            .addr_info(addr)
                            .map(|addr_info| addr_info.score)
                            .unwrap_or(1);
                        let non_negative_score = if score > 0 { score as u64 } else { 0 };
                        ckb_jsonrpc_types::NodeAddress {
                            address: addr.to_string(),
                            score: non_negative_score.into(),
                        }
                    })
                    .collect();

                crate::service::RemoteNode {
                    version: peer
                        .identify_info
                        .as_ref()
                        .map(|info| info.client_version.clone())
                        .unwrap_or_else(|| "unknown".to_string()),
                    node_id: ckb_network::extract_peer_id(&peer.connected_addr)
                        .map(|peer_id| peer_id.to_base58())
                        .unwrap_or_default(),
                    addresses: node_addresses,
                    connected_duration: {
                        #[cfg(target_arch = "wasm32")]
                        {
                            (ckb_systemtime::Instant::now()
                                .saturating_duration_since(peer.connected_time)
                                .as_millis() as u64)
                                .into()
                        }
                        #[cfg(not(target_arch = "wasm32"))]
                        {
                            (std::time::Instant::now()
                                .saturating_duration_since(peer.connected_time)
                                .as_millis() as u64)
                                .into()
                        }
                    },
                    sync_state: self.peers.get_state(peer_index).map(|state| {
                        crate::service::PeerSyncState {
                            requested_best_known_header: state.get_prove_request().map(|request| {
                                request.get_last_header().header().to_owned().into()
                            }),
                            proved_best_known_header: state.get_prove_state().map(|request| {
                                request.get_last_header().header().to_owned().into()
                            }),
                        }
                    }),
                    protocols: peer
                        .protocols
                        .iter()
                        .map(|(protocol_id, protocol_version)| {
                            ckb_jsonrpc_types::RemoteNodeProtocol {
                                id: (protocol_id.value() as u64).into(),
                                version: protocol_version.clone(),
                            }
                        })
                        .collect(),
                }
            })
            .collect()
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    use ckb_types::{
        core::{BlockBuilder, EpochNumberWithFraction, TransactionBuilder},
        packed,
        prelude::{Builder, Entity, IntoTransactionView, Pack, Unpack},
        H256, U256,
    };

    use super::LightClientService;
    use crate::{
        error::Result,
        service::{Order, ScriptType, SearchKey, SearchKeyFilter, Tx},
        storage::{
            HeaderWithExtension, IteratorDirection, IteratorStart, KeyPrefix, LightClientStorage,
            ReadSnapshot, ScanVisitor, ScriptStatus, SetScriptsCommand, Storage, StorageBackend,
        },
    };

    #[derive(Default)]
    struct TxScanMetrics {
        scan_calls: AtomicUsize,
        keys_examined: AtomicUsize,
        cell_scan_calls: AtomicUsize,
        cell_keys_examined: AtomicUsize,
    }

    impl TxScanMetrics {
        fn reset(&self) {
            self.scan_calls.store(0, Ordering::SeqCst);
            self.keys_examined.store(0, Ordering::SeqCst);
            self.cell_scan_calls.store(0, Ordering::SeqCst);
            self.cell_keys_examined.store(0, Ordering::SeqCst);
        }

        fn snapshot(&self) -> (usize, usize) {
            (
                self.scan_calls.load(Ordering::SeqCst),
                self.keys_examined.load(Ordering::SeqCst),
            )
        }

        fn cell_snapshot(&self) -> (usize, usize) {
            (
                self.cell_scan_calls.load(Ordering::SeqCst),
                self.cell_keys_examined.load(Ordering::SeqCst),
            )
        }
    }

    struct CountingSnapshot<'a> {
        inner: Box<dyn ReadSnapshot + 'a>,
        metrics: Arc<TxScanMetrics>,
    }

    impl ReadSnapshot for CountingSnapshot<'_> {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            self.inner.get(key)
        }

        fn get_many(&self, keys: &[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>> {
            self.inner.get_many(keys)
        }

        fn scan(
            &self,
            start: &IteratorStart,
            direction: IteratorDirection,
            prefix: Option<&[u8]>,
            visitor: &mut ScanVisitor<'_>,
        ) -> Result<()> {
            let prefix_byte = prefix.and_then(|p| p.first().copied());
            let is_tx_scan = matches!(
                prefix_byte,
                Some(p) if p == KeyPrefix::TxLockScript as u8 || p == KeyPrefix::TxTypeScript as u8
            );
            let is_cell_scan = matches!(
                prefix_byte,
                Some(p) if p == KeyPrefix::CellLockScript as u8 || p == KeyPrefix::CellTypeScript as u8
            );
            if is_tx_scan {
                self.metrics.scan_calls.fetch_add(1, Ordering::SeqCst);
                let metrics = Arc::clone(&self.metrics);
                self.inner
                    .scan(start, direction, prefix, &mut |key, value| {
                        metrics.keys_examined.fetch_add(1, Ordering::SeqCst);
                        visitor(key, value)
                    })
            } else if is_cell_scan {
                self.metrics.cell_scan_calls.fetch_add(1, Ordering::SeqCst);
                let metrics = Arc::clone(&self.metrics);
                self.inner
                    .scan(start, direction, prefix, &mut |key, value| {
                        metrics.cell_keys_examined.fetch_add(1, Ordering::SeqCst);
                        visitor(key, value)
                    })
            } else {
                self.inner.scan(start, direction, prefix, visitor)
            }
        }
    }

    struct CountingStorage {
        inner: Storage,
        metrics: Arc<TxScanMetrics>,
    }

    impl CountingStorage {
        fn new(inner: Storage) -> (Self, Arc<TxScanMetrics>) {
            let metrics = Arc::new(TxScanMetrics::default());
            (
                Self {
                    inner,
                    metrics: Arc::clone(&metrics),
                },
                metrics,
            )
        }
    }

    impl StorageBackend for CountingStorage {
        type Batch = <Storage as StorageBackend>::Batch;

        fn get(&self, key: Vec<u8>) -> Result<Option<Vec<u8>>> {
            self.inner.get(key)
        }

        fn open_read_snapshot(&self) -> Result<Box<dyn ReadSnapshot + '_>> {
            Ok(Box::new(CountingSnapshot {
                inner: self.inner.open_read_snapshot()?,
                metrics: Arc::clone(&self.metrics),
            }))
        }

        fn put(&self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
            self.inner.put(key, value)
        }

        fn delete(&self, key: &[u8]) -> Result<()> {
            self.inner.delete(key)
        }

        fn batch(&self) -> Self::Batch {
            self.inner.batch()
        }
    }

    impl LightClientStorage for CountingStorage {}

    fn append_indexed_blocks(
        storage: &Storage,
        parent_hash: &mut packed::Byte32,
        next_number: &mut u64,
        blocks_transactions: Vec<Vec<packed::Transaction>>,
    ) {
        if blocks_transactions.is_empty() {
            return;
        }
        let start_number = *next_number;
        let mut built_blocks = Vec::with_capacity(blocks_transactions.len());
        for transactions in blocks_transactions {
            let number = *next_number;
            let mut builder = BlockBuilder::default()
                .number(number)
                .epoch(EpochNumberWithFraction::new(0, number, 1000))
                .parent_hash(parent_hash.clone());
            for transaction in transactions {
                builder = builder.transaction(transaction.into_view());
            }
            let block = builder.build();
            *parent_hash = block.hash();
            *next_number += 1;
            built_blocks.push(block);
        }

        let end_number = *next_number - 1;
        let tip = built_blocks.last().unwrap().header().data();
        let recent: Vec<_> = built_blocks[..built_blocks.len() - 1]
            .iter()
            .map(|block| block.header())
            .collect();
        let engine = storage.engine();
        engine
            .accept_proven_extension(&U256::from(end_number + 1), &tip, &recent)
            .unwrap();
        for block in &built_blocks {
            engine
                .store_proved_header(
                    &HeaderWithExtension {
                        header: block.header().data(),
                        extension: block.extension(),
                    },
                    &tip,
                )
                .unwrap();
        }

        let matched: Vec<(u64, packed::Byte32)> = built_blocks
            .iter()
            .map(|block| (block.number(), block.hash()))
            .collect();
        storage.add_positioned_matched_blocks(start_number, built_blocks.len() as u64, matched);
        for block in &built_blocks {
            storage.filter_block(block.data());
        }
    }

    fn paginate_all(
        service: &LightClientService<CountingStorage>,
        make_search_key: impl Fn() -> SearchKey,
        descending: bool,
        limit: u32,
    ) -> Vec<Tx> {
        let mut collected = Vec::new();
        let mut cursor = None;
        loop {
            let order = if descending { Order::Desc } else { Order::Asc };
            let page = service
                .get_transactions(make_search_key(), order, limit.into(), cursor)
                .unwrap();
            if page.objects.is_empty() {
                break;
            }
            collected.extend(page.objects);
            if page.last_cursor.is_empty() {
                break;
            }
            cursor = Some(page.last_cursor);
        }
        collected
    }

    #[test]
    fn get_transactions_bounded_history_independent_of_remaining_entries() {
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::new(directory.path());
        let genesis = BlockBuilder::default().number(0u64).build();
        storage.init_genesis_block(genesis.data());

        let lock_script = packed::Script::new_builder()
            .args(b"issue-311-bounded".as_slice().pack())
            .build();
        storage.update_filter_scripts(
            vec![ScriptStatus {
                script: lock_script.clone(),
                script_type: crate::storage::ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        );

        let make_single_cell_tx = |nonce: u64| {
            TransactionBuilder::default()
                .output(
                    packed::CellOutput::new_builder()
                        .capacity(100u64 + nonce)
                        .lock(lock_script.clone())
                        .build(),
                )
                .output_data(packed::Bytes::default())
                .build()
                .data()
        };

        let mut parent_hash = genesis.hash();
        let mut next_number = 1u64;
        let initial_blocks = (1..=20u64).map(|i| vec![make_single_cell_tx(i)]).collect();
        append_indexed_blocks(&storage, &mut parent_hash, &mut next_number, initial_blocks);

        let (counting, metrics) = CountingStorage::new(storage.clone());
        let service = LightClientService::new(Arc::new(counting));

        let query_first_page = |grouped: bool, order: Order| {
            metrics.reset();
            let page = service
                .get_transactions(
                    SearchKey {
                        script: lock_script.clone().into(),
                        script_type: ScriptType::Lock,
                        group_by_transaction: Some(grouped),
                        ..Default::default()
                    },
                    order,
                    3u32.into(),
                    None,
                )
                .unwrap();
            assert_eq!(page.objects.len(), 3);
            metrics.snapshot()
        };

        let small_ungrouped_asc = query_first_page(false, Order::Asc);
        let small_ungrouped_desc = query_first_page(false, Order::Desc);
        let small_grouped_asc = query_first_page(true, Order::Asc);
        let small_grouped_desc = query_first_page(true, Order::Desc);

        // Grow history by 10x (20 -> 220 transactions).
        let extra_blocks = (21..=220u64)
            .map(|i| vec![make_single_cell_tx(i)])
            .collect();
        append_indexed_blocks(&storage, &mut parent_hash, &mut next_number, extra_blocks);

        let large_ungrouped_asc = query_first_page(false, Order::Asc);
        let large_ungrouped_desc = query_first_page(false, Order::Desc);
        let large_grouped_asc = query_first_page(true, Order::Asc);
        let large_grouped_desc = query_first_page(true, Order::Desc);

        // Both single-snapshot scan calls and examined keys stay strictly bounded and constant.
        for (small, large, expected_max_keys) in [
            (small_ungrouped_asc, large_ungrouped_asc, 3usize),
            (small_ungrouped_desc, large_ungrouped_desc, 3usize),
            (small_grouped_asc, large_grouped_asc, 4usize),
            (small_grouped_desc, large_grouped_desc, 4usize),
        ] {
            assert_eq!(small.0, 1);
            assert_eq!(large.0, 1);
            assert_eq!(small.1, large.1);
            assert!(large.1 <= expected_max_keys, "keys_examined={}", large.1);
        }
    }

    fn grouped_summary(transactions: &[Tx]) -> Vec<(H256, usize)> {
        transactions
            .iter()
            .map(|tx| match tx {
                Tx::Grouped(item) => (item.transaction.hash.clone(), item.cells.len()),
                Tx::Ungrouped(_) => panic!("expected grouped transaction"),
            })
            .collect()
    }

    #[test]
    fn get_transactions_grouped_and_filtered_pagination_across_batch_boundaries() {
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::new(directory.path());
        let genesis = BlockBuilder::default().number(0u64).build();
        storage.init_genesis_block(genesis.data());

        let lock_script = packed::Script::new_builder()
            .args(b"issue-311-lock".as_slice().pack())
            .build();
        let filter_type_script = packed::Script::new_builder()
            .args(b"issue-311-type".as_slice().pack())
            .build();
        storage.update_filter_scripts(
            vec![
                ScriptStatus {
                    script: lock_script.clone(),
                    script_type: crate::storage::ScriptType::Lock,
                    block_number: 0,
                },
                ScriptStatus {
                    script: filter_type_script.clone(),
                    script_type: crate::storage::ScriptType::Type,
                    block_number: 0,
                },
            ],
            SetScriptsCommand::All,
        );

        let make_tx = |outputs_count: usize, with_type: bool, base_capacity: u64| {
            let mut builder = TransactionBuilder::default();
            for index in 0..outputs_count {
                let mut output = packed::CellOutput::new_builder()
                    .capacity(base_capacity + index as u64)
                    .lock(lock_script.clone());
                if with_type {
                    output = output.type_(Some(filter_type_script.clone()).pack());
                }
                builder = builder
                    .output(output.build())
                    .output_data(packed::Bytes::default());
            }
            builder.build()
        };

        // Block 1: 1 cell (with type)
        // Block 2: 25 cells (with type) -> spans multiple storage batches even at limit=2
        // Block 3: 2 cells (without type)
        // Block 4: 4 cells (with type)
        // Block 5: 3 cells (with type)
        // Blocks 6..=105: 100 trailing transactions WITHOUT filter_type_script
        // (tests both unfiltered tail isolation and filtered-out trailing history isolation)
        let tx_block_1 = make_tx(1, true, 1000);
        let tx_block_2_large = make_tx(25, true, 2000);
        let tx_block_3_no_type = make_tx(2, false, 3000);
        let tx_block_4 = make_tx(4, true, 4000);
        let tx_block_5 = make_tx(3, true, 5000);
        let trailing_txs: Vec<_> = (6..=105u64)
            .map(|n| make_tx(1, false, 10_000 + n))
            .collect();

        let mut blocks_transactions = vec![
            vec![tx_block_1.data()],
            vec![tx_block_2_large.data()],
            vec![tx_block_3_no_type.data()],
            vec![tx_block_4.data()],
            vec![tx_block_5.data()],
        ];
        for tx in &trailing_txs {
            blocks_transactions.push(vec![tx.data()]);
        }

        let mut parent_hash = genesis.hash();
        let mut next_number = 1u64;
        append_indexed_blocks(
            &storage,
            &mut parent_hash,
            &mut next_number,
            blocks_transactions,
        );

        let (counting, metrics) = CountingStorage::new(storage);
        let service = LightClientService::new(Arc::new(counting));

        // 1. Grouped page 1 (limit=2, Asc) ends on the 25-cell transaction in block 2:
        //    it must return all 25 cells intact without scanning ANY of the 100 trailing blocks.
        metrics.reset();
        let first_grouped_page = service
            .get_transactions(
                SearchKey {
                    script: lock_script.clone().into(),
                    script_type: ScriptType::Lock,
                    group_by_transaction: Some(true),
                    ..Default::default()
                },
                Order::Asc,
                2u32.into(),
                None,
            )
            .unwrap();
        assert_eq!(
            grouped_summary(&first_grouped_page.objects),
            vec![
                (tx_block_1.hash().unpack(), 1),
                (tx_block_2_large.hash().unpack(), 25),
            ]
        );
        let (calls, keys_examined) = metrics.snapshot();
        assert_eq!(
            calls, 1,
            "single ReadSnapshot scan serves the entire grouped page"
        );
        assert_eq!(keys_examined, 27);

        // 2. Filtered grouped page 2 (limit=2, Asc) ends on block 5, followed by 100
        //    non-matching trailing blocks: streaming scan stops on block 6's key
        //    without scanning the 100 filtered-out trailing blocks.
        metrics.reset();
        let second_filtered_page = service
            .get_transactions(
                SearchKey {
                    script: lock_script.clone().into(),
                    script_type: ScriptType::Lock,
                    group_by_transaction: Some(true),
                    filter: Some(SearchKeyFilter {
                        script: Some(filter_type_script.clone().into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                Order::Asc,
                2u32.into(),
                Some(first_grouped_page.last_cursor.clone()),
            )
            .unwrap();
        assert_eq!(
            grouped_summary(&second_filtered_page.objects),
            vec![
                (tx_block_4.hash().unpack(), 4),
                (tx_block_5.hash().unpack(), 3),
            ]
        );
        let (filtered_calls, filtered_keys_examined) = metrics.snapshot();
        assert_eq!(filtered_calls, 1);
        // Block 3 (2 skipped) + Block 4 (4) + Block 5 (3) + Block 6 boundary (1) = 10.
        assert_eq!(filtered_keys_examined, 10);

        // 3. Full pagination (limit=2) in both Asc and Desc for grouped & ungrouped,
        //    filtered by type script + block_range [1, 6).
        let expected_filtered_asc: Vec<(H256, usize)> = vec![
            (tx_block_1.hash().unpack(), 1),
            (tx_block_2_large.hash().unpack(), 25),
            (tx_block_4.hash().unpack(), 4),
            (tx_block_5.hash().unpack(), 3),
        ];
        let mut expected_filtered_desc = expected_filtered_asc.clone();
        expected_filtered_desc.reverse();

        for (descending, expected) in [
            (false, &expected_filtered_asc),
            (true, &expected_filtered_desc),
        ] {
            let grouped_pages = paginate_all(
                &service,
                || SearchKey {
                    script: lock_script.clone().into(),
                    script_type: ScriptType::Lock,
                    group_by_transaction: Some(true),
                    filter: Some(SearchKeyFilter {
                        script: Some(filter_type_script.clone().into()),
                        block_range: Some([1u64.into(), 6u64.into()]),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                descending,
                2,
            );
            assert_eq!(&grouped_summary(&grouped_pages), expected);

            let ungrouped_pages = paginate_all(
                &service,
                || SearchKey {
                    script: lock_script.clone().into(),
                    script_type: ScriptType::Lock,
                    group_by_transaction: Some(false),
                    filter: Some(SearchKeyFilter {
                        script: Some(filter_type_script.clone().into()),
                        block_range: Some([1u64.into(), 6u64.into()]),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                descending,
                2,
            );
            let expected_total_cells: usize = expected.iter().map(|(_, count)| *count).sum();
            assert_eq!(ungrouped_pages.len(), expected_total_cells);
        }

        // 4. Unfiltered grouped pagination across the entire 105-block history in both directions,
        //    plus empty-result and cursor-after-last-tx checks.
        let mut expected_all_asc = vec![
            (tx_block_1.hash().unpack(), 1usize),
            (tx_block_2_large.hash().unpack(), 25),
            (tx_block_3_no_type.hash().unpack(), 2),
            (tx_block_4.hash().unpack(), 4),
            (tx_block_5.hash().unpack(), 3),
        ];
        expected_all_asc.extend(trailing_txs.iter().map(|tx| (tx.hash().unpack(), 1)));
        let mut expected_all_desc = expected_all_asc.clone();
        expected_all_desc.reverse();

        for (descending, expected) in [(false, &expected_all_asc), (true, &expected_all_desc)] {
            let grouped_pages = paginate_all(
                &service,
                || SearchKey {
                    script: lock_script.clone().into(),
                    script_type: ScriptType::Lock,
                    group_by_transaction: Some(true),
                    ..Default::default()
                },
                descending,
                2,
            );
            assert_eq!(&grouped_summary(&grouped_pages), expected);

            // Empty result (block range past tip) returns empty objects and empty cursor.
            let order = if descending { Order::Desc } else { Order::Asc };
            let empty_page = service
                .get_transactions(
                    SearchKey {
                        script: lock_script.clone().into(),
                        script_type: ScriptType::Lock,
                        group_by_transaction: Some(true),
                        filter: Some(SearchKeyFilter {
                            block_range: Some([500u64.into(), 600u64.into()]),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    order,
                    2u32.into(),
                    None,
                )
                .unwrap();
            assert!(empty_page.objects.is_empty());
            assert!(empty_page.last_cursor.is_empty());
        }
    }

    #[test]
    fn exact_script_block_range_seeks_directly_for_cells_txs_and_capacity() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new(dir.path());
        let genesis = ckb_chain_spec::consensus::ConsensusBuilder::default()
            .build()
            .genesis_block()
            .clone();
        storage.init_genesis_block(genesis.data());

        let lock_script = packed::Script::new_builder()
            .args(vec![0x55u8; 20].pack())
            .build();
        storage.update_filter_scripts(
            vec![ScriptStatus {
                script: lock_script.clone(),
                script_type: crate::storage::ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        );

        let mut parent_hash = genesis.hash();
        let mut next_number = 1u64;
        let blocks: Vec<Vec<packed::Transaction>> = (1u64..=50)
            .map(|n| {
                vec![TransactionBuilder::default()
                    .output(
                        packed::CellOutput::new_builder()
                            .lock(lock_script.clone())
                            .capacity(n * 100)
                            .build(),
                    )
                    .output_data(packed::Bytes::default())
                    .build()
                    .data()]
            })
            .collect();
        append_indexed_blocks(&storage, &mut parent_hash, &mut next_number, blocks);

        let (counting, metrics) = CountingStorage::new(storage);
        let service = LightClientService::new(Arc::new(counting));
        let make_key = |grouped: Option<bool>, range: [u64; 2]| SearchKey {
            script: lock_script.clone().into(),
            script_type: ScriptType::Lock,
            group_by_transaction: grouped,
            filter: Some(SearchKeyFilter {
                block_range: Some([range[0].into(), range[1].into()]),
                ..Default::default()
            }),
            ..Default::default()
        };

        // Empty / inverted ranges short-circuit with zero storage scans.
        for empty_range in [[25, 25], [30, 20]] {
            metrics.reset();
            let cells = service
                .get_cells(make_key(None, empty_range), Order::Asc, 10u32.into(), None)
                .unwrap();
            assert!(cells.objects.is_empty());
            assert!(cells.last_cursor.is_empty());
            assert_eq!(metrics.cell_snapshot(), (0, 0));

            let txs = service
                .get_transactions(
                    make_key(Some(true), empty_range),
                    Order::Desc,
                    10u32.into(),
                    None,
                )
                .unwrap();
            assert!(txs.objects.is_empty());
            assert!(txs.last_cursor.is_empty());
            assert_eq!(metrics.snapshot(), (0, 0));

            let cap = service
                .get_cells_capacity(make_key(None, empty_range))
                .unwrap();
            assert_eq!(cap.capacity.value(), 0);
            assert_eq!(cap.block_number.value(), 50);
            assert_eq!(metrics.cell_snapshot(), (0, 0));
        }

        // Exact-script query for [20, 23) across 50 blocks must skip blocks 1..20 and 24..=50.
        for (descending, expected_blocks) in
            [(false, vec![20u64, 21, 22]), (true, vec![22u64, 21, 20])]
        {
            let make_order = || if descending { Order::Desc } else { Order::Asc };
            metrics.reset();
            let cells = service
                .get_cells(make_key(None, [20, 23]), make_order(), 10u32.into(), None)
                .unwrap();
            let got_blocks: Vec<u64> = cells
                .objects
                .iter()
                .map(|c| c.block_number.value())
                .collect();
            assert_eq!(got_blocks, expected_blocks);
            let (cell_calls, cell_keys) = metrics.cell_snapshot();
            assert_eq!(cell_calls, 1);
            // 3 matching rows + 1 boundary row triggering early Break = 4 keys (not 23 or 50).
            assert_eq!(cell_keys, 4);

            for grouped in [true, false] {
                metrics.reset();
                let txs = service
                    .get_transactions(
                        make_key(Some(grouped), [20, 23]),
                        make_order(),
                        10u32.into(),
                        None,
                    )
                    .unwrap();
                let got_tx_blocks: Vec<u64> = txs
                    .objects
                    .iter()
                    .map(|tx| match tx {
                        Tx::Grouped(t) => t.block_number.value(),
                        Tx::Ungrouped(t) => t.block_number.value(),
                    })
                    .collect();
                assert_eq!(got_tx_blocks, expected_blocks);
                let (tx_calls, tx_keys) = metrics.snapshot();
                assert_eq!(tx_calls, 1);
                assert_eq!(tx_keys, 4);
            }
        }

        // get_cells_capacity with [20, 23) examines only 4 keys (3 in-range + 1 boundary).
        metrics.reset();
        let cap = service
            .get_cells_capacity(make_key(None, [20, 23]))
            .unwrap();
        assert_eq!(cap.capacity.value(), (20 + 21 + 22) * 100);
        assert_eq!(metrics.cell_snapshot(), (1, 4));

        // Multi-page pagination with after_cursor over [20, 25) in both Asc and Desc.
        for (descending, expected_blocks) in [
            (false, vec![20u64, 21, 22, 23, 24]),
            (true, vec![24u64, 23, 22, 21, 20]),
        ] {
            metrics.reset();
            let mut cursor = None;
            let mut collected = Vec::new();
            loop {
                let order = if descending { Order::Desc } else { Order::Asc };
                let page = service
                    .get_cells(make_key(None, [20, 25]), order, 2u32.into(), cursor)
                    .unwrap();
                if page.objects.is_empty() {
                    break;
                }
                collected.extend(page.objects.iter().map(|c| c.block_number.value()));
                cursor = Some(page.last_cursor);
            }
            assert_eq!(collected, expected_blocks);
            let (_, total_keys) = metrics.cell_snapshot();
            // 5 matching rows across 3 pages (2 + 2 + 1+boundary) + 1 boundary key on the final empty page = 7.
            assert_eq!(total_keys, 7);
        }
    }

    #[test]
    fn prefix_query_with_longer_sibling_script_and_block_range_scans_both_scripts() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new(dir.path());
        let genesis = ckb_chain_spec::consensus::ConsensusBuilder::default()
            .build()
            .genesis_block()
            .clone();
        storage.init_genesis_block(genesis.data());

        let base_script = packed::Script::new_builder()
            .args(b"wallet".to_vec().pack())
            .build();
        let sibling_script = packed::Script::new_builder()
            .args(b"wallet-extra".to_vec().pack())
            .build();
        storage.update_filter_scripts(
            vec![
                ScriptStatus {
                    script: base_script.clone(),
                    script_type: crate::storage::ScriptType::Lock,
                    block_number: 0,
                },
                ScriptStatus {
                    script: sibling_script.clone(),
                    script_type: crate::storage::ScriptType::Lock,
                    block_number: 0,
                },
            ],
            SetScriptsCommand::All,
        );

        let mut parent_hash = genesis.hash();
        let mut next_number = 1u64;
        let blocks: Vec<Vec<packed::Transaction>> = (1u64..=10)
            .map(|n| {
                let tx_base = TransactionBuilder::default()
                    .output(
                        packed::CellOutput::new_builder()
                            .lock(base_script.clone())
                            .capacity(n * 10)
                            .build(),
                    )
                    .output_data(packed::Bytes::default())
                    .build()
                    .data();
                let tx_sibling = TransactionBuilder::default()
                    .output(
                        packed::CellOutput::new_builder()
                            .lock(sibling_script.clone())
                            .capacity(n * 100)
                            .build(),
                    )
                    .output_data(packed::Bytes::default())
                    .build()
                    .data();
                vec![tx_base, tx_sibling]
            })
            .collect();
        append_indexed_blocks(&storage, &mut parent_hash, &mut next_number, blocks);

        let service = LightClientService::new(Arc::new(storage));
        let make_prefix_key = |grouped: Option<bool>| SearchKey {
            script: base_script.clone().into(),
            script_type: ScriptType::Lock,
            group_by_transaction: grouped,
            filter: Some(SearchKeyFilter {
                block_range: Some([4u64.into(), 7u64.into()]),
                ..Default::default()
            }),
            ..Default::default()
        };

        // Both base_script (blocks 4,5,6) and sibling_script (blocks 4,5,6) must be returned!
        for descending in [false, true] {
            let make_order = || if descending { Order::Desc } else { Order::Asc };
            let cells = service
                .get_cells(make_prefix_key(None), make_order(), 20u32.into(), None)
                .unwrap();
            assert_eq!(cells.objects.len(), 6);
            let mut blocks_seen: Vec<u64> = cells
                .objects
                .iter()
                .map(|c| c.block_number.value())
                .collect();
            blocks_seen.sort_unstable();
            assert_eq!(blocks_seen, vec![4, 4, 5, 5, 6, 6]);

            for grouped in [true, false] {
                let txs = service
                    .get_transactions(
                        make_prefix_key(Some(grouped)),
                        make_order(),
                        20u32.into(),
                        None,
                    )
                    .unwrap();
                assert_eq!(txs.objects.len(), 6);
            }
        }

        let cap = service.get_cells_capacity(make_prefix_key(None)).unwrap();
        assert_eq!(cap.capacity.value(), (4 + 5 + 6) * (10 + 100));
    }
}
