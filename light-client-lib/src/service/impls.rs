use std::sync::{Arc, Mutex};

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
        canonical, extract_raw_data, IteratorStart, KVPair, Key, KeyPrefix, LightClientStorage,
        StorageWithChainData,
    },
};

const TX_KEY_SUFFIX_LEN: usize = 17;
const TX_CELL_SUFFIX_LEN: usize = 5;
const INITIAL_SAME_TX_BATCH_SIZE: usize = 16;
const MAX_TX_INDEX_BATCH_SIZE: usize = 256;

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

// Iterator callbacks cannot return Result; retain failures instead of silently
// turning unvalidated rows into missing cells, history or a zero balance.
fn query_transaction<S: LightClientStorage>(
    storage: &S,
    hash: &packed::Byte32,
    number: u64,
    index: u32,
    cache: &Mutex<Option<QueryTransaction>>,
    error: &Mutex<Option<Error>>,
) -> Option<packed::Transaction> {
    match read_indexed_transaction(storage, hash, number, index, cache) {
        Ok(tx) => Some(tx),
        Err(e) => {
            *error.lock().expect("query error lock") = Some(e);
            None
        }
    }
}
// One validated transaction per query, shared by its filtering/rendering passes.
// Memory is bounded to one transaction; the accepted/index context is rechecked
// before returning. No observation is reused across public calls.
struct QueryTransaction {
    hash: packed::Byte32,
    number: u64,
    index: u32,
    transaction: packed::Transaction,
}
fn read_indexed_transaction<S: LightClientStorage>(
    storage: &S,
    hash: &packed::Byte32,
    number: u64,
    index: u32,
    cache: &Mutex<Option<QueryTransaction>>,
) -> Result<packed::Transaction> {
    let mut cached = cache.lock().expect("query transaction lock");
    if let Some(old) = cached.as_ref() {
        if old.hash == *hash && old.number == number && old.index == index {
            return Ok(old.transaction.clone());
        }
    }
    let transaction = canonical::indexed_transaction(storage, hash, number, index)?;
    *cached = Some(QueryTransaction {
        hash: hash.clone(),
        number,
        index,
        transaction: transaction.clone(),
    });
    Ok(transaction)
}
fn query_result(error: &Mutex<Option<Error>>) -> Result<()> {
    if let Some(error) = error.lock().expect("query error lock").take() {
        Err(error)
    } else {
        Ok(())
    }
}

fn query_scope(search_key: &SearchKey) -> Vec<u8> {
    let script: packed::Script = search_key.script.clone().into();
    let mut scope = script.as_slice().to_vec();
    scope.push(match search_key.script_type {
        ScriptType::Lock => 0,
        ScriptType::Type => 1,
    });
    scope
}
fn query_hash(bytes: &[u8], error: &Mutex<Option<Error>>) -> Option<packed::Byte32> {
    match packed::Byte32::from_slice(bytes) {
        Ok(hash) => Some(hash),
        Err(_) => {
            *error.lock().expect("query error lock") =
                Some(Error::runtime("invalid watched transaction hash"));
            None
        }
    }
}
fn query_output(
    tx: &packed::Transaction,
    index: usize,
    error: &Mutex<Option<Error>>,
) -> Option<(packed::CellOutput, packed::Bytes)> {
    match (
        tx.raw().outputs().get(index),
        tx.raw().outputs_data().get(index),
    ) {
        (Some(output), Some(data)) => Some((output, data)),
        _ => {
            *error.lock().expect("query error lock") =
                Some(Error::runtime("invalid watched output index"));
            None
        }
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
    /// This method implements the core business logic for retrieving cells,
    /// including filtering by script, capacity, data length, and block range.
    pub fn get_cells(
        &self,
        search_key: SearchKey,
        order: Order,
        limit: Uint32,
        after_cursor: Option<JsonBytes>,
    ) -> Result<Pagination<Cell>> {
        let scope = query_scope(&search_key);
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

        let context = canonical::query_context_for(self.storage.as_ref(), &scope)?;
        let query_error = Arc::new(Mutex::new(None));
        let query_cache = Arc::new(Mutex::new(None));

        // Use collect_iterator with custom logic
        let take_while_fn = Box::new(move |key: &[u8]| key.starts_with(&prefix));

        let storage_clone = Arc::clone(&self.storage);
        let error_clone = query_error.clone();
        let cache_clone = query_cache.clone();
        let filter_map_fn = Box::new(move |key: &[u8], value: &[u8]| -> Option<Vec<u8>> {
            let tx_hash = query_hash(value, &error_clone)?;
            let output_index = u32::from_be_bytes(key[key.len() - 4..].try_into().ok()?);
            let tx_index = u32::from_be_bytes(key[key.len() - 8..key.len() - 4].try_into().ok()?);
            let block_number =
                u64::from_be_bytes(key[key.len() - 16..key.len() - 8].try_into().ok()?);

            let tx = query_transaction(
                storage_clone.as_ref(),
                &tx_hash,
                block_number,
                tx_index,
                &cache_clone,
                &error_clone,
            )?;

            let (output, output_data) = query_output(&tx, output_index as usize, &error_clone)?;

            // Apply filters
            if let Some(prefix) = filter_prefix.as_ref() {
                match filter_script_type {
                    ScriptType::Lock => {
                        if !extract_raw_data(&output.lock())
                            .as_slice()
                            .starts_with(prefix)
                        {
                            return None;
                        }
                    }
                    ScriptType::Type => {
                        if output.type_().is_none()
                            || !extract_raw_data(&output.type_().to_opt().unwrap())
                                .as_slice()
                                .starts_with(prefix)
                        {
                            return None;
                        }
                    }
                }
            }

            if let Some([r0, r1]) = filter_script_len_range {
                match filter_script_type {
                    ScriptType::Lock => {
                        let script_len = extract_raw_data(&output.lock()).len();
                        if script_len < r0 || script_len >= r1 {
                            return None;
                        }
                    }
                    ScriptType::Type => {
                        let script_len = output
                            .type_()
                            .to_opt()
                            .map(|script| extract_raw_data(&script).len())
                            .unwrap_or_default();
                        if script_len < r0 || script_len >= r1 {
                            return None;
                        }
                    }
                }
            }

            if let Some([r0, r1]) = filter_output_data_len_range {
                if output_data.len() < r0 || output_data.len() >= r1 {
                    return None;
                }
            }

            if let Some([r0, r1]) = filter_output_capacity_range {
                let capacity: core::Capacity = output.capacity().unpack();
                if capacity < r0 || capacity >= r1 {
                    return None;
                }
            }

            if let Some([r0, r1]) = filter_block_range {
                if block_number < r0 || block_number >= r1 {
                    return None;
                }
            }

            // Return the original value (tx_hash) to indicate this item passed all filters
            Some(value.to_vec())
        });

        let results = self.storage.try_collect_iterator(
            iter_start,
            iter_direction,
            take_while_fn,
            filter_map_fn,
            limit,
        )?;

        // Convert results to Cell objects
        let mut last_key = Vec::new();
        let cells = results
            .into_iter()
            .filter_map(|kv_pair| {
                let key = kv_pair.key;
                let value = kv_pair.value;

                let tx_hash = query_hash(&value, &query_error)?;
                let output_index = u32::from_be_bytes(key[key.len() - 4..].try_into().ok()?);
                let tx_index =
                    u32::from_be_bytes(key[key.len() - 8..key.len() - 4].try_into().ok()?);
                let block_number =
                    u64::from_be_bytes(key[key.len() - 16..key.len() - 8].try_into().ok()?);

                let tx = query_transaction(
                    self.storage.as_ref(),
                    &tx_hash,
                    block_number,
                    tx_index,
                    &query_cache,
                    &query_error,
                )?;
                let (output, output_data) = query_output(&tx, output_index as usize, &query_error)?;

                last_key = key;

                Some(Cell {
                    output: output.into(),
                    output_data: if with_data {
                        Some(output_data.into())
                    } else {
                        None
                    },
                    out_point: packed::OutPoint::new(tx_hash, output_index).into(),
                    block_number: block_number.into(),
                    tx_index: tx_index.into(),
                })
            })
            .collect();

        query_result(&query_error)?;
        canonical::check_query_context_for(self.storage.as_ref(), &context, &scope)?;
        Ok(Pagination {
            objects: cells,
            last_cursor: JsonBytes::from_vec(last_key),
        })
    }

    /// Get transactions by search key with pagination
    ///
    /// This method supports two modes:
    /// - group_by_transaction=false: Returns each cell (input/output) as separate transaction entry
    /// - group_by_transaction=true: Groups all cells belonging to same transaction together
    pub fn get_transactions(
        &self,
        search_key: SearchKey,
        order: Order,
        limit: Uint32,
        after_cursor: Option<JsonBytes>,
    ) -> Result<Pagination<Tx>> {
        let scope = query_scope(&search_key);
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

        let context = canonical::query_context_for(self.storage.as_ref(), &scope)?;
        let query_error = Arc::new(Mutex::new(None));
        let query_cache = Arc::new(Mutex::new(None));

        let filter_script_is_lock = matches!(search_key.script_type, ScriptType::Type);

        let collect_batch = |start: IteratorStart,
                             batch_limit: usize,
                             take_while_prefix: &[u8],
                             exact_key_len: Option<usize>|
         -> Result<Vec<KVPair>> {
            let prefix_clone = take_while_prefix.to_vec();
            let take_while_fn = Box::new(move |key: &[u8]| {
                exact_key_len.is_none_or(|len| key.len() == len) && key.starts_with(&prefix_clone)
            });

            let storage_clone = Arc::clone(&self.storage);
            let filter_script_clone = filter_script.clone();
            let error_clone = query_error.clone();
            let filter_map_fn = Box::new(move |key: &[u8], value: &[u8]| -> Option<Vec<u8>> {
                let (block_number, tx_index, io_index, io_type) = decode_tx_key_suffix(key)?;
                if let Some([r0, r1]) = filter_block_range {
                    if block_number < r0 || block_number >= r1 {
                        return None;
                    }
                }

                if let Some(filter_script) = filter_script_clone.as_ref() {
                    let filter_key = if filter_script_is_lock {
                        Key::TxLockScript(filter_script, block_number, tx_index, io_index, io_type)
                            .into_vec()
                    } else {
                        Key::TxTypeScript(filter_script, block_number, tx_index, io_index, io_type)
                            .into_vec()
                    };
                    let filter_script_matched = storage_clone
                        .get(filter_key)
                        .map_err(|error| {
                            *error_clone.lock().expect("query error lock") = Some(error)
                        })
                        .ok()?
                        .is_some();

                    if !filter_script_matched {
                        return None;
                    }
                }

                Some(value.to_vec())
            });

            let batch = self.storage.try_collect_iterator(
                start,
                iter_direction,
                take_while_fn,
                filter_map_fn,
                batch_limit,
            )?;
            query_result(&query_error)?;
            canonical::check_query_context_for(self.storage.as_ref(), &context, &scope)?;
            Ok(batch)
        };

        if search_key.group_by_transaction.unwrap_or_default() {
            let mut tx_with_cells: Vec<TxWithCells> = Vec::new();
            let mut last_key = Vec::new();
            let mut current_start = iter_start;

            let append_grouped_batch = |batch: Vec<KVPair>,
                                        tx_with_cells: &mut Vec<TxWithCells>,
                                        last_key: &mut Vec<u8>|
             -> Result<bool> {
                for kv_pair in batch {
                    let key = kv_pair.key;
                    let value = kv_pair.value;

                    let tx_hash = packed::Byte32::from_slice(&value)
                        .map_err(|_| Error::runtime("invalid watched transaction hash"))?;

                    if tx_with_cells.len() == limit
                        && tx_with_cells.last().unwrap().transaction.hash != tx_hash.unpack()
                    {
                        return Ok(true);
                    }

                    let (block_number, tx_index, io_index, storage_io_type) =
                        decode_tx_key_suffix(&key)
                            .ok_or_else(|| Error::runtime("invalid watched transaction key"))?;
                    let tx = read_indexed_transaction(
                        self.storage.as_ref(),
                        &tx_hash,
                        block_number,
                        tx_index,
                        &query_cache,
                    )?;
                    let io_type: CellType = storage_io_type.into();

                    let last_tx_hash_is_same = tx_with_cells
                        .last_mut()
                        .map(|last| {
                            if last.transaction.hash == tx_hash.unpack() {
                                last.cells.push((io_type.clone(), io_index.into()));
                                true
                            } else {
                                false
                            }
                        })
                        .unwrap_or_default();

                    if !last_tx_hash_is_same {
                        tx_with_cells.push(TxWithCells {
                            transaction: tx.into_view().into(),
                            block_number: block_number.into(),
                            tx_index: tx_index.into(),
                            cells: vec![(io_type, io_index.into())],
                        });
                    }
                    *last_key = key;
                }
                Ok(false)
            };

            // Finish only the remaining cells of `tx_with_cells.last()` by narrowing
            // `take_while` to that transaction's exact key prefix so unrelated later
            // transactions and filtered-out trailing history are never scanned.
            let finish_current_transaction =
                |tx_with_cells: &mut Vec<TxWithCells>, last_key: &mut Vec<u8>| -> Result<()> {
                    if last_key.len() < TX_KEY_SUFFIX_LEN {
                        return Ok(());
                    }
                    let tx_prefix = last_key[..last_key.len() - TX_CELL_SUFFIX_LEN].to_vec();
                    let expected_key_len = last_key.len();
                    let mut tail_batch_limit = INITIAL_SAME_TX_BATCH_SIZE;

                    loop {
                        let batch = collect_batch(
                            IteratorStart::After(last_key.clone()),
                            tail_batch_limit,
                            &tx_prefix,
                            Some(expected_key_len),
                        )?;
                        let fetched = batch.len();
                        let saw_other_tx = append_grouped_batch(batch, tx_with_cells, last_key)?;
                        if saw_other_tx || fetched < tail_batch_limit {
                            break;
                        }
                        tail_batch_limit = tail_batch_limit
                            .saturating_mul(2)
                            .min(MAX_TX_INDEX_BATCH_SIZE);
                    }
                    Ok(())
                };

            while tx_with_cells.len() < limit {
                let batch_limit = (limit - tx_with_cells.len()).min(MAX_TX_INDEX_BATCH_SIZE);
                let batch = collect_batch(current_start, batch_limit, &prefix, None)?;
                let fetched = batch.len();
                let prev_tx_count = tx_with_cells.len();
                let saw_other_tx = append_grouped_batch(batch, &mut tx_with_cells, &mut last_key)?;

                if saw_other_tx || fetched < batch_limit {
                    break;
                }
                if tx_with_cells.len() == limit || tx_with_cells.len() == prev_tx_count {
                    finish_current_transaction(&mut tx_with_cells, &mut last_key)?;
                    if tx_with_cells.len() == limit {
                        break;
                    }
                }
                current_start = IteratorStart::After(last_key.clone());
            }

            canonical::check_query_context_for(self.storage.as_ref(), &context, &scope)?;
            Ok(Pagination {
                objects: tx_with_cells.into_iter().map(Tx::Grouped).collect(),
                last_cursor: JsonBytes::from_vec(last_key),
            })
        } else {
            let mut last_key = Vec::new();
            let mut txs = Vec::new();
            let mut current_start = iter_start;

            while txs.len() < limit {
                let batch_limit = (limit - txs.len()).min(MAX_TX_INDEX_BATCH_SIZE);
                let batch = collect_batch(current_start, batch_limit, &prefix, None)?;
                let fetched = batch.len();

                for kv_pair in batch {
                    let key = kv_pair.key;
                    let value = kv_pair.value;

                    let tx_hash = packed::Byte32::from_slice(&value)
                        .map_err(|_| Error::runtime("invalid watched transaction hash"))?;
                    let (block_number, tx_index, io_index, storage_io_type) =
                        decode_tx_key_suffix(&key)
                            .ok_or_else(|| Error::runtime("invalid watched transaction key"))?;
                    let tx = read_indexed_transaction(
                        self.storage.as_ref(),
                        &tx_hash,
                        block_number,
                        tx_index,
                        &query_cache,
                    )?;
                    last_key = key;
                    txs.push(Tx::Ungrouped(TxWithCell {
                        transaction: tx.into_view().into(),
                        block_number: block_number.into(),
                        tx_index: tx_index.into(),
                        io_index: io_index.into(),
                        io_type: storage_io_type.into(),
                    }));
                }

                if fetched < batch_limit {
                    break;
                }
                current_start = IteratorStart::After(last_key.clone());
            }

            canonical::check_query_context_for(self.storage.as_ref(), &context, &scope)?;
            Ok(Pagination {
                objects: txs,
                last_cursor: JsonBytes::from_vec(last_key),
            })
        }
    }

    /// Get total capacity of cells matching the search key
    ///
    /// This method calculates the sum of capacities for all cells matching
    /// the search criteria and returns the total along with current tip block info.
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

        let context = canonical::query_context_for_capacity(self.storage.as_ref(), &scope)?;
        let query_error = Arc::new(Mutex::new(None));
        let query_cache = Arc::new(Mutex::new(None));

        let take_while_fn = Box::new(move |key: &[u8]| key.starts_with(&prefix));

        let storage_clone = Arc::clone(&self.storage);
        let error_clone = query_error.clone();
        let cache_clone = query_cache.clone();
        let filter_map_fn = Box::new(move |key: &[u8], value: &[u8]| -> Option<Vec<u8>> {
            let tx_hash = query_hash(value, &error_clone)?;
            let output_index = u32::from_be_bytes(key[key.len() - 4..].try_into().ok()?);
            let block_number =
                u64::from_be_bytes(key[key.len() - 16..key.len() - 8].try_into().ok()?);

            let tx_index = u32::from_be_bytes(key[key.len() - 8..key.len() - 4].try_into().ok()?);
            let tx = query_transaction(
                storage_clone.as_ref(),
                &tx_hash,
                block_number,
                tx_index,
                &cache_clone,
                &error_clone,
            )?;
            let (output, output_data) = query_output(&tx, output_index as usize, &error_clone)?;

            // Apply filters
            if let Some(prefix) = filter_prefix.as_ref() {
                match filter_script_type {
                    ScriptType::Lock => {
                        if !extract_raw_data(&output.lock())
                            .as_slice()
                            .starts_with(prefix)
                        {
                            return None;
                        }
                    }
                    ScriptType::Type => {
                        if output.type_().is_none()
                            || !extract_raw_data(&output.type_().to_opt().unwrap())
                                .as_slice()
                                .starts_with(prefix)
                        {
                            return None;
                        }
                    }
                }
            }

            if let Some([r0, r1]) = filter_script_len_range {
                match filter_script_type {
                    ScriptType::Lock => {
                        let script_len = extract_raw_data(&output.lock()).len();
                        if script_len < r0 || script_len >= r1 {
                            return None;
                        }
                    }
                    ScriptType::Type => {
                        let script_len = output
                            .type_()
                            .to_opt()
                            .map(|script| extract_raw_data(&script).len())
                            .unwrap_or_default();
                        if script_len < r0 || script_len >= r1 {
                            return None;
                        }
                    }
                }
            }

            if let Some([r0, r1]) = filter_output_data_len_range {
                if output_data.len() < r0 || output_data.len() >= r1 {
                    return None;
                }
            }

            if let Some([r0, r1]) = filter_output_capacity_range {
                let capacity: core::Capacity = output.capacity().unpack();
                if capacity < r0 || capacity >= r1 {
                    return None;
                }
            }

            if let Some([r0, r1]) = filter_block_range {
                if block_number < r0 || block_number >= r1 {
                    return None;
                }
            }

            // Return capacity as bytes
            Some(
                Unpack::<core::Capacity>::unpack(&output.capacity())
                    .as_u64()
                    .to_le_bytes()
                    .to_vec(),
            )
        });

        let results = self.storage.try_collect_iterator(
            iter_start,
            iter_direction,
            take_while_fn,
            filter_map_fn,
            usize::MAX,
        )?;

        query_result(&query_error)?;
        canonical::check_query_context_for_capacity(self.storage.as_ref(), &context, &scope)?;
        let capacity: u64 = results
            .into_iter()
            .filter_map(|kv_pair| {
                let value = kv_pair.value;
                Some(u64::from_le_bytes(value.try_into().ok()?))
            })
            .sum();

        let tip_header = packed::Header::from_slice(&context[32..32 + packed::Header::TOTAL_SIZE])
            .map_err(|_| Error::runtime("invalid accepted state"))?;
        let tip_header =
            canonical::forward_capacity_header_for(self.storage.as_ref(), tip_header, &scope)?;
        canonical::check_query_context_for_capacity(self.storage.as_ref(), &context, &scope)?;

        Ok(CellsCapacity {
            capacity: capacity.into(),
            block_hash: tip_header.calc_header_hash().unpack(),
            block_number: tip_header.raw().number().unpack(),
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

    /// Set filter scripts.
    ///
    /// Returns [`Error::Config`] if `all` or `partial` attempts to advance an already
    /// registered `(script, script_type)` past its effective cursor (its stored cursor, or the
    /// lower of its stored cursor and saved replay floor while an interrupted block write is
    /// pending) or passes conflicting duplicate `block_number` values for the same script.
    /// When validation rejects the request, none of the submitted script edits are applied and
    /// in-memory `matched_blocks` is not cleared (any previously pending crash recovery still
    /// completes before validation).
    pub fn set_scripts(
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
            canonical, BatchWriter, FilterMapFn, IteratorDirection, IteratorStart, KVPair,
            KeyPrefix, LightClientStorage, ScriptStatus, SetScriptsCommand, Storage,
            StorageBackend, TakeWhileFn,
        },
    };

    #[derive(Default)]
    struct TxScanMetrics {
        iterator_calls: AtomicUsize,
        max_iterator_limit: AtomicUsize,
        rows_returned: AtomicUsize,
        keys_examined: AtomicUsize,
    }

    impl TxScanMetrics {
        fn reset(&self) {
            self.iterator_calls.store(0, Ordering::SeqCst);
            self.max_iterator_limit.store(0, Ordering::SeqCst);
            self.rows_returned.store(0, Ordering::SeqCst);
            self.keys_examined.store(0, Ordering::SeqCst);
        }

        fn snapshot(&self) -> (usize, usize, usize, usize) {
            (
                self.iterator_calls.load(Ordering::SeqCst),
                self.max_iterator_limit.load(Ordering::SeqCst),
                self.rows_returned.load(Ordering::SeqCst),
                self.keys_examined.load(Ordering::SeqCst),
            )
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

        fn get_many(&self, keys: &[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>> {
            self.inner.get_many(keys)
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

        fn try_collect_iterator(
            &self,
            start: IteratorStart,
            direction: IteratorDirection,
            take_while_fn: TakeWhileFn,
            filter_map_fn: FilterMapFn,
            limit: usize,
        ) -> Result<Vec<KVPair>> {
            let is_tx_scan = matches!(
                start.key().first().copied(),
                Some(prefix)
                    if prefix == KeyPrefix::TxLockScript as u8
                        || prefix == KeyPrefix::TxTypeScript as u8
            );
            if !is_tx_scan {
                return self.inner.try_collect_iterator(
                    start,
                    direction,
                    take_while_fn,
                    filter_map_fn,
                    limit,
                );
            }

            self.metrics.iterator_calls.fetch_add(1, Ordering::SeqCst);
            self.metrics
                .max_iterator_limit
                .fetch_max(limit, Ordering::SeqCst);

            let metrics = Arc::clone(&self.metrics);
            let wrapped_take_while: TakeWhileFn = Box::new(move |key: &[u8]| {
                metrics.keys_examined.fetch_add(1, Ordering::SeqCst);
                take_while_fn(key)
            });

            let rows = self.inner.try_collect_iterator(
                start,
                direction,
                wrapped_take_while,
                filter_map_fn,
                limit,
            )?;
            self.metrics
                .rows_returned
                .fetch_add(rows.len(), Ordering::SeqCst);
            Ok(rows)
        }

        fn collect_iterator(
            &self,
            start: IteratorStart,
            direction: IteratorDirection,
            take_while_fn: TakeWhileFn,
            filter_map_fn: FilterMapFn,
            limit: usize,
        ) -> Vec<KVPair> {
            self.inner
                .collect_iterator(start, direction, take_while_fn, filter_map_fn, limit)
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
        storage.update_last_state(&U256::from(end_number + 1), &tip, &recent);
        let mut batch = storage.batch();
        for block in &built_blocks {
            canonical::member(&mut batch, &block.header().data());
        }
        batch.commit().unwrap();

        let matched: Vec<(u64, packed::Byte32)> = built_blocks
            .iter()
            .map(|block| (block.number(), block.hash()))
            .collect();
        storage.add_positioned_matched_blocks(start_number, built_blocks.len() as u64, matched);
        canonical::begin_index(storage).unwrap();
        for block in &built_blocks {
            storage.filter_block(block.data());
        }
        canonical::finish_index(storage, start_number, end_number).unwrap();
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

        // Both iterator work and scanned keys must stay strictly bounded and constant.
        for (small, large, expected_rows, expected_max_keys) in [
            (small_ungrouped_asc, large_ungrouped_asc, 3usize, 3usize),
            (small_ungrouped_desc, large_ungrouped_desc, 3usize, 3usize),
            (small_grouped_asc, large_grouped_asc, 3usize, 4usize),
            (small_grouped_desc, large_grouped_desc, 3usize, 4usize),
        ] {
            assert_eq!(small.2, expected_rows);
            assert_eq!(large.2, expected_rows);
            assert_eq!(small.3, large.3);
            assert!(large.3 <= expected_max_keys, "keys_examined={}", large.3);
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
        let (calls, _max_limit, rows_returned, keys_examined) = metrics.snapshot();
        assert!(calls >= 2, "25-cell tx must span at least 2 batches");
        assert_eq!(rows_returned, 26);
        assert_eq!(keys_examined, 27);

        // 2. Filtered grouped page 2 (limit=2, Asc) ends on block 5, followed by 100
        //    non-matching trailing blocks: tail completion must stop on block 6's key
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
        let (_calls, _max_limit, filtered_rows_returned, filtered_keys_examined) =
            metrics.snapshot();
        assert_eq!(filtered_rows_returned, 7);
        // Block 3 (2 skipped) + Block 4 (4) + Block 5 boundary (1) + Block 5 (3) + Block 6 boundary (1) = 11.
        assert_eq!(filtered_keys_examined, 11);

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
}
