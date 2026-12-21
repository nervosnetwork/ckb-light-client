//! Unified read/query service (`get_cells`, `get_transactions`, `get_cells_capacity`)
//! backed by single-snapshot streaming scans on [`QuerySnapshot`].

use std::sync::Arc;

use ckb_jsonrpc_types::{JsonBytes, Uint32};
use ckb_types::{
    core, packed,
    prelude::{IntoTransactionView, Unpack},
};

use crate::{
    error::{Error, Result},
    service::{
        helpers::{build_filter_options, validate_search_script_len},
        Cell, CellType, CellsCapacity, Order, Pagination, ScriptType, SearchKey, Tx, TxWithCell,
        TxWithCells,
    },
    storage::{
        engine::{QuerySnapshot, ScriptKey},
        extract_raw_data, IteratorDirection, LightClientStorage, ScanControl,
    },
};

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

fn scan_direction(order: Order) -> IteratorDirection {
    match order {
        Order::Asc => IteratorDirection::Forward,
        Order::Desc => IteratorDirection::Reverse,
    }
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

fn cell_output_matches_filters(
    output: &packed::CellOutput,
    output_data: &packed::Bytes,
    filter_script_type: &ScriptType,
    filter_prefix: Option<&[u8]>,
    filter_script_len_range: Option<[usize; 2]>,
    filter_output_data_len_range: Option<[usize; 2]>,
    filter_output_capacity_range: Option<[core::Capacity; 2]>,
) -> bool {
    if let Some(filter_prefix) = filter_prefix {
        match filter_script_type {
            ScriptType::Lock => {
                if !extract_raw_data(&output.lock())
                    .as_slice()
                    .starts_with(filter_prefix)
                {
                    return false;
                }
            }
            ScriptType::Type => {
                if output.type_().is_none()
                    || !extract_raw_data(&output.type_().to_opt().unwrap())
                        .as_slice()
                        .starts_with(filter_prefix)
                {
                    return false;
                }
            }
        }
    }

    if let Some([r0, r1]) = filter_script_len_range {
        let script_len = match filter_script_type {
            ScriptType::Lock => extract_raw_data(&output.lock()).len(),
            ScriptType::Type => output
                .type_()
                .to_opt()
                .map(|script| extract_raw_data(&script).len())
                .unwrap_or_default(),
        };
        if script_len < r0 || script_len >= r1 {
            return false;
        }
    }

    if let Some([r0, r1]) = filter_output_data_len_range {
        if output_data.len() < r0 || output_data.len() >= r1 {
            return false;
        }
    }

    if let Some([r0, r1]) = filter_output_capacity_range {
        let capacity: core::Capacity = output.capacity().unpack();
        if capacity < r0 || capacity >= r1 {
            return false;
        }
    }

    true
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
        validate_search_script_len(&search_key)?;
        let limit = limit.value() as usize;
        if limit == 0 {
            return Err(Error::config("limit should be greater than 0".to_string()));
        }

        let scope = query_scope(&search_key);
        let direction = scan_direction(order);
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
        let mut tx_cache = None;
        let mut cells = Vec::with_capacity(limit.min(1024));
        let mut last_key = Vec::new();

        query.scan_cells(
            &scope,
            direction,
            after_cursor.as_ref().map(|c| c.as_bytes()),
            filter_block_range,
            |entry| {
                let tx = read_indexed_transaction(
                    &query,
                    &entry.tx_hash,
                    entry.block_number,
                    entry.tx_index,
                    &mut tx_cache,
                )?;
                let (output, output_data) = decode_output(&tx, entry.output_index as usize)?;

                if !cell_output_matches_filters(
                    &output,
                    &output_data,
                    &filter_script_type,
                    filter_prefix.as_deref(),
                    filter_script_len_range,
                    filter_output_data_len_range,
                    filter_output_capacity_range,
                ) {
                    return Ok(ScanControl::Continue);
                }

                last_key = entry.raw_key.to_vec();
                cells.push(Cell {
                    output: output.into(),
                    output_data: if with_data {
                        Some(output_data.into())
                    } else {
                        None
                    },
                    out_point: packed::OutPoint::new(entry.tx_hash, entry.output_index).into(),
                    block_number: entry.block_number.into(),
                    tx_index: entry.tx_index.into(),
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
        validate_search_script_len(&search_key)?;
        let limit = limit.value() as usize;
        if limit == 0 {
            return Err(Error::config("limit should be greater than 0".to_string()));
        }

        let scope = query_scope(&search_key);
        let direction = scan_direction(order);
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

        let filter_script_type = match search_key.script_type {
            ScriptType::Lock => crate::storage::ScriptType::Type,
            ScriptType::Type => crate::storage::ScriptType::Lock,
        };
        let grouped = search_key.group_by_transaction.unwrap_or_default();

        let engine = self.storage.engine();
        let query = engine.open_query_snapshot(Some(&scope), false)?;
        let mut tx_cache = None;
        let mut last_key = Vec::new();

        if grouped {
            let mut tx_with_cells: Vec<TxWithCells> = Vec::with_capacity(limit.min(1024));
            query.scan_transactions(
                &scope,
                direction,
                after_cursor.as_ref().map(|c| c.as_bytes()),
                filter_block_range,
                |entry| {
                    // Once we have collected `limit` distinct transactions, stop immediately
                    // as soon as we see any key belonging to a different transaction — even
                    // if trailing transactions would be filtered out by `filter.script`.
                    if tx_with_cells.len() == limit
                        && tx_with_cells.last().unwrap().transaction.hash != entry.tx_hash.unpack()
                    {
                        return Ok(ScanControl::Break);
                    }

                    if let Some(filter_script) = filter_script.as_ref() {
                        if !query.tx_script_matches(
                            filter_script,
                            filter_script_type,
                            entry.block_number,
                            entry.tx_index,
                            entry.io_index,
                            entry.io_type,
                        )? {
                            return Ok(ScanControl::Continue);
                        }
                    }

                    let tx = read_indexed_transaction(
                        &query,
                        &entry.tx_hash,
                        entry.block_number,
                        entry.tx_index,
                        &mut tx_cache,
                    )?;
                    let io_type: CellType = entry.io_type.into();

                    let same_as_last = tx_with_cells
                        .last_mut()
                        .map(|last| {
                            if last.transaction.hash == entry.tx_hash.unpack() {
                                last.cells.push((io_type.clone(), entry.io_index.into()));
                                true
                            } else {
                                false
                            }
                        })
                        .unwrap_or(false);

                    if !same_as_last {
                        tx_with_cells.push(TxWithCells {
                            transaction: tx.into_view().into(),
                            block_number: entry.block_number.into(),
                            tx_index: entry.tx_index.into(),
                            cells: vec![(io_type, entry.io_index.into())],
                        });
                    }
                    last_key = entry.raw_key.to_vec();
                    Ok(ScanControl::Continue)
                },
            )?;

            Ok(Pagination {
                objects: tx_with_cells.into_iter().map(Tx::Grouped).collect(),
                last_cursor: JsonBytes::from_vec(last_key),
            })
        } else {
            let mut txs: Vec<Tx> = Vec::with_capacity(limit.min(1024));
            query.scan_transactions(
                &scope,
                direction,
                after_cursor.as_ref().map(|c| c.as_bytes()),
                filter_block_range,
                |entry| {
                    if let Some(filter_script) = filter_script.as_ref() {
                        if !query.tx_script_matches(
                            filter_script,
                            filter_script_type,
                            entry.block_number,
                            entry.tx_index,
                            entry.io_index,
                            entry.io_type,
                        )? {
                            return Ok(ScanControl::Continue);
                        }
                    }

                    let tx = read_indexed_transaction(
                        &query,
                        &entry.tx_hash,
                        entry.block_number,
                        entry.tx_index,
                        &mut tx_cache,
                    )?;
                    last_key = entry.raw_key.to_vec();
                    txs.push(Tx::Ungrouped(TxWithCell {
                        transaction: tx.into_view().into(),
                        block_number: entry.block_number.into(),
                        tx_index: entry.tx_index.into(),
                        io_index: entry.io_index.into(),
                        io_type: entry.io_type.into(),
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
        validate_search_script_len(&search_key)?;
        let scope = query_scope(&search_key);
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
        let mut tx_cache = None;
        let mut total_capacity: u64 = 0;

        query.scan_cells(
            &scope,
            IteratorDirection::Forward,
            None,
            filter_block_range,
            |entry| {
                let tx = read_indexed_transaction(
                    &query,
                    &entry.tx_hash,
                    entry.block_number,
                    entry.tx_index,
                    &mut tx_cache,
                )?;
                let (output, output_data) = decode_output(&tx, entry.output_index as usize)?;

                if !cell_output_matches_filters(
                    &output,
                    &output_data,
                    &filter_script_type,
                    filter_prefix.as_deref(),
                    filter_script_len_range,
                    filter_output_data_len_range,
                    filter_output_capacity_range,
                ) {
                    return Ok(ScanControl::Continue);
                }

                let capacity: core::Capacity = output.capacity().unpack();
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
