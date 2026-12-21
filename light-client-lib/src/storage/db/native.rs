use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use ckb_types::{
    core::{
        cell::{CellMeta, CellProvider, CellStatus},
        TransactionInfo,
    },
    packed::{CellOutput, OutPoint},
    prelude::*,
};
use rocksdb::{
    ops::Delete,
    prelude::{Get, Iterate, Open, Put, WriteOps},
    Direction, IteratorMode, Options, Snapshot, WriteBatch, DB,
};

use super::super::backend::{
    BatchWriter, FilterMapFn, ReadSnapshot, ScanControl, ScanVisitor, StorageBackend, TakeWhileFn,
};
use super::super::storage_trait::LightClientStorage;
use super::iterator::{IteratorDirection, IteratorStart, KVPair};
use crate::error::Result;

impl From<IteratorDirection> for Direction {
    fn from(dir: IteratorDirection) -> Self {
        match dir {
            IteratorDirection::Forward => Direction::Forward,
            IteratorDirection::Reverse => Direction::Reverse,
        }
    }
}

#[derive(Clone)]
pub struct Storage {
    pub(crate) db: Arc<DB>,
    write_lock: Arc<Mutex<()>>,
}

impl Storage {
    pub fn new<P: AsRef<Path>>(path: P) -> Self {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.set_max_total_wal_size(128 * 1024 * 1024);
        opts.set_write_buffer_size(128 * 1024 * 1024);
        opts.set_max_write_buffer_number(2);
        let db = Arc::new(DB::open(&opts, path).expect("Failed to open rocksdb"));
        Self {
            db,
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    fn batch(&self) -> Batch {
        Batch {
            db: Arc::clone(&self.db),
            wb: WriteBatch::default(),
        }
    }

    pub fn snapshot(&self) -> Snapshot<'_> {
        self.db.snapshot()
    }

    pub fn get<K: AsRef<[u8]>>(&self, key: K) -> Result<Option<Vec<u8>>> {
        self.db
            .get(key.as_ref())
            .map(|v| v.map(|vi| vi.to_vec()))
            .map_err(Into::into)
    }
}

pub struct Batch {
    db: Arc<DB>,
    wb: WriteBatch,
}

// Implement BatchWriter trait for Batch
impl BatchWriter for Batch {
    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.wb.put(key, value).expect("batch put should be ok");
    }

    fn delete(&mut self, key: &[u8]) {
        self.wb.delete(key).expect("batch delete should be ok");
    }

    fn commit(self) -> Result<()> {
        self.db.write(&self.wb)?;
        Ok(())
    }
}

struct RocksDbReadSnapshot<'a> {
    snapshot: Snapshot<'a>,
}

impl ReadSnapshot for RocksDbReadSnapshot<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.snapshot
            .get(key)
            .map(|value| value.map(|bytes| bytes.to_vec()))
            .map_err(Into::into)
    }

    fn scan(
        &self,
        start: &IteratorStart,
        direction: IteratorDirection,
        prefix: Option<&[u8]>,
        visitor: &mut ScanVisitor<'_>,
    ) -> Result<()> {
        let mut iterator = self.snapshot.raw_iterator();
        match direction {
            IteratorDirection::Forward => iterator.seek(start.key()),
            IteratorDirection::Reverse => iterator.seek_for_prev(start.key()),
        }
        loop {
            if !iterator.valid() {
                // Invalid means either exhaustion or a read failure, including
                // a failure on the previous advance after visiting rows.
                iterator.status()?;
                break;
            }
            let key = iterator.key().expect("valid iterator has a key");
            let value = iterator.value().expect("valid iterator has a value");
            if !(start.should_skip_first() && key == start.key()) {
                if let Some(prefix) = prefix {
                    if !key.starts_with(prefix) {
                        break;
                    }
                }
                if matches!(visitor(key, value)?, ScanControl::Break) {
                    break;
                }
            }
            match direction {
                IteratorDirection::Forward => iterator.next(),
                IteratorDirection::Reverse => iterator.prev(),
            }
        }
        Ok(())
    }
}

// Implementation of StorageBackend trait for RocksDB
impl StorageBackend for Storage {
    type Batch = Batch;

    fn get_many(&self, keys: &[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>> {
        self.open_read_snapshot()?.get_many(keys)
    }

    fn open_read_snapshot(&self) -> Result<Box<dyn ReadSnapshot + '_>> {
        Ok(Box::new(RocksDbReadSnapshot {
            snapshot: self.snapshot(),
        }))
    }

    fn engine_write_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.write_lock)
    }

    fn try_collect_iterator(
        &self,
        start: IteratorStart,
        direction: IteratorDirection,
        take_while_fn: TakeWhileFn,
        filter_map_fn: FilterMapFn,
        limit: usize,
    ) -> Result<Vec<KVPair>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let snapshot = self.snapshot();
        // Construct through Snapshot so the iterator borrows the snapshot,
        // rather than only the database referenced by its read options.
        let mut iterator = snapshot.raw_iterator();
        match direction {
            IteratorDirection::Forward => iterator.seek(start.key()),
            IteratorDirection::Reverse => iterator.seek_for_prev(start.key()),
        }
        let mut result = Vec::new();
        while result.len() < limit {
            if !iterator.valid() {
                // Invalid means either exhaustion or a read failure, including
                // a failure on the previous advance after collecting rows.
                iterator.status()?;
                break;
            }
            let key = iterator.key().expect("valid iterator has a key");
            let value = iterator.value().expect("valid iterator has a value");
            if !(start.should_skip_first() && key == start.key()) {
                if !take_while_fn(key) {
                    break;
                }
                if let Some(value) = filter_map_fn(key, value) {
                    result.push(KVPair {
                        key: key.to_vec(),
                        value,
                    });
                }
            }
            if result.len() < limit {
                match direction {
                    IteratorDirection::Forward => iterator.next(),
                    IteratorDirection::Reverse => iterator.prev(),
                }
            }
        }
        Ok(result)
    }

    fn get(&self, key: Vec<u8>) -> Result<Option<Vec<u8>>> {
        self.db
            .get(key.as_slice())
            .map(|v| v.map(|vi| vi.to_vec()))
            .map_err(Into::into)
    }

    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        self.db.put(key, value).map_err(Into::into)
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        self.db.delete(key).map_err(Into::into)
    }

    fn delete_prefix(&self, prefix: &[u8]) -> Result<()> {
        if let Some(upper) = super::super::backend::prefix_upper_bound(prefix) {
            let mut wb = WriteBatch::default();
            wb.delete_range(prefix, &upper)?;
            self.db.write(&wb)?;
            Ok(())
        } else {
            super::super::backend::delete_prefix_paged(self, prefix)
        }
    }

    fn batch(&self) -> Self::Batch {
        Storage::batch(self)
    }

    fn collect_iterator(
        &self,
        start: IteratorStart,
        direction: IteratorDirection,
        take_while_fn: TakeWhileFn,
        filter_map_fn: FilterMapFn,
        limit: usize,
    ) -> Vec<KVPair> {
        let rocksdb_direction: Direction = direction.into();
        let mode = IteratorMode::From(start.key(), rocksdb_direction);
        let snapshot = self.snapshot();

        snapshot
            .iterator(mode)
            .filter(|(key, _)| !(start.should_skip_first() && key.as_ref() == start.key()))
            .take_while(|(key, _)| take_while_fn(key))
            .filter_map(|(key, value)| {
                filter_map_fn(&key, &value).map(|transformed_value| KVPair {
                    key: key.to_vec(),
                    value: transformed_value,
                })
            })
            .take(limit)
            .collect()
    }
}

// Implementation of LightClientStorage trait for RocksDB
// All methods use default implementations from the trait
impl LightClientStorage for Storage {}

impl CellProvider for Storage {
    // assume all cells are live and load data eagerly
    fn cell(&self, out_point: &OutPoint, _eager_load: bool) -> CellStatus {
        if let Ok(Some(stored)) = crate::storage::engine::StorageEngine::attached(self)
            .canonical_transaction(&out_point.tx_hash())
        {
            let block_number = stored.number;
            let tx_index = stored.index;
            let tx = stored.transaction;
            let header = stored.header.into_view();
            let block_hash = header.hash();
            let output_index = out_point.index().unpack();
            let tx_index = crate::storage::engine::resolver_index(&tx, tx_index);
            let tx = tx.into_view();
            if let Some(cell_output) = tx.outputs().get(output_index) {
                let output_data = tx
                    .outputs_data()
                    .get(output_index)
                    .expect("output_data's index should be same as output")
                    .raw_data();
                let output_data_data_hash = CellOutput::calc_data_hash(&output_data);
                let cell_meta = CellMeta {
                    out_point: out_point.clone(),
                    cell_output,
                    transaction_info: Some(TransactionInfo {
                        block_hash,
                        block_epoch: header.epoch(),
                        block_number,
                        index: tx_index as usize,
                    }),
                    data_bytes: output_data.len() as u64,
                    mem_cell_data: Some(output_data),
                    mem_cell_data_hash: Some(output_data_data_hash),
                };
                return CellStatus::Live(cell_meta);
            }
        }
        CellStatus::Unknown
    }
}

#[cfg(test)]
mod tests;
