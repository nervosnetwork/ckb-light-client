use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use ckb_types::{
    core::cell::{CellProvider, CellStatus},
    packed::OutPoint,
};
use rocksdb::{
    ops::Delete,
    prelude::{Get, Iterate, Open, Put, WriteOps},
    Options, Snapshot, WriteBatch, DB,
};

use super::super::backend::{BatchWriter, ReadSnapshot, ScanControl, ScanVisitor, StorageBackend};
use super::super::storage_trait::LightClientStorage;
use super::iterator::{IteratorDirection, IteratorStart};
use crate::error::Result;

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

    fn open_read_snapshot(&self) -> Result<Box<dyn ReadSnapshot + '_>> {
        Ok(Box::new(RocksDbReadSnapshot {
            snapshot: self.snapshot(),
        }))
    }

    fn engine_write_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.write_lock)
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
}

// Implementation of LightClientStorage trait for RocksDB
// All methods use default implementations from the trait
impl LightClientStorage for Storage {}

impl CellProvider for Storage {
    // assume all cells are live and load data eagerly
    fn cell(&self, out_point: &OutPoint, _eager_load: bool) -> CellStatus {
        self.engine().cell_status(out_point)
    }
}

#[cfg(test)]
mod tests;
