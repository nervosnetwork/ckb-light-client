// SQLite storage backend for CKB Light Client
// This implementation provides the same interface as RocksDB but uses SQLite as the underlying storage

use std::{
    path::{Path, PathBuf},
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
use rusqlite::{Connection, OpenFlags, OptionalExtension};

use super::super::backend::{
    prefix_upper_bound, BatchWriter, ReadSnapshot, ScanControl, ScanVisitor, StorageBackend,
};
use super::super::storage_trait::LightClientStorage;
use super::iterator::{IteratorDirection, IteratorStart};
use crate::error::Result;

const MAX_IDLE_READ_CONNS: usize = 4;

#[derive(Clone)]
pub struct Storage {
    pub(crate) conn: Arc<Mutex<Connection>>,
    read_pool: Arc<Mutex<Vec<Connection>>>,
    write_lock: Arc<Mutex<()>>,
    db_path: Arc<PathBuf>,
}

impl Storage {
    pub fn new<P: AsRef<Path>>(path: P) -> Self {
        // If path is a directory, append db.sqlite filename
        // This allows consistent API with RocksDB which expects a directory
        let db_path: PathBuf = if path.as_ref().is_dir() {
            path.as_ref().join("db.sqlite")
        } else {
            path.as_ref().to_path_buf()
        };

        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap_or_else(|e| panic!("Failed to open sqlite database: {:?}", e));

        // Initialize the schema (enables WAL mode before opening the reader connection)
        Self::init_schema(&conn).expect("Failed to initialize sqlite schema");
        let read_conn = Self::open_read_connection(&db_path)
            .unwrap_or_else(|e| panic!("Failed to open sqlite read connection: {:?}", e));

        Self {
            conn: Arc::new(Mutex::new(conn)),
            read_pool: Arc::new(Mutex::new(vec![read_conn])),
            write_lock: Arc::new(Mutex::new(())),
            db_path: Arc::new(db_path),
        }
    }

    fn open_read_connection(db_path: &Path) -> Result<Connection> {
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch(
            r#"
            PRAGMA query_only = ON;
            PRAGMA busy_timeout = 5000;
            PRAGMA temp_store = MEMORY;
            PRAGMA mmap_size = 268435456;
            PRAGMA cache_size = -65536;
            "#,
        )?;
        Ok(conn)
    }

    fn checkout_read_connection(&self) -> Result<Connection> {
        if self.conn.is_poisoned() {
            return Err(crate::error::Error::runtime("poisoned database lock"));
        }
        let pooled = {
            let mut pool = self
                .read_pool
                .lock()
                .map_err(|_| crate::error::Error::runtime("poisoned database lock"))?;
            pool.pop()
        };
        match pooled {
            Some(conn) => Ok(conn),
            None => Self::open_read_connection(&self.db_path),
        }
    }

    fn return_read_connection(&self, conn: Connection) {
        if let Ok(mut pool) = self.read_pool.lock() {
            if pool.len() < MAX_IDLE_READ_CONNS {
                pool.push(conn);
            }
        }
    }

    fn init_schema(conn: &Connection) -> Result<()> {
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS kv_store (
                key BLOB PRIMARY KEY NOT NULL,
                value BLOB NOT NULL
            );
            
            CREATE INDEX IF NOT EXISTS idx_key_prefix ON kv_store(key);
            
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA mmap_size = 268435456;
            PRAGMA page_size = 4096;
            PRAGMA cache_size = -65536;
            "#,
        )
        .map_err(|e| crate::error::Error::runtime(format!("Failed to initialize schema: {}", e)))
    }

    fn batch(&self) -> Batch {
        Batch {
            conn: Arc::clone(&self.conn),
            operations: Vec::new(),
        }
    }

    pub fn get<K: AsRef<[u8]>>(&self, key: K) -> Result<Option<Vec<u8>>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare_cached("SELECT value FROM kv_store WHERE key = ?")
            .map_err(|e| crate::error::Error::runtime(format!("Failed to prepare get: {}", e)))?;

        let result = stmt.query_row(rusqlite::params![key.as_ref()], |row| {
            row.get::<_, Vec<u8>>(0)
        });

        match result {
            Ok(value) => Ok(Some(value)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(crate::error::Error::runtime(format!(
                "Failed to get: {}",
                e
            ))),
        }
    }
}

pub struct Batch {
    conn: Arc<Mutex<Connection>>,
    operations: Vec<BatchOp>,
}

enum BatchOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

// Implement BatchWriter trait for Batch
impl BatchWriter for Batch {
    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.operations
            .push(BatchOp::Put(key.to_vec(), value.to_vec()));
    }

    fn delete(&mut self, key: &[u8]) {
        self.operations.push(BatchOp::Delete(key.to_vec()));
    }

    fn commit(self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let tx = conn.unchecked_transaction().map_err(|e| {
            crate::error::Error::runtime(format!("Failed to begin transaction: {}", e))
        })?;

        for op in self.operations {
            match op {
                BatchOp::Put(key, value) => {
                    tx.execute(
                        "INSERT OR REPLACE INTO kv_store (key, value) VALUES (?, ?)",
                        rusqlite::params![&key, &value],
                    )
                    .map_err(|e| {
                        crate::error::Error::runtime(format!("Failed to put in batch: {}", e))
                    })?;
                }
                BatchOp::Delete(key) => {
                    tx.execute(
                        "DELETE FROM kv_store WHERE key = ?",
                        rusqlite::params![&key],
                    )
                    .map_err(|e| {
                        crate::error::Error::runtime(format!("Failed to delete in batch: {}", e))
                    })?;
                }
            }
        }

        tx.commit()
            .map_err(|e| crate::error::Error::runtime(format!("Failed to commit batch: {}", e)))?;

        Ok(())
    }
}

struct SqliteReadSnapshot<'a> {
    pool: &'a Mutex<Vec<Connection>>,
    conn: Option<Connection>,
}

impl SqliteReadSnapshot<'_> {
    fn conn(&self) -> &Connection {
        self.conn
            .as_ref()
            .expect("sqlite read snapshot connection active")
    }
}

impl Drop for SqliteReadSnapshot<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if conn.execute_batch("ROLLBACK").is_ok() {
                if let Ok(mut pool) = self.pool.lock() {
                    if pool.len() < MAX_IDLE_READ_CONNS {
                        pool.push(conn);
                    }
                }
            }
        }
    }
}

impl ReadSnapshot for SqliteReadSnapshot<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut statement = self
            .conn()
            .prepare_cached("SELECT value FROM kv_store WHERE key = ?")?;
        statement
            .query_row(rusqlite::params![key], |row| row.get::<_, Vec<u8>>(0))
            .optional()
            .map_err(Into::into)
    }

    fn scan(
        &self,
        start: &IteratorStart,
        direction: IteratorDirection,
        prefix: Option<&[u8]>,
        visitor: &mut ScanVisitor<'_>,
    ) -> Result<()> {
        let bound = match (direction, prefix) {
            (IteratorDirection::Forward, Some(prefix)) => prefix_upper_bound(prefix),
            (IteratorDirection::Reverse, Some(prefix)) if !prefix.is_empty() => {
                Some(prefix.to_vec())
            }
            _ => None,
        };
        let sql = match (direction, start.should_skip_first(), bound.is_some()) {
            (IteratorDirection::Forward, false, true) => {
                "SELECT key, value FROM kv_store WHERE key >= ? AND key < ? ORDER BY key ASC"
            }
            (IteratorDirection::Forward, true, true) => {
                "SELECT key, value FROM kv_store WHERE key > ? AND key < ? ORDER BY key ASC"
            }
            (IteratorDirection::Reverse, false, true) => {
                "SELECT key, value FROM kv_store WHERE key <= ? AND key >= ? ORDER BY key DESC"
            }
            (IteratorDirection::Reverse, true, true) => {
                "SELECT key, value FROM kv_store WHERE key < ? AND key >= ? ORDER BY key DESC"
            }
            (IteratorDirection::Forward, false, false) => {
                "SELECT key, value FROM kv_store WHERE key >= ? ORDER BY key ASC"
            }
            (IteratorDirection::Forward, true, false) => {
                "SELECT key, value FROM kv_store WHERE key > ? ORDER BY key ASC"
            }
            (IteratorDirection::Reverse, false, false) => {
                "SELECT key, value FROM kv_store WHERE key <= ? ORDER BY key DESC"
            }
            (IteratorDirection::Reverse, true, false) => {
                "SELECT key, value FROM kv_store WHERE key < ? ORDER BY key DESC"
            }
        };
        let mut statement = self.conn().prepare_cached(sql)?;
        let mut rows = if let Some(bound_key) = &bound {
            statement.query(rusqlite::params![start.key(), bound_key.as_slice()])?
        } else {
            statement.query(rusqlite::params![start.key()])?
        };
        while let Some(row) = rows.next()? {
            let key: Vec<u8> = row.get(0)?;
            if let Some(prefix) = prefix {
                if !key.starts_with(prefix) {
                    break;
                }
            }
            let value: Vec<u8> = row.get(1)?;
            if matches!(visitor(&key, &value)?, ScanControl::Break) {
                break;
            }
        }
        Ok(())
    }
}

// Implementation of StorageBackend trait for SQLite
impl StorageBackend for Storage {
    type Batch = Batch;

    fn open_read_snapshot(&self) -> Result<Box<dyn ReadSnapshot + '_>> {
        let conn = self.checkout_read_connection()?;
        // Begin a deferred read transaction and issue a minimal B-tree read so
        // SQLite pins the WAL read mark immediately at open_read_snapshot() time.
        if let Err(err) = conn.execute_batch("BEGIN DEFERRED").and_then(|()| {
            conn.query_row("SELECT 1 FROM kv_store LIMIT 1", [], |_| Ok(()))
                .optional()
                .map(|_| ())
        }) {
            if conn.execute_batch("ROLLBACK").is_ok() {
                self.return_read_connection(conn);
            }
            return Err(err.into());
        }
        Ok(Box::new(SqliteReadSnapshot {
            pool: &self.read_pool,
            conn: Some(conn),
        }))
    }

    fn engine_write_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.write_lock)
    }

    fn get(&self, key: Vec<u8>) -> Result<Option<Vec<u8>>> {
        Storage::get(self, key)
    }

    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO kv_store (key, value) VALUES (?, ?)",
            rusqlite::params![key.as_slice(), value.as_slice()],
        )
        .map_err(|e| crate::error::Error::runtime(format!("Failed to put: {}", e)))?;
        Ok(())
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM kv_store WHERE key = ?", rusqlite::params![key])
            .map_err(|e| crate::error::Error::runtime(format!("Failed to delete: {}", e)))?;
        Ok(())
    }

    fn delete_prefix(&self, prefix: &[u8]) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| crate::error::Error::runtime("poisoned database lock"))?;
        if let Some(upper) = prefix_upper_bound(prefix) {
            conn.execute(
                "DELETE FROM kv_store WHERE key >= ? AND key < ?",
                rusqlite::params![prefix, upper],
            )?;
        } else {
            conn.execute(
                "DELETE FROM kv_store WHERE key >= ?",
                rusqlite::params![prefix],
            )?;
        }
        Ok(())
    }

    fn batch(&self) -> Self::Batch {
        Storage::batch(self)
    }
}

// Implementation of LightClientStorage trait for SQLite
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
mod checked_read_tests {
    use super::*;

    #[test]
    fn poisoned_connection_returns_snapshot_error() {
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::new(directory.path());
        let connection = storage.conn.clone();
        assert!(std::thread::spawn(move || {
            let _guard = connection.lock().unwrap();
            panic!("injected connection-lock interruption");
        })
        .join()
        .is_err());
        assert!(storage.open_read_snapshot().is_err());
    }

    #[test]
    fn prefix_scan_is_ordered_bounded_and_excludes_neighboring_prefixes() {
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::new(directory.path());
        for key in [
            b"p/1".to_vec(),
            b"p/2".to_vec(),
            b"p/3".to_vec(),
            b"q/1".to_vec(),
        ] {
            storage.put(key.clone(), key).unwrap();
        }
        let snap = storage.open_read_snapshot().unwrap();
        let mut keys = Vec::new();
        snap.scan(
            &IteratorStart::From(b"p/".to_vec()),
            IteratorDirection::Forward,
            Some(b"p/"),
            &mut |key, _value| {
                keys.push(key.to_vec());
                if keys.len() >= 2 {
                    Ok(ScanControl::Break)
                } else {
                    Ok(ScanControl::Continue)
                }
            },
        )
        .unwrap();
        assert_eq!(keys, vec![b"p/1".to_vec(), b"p/2".to_vec()]);
        drop(snap);

        storage.delete_prefix(b"p/").unwrap();
        let snap = storage.open_read_snapshot().unwrap();
        let mut remaining = Vec::new();
        snap.scan(
            &IteratorStart::From(vec![]),
            IteratorDirection::Forward,
            None,
            &mut |key, _| {
                remaining.push(key.to_vec());
                Ok(ScanControl::Continue)
            },
        )
        .unwrap();
        assert_eq!(remaining, vec![b"q/1".to_vec()]);
    }
}
