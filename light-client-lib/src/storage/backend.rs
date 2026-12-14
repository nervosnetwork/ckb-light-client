// StorageBackend trait - low-level KV operations that each backend must implement
//
// This trait abstracts the basic storage operations, allowing business logic to be
// shared across RocksDB, SQLite, and IndexedDB backends.

use std::sync::Mutex;

use crate::error::Result;

use super::{IteratorDirection, IteratorStart, KVPair};

/// Type alias for the take_while function used in iterator operations
pub type TakeWhileFn = Box<dyn Fn(&[u8]) -> bool + Send + 'static>;

/// Type alias for the filter_map function used in iterator operations
/// Unified to (key, value) signature for consistency across all backends
pub type FilterMapFn = Box<dyn Fn(&[u8], &[u8]) -> Option<Vec<u8>> + Send + 'static>;

/// Control signal returned by a streaming scan visitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanControl {
    /// Continue scanning subsequent rows.
    Continue,
    /// Stop scanning immediately without error.
    Break,
}

/// Visitor callback invoked for each row during [`ReadSnapshot::scan`].
pub type ScanVisitor<'a> = dyn FnMut(&[u8], &[u8]) -> Result<ScanControl> + 'a;

/// Point-in-time, read-only view over a storage backend.
///
/// Every [`Self::get`], [`Self::get_many`], and [`Self::scan`] invoked through the
/// same `ReadSnapshot` observes the exact same database snapshot pinned when
/// [`StorageBackend::open_read_snapshot`] returned. Visitors passed to
/// [`Self::scan`] may issue point reads against the same snapshot.
///
/// # Lease Semantics
///
/// Treat a `ReadSnapshot` as a strictly short-lived, synchronous read lease:
/// never hold it across `.await` points or network I/O, and do not invoke
/// non-snapshot [`StorageBackend`] methods while a snapshot is active on the
/// same handle. Native backends (RocksDB, SQLite WAL) run snapshots concurrently
/// with writers without holding write locks, while browser IndexedDB holds a
/// synchronous `db-worker` lease until the snapshot is dropped.
pub trait ReadSnapshot {
    /// Read a single key from this snapshot.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;

    /// Read multiple keys from this snapshot, preserving input order, duplicates,
    /// and missing entries.
    fn get_many(&self, keys: &[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>> {
        keys.iter().map(|key| self.get(key)).collect()
    }

    /// Stream key-value pairs in `direction` starting at `start`.
    ///
    /// - `start`: [`IteratorStart::From`] is inclusive; [`IteratorStart::After`]
    ///   excludes only the supplied key itself, even if it is absent.
    /// - `prefix`: when `Some(prefix)`, scanning stops immediately upon encountering
    ///   a key that does not start with `prefix`.
    /// - `visitor`: invoked for each matching row with `(key, value)`. Returning
    ///   `Ok(ScanControl::Break)` stops scanning immediately and returns `Ok(())`;
    ///   returning `Err(err)` aborts immediately and propagates `err`.
    ///
    /// Visitors may call [`Self::get`] or [`Self::get_many`] on this same snapshot,
    /// and must not open a nested [`StorageBackend::open_read_snapshot`].
    fn scan(
        &self,
        start: &IteratorStart,
        direction: IteratorDirection,
        prefix: Option<&[u8]>,
        visitor: &mut ScanVisitor<'_>,
    ) -> Result<()>;
}

/// Trait for batch write operations
///
/// Each storage backend provides its own implementation of this trait.
/// The batch allows multiple put/delete operations to be committed atomically.
/// Mutations are applied in insertion order, so the last mutation for a key
/// determines its final state.
pub trait BatchWriter {
    /// Add a key-value pair to the batch
    fn put(&mut self, key: &[u8], value: &[u8]);

    /// Add a delete operation to the batch
    fn delete(&mut self, key: &[u8]);

    /// Commit all operations in the batch atomically
    fn commit(self) -> Result<()>;
}

/// Compute the exclusive upper bound for keys starting with `prefix`.
/// Returns `None` when `prefix` is empty or consists solely of `0xFF` bytes.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.pop() {
        if last != u8::MAX {
            upper.push(last + 1);
            return Some(upper);
        }
    }
    None
}

/// Delete every row matching `prefix` in bounded pages while advancing an
/// in-memory cursor so repeated iterations do not rescan deleted keys.
pub(crate) fn delete_prefix_paged<S: StorageBackend + ?Sized>(
    storage: &S,
    prefix: &[u8],
) -> Result<()> {
    const PAGE_SIZE: usize = 1024;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let start = match cursor.take() {
            Some(last_key) => IteratorStart::After(last_key),
            None => IteratorStart::From(prefix.to_vec()),
        };
        let select = prefix.to_vec();
        let rows = storage.try_collect_iterator(
            start,
            IteratorDirection::Forward,
            Box::new(move |key| key.starts_with(&select)),
            Box::new(|_, _| Some(Vec::new())),
            PAGE_SIZE,
        )?;
        if rows.is_empty() {
            break;
        }
        let last_key = rows.last().map(|row| row.key.clone());
        let mut batch = storage.batch();
        for row in rows {
            batch.delete(&row.key);
        }
        batch.commit()?;
        cursor = last_key;
    }
    Ok(())
}

/// Low-level storage backend trait
///
/// This trait defines the minimal set of operations that each storage backend
/// (RocksDB, SQLite, IndexedDB) must implement. Business logic is implemented
/// as default methods in `LightClientStorage` which builds on top of this trait.
pub trait StorageBackend: Send + Sync {
    /// The batch type for this storage backend
    type Batch: BatchWriter;

    // ========== Basic KV operations ==========

    /// Get value by key
    fn get(&self, key: Vec<u8>) -> Result<Option<Vec<u8>>>;

    /// Read keys from one database snapshot, preserving input order, duplicates
    /// and missing entries. An error must not be returned as a missing value.
    ///
    /// Existing backends may leave this unsupported until they can provide a
    /// snapshot. Sequential calls to `get` do not satisfy this contract.
    fn get_many(&self, _keys: &[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>> {
        Err(crate::error::Error::runtime(
            "atomic multi-key reads are unsupported",
        ))
    }

    /// Open a point-in-time read-only snapshot over this backend.
    ///
    /// Every read and scan performed through the returned snapshot observes the
    /// same consistent database state pinned at open time. Callers should keep
    /// snapshots short-lived and synchronous (see [`ReadSnapshot`] lease
    /// semantics). Backends that do not support snapshots return an error.
    fn open_read_snapshot(&self) -> Result<Box<dyn ReadSnapshot + '_>> {
        Err(crate::error::Error::runtime(
            "read snapshots are unsupported",
        ))
    }

    /// Optional shared write mutex used by [`super::engine::StorageEngine`] to
    /// serialize mutating transitions across clones of the same backend handle.
    fn engine_write_lock(&self) -> Option<&Mutex<()>> {
        None
    }

    /// Put key-value pair
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> Result<()>;

    /// Delete key
    fn delete(&self, key: &[u8]) -> Result<()>;

    // ========== Batch operations ==========

    /// Create a new batch for atomic writes
    fn batch(&self) -> Self::Batch;

    /// Read the first `limit` rows under a byte prefix. Cleanup callers delete
    /// each returned page before requesting the next one.
    fn try_collect_prefix_page(&self, prefix: Vec<u8>, limit: usize) -> Result<Vec<KVPair>> {
        self.try_collect_iterator(
            IteratorStart::From(prefix.clone()),
            super::IteratorDirection::Forward,
            Box::new(move |key| key.starts_with(&prefix)),
            Box::new(|_, value| Some(value.to_vec())),
            limit,
        )
    }

    /// Delete every row whose key starts with `prefix`.
    ///
    /// Backends with native range-delete support should override this to avoid
    /// writing point tombstones for every key. The default deletes in bounded
    /// pages while advancing an in-memory cursor so cleanup stays O(N).
    fn delete_prefix(&self, prefix: &[u8]) -> Result<()> {
        delete_prefix_paged(self, prefix)
    }

    // ========== Iterator operations ==========

    /// Scan one snapshot and propagate backend/cursor/decoding failures instead
    /// of returning a partial result. `After` excludes only the supplied key,
    /// even if it is absent. `limit` counts mapped rows; zero returns no rows.
    ///
    /// Callbacks retain the existing infallible signatures. In particular,
    /// `None` from `filter_map_fn` means intentional exclusion, not an error.
    /// Reads made by a callback need not share the scan's snapshot. As with the
    /// existing iterator, `take_while_fn` must not call back into storage;
    /// `filter_map_fn` may read storage.
    ///
    /// The default deliberately does not wrap `collect_iterator`: an infallible
    /// implementation may already have discarded an error.
    fn try_collect_iterator(
        &self,
        _start: IteratorStart,
        _direction: IteratorDirection,
        _take_while_fn: TakeWhileFn,
        _filter_map_fn: FilterMapFn,
        _limit: usize,
    ) -> Result<Vec<KVPair>> {
        Err(crate::error::Error::runtime(
            "checked iteration is unsupported",
        ))
    }

    /// Collect items using iterator with custom filter and map functions
    ///
    /// This is the core method for implementing get_cells, get_transactions, etc.
    /// All backends must implement this with consistent behavior.
    ///
    /// # Arguments
    ///
    /// * `start` - Starting position for iteration (From for inclusive, After for exclusive)
    /// * `direction` - Direction of iteration (Forward or Reverse)
    /// * `take_while_fn` - Function to determine when to stop iteration (e.g., prefix matching)
    /// * `filter_map_fn` - Function to filter and optionally transform (key, value) pairs
    /// * `limit` - Maximum number of items to return
    ///
    /// # Returns
    ///
    /// A vector of key-value pairs that match the criteria
    fn collect_iterator(
        &self,
        start: IteratorStart,
        direction: IteratorDirection,
        take_while_fn: TakeWhileFn,
        filter_map_fn: FilterMapFn,
        limit: usize,
    ) -> Vec<KVPair>;
}

impl<S: StorageBackend + ?Sized> StorageBackend for &S {
    type Batch = S::Batch;

    fn get(&self, key: Vec<u8>) -> Result<Option<Vec<u8>>> {
        (**self).get(key)
    }

    fn get_many(&self, keys: &[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>> {
        (**self).get_many(keys)
    }

    fn open_read_snapshot(&self) -> Result<Box<dyn ReadSnapshot + '_>> {
        (**self).open_read_snapshot()
    }

    fn engine_write_lock(&self) -> Option<&Mutex<()>> {
        (**self).engine_write_lock()
    }

    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        (**self).put(key, value)
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        (**self).delete(key)
    }

    fn batch(&self) -> Self::Batch {
        (**self).batch()
    }

    fn try_collect_prefix_page(&self, prefix: Vec<u8>, limit: usize) -> Result<Vec<KVPair>> {
        (**self).try_collect_prefix_page(prefix, limit)
    }

    fn delete_prefix(&self, prefix: &[u8]) -> Result<()> {
        (**self).delete_prefix(prefix)
    }

    fn try_collect_iterator(
        &self,
        start: IteratorStart,
        direction: IteratorDirection,
        take_while_fn: TakeWhileFn,
        filter_map_fn: FilterMapFn,
        limit: usize,
    ) -> Result<Vec<KVPair>> {
        (**self).try_collect_iterator(start, direction, take_while_fn, filter_map_fn, limit)
    }

    fn collect_iterator(
        &self,
        start: IteratorStart,
        direction: IteratorDirection,
        take_while_fn: TakeWhileFn,
        filter_map_fn: FilterMapFn,
        limit: usize,
    ) -> Vec<KVPair> {
        (**self).collect_iterator(start, direction, take_while_fn, filter_map_fn, limit)
    }
}
