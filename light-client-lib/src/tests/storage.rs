use ckb_types::packed::Script;

use crate::error::Result;
use crate::storage::{
    self, BatchWriter, FilterMapFn, IteratorDirection, IteratorStart, KVPair, LightClientStorage,
    Storage, StorageBackend, TakeWhileFn,
};
use crate::tests::utils::new_storage;

#[test]
fn test_forget_update_min_filtred_number() {
    let (storage, _tmp_dir) = new_storage("forget_update_min_filtred_block");
    storage.init_genesis_block(
        ckb_chain_spec::consensus::ConsensusBuilder::default()
            .build()
            .genesis_block()
            .data(),
    );
    storage.update_min_filtered_block_number(66);
    storage.update_filter_scripts(
        vec![
            storage::ScriptStatus {
                script: Script::default(),
                script_type: storage::ScriptType::Lock,
                block_number: 33,
            },
            storage::ScriptStatus {
                script: Script::default(),
                script_type: storage::ScriptType::Type,
                block_number: 44,
            },
        ],
        Default::default(),
    );
    assert_eq!(storage.get_min_filtered_block_number(), 33);
}

#[test]
fn delete_prefix_removes_matching_range_and_preserves_neighbors() {
    let (storage, _tmp_dir) = new_storage("delete_prefix_range");
    let before = vec![0x1f, 0xff, 0xff];
    let after = vec![0x21, 0x00, 0x00];
    let high_prefix = vec![0xff, 0xff];
    let high_key = vec![0xff, 0xff, 0x01];

    let mut batch = storage.batch();
    batch.put(&before, b"before");
    batch.put(&after, b"after");
    batch.put(&high_key, b"high");
    for index in 0u32..2_500 {
        let mut key = vec![0x20];
        key.extend_from_slice(&index.to_be_bytes());
        batch.put(&key, b"derived");
    }
    batch.commit().unwrap();

    storage.delete_prefix(&[0x20]).unwrap();

    assert_eq!(
        storage.get(before.clone()).unwrap(),
        Some(b"before".to_vec())
    );
    assert_eq!(storage.get(after.clone()).unwrap(), Some(b"after".to_vec()));
    assert_eq!(
        storage.get(high_key.clone()).unwrap(),
        Some(b"high".to_vec())
    );
    let remaining = storage
        .try_collect_iterator(
            IteratorStart::From(vec![0x20]),
            IteratorDirection::Forward,
            Box::new(|key| key.starts_with(&[0x20])),
            Box::new(|_, value| Some(value.to_vec())),
            10,
        )
        .unwrap();
    assert!(remaining.is_empty());

    // Subsequent writes under the cleared prefix must remain readable.
    let reinserted = vec![0x20, 0x00, 0x00, 0x00, 0x01];
    storage.put(reinserted.clone(), b"fresh".to_vec()).unwrap();
    assert_eq!(storage.get(reinserted).unwrap(), Some(b"fresh".to_vec()));

    // All-0xFF prefix has no upper bound and must still clear cleanly.
    storage.delete_prefix(&high_prefix).unwrap();
    assert_eq!(storage.get(high_key).unwrap(), None);
    assert_eq!(storage.get(after).unwrap(), Some(b"after".to_vec()));
}

#[test]
fn delete_prefix_paged_advances_cursor_across_pages() {
    struct DefaultDeletePrefix(Storage);

    impl StorageBackend for DefaultDeletePrefix {
        type Batch = <Storage as StorageBackend>::Batch;

        fn get(&self, key: Vec<u8>) -> Result<Option<Vec<u8>>> {
            self.0.get(key)
        }

        fn put(&self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
            self.0.put(key, value)
        }

        fn delete(&self, key: &[u8]) -> Result<()> {
            self.0.delete(key)
        }

        fn batch(&self) -> Self::Batch {
            self.0.batch()
        }

        fn try_collect_iterator(
            &self,
            start: IteratorStart,
            direction: IteratorDirection,
            take_while_fn: TakeWhileFn,
            filter_map_fn: FilterMapFn,
            limit: usize,
        ) -> Result<Vec<KVPair>> {
            self.0
                .try_collect_iterator(start, direction, take_while_fn, filter_map_fn, limit)
        }

        fn collect_iterator(
            &self,
            start: IteratorStart,
            direction: IteratorDirection,
            take_while_fn: TakeWhileFn,
            filter_map_fn: FilterMapFn,
            limit: usize,
        ) -> Vec<KVPair> {
            self.0
                .collect_iterator(start, direction, take_while_fn, filter_map_fn, limit)
        }
    }

    let (storage, _tmp_dir) = new_storage("delete_prefix_paged");
    let neighbor = vec![0x21, 0x00];
    let mut batch = storage.batch();
    batch.put(&neighbor, b"keep");
    for index in 0u32..2_500 {
        let mut key = vec![0x20];
        key.extend_from_slice(&index.to_be_bytes());
        batch.put(&key, b"derived");
    }
    batch.commit().unwrap();

    let wrapped = DefaultDeletePrefix(storage.clone());
    wrapped.delete_prefix(&[0x20]).unwrap();

    let remaining = storage
        .try_collect_iterator(
            IteratorStart::From(vec![0x20]),
            IteratorDirection::Forward,
            Box::new(|key| key.starts_with(&[0x20])),
            Box::new(|_, value| Some(value.to_vec())),
            10,
        )
        .unwrap();
    assert!(remaining.is_empty());
    assert_eq!(storage.get(neighbor).unwrap(), Some(b"keep".to_vec()));
}
