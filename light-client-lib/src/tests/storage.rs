use ckb_types::{
    bytes::Bytes,
    core::{BlockBuilder, EpochNumberWithFraction, TransactionBuilder},
    packed::{self, Script},
    prelude::{Builder, Entity, Pack},
};

use crate::error::Result;
use crate::storage::{
    self, BatchWriter, CellType, FilterMapFn, HeaderWithExtension, IteratorDirection,
    IteratorStart, KVPair, Key, LightClientStorage, ScriptStatus, ScriptType, SetScriptsCommand,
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

/// Records `blocks` as proven canonical members, with the last one as the
/// accepted tip, so `filter_block` accepts them.
fn prove_blocks(storage: &Storage, blocks: &[&packed::Block]) {
    let tip = blocks.last().expect("at least one block").header();
    storage.update_last_state(&ckb_types::U256::one(), &tip, &[]);
    let mut batch = storage.batch();
    for block in blocks {
        storage::canonical::member(&mut batch, &block.header());
    }
    batch.commit().unwrap();
}

fn replay_fixture() -> (
    Script,
    Script,
    packed::Block,
    packed::Block,
    packed::Transaction,
) {
    let wallet = Script::new_builder()
        .args(Bytes::from_static(b"wallet").pack())
        .build();
    let cluster = Script::new_builder()
        .args(Bytes::from_static(b"cluster").pack())
        .build();
    let created = TransactionBuilder::default()
        .output(
            packed::CellOutput::new_builder()
                .capacity(1000u64)
                .lock(wallet.clone())
                .type_(Some(cluster.clone()).pack())
                .build(),
        )
        .output_data(Bytes::new().pack())
        .output(
            packed::CellOutput::new_builder()
                .capacity(2000u64)
                .lock(wallet.clone())
                .build(),
        )
        .output_data(Bytes::new().pack())
        .build();
    let spent = TransactionBuilder::default()
        .input(
            packed::CellInput::new_builder()
                .previous_output(
                    packed::OutPoint::new_builder()
                        .tx_hash(created.hash())
                        .index(1u32)
                        .build(),
                )
                .build(),
        )
        .output(
            packed::CellOutput::new_builder()
                .capacity(1900u64)
                .lock(wallet.clone())
                .build(),
        )
        .output_data(Bytes::new().pack())
        .build();
    let first = BlockBuilder::default()
        .number(1u64)
        .epoch(EpochNumberWithFraction::new(0, 1, 10).pack())
        .transaction(created.clone())
        .build();
    let second = BlockBuilder::default()
        .number(2u64)
        .epoch(EpochNumberWithFraction::new(0, 2, 10).pack())
        .transaction(spent)
        .build();
    (wallet, cluster, first.data(), second.data(), created.data())
}

#[test]
fn historical_subscription_replay_does_not_resurrect_spent_wallet_change() {
    let (storage, _tmp) = new_storage("script-replay-isolation");
    storage.init_genesis_block(BlockBuilder::default().build().data());
    let (wallet, cluster, first, second, created) = replay_fixture();
    prove_blocks(&storage, &[&first, &second]);
    storage.update_filter_scripts(
        vec![ScriptStatus {
            script: wallet.clone(),
            script_type: ScriptType::Lock,
            block_number: 0,
        }],
        SetScriptsCommand::Partial,
    );
    storage.filter_block(first.clone());
    storage.update_block_number(1);
    storage.filter_block(second);
    storage.update_block_number(2);
    let wallet_key = Key::CellLockScript(&wallet, 1, 0, 1).into_vec();
    assert!(storage.get(wallet_key.clone()).unwrap().is_none());
    storage.update_filter_scripts(
        vec![ScriptStatus {
            script: cluster.clone(),
            script_type: ScriptType::Type,
            block_number: 0,
        }],
        SetScriptsCommand::Partial,
    );
    storage.filter_block(first);
    assert!(
        storage.get(wallet_key).unwrap().is_none(),
        "new Cluster subscription resurrected spent wallet change"
    );
    assert_eq!(
        storage
            .get(Key::CellTypeScript(&cluster, 1, 0, 0).into_vec())
            .unwrap(),
        Some(created.calc_tx_hash().as_slice().to_vec())
    );
    assert!(storage
        .get(Key::CellLockScript(&wallet, 2, 0, 0).into_vec())
        .unwrap()
        .is_some());
}

#[test]
fn late_transaction_proof_preserves_index_used_to_delete_spent_cells() {
    let (storage, _tmp) = new_storage("late-proof-index");
    storage.init_genesis_block(BlockBuilder::default().build().data());
    let (wallet, _, first, second, created) = replay_fixture();
    prove_blocks(&storage, &[&first, &second]);
    storage.update_filter_scripts(
        vec![ScriptStatus {
            script: wallet.clone(),
            script_type: ScriptType::Lock,
            block_number: 0,
        }],
        SetScriptsCommand::Partial,
    );
    storage.filter_block(first.clone());
    storage.update_block_number(1);
    storage::canonical::store_proved_transaction(
        &storage,
        &created,
        u32::MAX,
        &HeaderWithExtension {
            header: first.header(),
            extension: None,
        },
        &second.header(),
    )
    .unwrap();
    assert_eq!(
        storage.get_transaction(&created.calc_tx_hash()).unwrap().1,
        0
    );
    storage.filter_block(second);
    assert!(storage
        .get(Key::CellLockScript(&wallet, 1, 0, 1).into_vec())
        .unwrap()
        .is_none());
}

#[test]
fn transaction_proof_for_different_block_does_not_reuse_old_ordinal() {
    let (storage, _tmp) = new_storage("proof-different-block-index");
    storage.init_genesis_block(BlockBuilder::default().build().data());
    let (wallet, _, first, _, created) = replay_fixture();
    prove_blocks(&storage, &[&first]);
    storage.update_filter_scripts(
        vec![ScriptStatus {
            script: wallet,
            script_type: ScriptType::Lock,
            block_number: 0,
        }],
        SetScriptsCommand::Partial,
    );
    storage.filter_block(first.clone());
    let other_header = first
        .header()
        .as_builder()
        .raw(first.header().raw().as_builder().timestamp(999u64).build())
        .build();
    storage.add_fetched_tx(
        &created,
        &HeaderWithExtension {
            header: other_header,
            extension: None,
        },
    );
    assert_eq!(
        storage.get_transaction(&created.calc_tx_hash()).unwrap().1,
        u32::MAX
    );
}

#[test]
fn zero_cursor_still_indexes_configured_genesis_outputs() {
    let (storage, _tmp) = new_storage("genesis-script-cursor");
    let (wallet, _, first, _, _) = replay_fixture();
    let genesis = first
        .clone()
        .as_builder()
        .header(
            first
                .header()
                .as_builder()
                .raw(
                    first
                        .header()
                        .raw()
                        .as_builder()
                        .number(0u64)
                        .epoch(0u64)
                        .build(),
                )
                .build(),
        )
        .build();
    storage.init_genesis_block(genesis);
    storage.update_filter_scripts(
        vec![ScriptStatus {
            script: wallet.clone(),
            script_type: ScriptType::Lock,
            block_number: 0,
        }],
        SetScriptsCommand::Partial,
    );
    assert!(storage
        .get(Key::CellLockScript(&wallet, 0, 0, 1).into_vec())
        .unwrap()
        .is_some());
}

fn assert_rollback_reindexes_removed_blocks(to_number: u64) {
    let (storage, _tmp) = new_storage("rollback-replay-boundary");
    storage.init_genesis_block(BlockBuilder::default().build().data());
    let (wallet, cluster, first, second, created) = replay_fixture();
    prove_blocks(&storage, &[&first, &second]);
    storage.update_filter_scripts(
        vec![
            ScriptStatus {
                script: wallet.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            },
            ScriptStatus {
                script: cluster.clone(),
                script_type: ScriptType::Type,
                block_number: 0,
            },
        ],
        SetScriptsCommand::Partial,
    );
    storage.filter_block(first.clone());
    storage.update_block_number(1);
    storage.filter_block(second.clone());
    storage.update_block_number(2);

    storage.rollback_to_block(to_number);
    // The client re-proves the replacement chain before indexing it again.
    prove_blocks(&storage, &[&first, &second]);
    for script in storage.get_filter_scripts() {
        assert_eq!(script.block_number, to_number.saturating_sub(1));
    }
    let spent_change = Key::CellLockScript(&wallet, 1, 0, 1).into_vec();
    let new_change = Key::CellLockScript(&wallet, 2, 0, 0).into_vec();
    let spend_history = Key::TxLockScript(&wallet, 2, 0, 0, CellType::Input).into_vec();
    assert!(storage.get(new_change.clone()).unwrap().is_none());
    assert!(storage.get(spend_history.clone()).unwrap().is_none());
    if to_number <= 1 {
        // The first removed block must restore both lock and type indexes.
        let cluster_cell = Key::CellTypeScript(&cluster, 1, 0, 0).into_vec();
        let cluster_history = Key::TxTypeScript(&cluster, 1, 0, 0, CellType::Output).into_vec();
        assert!(storage.get(cluster_cell.clone()).unwrap().is_none());
        assert!(storage.get(cluster_history.clone()).unwrap().is_none());
        storage.filter_block(first);
        storage.update_block_number(1);
        let created_hash = created.calc_tx_hash().as_slice().to_vec();
        assert_eq!(
            storage.get(cluster_cell).unwrap(),
            Some(created_hash.clone())
        );
        assert_eq!(storage.get(cluster_history).unwrap(), Some(created_hash));
    }
    assert!(storage.get(spent_change.clone()).unwrap().is_some());
    storage.filter_block(second.clone());
    storage.update_block_number(2);
    assert!(storage.get(spent_change).unwrap().is_none());
    let spent_hash = second
        .transactions()
        .get(0)
        .unwrap()
        .calc_tx_hash()
        .as_slice()
        .to_vec();
    assert_eq!(storage.get(new_change).unwrap(), Some(spent_hash.clone()));
    assert_eq!(storage.get(spend_history).unwrap(), Some(spent_hash));
}

#[test]
fn rollback_reindexes_first_removed_block() {
    assert_rollback_reindexes_removed_blocks(2);
}

#[test]
fn rollback_to_one_reindexes_first_non_genesis_block() {
    assert_rollback_reindexes_removed_blocks(1);
}

#[test]
fn rollback_to_zero_does_not_underflow_script_cursor() {
    assert_rollback_reindexes_removed_blocks(0);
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
