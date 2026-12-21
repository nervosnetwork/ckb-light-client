//! Multi-threaded concurrency & rollback stress tests for `StorageEngine` + `LightClientService`.
//!
//! Runs against both RocksDB (`make test`) and SQLite WAL (`make test-sqlite`), asserting
//! zero torn reads and strict fail-closed error classification across concurrent tips,
//! rollbacks, forks, and script updates.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Barrier,
};

use ckb_chain_spec::consensus::ConsensusBuilder;
use ckb_light_client_lib::{
    error::Error,
    service::{LightClientService, Order, ScriptType as ServiceScriptType, SearchKey, Tx},
    storage::{LightClientStorage, ScriptStatus, ScriptType, SetScriptsCommand, Storage},
};
use ckb_types::{
    core::{BlockBuilder, BlockView, EpochNumberWithFraction, TransactionBuilder},
    packed,
    prelude::{Builder, Entity, Pack},
    U256,
};

fn build_chain_block(
    number: u64,
    parent_hash: packed::Byte32,
    lock: &packed::Script,
    nonce: u128,
) -> BlockView {
    let tx = TransactionBuilder::default()
        .output(
            packed::CellOutput::new_builder()
                .lock(lock.clone())
                .capacity(number * 100)
                .build(),
        )
        .output_data(nonce.to_le_bytes().to_vec().pack())
        .build();
    BlockBuilder::default()
        .number(number)
        .parent_hash(parent_hash)
        .nonce(nonce)
        .epoch(EpochNumberWithFraction::new(0, number, 1000))
        .transaction(tx)
        .build()
}

fn expected_capacity_at(height: u64) -> u64 {
    height * (height + 1) / 2 * 100
}

#[test]
fn concurrent_readers_observe_zero_torn_reads_across_indexing_rollbacks_and_script_updates() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(Storage::new(dir.path()));
    let genesis = ConsensusBuilder::default().build().genesis_block().clone();
    storage.init_genesis_block(genesis.data());

    let lock = packed::Script::new_builder()
        .args(b"concurrent-stress-lock".to_vec().pack())
        .build();
    let aux_lock = packed::Script::new_builder()
        .args(b"concurrent-aux-lock".to_vec().pack())
        .build();
    storage
        .try_update_filter_scripts(
            vec![ScriptStatus {
                script: lock.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        )
        .unwrap();

    // Pre-build main chain (1..=12) and fork branch from block 6 (7..=14, distinct nonce).
    let mut main_blocks = Vec::new();
    let mut parent = genesis.hash();
    for h in 1u64..=12 {
        let b = build_chain_block(h, parent, &lock, h as u128);
        parent = b.hash();
        main_blocks.push(b);
    }
    let mut fork_blocks = Vec::new();
    let mut fork_parent = main_blocks[5].hash(); // block 6
    for h in 7u64..=14 {
        let b = build_chain_block(h, fork_parent, &lock, 10_000 + h as u128);
        fork_parent = b.hash();
        fork_blocks.push(b);
    }

    let barrier = Arc::new(Barrier::new(5));
    let done = Arc::new(AtomicBool::new(false));
    let ok_reads = Arc::new(AtomicUsize::new(0));

    let mut readers = Vec::new();
    for reader_id in 0..4usize {
        let service = LightClientService::new(Arc::clone(&storage));
        let lock = lock.clone();
        let barrier = Arc::clone(&barrier);
        let done = Arc::clone(&done);
        let ok_reads = Arc::clone(&ok_reads);
        readers.push(std::thread::spawn(move || {
            barrier.wait();
            let mut iter = 0u64;
            while !done.load(Ordering::Acquire) || iter < 20 {
                iter += 1;
                let make_key = || SearchKey {
                    script: lock.clone().into(),
                    script_type: ServiceScriptType::Lock,
                    group_by_transaction: Some(reader_id % 2 == 0),
                    ..Default::default()
                };

                // 1. Capacity must ALWAYS equal exact sum(1..=certified_block_number) * 100.
                match service.get_cells_capacity(make_key()) {
                    Ok(cap) => {
                        let h = cap.block_number.value();
                        assert_eq!(
                            cap.capacity.value(),
                            expected_capacity_at(h),
                            "torn read in get_cells_capacity at height {h}: got {}",
                            cap.capacity.value()
                        );
                        ok_reads.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(err) => {
                        assert!(
                            matches!(err, Error::CanonicalState { .. }),
                            "unexpected non-canonical error during concurrent capacity read: {err}"
                        );
                    }
                }

                // 2. Cells must form a contiguous 1..=k (Asc) or k..=1 (Desc) sequence with no gaps.
                let order = if (iter + reader_id as u64) % 2 == 0 {
                    Order::Asc
                } else {
                    Order::Desc
                };
                let descending = matches!(order, Order::Desc);
                match service.get_cells(make_key(), order, 50u32.into(), None) {
                    Ok(page) => {
                        let heights: Vec<u64> = page
                            .objects
                            .iter()
                            .map(|c| c.block_number.value())
                            .collect();
                        let expected: Vec<u64> = if descending {
                            (1..=heights.len() as u64).rev().collect()
                        } else {
                            (1..=heights.len() as u64).collect()
                        };
                        assert_eq!(heights, expected, "torn read in get_cells: {heights:?}");
                        ok_reads.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(err) => {
                        assert!(
                            matches!(err, Error::CanonicalState { .. }),
                            "unexpected non-canonical error during concurrent get_cells: {err}"
                        );
                    }
                }

                // 3. Transactions must be strictly ordered without duplicates or gaps.
                let tx_order = if reader_id % 2 == 0 {
                    Order::Asc
                } else {
                    Order::Desc
                };
                let tx_desc = matches!(tx_order, Order::Desc);
                match service.get_transactions(make_key(), tx_order, 50u32.into(), None) {
                    Ok(page) => {
                        let heights: Vec<u64> = page
                            .objects
                            .iter()
                            .map(|tx| match tx {
                                Tx::Grouped(t) => t.block_number.value(),
                                Tx::Ungrouped(t) => t.block_number.value(),
                            })
                            .collect();
                        let expected: Vec<u64> = if tx_desc {
                            (1..=heights.len() as u64).rev().collect()
                        } else {
                            (1..=heights.len() as u64).collect()
                        };
                        assert_eq!(
                            heights, expected,
                            "torn read in get_transactions: {heights:?}"
                        );
                        ok_reads.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(err) => {
                        assert!(
                            matches!(err, Error::CanonicalState { .. }),
                            "unexpected non-canonical error during concurrent get_transactions: {err}"
                        );
                    }
                }
            }
        }));
    }

    // Writer thread: index 1..=12, add & delete aux script, rollback to 7, then index fork 7..=14.
    let writer_storage = Arc::clone(&storage);
    let writer_barrier = Arc::clone(&barrier);
    let writer_done = Arc::clone(&done);
    let writer = std::thread::spawn(move || {
        writer_barrier.wait();
        let engine = writer_storage.engine();
        let mut recent = vec![genesis.header()];

        for (i, b) in main_blocks.iter().enumerate() {
            let h = (i + 1) as u64;
            let rev = engine.scripts_revision().unwrap();
            engine
                .accept_linear_tip(&U256::from(h), &b.header().data(), &recent)
                .unwrap();
            engine
                .save_filter_range(h, 1, vec![(h, b.hash())], rev)
                .unwrap();
            engine.index_matched_block(&b.data()).unwrap();
            recent.push(b.header());

            if h == 6 {
                // Register an auxiliary script starting at current tip (6), then remove it at h == 9.
                engine
                    .set_scripts(
                        vec![ScriptStatus {
                            script: aux_lock.clone(),
                            script_type: ScriptType::Lock,
                            block_number: 6,
                        }],
                        SetScriptsCommand::Partial,
                    )
                    .unwrap();
            } else if h == 9 {
                engine
                    .set_scripts(
                        vec![ScriptStatus {
                            script: aux_lock.clone(),
                            script_type: ScriptType::Lock,
                            block_number: 0,
                        }],
                        SetScriptsCommand::Delete,
                    )
                    .unwrap();
            }
        }

        // Shallow reorg with common ancestor at block 6 (rolls back 7..=12), then index fork 7..=14.
        let fork_recent: Vec<_> = std::iter::once(genesis.header())
            .chain(main_blocks[..6].iter().map(|b| b.header()))
            .chain(fork_blocks.iter().map(|b| b.header()))
            .collect();
        let fork_tip = fork_blocks.last().unwrap();
        engine
            .accept_reorg(
                &U256::from(20u64),
                &fork_tip.header().data(),
                &fork_recent,
                6,
            )
            .unwrap();
        let rev = engine.scripts_revision().unwrap();
        let fork_matches: Vec<(u64, packed::Byte32)> =
            fork_blocks.iter().map(|b| (b.number(), b.hash())).collect();
        engine
            .save_filter_range(7, fork_blocks.len() as u64, fork_matches, rev)
            .unwrap();
        for b in &fork_blocks {
            engine.index_matched_block(&b.data()).unwrap();
        }

        writer_done.store(true, Ordering::Release);
    });

    writer.join().unwrap();
    for reader in readers {
        reader.join().unwrap();
    }

    assert!(
        ok_reads.load(Ordering::Relaxed) > 0,
        "readers must have completed consistent snapshot queries"
    );
    let service = LightClientService::new(storage);
    let final_cap = service
        .get_cells_capacity(SearchKey {
            script: lock.into(),
            script_type: ServiceScriptType::Lock,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(final_cap.block_number.value(), 14);
    assert_eq!(final_cap.capacity.value(), expected_capacity_at(14));
}
