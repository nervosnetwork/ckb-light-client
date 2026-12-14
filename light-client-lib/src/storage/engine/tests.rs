use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use ckb_chain_spec::consensus::ConsensusBuilder;
use ckb_types::{
    core::{self, BlockView, EpochNumberWithFraction},
    packed,
    prelude::{Builder, Entity, Pack, PackVec},
    U256,
};

use super::{
    HeaderCheckError, IndexState, ScriptKey, StorageEngine, WatchedScriptState,
    CHAIN_INDEX_FORMAT_VERSION,
};
use crate::{
    error::{CanonicalStateErrorKind, Error, Result},
    storage::{
        extract_raw_data, BatchWriter, FilterMapFn, HeaderWithExtension, IteratorDirection,
        IteratorStart, KVPair, Key, KeyPrefix, ReadSnapshot, ScanControl, ScriptStatus, ScriptType,
        SetScriptsCommand, Storage, StorageBackend, TakeWhileFn,
    },
};

#[derive(Clone)]
struct FaultBackend {
    inner: Storage,
    fail_next_commit: Arc<AtomicBool>,
    fail_next_delete_prefix: Arc<AtomicBool>,
}

impl FaultBackend {
    fn new(inner: Storage) -> Self {
        Self {
            inner,
            fail_next_commit: Arc::new(AtomicBool::new(false)),
            fail_next_delete_prefix: Arc::new(AtomicBool::new(false)),
        }
    }

    fn arm_commit_failure(&self) {
        self.fail_next_commit.store(true, Ordering::SeqCst);
    }

    fn arm_delete_prefix_failure(&self) {
        self.fail_next_delete_prefix.store(true, Ordering::SeqCst);
    }
}

struct FaultBatch {
    inner: <Storage as StorageBackend>::Batch,
    fail_next_commit: Arc<AtomicBool>,
}

impl BatchWriter for FaultBatch {
    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.inner.put(key, value);
    }

    fn delete(&mut self, key: &[u8]) {
        self.inner.delete(key);
    }

    fn commit(self) -> Result<()> {
        if self.fail_next_commit.swap(false, Ordering::SeqCst) {
            return Err(Error::runtime("injected batch commit failure"));
        }
        self.inner.commit()
    }
}

impl StorageBackend for FaultBackend {
    type Batch = FaultBatch;

    fn get(&self, key: Vec<u8>) -> Result<Option<Vec<u8>>> {
        self.inner.get(key)
    }

    fn get_many(&self, keys: &[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>> {
        self.inner.get_many(keys)
    }

    fn open_read_snapshot(&self) -> Result<Box<dyn ReadSnapshot + '_>> {
        self.inner.open_read_snapshot()
    }

    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        self.inner.put(key, value)
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        self.inner.delete(key)
    }

    fn delete_prefix(&self, prefix: &[u8]) -> Result<()> {
        if self.fail_next_delete_prefix.swap(false, Ordering::SeqCst) {
            return Err(Error::runtime("injected delete_prefix failure"));
        }
        self.inner.delete_prefix(prefix)
    }

    fn batch(&self) -> Self::Batch {
        FaultBatch {
            inner: self.inner.batch(),
            fail_next_commit: Arc::clone(&self.fail_next_commit),
        }
    }

    fn try_collect_iterator(
        &self,
        start: IteratorStart,
        direction: IteratorDirection,
        take_while_fn: TakeWhileFn,
        filter_map_fn: FilterMapFn,
        limit: usize,
    ) -> Result<Vec<KVPair>> {
        self.inner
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
        self.inner
            .collect_iterator(start, direction, take_while_fn, filter_map_fn, limit)
    }
}

fn test_script(args: &[u8]) -> packed::Script {
    packed::Script::new_builder().args(args.pack()).build()
}

fn tx_with_output(lock: &packed::Script, capacity: u64) -> core::TransactionView {
    core::TransactionBuilder::default()
        .output(
            packed::CellOutput::new_builder()
                .lock(lock.clone())
                .capacity(capacity)
                .build(),
        )
        .output_data(packed::Bytes::default())
        .build()
}

fn tx_spending(
    prev_tx_hash: packed::Byte32,
    prev_out_index: u32,
    new_lock: &packed::Script,
    capacity: u64,
) -> core::TransactionView {
    core::TransactionBuilder::default()
        .input(
            packed::CellInput::new_builder()
                .previous_output(packed::OutPoint::new(prev_tx_hash, prev_out_index))
                .build(),
        )
        .output(
            packed::CellOutput::new_builder()
                .lock(new_lock.clone())
                .capacity(capacity)
                .build(),
        )
        .output_data(packed::Bytes::default())
        .build()
}

fn build_block(
    number: u64,
    parent_hash: packed::Byte32,
    txs: Vec<core::TransactionView>,
) -> BlockView {
    let mut builder = core::BlockBuilder::default()
        .number(number)
        .epoch(EpochNumberWithFraction::new(0, number, 100))
        .parent_hash(parent_hash);
    for tx in txs {
        builder = builder.transaction(tx);
    }
    builder.build()
}

fn live_cell_tx_hashes(
    engine: &StorageEngine<impl StorageBackend>,
    script: &packed::Script,
    script_type: ScriptType,
) -> Vec<packed::Byte32> {
    let snap = engine.backend().open_read_snapshot().unwrap();
    let mut prefix = vec![match script_type {
        ScriptType::Lock => KeyPrefix::CellLockScript as u8,
        ScriptType::Type => KeyPrefix::CellTypeScript as u8,
    }];
    prefix.extend_from_slice(&extract_raw_data(script));
    let expected_len = prefix.len() + 16;
    let mut hashes = Vec::new();
    snap.scan(
        &IteratorStart::From(prefix.clone()),
        IteratorDirection::Forward,
        Some(&prefix),
        &mut |key, value| {
            if key.len() == expected_len {
                hashes.push(packed::Byte32::from_slice(value).unwrap());
            }
            Ok(ScanControl::Continue)
        },
    )
    .unwrap();
    hashes
}

fn setup_engine() -> (tempfile::TempDir, StorageEngine<Storage>, BlockView) {
    let dir = tempfile::tempdir().unwrap();
    let storage = Storage::new(dir.path());
    let engine = StorageEngine::open(storage).unwrap();
    let genesis = ConsensusBuilder::default().build().genesis_block().clone();
    engine.init_genesis(&genesis.data()).unwrap();
    (dir, engine, genesis)
}

#[test]
fn genesis_init_is_idempotent_and_persists_meta_and_checkpoints() {
    let (_dir, engine, genesis) = setup_engine();
    engine.init_genesis(&genesis.data()).unwrap();

    let meta = engine.meta().unwrap().expect("meta initialized");
    assert_eq!(meta.format_version, CHAIN_INDEX_FORMAT_VERSION);
    assert_eq!(meta.accepted_tip_number, 0);
    assert_eq!(meta.tip_hash(), genesis.hash());
    assert_eq!(meta.state, IndexState::Ready);
    assert_eq!(
        engine.genesis_block().unwrap().calc_header_hash(),
        genesis.hash()
    );
    assert_eq!(engine.check_points(0, 10).unwrap().len(), 1);
    assert_eq!(engine.max_check_point_index().unwrap(), 0);
    assert!(engine.is_scripts_empty().unwrap());
}

#[test]
fn set_scripts_enforces_strict_validation_and_prefix_safe_delete() {
    let (_dir, engine, genesis) = setup_engine();
    let short = test_script(b"wallet");
    let longer = test_script(b"wallet-extra");

    // Reject conflicting duplicate heights in a single call (#322).
    let dup_err = engine
        .set_scripts(
            vec![
                ScriptStatus {
                    script: short.clone(),
                    script_type: ScriptType::Lock,
                    block_number: 0,
                },
                ScriptStatus {
                    script: short.clone(),
                    script_type: ScriptType::Lock,
                    block_number: 5,
                },
            ],
            SetScriptsCommand::All,
        )
        .unwrap_err();
    assert!(matches!(dup_err, Error::Config(_)));
    assert!(engine.is_scripts_empty().unwrap());

    // Register both prefix-sharing scripts at 0.
    engine
        .set_scripts(
            vec![
                ScriptStatus {
                    script: short.clone(),
                    script_type: ScriptType::Lock,
                    block_number: 0,
                },
                ScriptStatus {
                    script: longer.clone(),
                    script_type: ScriptType::Lock,
                    block_number: 0,
                },
            ],
            SetScriptsCommand::All,
        )
        .unwrap();

    // Reject forward cursor jump on an already-registered script (#315/#322).
    let fwd_err = engine
        .set_scripts(
            vec![ScriptStatus {
                script: short.clone(),
                script_type: ScriptType::Lock,
                block_number: 10,
            }],
            SetScriptsCommand::Partial,
        )
        .unwrap_err();
    assert!(matches!(fwd_err, Error::Config(_)));

    // Index block 1 with outputs for BOTH `short` and `longer`.
    let tx_short = tx_with_output(&short, 100);
    let tx_longer = tx_with_output(&longer, 200);
    let b1 = build_block(1, genesis.hash(), vec![tx_short.clone(), tx_longer.clone()]);
    engine
        .accept_linear_tip(&U256::from(1u64), &b1.header().data(), &[genesis.header()])
        .unwrap();
    let rev = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(1, 1, vec![(1, b1.hash())], rev)
        .unwrap();
    engine.index_matched_block(&b1.data()).unwrap();
    assert_eq!(
        live_cell_tx_hashes(&engine, &short, ScriptType::Lock),
        vec![tx_short.hash()]
    );
    assert_eq!(
        live_cell_tx_hashes(&engine, &longer, ScriptType::Lock),
        vec![tx_longer.hash()]
    );

    // Delete ONLY `short`: must NOT touch `longer`'s derived cells!
    engine
        .set_scripts(
            vec![ScriptStatus {
                script: short.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::Delete,
        )
        .unwrap();
    assert!(live_cell_tx_hashes(&engine, &short, ScriptType::Lock).is_empty());
    assert_eq!(
        live_cell_tx_hashes(&engine, &longer, ScriptType::Lock),
        vec![tx_longer.hash()],
        "deleting shorter prefix script must not delete sibling script cells"
    );

    // Re-registering deleted `short` at a higher block number succeeds cleanly.
    engine
        .set_scripts(
            vec![ScriptStatus {
                script: short.clone(),
                script_type: ScriptType::Lock,
                block_number: 10,
            }],
            SetScriptsCommand::Partial,
        )
        .unwrap();
    let watched = engine.watched_scripts().unwrap();
    assert_eq!(
        watched.get(&ScriptKey::new(&short, ScriptType::Lock)),
        Some(&WatchedScriptState {
            start_block: 10,
            scanned_block: None,
        })
    );
}

#[test]
fn historical_replay_does_not_resurrect_spent_cells_of_caught_up_script() {
    let (_dir, engine, genesis) = setup_engine();
    let script_a = test_script(b"script-a");
    let script_b = test_script(b"script-b");
    let other = test_script(b"other");

    engine
        .set_scripts(
            vec![ScriptStatus {
                script: script_a.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        )
        .unwrap();

    // Block 1 creates cell for A and cell for B.
    let tx_a1 = tx_with_output(&script_a, 100);
    let tx_b1 = tx_with_output(&script_b, 300);
    let b1 = build_block(1, genesis.hash(), vec![tx_a1.clone(), tx_b1.clone()]);
    // Block 2 spends A's cell.
    let tx_a2 = tx_spending(tx_a1.hash(), 0, &other, 90);
    let b2 = build_block(2, b1.hash(), vec![tx_a2.clone()]);

    engine
        .accept_linear_tip(
            &U256::from(2u64),
            &b2.header().data(),
            &[genesis.header(), b1.header()],
        )
        .unwrap();
    let rev = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(1, 2, vec![(1, b1.hash()), (2, b2.hash())], rev)
        .unwrap();
    engine.index_matched_block(&b1.data()).unwrap();
    engine.index_matched_block(&b2.data()).unwrap();
    assert!(live_cell_tx_hashes(&engine, &script_a, ScriptType::Lock).is_empty());

    // Now add Script B at block 0 and replay ONLY block 1 (historical replay for B).
    engine
        .set_scripts(
            vec![ScriptStatus {
                script: script_b.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::Partial,
        )
        .unwrap();
    let rev2 = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(1, 1, vec![(1, b1.hash())], rev2)
        .unwrap();
    engine.index_matched_block(&b1.data()).unwrap();

    // Script B got its output from block 1, while Script A's spent cell was NOT resurrected!
    assert_eq!(
        live_cell_tx_hashes(&engine, &script_b, ScriptType::Lock),
        vec![tx_b1.hash()]
    );
    assert!(
        live_cell_tx_hashes(&engine, &script_a, ScriptType::Lock).is_empty(),
        "historical replay for B must never resurrect spent cells of caught-up script A (#308)"
    );
}

#[test]
fn bounded_per_block_indexing_resumes_cleanly_after_mid_range_crash() {
    let dir = tempfile::tempdir().unwrap();
    let genesis = ConsensusBuilder::default().build().genesis_block().clone();
    let script = test_script(b"mid-range");

    let tx1 = tx_with_output(&script, 100);
    let b1 = build_block(1, genesis.hash(), vec![tx1.clone()]);
    let tx2 = tx_spending(tx1.hash(), 0, &script, 80);
    let b2 = build_block(2, b1.hash(), vec![tx2.clone()]);

    {
        let engine = StorageEngine::open(Storage::new(dir.path())).unwrap();
        engine.init_genesis(&genesis.data()).unwrap();
        engine
            .set_scripts(
                vec![ScriptStatus {
                    script: script.clone(),
                    script_type: ScriptType::Lock,
                    block_number: 0,
                }],
                SetScriptsCommand::All,
            )
            .unwrap();
        engine
            .accept_linear_tip(
                &U256::from(2u64),
                &b2.header().data(),
                &[genesis.header(), b1.header()],
            )
            .unwrap();
        let rev = engine.meta().unwrap().unwrap().scripts_revision;
        engine
            .save_filter_range(1, 2, vec![(1, b1.hash()), (2, b2.hash())], rev)
            .unwrap();

        // Index only block 1, then drop engine (simulating crash mid-range).
        engine.index_matched_block(&b1.data()).unwrap();
        let pending = engine
            .earliest_pending_range()
            .unwrap()
            .expect("range still pending after block 1");
        assert!(pending.matches[0].indexed);
        assert!(!pending.matches[1].indexed);
        assert_eq!(engine.get_scripts().unwrap()[0].block_number, 0);
    }

    // Reopen and finish block 2.
    let engine = StorageEngine::open(Storage::new(dir.path())).unwrap();
    engine.index_matched_block(&b2.data()).unwrap();
    assert!(engine.earliest_pending_range().unwrap().is_none());
    assert_eq!(engine.get_scripts().unwrap()[0].block_number, 2);
    assert_eq!(
        live_cell_tx_hashes(&engine, &script, ScriptType::Lock),
        vec![tx2.hash()]
    );
}

#[test]
fn forged_block_body_is_rejected_without_mutating_state() {
    let (_dir, engine, genesis) = setup_engine();
    let script = test_script(b"body-check");
    engine
        .set_scripts(
            vec![ScriptStatus {
                script: script.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        )
        .unwrap();

    let real_tx = tx_with_output(&script, 100);
    let b1 = build_block(1, genesis.hash(), vec![real_tx]);
    engine
        .accept_linear_tip(&U256::from(1u64), &b1.header().data(), &[genesis.header()])
        .unwrap();
    let rev = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(1, 1, vec![(1, b1.hash())], rev)
        .unwrap();

    // Forge body: keep original header (with original transactions_root) but swap tx.
    let forged_tx = tx_with_output(&script, 999_999);
    let forged_block = packed::Block::new_builder()
        .header(b1.header().data())
        .transactions(vec![forged_tx.data()].pack())
        .build();

    let err = engine.index_matched_block(&forged_block).unwrap_err();
    assert!(err.to_string().contains("differs from proved header"));
    assert!(live_cell_tx_hashes(&engine, &script, ScriptType::Lock).is_empty());
    assert!(engine.earliest_pending_range().unwrap().is_some());
}

#[test]
fn shallow_reorg_atomically_rolls_back_utxos_restores_spent_cells_and_invalidates_members() {
    let (_dir, engine, genesis) = setup_engine();
    let script = test_script(b"reorg-shallow");
    let other = test_script(b"reorg-other");

    engine
        .set_scripts(
            vec![ScriptStatus {
                script: script.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        )
        .unwrap();

    let tx1 = tx_with_output(&script, 100);
    let b1 = build_block(1, genesis.hash(), vec![tx1.clone()]);
    let tx2 = tx_spending(tx1.hash(), 0, &script, 70);
    let b2 = build_block(2, b1.hash(), vec![tx2.clone()]);
    let tx3 = tx_with_output(&script, 50);
    let b3 = build_block(3, b2.hash(), vec![tx3.clone()]);

    engine
        .accept_linear_tip(
            &U256::from(3u64),
            &b3.header().data(),
            &[genesis.header(), b1.header(), b2.header()],
        )
        .unwrap();
    let rev = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(
            1,
            3,
            vec![(1, b1.hash()), (2, b2.hash()), (3, b3.hash())],
            rev,
        )
        .unwrap();
    engine.index_matched_block(&b1.data()).unwrap();
    engine.index_matched_block(&b2.data()).unwrap();
    engine.index_matched_block(&b3.data()).unwrap();
    assert_eq!(
        live_cell_tx_hashes(&engine, &script, ScriptType::Lock),
        vec![tx2.hash(), tx3.hash()]
    );

    // Reorg at fork height 1 onto a competing block 2'.
    let alt_tx2 = tx_with_output(&other, 123);
    let alt_b2 = build_block(2, b1.hash(), vec![alt_tx2]);
    engine
        .accept_reorg(
            &U256::from(4u64),
            &alt_b2.header().data(),
            &[genesis.header(), b1.header()],
            1,
        )
        .unwrap();

    // Cell from block 1 is restored; cells from old blocks 2 & 3 are gone.
    assert_eq!(
        live_cell_tx_hashes(&engine, &script, ScriptType::Lock),
        vec![tx1.hash()]
    );
    assert_eq!(engine.get_scripts().unwrap()[0].block_number, 1);
    assert_eq!(engine.min_filtered_block_number().unwrap(), 1);
    assert!(engine.anchor_current(&b1.header().data()).unwrap());
    assert!(!engine.anchor_current(&b2.header().data()).unwrap());
    assert!(!engine.anchor_current(&b3.header().data()).unwrap());
    assert!(engine.canonical_transaction(&tx1.hash()).unwrap().is_some());
    assert!(engine.canonical_transaction(&tx2.hash()).unwrap().is_none());
    assert!(engine.canonical_transaction(&tx3.hash()).unwrap().is_none());

    // Obsolete proof anchored to rolled-back b2 must be rejected.
    let hwe = HeaderWithExtension {
        header: b3.header().data(),
        extension: None,
    };
    assert!(engine
        .store_proved_header(&hwe, &b2.header().data())
        .is_err());
}

#[test]
fn deep_reorg_to_genesis_recovers_after_crash_during_prefix_clear() {
    let dir = tempfile::tempdir().unwrap();
    let genesis = ConsensusBuilder::default().build().genesis_block().clone();
    let script = test_script(b"deep-reorg");

    let tx1 = tx_with_output(&script, 100);
    let b1 = build_block(1, genesis.hash(), vec![tx1.clone()]);
    let alt_tx1 = tx_with_output(&script, 250);
    let alt_b1 = build_block(1, genesis.hash(), vec![alt_tx1.clone()]);

    {
        let fault = FaultBackend::new(Storage::new(dir.path()));
        let engine = StorageEngine::open(fault.clone()).unwrap();
        engine.init_genesis(&genesis.data()).unwrap();
        engine
            .set_scripts(
                vec![ScriptStatus {
                    script: script.clone(),
                    script_type: ScriptType::Lock,
                    block_number: 0,
                }],
                SetScriptsCommand::All,
            )
            .unwrap();
        engine
            .accept_linear_tip(&U256::from(1u64), &b1.header().data(), &[genesis.header()])
            .unwrap();
        let rev = engine.meta().unwrap().unwrap().scripts_revision;
        engine
            .save_filter_range(1, 1, vec![(1, b1.hash())], rev)
            .unwrap();
        engine.index_matched_block(&b1.data()).unwrap();
        assert_eq!(
            live_cell_tx_hashes(&engine, &script, ScriptType::Lock),
            vec![tx1.hash()]
        );

        // Crash right after Batch 1 commits `Repairing { needs_clear: true }`, before delete_prefix!
        fault.arm_delete_prefix_failure();
        assert!(engine
            .accept_reorg(
                &U256::from(5u64),
                &alt_b1.header().data(),
                &[genesis.header()],
                0,
            )
            .is_err());
        assert!(matches!(
            engine.meta().unwrap().unwrap().state,
            IndexState::Repairing {
                needs_clear: true,
                ..
            }
        ));
    }

    // Reopen: startup_recover completes the prefix clear and flips needs_clear = false.
    let engine = StorageEngine::open(Storage::new(dir.path())).unwrap();
    assert!(matches!(
        engine.meta().unwrap().unwrap().state,
        IndexState::Repairing {
            needs_clear: false,
            ..
        }
    ));
    assert!(live_cell_tx_hashes(&engine, &script, ScriptType::Lock).is_empty());

    // Queries are fenced with RepairPending while Repairing.
    let scope = ScriptKey::new(&script, ScriptType::Lock);
    let err = engine
        .open_query_snapshot(Some(&scope), false)
        .err()
        .unwrap();
    assert!(matches!(
        err,
        Error::CanonicalState {
            kind: CanonicalStateErrorKind::RepairPending,
            ..
        }
    ));

    // Rebuilding through block 1 finishes repair and restores Ready.
    let rev = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(1, 1, vec![(1, alt_b1.hash())], rev)
        .unwrap();
    engine.index_matched_block(&alt_b1.data()).unwrap();
    assert_eq!(engine.meta().unwrap().unwrap().state, IndexState::Ready);
    assert_eq!(
        live_cell_tx_hashes(&engine, &script, ScriptType::Lock),
        vec![alt_tx1.hash()]
    );
    assert!(engine.open_query_snapshot(Some(&scope), false).is_ok());
}

#[test]
fn script_rewind_enters_repairing_fences_queries_and_completes_on_rebuild() {
    let (_dir, engine, genesis) = setup_engine();
    let script = test_script(b"rewind");
    let scope = ScriptKey::new(&script, ScriptType::Lock);

    engine
        .set_scripts(
            vec![ScriptStatus {
                script: script.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        )
        .unwrap();

    let tx1 = tx_with_output(&script, 100);
    let b1 = build_block(1, genesis.hash(), vec![tx1]);
    let b2 = build_block(2, b1.hash(), vec![]);
    engine
        .accept_linear_tip(
            &U256::from(2u64),
            &b2.header().data(),
            &[genesis.header(), b1.header()],
        )
        .unwrap();
    let rev = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(1, 2, vec![(1, b1.hash())], rev)
        .unwrap();
    engine.index_matched_block(&b1.data()).unwrap();
    assert_eq!(engine.meta().unwrap().unwrap().state, IndexState::Ready);

    // Rewind script from 2 back to 0 -> enters Repairing { targets: { script: 2 } }.
    engine
        .set_scripts(
            vec![ScriptStatus {
                script: script.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::Partial,
        )
        .unwrap();
    assert!(engine.meta().unwrap().unwrap().is_repairing());
    assert!(matches!(
        engine
            .open_query_snapshot(Some(&scope), false)
            .err()
            .unwrap(),
        Error::CanonicalState {
            kind: CanonicalStateErrorKind::RepairPending,
            ..
        }
    ));

    // Rebuilding through block 2 completes repair automatically.
    let rev2 = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(1, 2, vec![(1, b1.hash())], rev2)
        .unwrap();
    engine.index_matched_block(&b1.data()).unwrap();
    assert_eq!(engine.meta().unwrap().unwrap().state, IndexState::Ready);
    assert!(engine.open_query_snapshot(Some(&scope), false).is_ok());
}

#[test]
fn single_snapshot_queries_isolate_concurrent_live_writes_without_retry_errors() {
    let (_dir, engine, genesis) = setup_engine();
    let script = test_script(b"snap-isolation");
    let scope = ScriptKey::new(&script, ScriptType::Lock);

    engine
        .set_scripts(
            vec![ScriptStatus {
                script: script.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        )
        .unwrap();

    let tx1 = tx_with_output(&script, 100);
    let b1 = build_block(1, genesis.hash(), vec![tx1.clone()]);
    engine
        .accept_linear_tip(&U256::from(1u64), &b1.header().data(), &[genesis.header()])
        .unwrap();
    let rev = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(1, 1, vec![(1, b1.hash())], rev)
        .unwrap();
    engine.index_matched_block(&b1.data()).unwrap();

    // Open a QuerySnapshot pinned at tip 1.
    let q_t1 = engine.open_query_snapshot(Some(&scope), false).unwrap();
    assert_eq!(q_t1.meta().accepted_tip_number, 1);

    // Concurrently advance chain to tip 2 and index block 2 while q_t1 is open!
    let tx2 = tx_with_output(&script, 200);
    let b2 = build_block(2, b1.hash(), vec![tx2.clone()]);
    engine
        .accept_linear_tip(
            &U256::from(2u64),
            &b2.header().data(),
            &[genesis.header(), b1.header()],
        )
        .unwrap();
    engine
        .save_filter_range(2, 1, vec![(2, b2.hash())], rev)
        .unwrap();
    engine.index_matched_block(&b2.data()).unwrap();

    // q_t1 still observes exact consistent tip 1 (tx1 present, tx2 absent) without error!
    assert!(q_t1.canonical_transaction(&tx1.hash()).unwrap().is_some());
    assert!(q_t1.canonical_transaction(&tx2.hash()).unwrap().is_none());
    drop(q_t1);

    // A fresh QuerySnapshot observes complete tip 2.
    let q_t2 = engine.open_query_snapshot(Some(&scope), false).unwrap();
    assert_eq!(q_t2.meta().accepted_tip_number, 2);
    assert!(q_t2.canonical_transaction(&tx1.hash()).unwrap().is_some());
    assert!(q_t2.canonical_transaction(&tx2.hash()).unwrap().is_some());
}

#[test]
fn fault_injected_batch_commit_failure_leaves_pre_commit_state_intact() {
    let dir = tempfile::tempdir().unwrap();
    let fault = FaultBackend::new(Storage::new(dir.path()));
    let engine = StorageEngine::open(fault.clone()).unwrap();
    let genesis = ConsensusBuilder::default().build().genesis_block().clone();
    engine.init_genesis(&genesis.data()).unwrap();

    let script = test_script(b"fault-atomic");
    let scope = ScriptKey::new(&script, ScriptType::Lock);

    // Fail set_scripts commit: catalog remains empty and Ready.
    fault.arm_commit_failure();
    assert!(engine
        .set_scripts(
            vec![ScriptStatus {
                script: script.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        )
        .is_err());
    assert!(engine.is_scripts_empty().unwrap());
    assert!(engine.open_query_snapshot(None, false).is_ok());

    // Now succeed set_scripts, then fail accept_linear_tip commit.
    engine
        .set_scripts(
            vec![ScriptStatus {
                script: script.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        )
        .unwrap();
    let tx1 = tx_with_output(&script, 100);
    let b1 = build_block(1, genesis.hash(), vec![tx1.clone()]);

    fault.arm_commit_failure();
    assert!(engine
        .accept_linear_tip(&U256::from(1u64), &b1.header().data(), &[genesis.header()])
        .is_err());
    assert_eq!(engine.meta().unwrap().unwrap().accepted_tip_number, 0);

    // Succeed tip + filter range, then fail index_matched_block commit.
    engine
        .accept_linear_tip(&U256::from(1u64), &b1.header().data(), &[genesis.header()])
        .unwrap();
    let rev = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(1, 1, vec![(1, b1.hash())], rev)
        .unwrap();
    fault.arm_commit_failure();
    assert!(engine.index_matched_block(&b1.data()).is_err());
    assert!(live_cell_tx_hashes(&engine, &script, ScriptType::Lock).is_empty());
    assert!(!engine.earliest_pending_range().unwrap().unwrap().matches[0].indexed);

    // Retry succeeds cleanly with zero stranded fence or journal!
    engine.index_matched_block(&b1.data()).unwrap();
    assert_eq!(
        live_cell_tx_hashes(&engine, &script, ScriptType::Lock),
        vec![tx1.hash()]
    );
    assert!(engine.open_query_snapshot(Some(&scope), false).is_ok());
}

#[test]
fn store_proved_transaction_preserves_body_ordinal_and_ordinal_body_recovery() {
    let (_dir, engine, genesis) = setup_engine();
    let script = test_script(b"ordinal");
    let tx0 = tx_with_output(&script, 50);
    let tx1 = tx_with_output(&script, 100);
    let b1 = build_block(1, genesis.hash(), vec![tx0.clone(), tx1.clone()]);

    engine
        .accept_linear_tip(&U256::from(1u64), &b1.header().data(), &[genesis.header()])
        .unwrap();

    let hwe = HeaderWithExtension {
        header: b1.header().data(),
        extension: None,
    };

    // Store tx1 with body-established ordinal 1, then refresh with unknown ordinal u32::MAX.
    engine
        .store_proved_transaction(&tx1.data(), 1, &hwe, &b1.header().data())
        .unwrap();
    engine
        .store_proved_transaction(&tx1.data(), u32::MAX, &hwe, &b1.header().data())
        .unwrap();
    let canonical = engine
        .canonical_transaction(&tx1.hash())
        .unwrap()
        .expect("canonical tx1");
    assert_eq!(
        canonical.index, 1,
        "late proof must not clobber known ordinal"
    );

    // Store tx0 with unknown ordinal u32::MAX, queue ordinal body, then recover exact ordinal 0.
    engine
        .store_proved_transaction(&tx0.data(), u32::MAX, &hwe, &b1.header().data())
        .unwrap();
    engine.queue_ordinal_body(&b1.header().data()).unwrap();
    assert!(engine.needs_ordinal_body(&b1.hash()).unwrap());
    assert_eq!(engine.ordinal_bodies().unwrap(), vec![b1.hash()]);

    engine.recover_ordinals(&b1.data()).unwrap();
    assert!(!engine.needs_ordinal_body(&b1.hash()).unwrap());
    assert_eq!(
        engine
            .canonical_transaction(&tx0.hash())
            .unwrap()
            .unwrap()
            .index,
        0
    );
}

#[test]
fn legacy_v054_database_upgrades_into_repairing_and_rebuilds_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let genesis = ConsensusBuilder::default().build().genesis_block().clone();
    let script = test_script(b"legacy-v054");
    let scope = ScriptKey::new(&script, ScriptType::Lock);
    let tx1 = tx_with_output(&script, 500);
    let b1 = build_block(1, genesis.hash(), vec![tx1.clone()]);

    // Seed a raw legacy v0.5.4 DB directly (GENESIS_BLOCK + LAST_STATE + FILTER_SCRIPTS +
    // derived cell row, WITHOUT CHAIN_INDEX_META).
    {
        let legacy = Storage::new(dir.path());
        let mut batch = legacy.batch();
        let genesis_hash = genesis.hash();
        let genesis_header = genesis.header().data();
        batch.put(
            &Key::BlockHash(&genesis_hash).into_vec(),
            genesis_header.as_slice(),
        );
        batch.put(&Key::BlockNumber(0).into_vec(), genesis_hash.as_slice());
        let mut genesis_record = genesis_hash.as_slice().to_vec();
        for (tx_idx, tx) in genesis.transactions().iter().enumerate() {
            let tx_hash = tx.hash();
            genesis_record.extend_from_slice(tx_hash.as_slice());
            let mut val = 0u64.to_be_bytes().to_vec();
            val.extend_from_slice(&(tx_idx as u32).to_be_bytes());
            val.extend_from_slice(tx.data().as_slice());
            batch.put(&Key::TxHash(&tx_hash).into_vec(), &val);
        }
        batch.put(&Key::Meta("GENESIS_BLOCK").into_vec(), &genesis_record);

        let mut last_state = U256::from(1u64).to_le_bytes().to_vec();
        last_state.extend_from_slice(b1.header().data().as_slice());
        batch.put(&Key::Meta("LAST_STATE").into_vec(), &last_state);

        let mut legacy_script_key = Key::Meta("FILTER_SCRIPTS").into_vec();
        legacy_script_key.extend_from_slice(script.as_slice());
        legacy_script_key.push(0u8); // Lock
        batch.put(&legacy_script_key, &1u64.to_be_bytes());

        batch.put(
            &Key::Meta("MIN_FILTERED_NUMBER").into_vec(),
            &1u64.to_le_bytes(),
        );
        // Plant a stale unverified derived cell row that upgrade must clear.
        batch.put(
            &Key::CellLockScript(&script, 1, 0, 0).into_vec(),
            tx1.hash().as_slice(),
        );
        batch.commit().unwrap();
    }

    // Open with unified StorageEngine: must detect legacy DB, clear derived rows, and enter Repairing.
    let engine = StorageEngine::open(Storage::new(dir.path())).unwrap();
    let meta = engine.meta().unwrap().expect("CHAIN_INDEX_META created");
    assert_eq!(meta.accepted_tip_number, 1);
    assert_eq!(meta.tip_hash(), b1.hash());
    assert!(matches!(
        meta.state,
        IndexState::Repairing {
            needs_clear: false,
            ..
        }
    ));
    assert!(
        live_cell_tx_hashes(&engine, &script, ScriptType::Lock).is_empty(),
        "stale legacy derived cell row must be cleared on upgrade"
    );
    assert_eq!(engine.get_scripts().unwrap().len(), 1);
    assert!(matches!(
        engine
            .open_query_snapshot(Some(&scope), false)
            .err()
            .unwrap(),
        Error::CanonicalState {
            kind: CanonicalStateErrorKind::RepairPending,
            ..
        }
    ));

    // Rebuild block 1 against verified chain -> transitions cleanly to Ready.
    let rev = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(1, 1, vec![(1, b1.hash())], rev)
        .unwrap();
    engine.index_matched_block(&b1.data()).unwrap();
    assert_eq!(engine.meta().unwrap().unwrap().state, IndexState::Ready);
    assert_eq!(
        live_cell_tx_hashes(&engine, &script, ScriptType::Lock),
        vec![tx1.hash()]
    );
    assert!(engine.open_query_snapshot(Some(&scope), false).is_ok());
}

#[test]
fn header_check_mismatch_atomically_schedules_refilter_repair() {
    let (_dir, engine, genesis) = setup_engine();
    let script = test_script(b"mismatch");
    engine
        .set_scripts(
            vec![ScriptStatus {
                script: script.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        )
        .unwrap();

    let b1 = build_block(1, genesis.hash(), vec![]);
    let wrong_b1 = build_block(1, genesis.hash(), vec![tx_with_output(&script, 100)]);
    engine
        .accept_linear_tip(&U256::from(1u64), &b1.header().data(), &[genesis.header()])
        .unwrap();
    let rev = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(1, 1, vec![(1, b1.hash())], rev)
        .unwrap();

    let err = engine
        .check_proved_headers(&[wrong_b1.header()])
        .unwrap_err();
    assert!(matches!(err, HeaderCheckError::Mismatch));
    assert!(engine.meta().unwrap().unwrap().is_repairing());
    let earliest = engine
        .earliest_pending_range()
        .unwrap()
        .expect("obsolete range retained for refilter");
    assert!(
        engine.cached_matches(&earliest).unwrap().is_none(),
        "range must be marked obsolete until refiltered"
    );
    assert_eq!(engine.min_filtered_block_number().unwrap(), 0);
}

#[test]
fn certified_prefix_capacity_and_nonzero_start_block_semantics() {
    let (_dir, engine, genesis) = setup_engine();
    let p_base = test_script(b"cap-prefix");
    let p_extra = test_script(b"cap-prefix-extra");
    let base_scope = ScriptKey::new(&p_base, ScriptType::Lock);

    // Register p_base at block 0, index block 1, then advance tip to block 2 (forward work pending).
    engine
        .set_scripts(
            vec![ScriptStatus {
                script: p_base.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        )
        .unwrap();

    let tx1 = tx_with_output(&p_base, 100);
    let b1 = build_block(1, genesis.hash(), vec![tx1.clone()]);
    let b2 = build_block(2, b1.hash(), vec![]);
    engine
        .accept_linear_tip(&U256::from(1u64), &b1.header().data(), &[genesis.header()])
        .unwrap();
    let rev = engine.meta().unwrap().unwrap().scripts_revision;
    engine
        .save_filter_range(1, 1, vec![(1, b1.hash())], rev)
        .unwrap();
    engine.index_matched_block(&b1.data()).unwrap();

    // Advance tip to 2 without indexing block 2 yet: p_base has certified prefix [0, 1].
    engine
        .accept_linear_tip(
            &U256::from(2u64),
            &b2.header().data(),
            &[genesis.header(), b1.header()],
        )
        .unwrap();
    let cap_snap = engine.open_query_snapshot(Some(&base_scope), true).unwrap();
    assert_eq!(cap_snap.tip_header().calc_header_hash(), b2.hash());
    assert_eq!(
        cap_snap.certified_header().calc_header_hash(),
        b1.hash(),
        "lagging capacity query must bind certified_header to block 1, not tip block 2"
    );
    drop(cap_snap);

    // Adding a sibling prefix script at a different height (start_block = 2) makes
    // prefix cursors diverge (1 vs 2), so prefix capacity query must be fenced!
    engine
        .set_scripts(
            vec![ScriptStatus {
                script: p_extra.clone(),
                script_type: ScriptType::Lock,
                block_number: 2,
            }],
            SetScriptsCommand::Partial,
        )
        .unwrap();
    assert!(matches!(
        engine
            .open_query_snapshot(Some(&base_scope), true)
            .err()
            .unwrap(),
        Error::CanonicalState {
            kind: CanonicalStateErrorKind::RepairPending,
            ..
        }
    ));

    // Verify start_block = 2 script does NOT index block 2 (only blocks > 2).
    let watched = engine.watched_scripts().unwrap();
    let extra_state = watched
        .get(&ScriptKey::new(&p_extra, ScriptType::Lock))
        .unwrap();
    assert!(!extra_state.needs_block(0));
    assert!(!extra_state.needs_block(2));
    assert!(extra_state.needs_block(3));
}

#[test]
fn concurrent_writers_and_readers_preserve_monotonic_revisions_and_snapshot_consistency() {
    let (_dir, engine, genesis) = setup_engine();
    let engine = Arc::new(engine);
    let script = test_script(b"concurrent-rw");
    let scope = ScriptKey::new(&script, ScriptType::Lock);

    engine
        .set_scripts(
            vec![ScriptStatus {
                script: script.clone(),
                script_type: ScriptType::Lock,
                block_number: 0,
            }],
            SetScriptsCommand::All,
        )
        .unwrap();

    // Build a 20-block chain.
    let mut blocks = Vec::new();
    let mut parent = genesis.hash();
    for height in 1..=20u64 {
        let tx = tx_with_output(&script, 100 + height);
        let b = build_block(height, parent, vec![tx]);
        parent = b.hash();
        blocks.push(b);
    }

    let barrier = Arc::new(std::sync::Barrier::new(4));
    let mut readers = Vec::new();
    for _ in 0..3 {
        let engine = Arc::clone(&engine);
        let scope = scope.clone();
        let barrier = Arc::clone(&barrier);
        readers.push(std::thread::spawn(move || {
            barrier.wait();
            let mut last_rev = 0u64;
            for _ in 0..80 {
                if let Ok(q) = engine.open_query_snapshot(Some(&scope), false) {
                    let rev = q.meta().index_revision;
                    assert!(
                        rev >= last_rev,
                        "index_revision must never go backwards across snapshots"
                    );
                    last_rev = rev;
                    // Tip header and meta must agree inside the single snapshot.
                    assert_eq!(q.tip_header().calc_header_hash(), q.meta().tip_hash());
                }
            }
        }));
    }

    let writer_engine = Arc::clone(&engine);
    let writer_barrier = Arc::clone(&barrier);
    let writer = std::thread::spawn(move || {
        writer_barrier.wait();
        let mut recent = vec![genesis.header()];
        let rev = writer_engine.meta().unwrap().unwrap().scripts_revision;
        for (i, b) in blocks.iter().enumerate() {
            let h = (i + 1) as u64;
            writer_engine
                .accept_linear_tip(&U256::from(h), &b.header().data(), &recent)
                .unwrap();
            writer_engine
                .save_filter_range(h, 1, vec![(h, b.hash())], rev)
                .unwrap();
            writer_engine.index_matched_block(&b.data()).unwrap();
            recent.push(b.header());
            if recent.len() > 16 {
                recent.remove(0);
            }
        }
    });

    writer.join().unwrap();
    for r in readers {
        r.join().unwrap();
    }
    assert_eq!(engine.meta().unwrap().unwrap().accepted_tip_number, 20);
    assert_eq!(
        live_cell_tx_hashes(&engine, &script, ScriptType::Lock).len(),
        20
    );
}

#[test]
fn genesis_intra_block_spend_removes_spent_output() {
    let dir = tempfile::tempdir().unwrap();
    let script_a = test_script(b"genesis-creator");
    let script_b = test_script(b"genesis-spender");
    let tx_a = tx_with_output(&script_a, 1000);
    let tx_b = tx_spending(tx_a.hash(), 0, &script_b, 900);
    let genesis = build_block(0, packed::Byte32::zero(), vec![tx_a.clone(), tx_b.clone()]);

    let engine = StorageEngine::open(Storage::new(dir.path())).unwrap();
    engine.init_genesis(&genesis.data()).unwrap();
    engine
        .set_scripts(
            vec![
                ScriptStatus {
                    script: script_a.clone(),
                    script_type: ScriptType::Lock,
                    block_number: 0,
                },
                ScriptStatus {
                    script: script_b.clone(),
                    script_type: ScriptType::Lock,
                    block_number: 0,
                },
            ],
            SetScriptsCommand::All,
        )
        .unwrap();

    assert!(
        live_cell_tx_hashes(&engine, &script_a, ScriptType::Lock).is_empty(),
        "output spent within genesis block must not remain live"
    );
    assert_eq!(
        live_cell_tx_hashes(&engine, &script_b, ScriptType::Lock),
        vec![tx_b.hash()]
    );
}
