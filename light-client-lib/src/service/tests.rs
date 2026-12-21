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
        HeaderWithExtension, IteratorDirection, IteratorStart, KeyPrefix, LightClientStorage,
        ReadSnapshot, ScanVisitor, ScriptStatus, SetScriptsCommand, Storage, StorageBackend,
    },
};

#[derive(Default)]
struct TxScanMetrics {
    scan_calls: AtomicUsize,
    keys_examined: AtomicUsize,
    cell_scan_calls: AtomicUsize,
    cell_keys_examined: AtomicUsize,
}

impl TxScanMetrics {
    fn reset(&self) {
        self.scan_calls.store(0, Ordering::SeqCst);
        self.keys_examined.store(0, Ordering::SeqCst);
        self.cell_scan_calls.store(0, Ordering::SeqCst);
        self.cell_keys_examined.store(0, Ordering::SeqCst);
    }

    fn snapshot(&self) -> (usize, usize) {
        (
            self.scan_calls.load(Ordering::SeqCst),
            self.keys_examined.load(Ordering::SeqCst),
        )
    }

    fn cell_snapshot(&self) -> (usize, usize) {
        (
            self.cell_scan_calls.load(Ordering::SeqCst),
            self.cell_keys_examined.load(Ordering::SeqCst),
        )
    }
}

struct CountingSnapshot<'a> {
    inner: Box<dyn ReadSnapshot + 'a>,
    metrics: Arc<TxScanMetrics>,
}

impl ReadSnapshot for CountingSnapshot<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.inner.get(key)
    }

    fn get_many(&self, keys: &[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>> {
        self.inner.get_many(keys)
    }

    fn scan(
        &self,
        start: &IteratorStart,
        direction: IteratorDirection,
        prefix: Option<&[u8]>,
        visitor: &mut ScanVisitor<'_>,
    ) -> Result<()> {
        let prefix_byte = prefix.and_then(|p| p.first().copied());
        let is_tx_scan = matches!(
            prefix_byte,
            Some(p) if p == KeyPrefix::TxLockScript as u8 || p == KeyPrefix::TxTypeScript as u8
        );
        let is_cell_scan = matches!(
            prefix_byte,
            Some(p) if p == KeyPrefix::CellLockScript as u8 || p == KeyPrefix::CellTypeScript as u8
        );
        if is_tx_scan {
            self.metrics.scan_calls.fetch_add(1, Ordering::SeqCst);
            let metrics = Arc::clone(&self.metrics);
            self.inner
                .scan(start, direction, prefix, &mut |key, value| {
                    metrics.keys_examined.fetch_add(1, Ordering::SeqCst);
                    visitor(key, value)
                })
        } else if is_cell_scan {
            self.metrics.cell_scan_calls.fetch_add(1, Ordering::SeqCst);
            let metrics = Arc::clone(&self.metrics);
            self.inner
                .scan(start, direction, prefix, &mut |key, value| {
                    metrics.cell_keys_examined.fetch_add(1, Ordering::SeqCst);
                    visitor(key, value)
                })
        } else {
            self.inner.scan(start, direction, prefix, visitor)
        }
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

    fn open_read_snapshot(&self) -> Result<Box<dyn ReadSnapshot + '_>> {
        Ok(Box::new(CountingSnapshot {
            inner: self.inner.open_read_snapshot()?,
            metrics: Arc::clone(&self.metrics),
        }))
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
    let engine = storage.engine();
    engine
        .accept_proven_extension(&U256::from(end_number + 1), &tip, &recent)
        .unwrap();
    for block in &built_blocks {
        engine
            .store_proved_header(
                &HeaderWithExtension {
                    header: block.header().data(),
                    extension: block.extension(),
                },
                &tip,
            )
            .unwrap();
    }

    let matched: Vec<(u64, packed::Byte32)> = built_blocks
        .iter()
        .map(|block| (block.number(), block.hash()))
        .collect();
    storage.add_positioned_matched_blocks(start_number, built_blocks.len() as u64, matched);
    for block in &built_blocks {
        storage.filter_block(block.data());
    }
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

    // Both single-snapshot scan calls and examined keys stay strictly bounded and constant.
    for (small, large, expected_max_keys) in [
        (small_ungrouped_asc, large_ungrouped_asc, 3usize),
        (small_ungrouped_desc, large_ungrouped_desc, 3usize),
        (small_grouped_asc, large_grouped_asc, 4usize),
        (small_grouped_desc, large_grouped_desc, 4usize),
    ] {
        assert_eq!(small.0, 1);
        assert_eq!(large.0, 1);
        assert_eq!(small.1, large.1);
        assert!(large.1 <= expected_max_keys, "keys_examined={}", large.1);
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
    let (calls, keys_examined) = metrics.snapshot();
    assert_eq!(
        calls, 1,
        "single ReadSnapshot scan serves the entire grouped page"
    );
    assert_eq!(keys_examined, 27);

    // 2. Filtered grouped page 2 (limit=2, Asc) ends on block 5, followed by 100
    //    non-matching trailing blocks: streaming scan stops on block 6's key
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
    let (filtered_calls, filtered_keys_examined) = metrics.snapshot();
    assert_eq!(filtered_calls, 1);
    // Block 3 (2 skipped) + Block 4 (4) + Block 5 (3) + Block 6 boundary (1) = 10.
    assert_eq!(filtered_keys_examined, 10);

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

#[test]
fn exact_script_block_range_seeks_directly_for_cells_txs_and_capacity() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Storage::new(dir.path());
    let genesis = ckb_chain_spec::consensus::ConsensusBuilder::default()
        .build()
        .genesis_block()
        .clone();
    storage.init_genesis_block(genesis.data());

    let lock_script = packed::Script::new_builder()
        .args(vec![0x55u8; 20].pack())
        .build();
    storage.update_filter_scripts(
        vec![ScriptStatus {
            script: lock_script.clone(),
            script_type: crate::storage::ScriptType::Lock,
            block_number: 0,
        }],
        SetScriptsCommand::All,
    );

    let mut parent_hash = genesis.hash();
    let mut next_number = 1u64;
    let blocks: Vec<Vec<packed::Transaction>> = (1u64..=50)
        .map(|n| {
            vec![TransactionBuilder::default()
                .output(
                    packed::CellOutput::new_builder()
                        .lock(lock_script.clone())
                        .capacity(n * 100)
                        .build(),
                )
                .output_data(packed::Bytes::default())
                .build()
                .data()]
        })
        .collect();
    append_indexed_blocks(&storage, &mut parent_hash, &mut next_number, blocks);

    let (counting, metrics) = CountingStorage::new(storage);
    let service = LightClientService::new(Arc::new(counting));
    let make_key = |grouped: Option<bool>, range: [u64; 2]| SearchKey {
        script: lock_script.clone().into(),
        script_type: ScriptType::Lock,
        group_by_transaction: grouped,
        filter: Some(SearchKeyFilter {
            block_range: Some([range[0].into(), range[1].into()]),
            ..Default::default()
        }),
        ..Default::default()
    };

    // Empty / inverted ranges short-circuit with zero storage scans.
    for empty_range in [[25, 25], [30, 20]] {
        metrics.reset();
        let cells = service
            .get_cells(make_key(None, empty_range), Order::Asc, 10u32.into(), None)
            .unwrap();
        assert!(cells.objects.is_empty());
        assert!(cells.last_cursor.is_empty());
        assert_eq!(metrics.cell_snapshot(), (0, 0));

        let txs = service
            .get_transactions(
                make_key(Some(true), empty_range),
                Order::Desc,
                10u32.into(),
                None,
            )
            .unwrap();
        assert!(txs.objects.is_empty());
        assert!(txs.last_cursor.is_empty());
        assert_eq!(metrics.snapshot(), (0, 0));

        let cap = service
            .get_cells_capacity(make_key(None, empty_range))
            .unwrap();
        assert_eq!(cap.capacity.value(), 0);
        assert_eq!(cap.block_number.value(), 50);
        assert_eq!(metrics.cell_snapshot(), (0, 0));
    }

    // Exact-script query for [20, 23) across 50 blocks must skip blocks 1..20 and 24..=50.
    for (descending, expected_blocks) in [(false, vec![20u64, 21, 22]), (true, vec![22u64, 21, 20])]
    {
        let make_order = || if descending { Order::Desc } else { Order::Asc };
        metrics.reset();
        let cells = service
            .get_cells(make_key(None, [20, 23]), make_order(), 10u32.into(), None)
            .unwrap();
        let got_blocks: Vec<u64> = cells
            .objects
            .iter()
            .map(|c| c.block_number.value())
            .collect();
        assert_eq!(got_blocks, expected_blocks);
        let (cell_calls, cell_keys) = metrics.cell_snapshot();
        assert_eq!(cell_calls, 1);
        // 3 matching rows + 1 boundary row triggering early Break = 4 keys (not 23 or 50).
        assert_eq!(cell_keys, 4);

        for grouped in [true, false] {
            metrics.reset();
            let txs = service
                .get_transactions(
                    make_key(Some(grouped), [20, 23]),
                    make_order(),
                    10u32.into(),
                    None,
                )
                .unwrap();
            let got_tx_blocks: Vec<u64> = txs
                .objects
                .iter()
                .map(|tx| match tx {
                    Tx::Grouped(t) => t.block_number.value(),
                    Tx::Ungrouped(t) => t.block_number.value(),
                })
                .collect();
            assert_eq!(got_tx_blocks, expected_blocks);
            let (tx_calls, tx_keys) = metrics.snapshot();
            assert_eq!(tx_calls, 1);
            assert_eq!(tx_keys, 4);
        }
    }

    // get_cells_capacity with [20, 23) examines only 4 keys (3 in-range + 1 boundary).
    metrics.reset();
    let cap = service
        .get_cells_capacity(make_key(None, [20, 23]))
        .unwrap();
    assert_eq!(cap.capacity.value(), (20 + 21 + 22) * 100);
    assert_eq!(metrics.cell_snapshot(), (1, 4));

    // Multi-page pagination with after_cursor over [20, 25) in both Asc and Desc.
    for (descending, expected_blocks) in [
        (false, vec![20u64, 21, 22, 23, 24]),
        (true, vec![24u64, 23, 22, 21, 20]),
    ] {
        metrics.reset();
        let mut cursor = None;
        let mut collected = Vec::new();
        loop {
            let order = if descending { Order::Desc } else { Order::Asc };
            let page = service
                .get_cells(make_key(None, [20, 25]), order, 2u32.into(), cursor)
                .unwrap();
            if page.objects.is_empty() {
                break;
            }
            collected.extend(page.objects.iter().map(|c| c.block_number.value()));
            cursor = Some(page.last_cursor);
        }
        assert_eq!(collected, expected_blocks);
        let (_, total_keys) = metrics.cell_snapshot();
        // 5 matching rows across 3 pages (2 + 2 + 1+boundary) + 1 boundary key on the final empty page = 7.
        assert_eq!(total_keys, 7);
    }
}

#[test]
fn prefix_query_with_longer_sibling_script_and_block_range_scans_both_scripts() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Storage::new(dir.path());
    let genesis = ckb_chain_spec::consensus::ConsensusBuilder::default()
        .build()
        .genesis_block()
        .clone();
    storage.init_genesis_block(genesis.data());

    let base_script = packed::Script::new_builder()
        .args(b"wallet".to_vec().pack())
        .build();
    let sibling_script = packed::Script::new_builder()
        .args(b"wallet-extra".to_vec().pack())
        .build();
    storage.update_filter_scripts(
        vec![
            ScriptStatus {
                script: base_script.clone(),
                script_type: crate::storage::ScriptType::Lock,
                block_number: 0,
            },
            ScriptStatus {
                script: sibling_script.clone(),
                script_type: crate::storage::ScriptType::Lock,
                block_number: 0,
            },
        ],
        SetScriptsCommand::All,
    );

    let mut parent_hash = genesis.hash();
    let mut next_number = 1u64;
    let blocks: Vec<Vec<packed::Transaction>> = (1u64..=10)
        .map(|n| {
            let tx_base = TransactionBuilder::default()
                .output(
                    packed::CellOutput::new_builder()
                        .lock(base_script.clone())
                        .capacity(n * 10)
                        .build(),
                )
                .output_data(packed::Bytes::default())
                .build()
                .data();
            let tx_sibling = TransactionBuilder::default()
                .output(
                    packed::CellOutput::new_builder()
                        .lock(sibling_script.clone())
                        .capacity(n * 100)
                        .build(),
                )
                .output_data(packed::Bytes::default())
                .build()
                .data();
            vec![tx_base, tx_sibling]
        })
        .collect();
    append_indexed_blocks(&storage, &mut parent_hash, &mut next_number, blocks);

    let service = LightClientService::new(Arc::new(storage));
    let make_prefix_key = |grouped: Option<bool>| SearchKey {
        script: base_script.clone().into(),
        script_type: ScriptType::Lock,
        group_by_transaction: grouped,
        filter: Some(SearchKeyFilter {
            block_range: Some([4u64.into(), 7u64.into()]),
            ..Default::default()
        }),
        ..Default::default()
    };

    // Both base_script (blocks 4,5,6) and sibling_script (blocks 4,5,6) must be returned!
    for descending in [false, true] {
        let make_order = || if descending { Order::Desc } else { Order::Asc };
        let cells = service
            .get_cells(make_prefix_key(None), make_order(), 20u32.into(), None)
            .unwrap();
        assert_eq!(cells.objects.len(), 6);
        let mut blocks_seen: Vec<u64> = cells
            .objects
            .iter()
            .map(|c| c.block_number.value())
            .collect();
        blocks_seen.sort_unstable();
        assert_eq!(blocks_seen, vec![4, 4, 5, 5, 6, 6]);

        for grouped in [true, false] {
            let txs = service
                .get_transactions(
                    make_prefix_key(Some(grouped)),
                    make_order(),
                    20u32.into(),
                    None,
                )
                .unwrap();
            assert_eq!(txs.objects.len(), 6);
        }
    }

    let cap = service.get_cells_capacity(make_prefix_key(None)).unwrap();
    assert_eq!(cap.capacity.value(), (4 + 5 + 6) * (10 + 100));
}

#[test]
fn type_script_queries_cross_filter_and_exact_block_range_seeking() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Storage::new(dir.path());
    let genesis = ckb_chain_spec::consensus::ConsensusBuilder::default()
        .build()
        .genesis_block()
        .clone();
    storage.init_genesis_block(genesis.data());

    let type_script = packed::Script::new_builder()
        .args(b"udt-type-token".to_vec().pack())
        .build();
    let lock_even = packed::Script::new_builder()
        .args(b"lock-even".to_vec().pack())
        .build();
    let lock_odd = packed::Script::new_builder()
        .args(b"lock-odd-longer".to_vec().pack())
        .build();

    storage.update_filter_scripts(
        vec![
            ScriptStatus {
                script: type_script.clone(),
                script_type: crate::storage::ScriptType::Type,
                block_number: 0,
            },
            ScriptStatus {
                script: lock_even.clone(),
                script_type: crate::storage::ScriptType::Lock,
                block_number: 0,
            },
            ScriptStatus {
                script: lock_odd.clone(),
                script_type: crate::storage::ScriptType::Lock,
                block_number: 0,
            },
        ],
        SetScriptsCommand::All,
    );

    let mut parent_hash = genesis.hash();
    let mut next_number = 1u64;
    let blocks: Vec<Vec<packed::Transaction>> = (1u64..=20)
        .map(|n| {
            let lock = if n % 2 == 0 {
                lock_even.clone()
            } else {
                lock_odd.clone()
            };
            vec![TransactionBuilder::default()
                .output(
                    packed::CellOutput::new_builder()
                        .lock(lock)
                        .type_(Some(type_script.clone()).pack())
                        .capacity(n * 1_000)
                        .build(),
                )
                .output_data(vec![0xAAu8; n as usize].pack())
                .build()
                .data()]
        })
        .collect();
    append_indexed_blocks(&storage, &mut parent_hash, &mut next_number, blocks);

    let (counting, metrics) = CountingStorage::new(storage);
    let service = LightClientService::new(Arc::new(counting));

    // Query ScriptType::Type cross-filtered by filter.script = lock_even over block_range [8, 13):
    // blocks 8, 10, 12 match (out of 5 blocks in [8, 13)), and exact-script seeking visits only 6 keys (5 in-range + 1 boundary).
    for (descending, expected_blocks) in [(false, vec![8u64, 10, 12]), (true, vec![12u64, 10, 8])] {
        let make_order = || if descending { Order::Desc } else { Order::Asc };
        let make_key = |grouped: Option<bool>| SearchKey {
            script: type_script.clone().into(),
            script_type: ScriptType::Type,
            group_by_transaction: grouped,
            filter: Some(SearchKeyFilter {
                script: Some(lock_even.clone().into()),
                block_range: Some([8u64.into(), 13u64.into()]),
                ..Default::default()
            }),
            ..Default::default()
        };

        metrics.reset();
        let cells = service
            .get_cells(make_key(None), make_order(), 10u32.into(), None)
            .unwrap();
        let got: Vec<u64> = cells
            .objects
            .iter()
            .map(|c| c.block_number.value())
            .collect();
        assert_eq!(got, expected_blocks);
        assert_eq!(metrics.cell_snapshot(), (1, 6));

        for grouped in [true, false] {
            metrics.reset();
            let txs = service
                .get_transactions(make_key(Some(grouped)), make_order(), 10u32.into(), None)
                .unwrap();
            let got_tx: Vec<u64> = txs
                .objects
                .iter()
                .map(|tx| match tx {
                    Tx::Grouped(t) => t.block_number.value(),
                    Tx::Ungrouped(t) => t.block_number.value(),
                })
                .collect();
            assert_eq!(got_tx, expected_blocks);
            assert_eq!(metrics.snapshot(), (1, 6));
        }
    }

    // get_cells_capacity with ScriptType::Type + Lock script filter + data_len + capacity_range + script_len_range.
    metrics.reset();
    let cap = service
        .get_cells_capacity(SearchKey {
            script: type_script.clone().into(),
            script_type: ScriptType::Type,
            filter: Some(SearchKeyFilter {
                script: Some(lock_even.clone().into()),
                script_len_range: Some([
                    (33 + lock_even.args().len() as u64).into(),
                    (33 + lock_even.args().len() as u64 + 1).into(),
                ]),
                output_data_len_range: Some([10u64.into(), 13u64.into()]),
                output_capacity_range: Some([10_000u64.into(), 13_000u64.into()]),
                block_range: Some([8u64.into(), 13u64.into()]),
            }),
            ..Default::default()
        })
        .unwrap();
    // Blocks 10 and 12 satisfy all filters (block 8 has data_len=8 < 10 and capacity=8000 < 10000).
    assert_eq!(cap.capacity.value(), (10 + 12) * 1_000);
    assert_eq!(metrics.cell_snapshot(), (1, 6));
}

#[test]
fn block_range_with_out_of_range_after_cursor_and_extreme_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Storage::new(dir.path());
    let genesis = ckb_chain_spec::consensus::ConsensusBuilder::default()
        .build()
        .genesis_block()
        .clone();
    storage.init_genesis_block(genesis.data());

    let lock_script = packed::Script::new_builder()
        .args(b"cursor-clamp-test".to_vec().pack())
        .build();
    storage.update_filter_scripts(
        vec![ScriptStatus {
            script: lock_script.clone(),
            script_type: crate::storage::ScriptType::Lock,
            block_number: 0,
        }],
        SetScriptsCommand::All,
    );

    let mut parent_hash = genesis.hash();
    let mut next_number = 1u64;
    let blocks: Vec<Vec<packed::Transaction>> = (1u64..=30)
        .map(|n| {
            vec![TransactionBuilder::default()
                .output(
                    packed::CellOutput::new_builder()
                        .lock(lock_script.clone())
                        .capacity(n * 100)
                        .build(),
                )
                .output_data(packed::Bytes::default())
                .build()
                .data()]
        })
        .collect();
    append_indexed_blocks(&storage, &mut parent_hash, &mut next_number, blocks);

    let (counting, metrics) = CountingStorage::new(storage);
    let service = LightClientService::new(Arc::new(counting));

    // Obtain a real cursor at block 2 (Asc) and at block 29 (Desc).
    let early_cursor = service
        .get_cells(
            SearchKey {
                script: lock_script.clone().into(),
                script_type: ScriptType::Lock,
                ..Default::default()
            },
            Order::Asc,
            2u32.into(),
            None,
        )
        .unwrap()
        .last_cursor;
    let late_cursor = service
        .get_cells(
            SearchKey {
                script: lock_script.clone().into(),
                script_type: ScriptType::Lock,
                ..Default::default()
            },
            Order::Desc,
            2u32.into(),
            None,
        )
        .unwrap()
        .last_cursor;

    // Passing block-2 cursor with Asc block_range [15, 18) must clamp forward to block 15
    // (skipping blocks 3..15 -> only 4 keys examined: 15, 16, 17 + boundary 18).
    metrics.reset();
    let clamped_asc = service
        .get_cells(
            SearchKey {
                script: lock_script.clone().into(),
                script_type: ScriptType::Lock,
                filter: Some(SearchKeyFilter {
                    block_range: Some([15u64.into(), 18u64.into()]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Order::Asc,
            10u32.into(),
            Some(early_cursor),
        )
        .unwrap();
    assert_eq!(
        clamped_asc
            .objects
            .iter()
            .map(|c| c.block_number.value())
            .collect::<Vec<_>>(),
        vec![15, 16, 17]
    );
    assert_eq!(metrics.cell_snapshot(), (1, 4));

    // Passing block-29 cursor with Desc block_range [15, 18) must clamp down to block 17
    // (skipping blocks 18..29 -> only 4 keys examined: 17, 16, 15 + boundary 14).
    metrics.reset();
    let clamped_desc = service
        .get_cells(
            SearchKey {
                script: lock_script.clone().into(),
                script_type: ScriptType::Lock,
                filter: Some(SearchKeyFilter {
                    block_range: Some([15u64.into(), 18u64.into()]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Order::Desc,
            10u32.into(),
            Some(late_cursor),
        )
        .unwrap();
    assert_eq!(
        clamped_desc
            .objects
            .iter()
            .map(|c| c.block_number.value())
            .collect::<Vec<_>>(),
        vec![17, 16, 15]
    );
    assert_eq!(metrics.cell_snapshot(), (1, 4));

    // Extreme bounds: [0, 1) (empty for this lock) and [0, u64::MAX) (all 30 blocks, no overflow).
    let zero_to_one = service
        .get_cells(
            SearchKey {
                script: lock_script.clone().into(),
                script_type: ScriptType::Lock,
                filter: Some(SearchKeyFilter {
                    block_range: Some([0u64.into(), 1u64.into()]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Order::Desc,
            10u32.into(),
            None,
        )
        .unwrap();
    assert!(zero_to_one.objects.is_empty());

    let full_desc = service
        .get_cells(
            SearchKey {
                script: lock_script.into(),
                script_type: ScriptType::Lock,
                filter: Some(SearchKeyFilter {
                    block_range: Some([0u64.into(), u64::MAX.into()]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Order::Desc,
            50u32.into(),
            None,
        )
        .unwrap();
    assert_eq!(full_desc.objects.len(), 30);
    assert_eq!(full_desc.objects[0].block_number.value(), 30);
    assert_eq!(full_desc.objects[29].block_number.value(), 1);
}
