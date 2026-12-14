//! High-level storage trait delegating all canonical, script, and indexing
//! state transitions to [`super::engine::StorageEngine`].

use ckb_types::{
    core::HeaderView,
    packed::{Block, Header, Transaction},
    prelude::*,
    U256,
};

use super::{
    backend::{BatchWriter, StorageBackend},
    engine::{self, PendingMatch, PendingRange, StorageEngine},
    BlockNumber, Byte32, CpIndex, HeaderWithExtension, Key, MatchedBlocks, ScriptStatus,
    SetScriptsCommand, TxIndex, Value, LAST_N_HEADERS_KEY, MIN_FILTERED_BLOCK_NUMBER,
};
use crate::error::Result;

/// High-level storage trait that provides business logic backed by [`StorageEngine`].
///
/// Backends only need to implement [`StorageBackend`]; all default methods route
/// through `StorageEngine::attached(self)`.
pub trait LightClientStorage: StorageBackend {
    /// Attach a [`StorageEngine`] view sharing this backend's write lock.
    fn engine(&self) -> StorageEngine<&Self> {
        StorageEngine::attached(self)
    }

    // ========== Filter scripts management ==========

    /// Check if filter scripts are empty.
    fn is_filter_scripts_empty(&self) -> bool {
        self.engine()
            .is_scripts_empty()
            .expect("watched storage scan")
    }

    /// Get all filter scripts.
    fn get_filter_scripts(&self) -> Vec<ScriptStatus> {
        self.engine().get_scripts().expect("watched storage scan")
    }

    /// Fallibly update filter scripts with strict #315/#322 validation.
    fn try_update_filter_scripts(
        &self,
        scripts: Vec<ScriptStatus>,
        command: SetScriptsCommand,
    ) -> Result<()> {
        self.engine().set_scripts(scripts, command)
    }

    /// Update filter scripts (infallible wrapper retained for legacy callers).
    fn update_filter_scripts(&self, scripts: Vec<ScriptStatus>, command: SetScriptsCommand) {
        self.try_update_filter_scripts(scripts, command)
            .expect("recover and register watched scripts");
    }

    /// Get script hashes whose effective cursor is below `block_number`.
    fn get_scripts_hash(&self, block_number: BlockNumber) -> Vec<Byte32> {
        self.engine()
            .get_scripts_hash(block_number)
            .expect("watched storage scan")
    }

    /// Advance lagging script cursors when no pending filter ranges remain.
    fn update_block_number(&self, block_number: BlockNumber) {
        self.engine()
            .advance_scanned_block_if_idle(block_number)
            .expect("complete watched coverage repair");
    }

    // ========== Matched blocks management ==========

    /// Get earliest pending matched-block range.
    fn get_earliest_matched_blocks(&self) -> Option<MatchedBlocks> {
        self.engine()
            .earliest_pending_range()
            .expect("earliest pending range")
            .as_ref()
            .map(StorageEngine::<&Self>::to_matched_blocks)
    }

    /// Get latest pending matched-block range.
    fn get_latest_matched_blocks(&self) -> Option<MatchedBlocks> {
        self.engine()
            .latest_pending_range()
            .expect("latest pending range")
            .as_ref()
            .map(StorageEngine::<&Self>::to_matched_blocks)
    }

    /// Persist an unbound legacy matched-blocks range (primarily used in fixtures/tests).
    fn add_matched_blocks(
        &self,
        start_number: u64,
        blocks_count: u64,
        matched_blocks: Vec<(Byte32, bool)>,
    ) {
        assert!(!matched_blocks.is_empty());
        let range = PendingRange {
            start_number,
            blocks_count,
            anchor_header: Vec::new(),
            scripts_revision: 0,
            matches: matched_blocks
                .into_iter()
                .enumerate()
                .map(|(offset, (hash, proved))| PendingMatch {
                    block_number: start_number.saturating_add(offset as u64),
                    block_hash: hash.unpack(),
                    indexed: proved,
                })
                .collect(),
        };
        let encoded = engine::types::encode_record(&range).expect("encode pending range");
        StorageBackend::put(
            self,
            engine::types::pending_range_key(start_number),
            encoded,
        )
        .expect("db put matched blocks should be ok");
    }

    /// Remove pending matched blocks by start number.
    fn remove_matched_blocks(&self, start_number: u64) {
        StorageBackend::delete(self, &engine::types::pending_range_key(start_number))
            .expect("delete matched blocks");
    }

    /// Cache absence, age and a peer miss cannot invalidate watched coverage.
    /// Verified accepted-chain changes perform rollback in the protocol handler.
    fn cleanup_invalid_matched_blocks(&self) {}

    /// Save exact match positions after validating the filter hash chain.
    fn add_positioned_matched_blocks(&self, start: u64, count: u64, matches: Vec<(u64, Byte32)>) {
        let engine = self.engine();
        let revision = engine.scripts_revision().expect("script revision");
        engine
            .save_filter_range(start, count, matches, revision)
            .expect("persist filter positions");
    }

    // ========== Check points management ==========

    /// Get check points.
    fn get_check_points(&self, start_index: CpIndex, limit: usize) -> Vec<Byte32> {
        self.engine()
            .check_points(start_index, limit)
            .expect("watched storage scan")
    }

    /// Update check points.
    fn update_check_points(&self, start_index: CpIndex, check_points: &[Byte32]) {
        self.engine()
            .update_check_points(start_index, check_points)
            .expect("batch commit should be ok");
    }

    /// Get last check point.
    fn get_last_check_point(&self) -> (CpIndex, Byte32) {
        let index = self.get_max_check_point_index();
        let hash = self
            .get_check_points(index, 1)
            .first()
            .cloned()
            .expect("db get last check point should be ok");
        (index, hash)
    }

    /// Get max check point index.
    fn get_max_check_point_index(&self) -> CpIndex {
        self.engine()
            .max_check_point_index()
            .expect("db get max check point index should be ok")
    }

    /// Update max check point index.
    fn update_max_check_point_index(&self, index: CpIndex) {
        self.engine()
            .update_max_check_point_index(index)
            .expect("db put max check point index should be ok");
    }

    // ========== Block and transaction management ==========

    /// Initialize genesis block (and upgrade legacy DBs if needed).
    fn init_genesis_block(&self, block: Block) {
        self.engine()
            .init_genesis(&block)
            .expect("init genesis block");
        self.engine().recover().expect("resume database recovery");
    }

    /// Get genesis block.
    fn get_genesis_block(&self) -> Block {
        self.engine().genesis_block().expect("get genesis block")
    }

    /// Add fetched header (unverified availability cache).
    fn add_fetched_header(&self, hwe: &HeaderWithExtension) {
        let mut batch = self.batch();
        let block_hash = hwe.header.calc_header_hash();
        batch.put(&Key::BlockHash(&block_hash).into_vec(), &hwe.to_vec());
        batch.put(
            &Key::BlockNumber(hwe.header.raw().number().unpack()).into_vec(),
            block_hash.as_slice(),
        );
        batch.commit().expect("batch commit should be ok");
    }

    /// Add fetched transaction (unverified availability cache; never certifies membership).
    fn add_fetched_tx(&self, tx: &Transaction, hwe: &HeaderWithExtension) {
        let mut batch = self.batch();
        let block_hash = hwe.header.calc_header_hash();
        let block_number: u64 = hwe.header.raw().number().unpack();
        batch.put(&Key::BlockHash(&block_hash).into_vec(), &hwe.to_vec());
        batch.put(
            &Key::BlockNumber(block_number).into_vec(),
            block_hash.as_slice(),
        );
        let tx_hash = tx.calc_tx_hash();
        let tx_index = u32::MAX;
        let key = Key::TxHash(&tx_hash).into_vec();
        let value: Vec<u8> = Value::Transaction(block_number, tx_index as TxIndex, tx).into();
        batch.put(&key, &value);
        engine::write_tx_provenance(&mut batch, &tx_hash, &hwe.header, false, u32::MAX)
            .expect("encode unverified provenance");
        batch.commit().expect("batch commit should be ok");
    }

    /// Filter and index a proved block atomically.
    fn filter_block(&self, block: Block) {
        self.engine()
            .index_block_direct(&block)
            .expect("index verified block");
    }

    /// Roll back derived rows starting at inclusive `to_number`.
    fn rollback_to_block(&self, to_number: BlockNumber) {
        self.engine()
            .rollback_to_block(to_number)
            .expect("rollback to block");
    }

    /// Get canonical transaction with header by transaction hash.
    fn get_transaction_with_header(&self, tx_hash: &Byte32) -> Option<(Transaction, Header)> {
        self.engine()
            .canonical_transaction(tx_hash)
            .ok()
            .flatten()
            .map(|tx| (tx.transaction, tx.header))
    }

    // ========== Chain state management ==========

    /// Atomically update accepted state and the recent headers used for fork detection.
    fn update_last_state(
        &self,
        total_difficulty: &U256,
        tip_header: &Header,
        last_n_headers: &[HeaderView],
    ) {
        self.engine()
            .accept_linear_tip(total_difficulty, tip_header, last_n_headers)
            .expect("batch commit last state should be ok");
    }

    /// Get last state (total difficulty and tip header).
    fn get_last_state(&self) -> (U256, Header) {
        self.engine()
            .last_state()
            .expect("tip header should be inited")
    }

    /// Get last N headers.
    fn get_last_n_headers(&self) -> Vec<(u64, Byte32)> {
        let key = Key::Meta(LAST_N_HEADERS_KEY).into_vec();
        StorageBackend::get(self, key)
            .expect("db get last n headers should be ok")
            .map(|data| {
                assert!(data.len().is_multiple_of(40));
                let mut headers = Vec::with_capacity(data.len() / 40);
                for part in data.chunks(40) {
                    let number = u64::from_le_bytes(part[0..8].try_into().unwrap());
                    let hash = Byte32::from_slice(&part[8..]).expect("byte32 block hash");
                    headers.push((number, hash));
                }
                headers
            })
            .expect("last n headers should be inited")
    }

    /// Get tip header.
    fn get_tip_header(&self) -> Header {
        self.get_last_state().1
    }

    /// Get minimum filtered block number.
    fn get_min_filtered_block_number(&self) -> BlockNumber {
        self.engine()
            .min_filtered_block_number()
            .expect("db get min filtered block number should be ok")
    }

    /// Update minimum filtered block number.
    fn update_min_filtered_block_number(&self, block_number: BlockNumber) {
        let key = Key::Meta(MIN_FILTERED_BLOCK_NUMBER).into_vec();
        let value = block_number.to_le_bytes().to_vec();
        StorageBackend::put(self, key, value)
            .expect("db put min filtered block number should be ok");
    }

    // ========== Additional methods ==========

    /// Read the legacy historical height cache; this is not accepted-chain membership.
    fn get_block_hash(&self, block_number: BlockNumber) -> Option<Byte32> {
        StorageBackend::get(self, Key::BlockNumber(block_number).into_vec())
            .ok()
            .flatten()
            .and_then(|v| Byte32::from_slice(&v).ok())
    }

    /// Read historical bytes and position metadata without asserting chain membership.
    fn get_transaction(&self, tx_hash: &Byte32) -> Option<(BlockNumber, u32, Transaction)> {
        self.engine().historical_transaction(tx_hash).ok().flatten()
    }

    /// Get header by hash.
    fn get_header(&self, hash: &Byte32) -> Option<HeaderView> {
        let bytes = StorageBackend::get(self, Key::BlockHash(hash).into_vec()).ok()??;
        let header = Header::from_slice(bytes.get(..Header::TOTAL_SIZE)?)
            .ok()?
            .into_view();
        (header.hash() == *hash).then_some(header)
    }

    /// Write last N headers out of band without binding them to the accepted tip.
    fn update_last_n_headers(&self, headers: &[HeaderView]) {
        self.engine()
            .write_unbound_recent_headers(headers)
            .expect("db put last n headers should be ok");
    }
}
