use std::collections::HashMap;

use ckb_types::{
    core::{BlockNumber, BlockView},
    packed::{self, Byte32, CellOutput, Header, OutPoint, Script},
    prelude::*,
    utilities::FilterDataProvider,
};

mod backend;
mod chain_data;
mod db;
pub mod engine;
mod schema;
mod storage_trait;

pub use backend::{BatchWriter, ReadSnapshot, ScanControl, ScanVisitor, StorageBackend};
pub use chain_data::StorageWithChainData;
pub use db::{Batch, IteratorDirection, IteratorStart, KVPair, Storage};
pub(crate) use schema::{
    decode_cell_key_suffix, decode_tx_key_suffix, CELL_KEY_TAIL_LEN, FILTER_SCRIPTS_KEY,
    GENESIS_BLOCK_KEY, LAST_N_HEADERS_KEY, MATCHED_FILTER_BLOCKS_KEY, MAX_CHECK_POINT_INDEX,
    MIN_FILTERED_BLOCK_NUMBER, TX_KEY_TAIL_LEN,
};
pub use schema::{
    extract_raw_data, CellIndex, CellType, CpIndex, Key, KeyPrefix, OutputIndex, TxIndex, Value,
    LAST_STATE_KEY,
};
pub use storage_trait::LightClientStorage;

pub struct HeaderWithExtension {
    pub header: Header,
    pub extension: Option<packed::Bytes>,
}

impl HeaderWithExtension {
    pub(crate) fn to_vec(&self) -> Vec<u8> {
        let mut vec = self.header.as_slice().to_vec();
        if let Some(extension) = self.extension.as_ref() {
            vec.extend_from_slice(extension.as_slice());
        }
        vec
    }
}

pub struct ScriptStatus {
    pub script: Script,
    pub script_type: ScriptType,
    pub block_number: BlockNumber,
}

/// Represents a single matched block in a range
#[derive(Debug, Clone)]
pub struct MatchedBlock {
    /// The block hash
    pub hash: Byte32,
    /// Whether this block has been proved
    pub proved: bool,
}

/// Represents a range of matched blocks
#[derive(Debug, Clone)]
pub struct MatchedBlocks {
    /// The starting block number of this range
    pub start_number: u64,
    /// Total number of blocks in the range
    pub blocks_count: u64,
    /// List of matched blocks with their proved status
    pub blocks: Vec<MatchedBlock>,
}

#[derive(Default)]
pub enum SetScriptsCommand {
    #[default]
    All,
    Partial,
    Delete,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptType {
    Lock,
    Type,
}

pub(crate) struct WrappedBlockView<'a> {
    inner: &'a BlockView,
    index: HashMap<Byte32, usize>,
}

impl<'a> WrappedBlockView<'a> {
    pub(crate) fn new(inner: &'a BlockView) -> Self {
        let index = inner
            .transactions()
            .into_iter()
            .enumerate()
            .map(|(index, tx)| (tx.hash(), index))
            .collect();
        Self { inner, index }
    }
}

impl FilterDataProvider for WrappedBlockView<'_> {
    fn cell(&self, out_point: &OutPoint) -> Option<CellOutput> {
        self.index.get(&out_point.tx_hash()).and_then(|tx_index| {
            self.inner
                .transactions()
                .get(*tx_index)
                .and_then(|tx| tx.outputs().get(out_point.index().unpack()))
        })
    }
}
