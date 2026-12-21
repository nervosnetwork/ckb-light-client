//! Runtime chain-data facade combining persistent [`Storage`], peer state, and
//! pending transactions to implement CKB's verification provider traits.

use std::{collections::HashMap, sync::Arc};

use ckb_traits::{
    CellDataProvider, ExtensionProvider, HeaderFields, HeaderFieldsProvider, HeaderProvider,
};
use ckb_types::{
    bytes::Bytes,
    core::{
        cell::{CellMeta, CellProvider, CellStatus},
        HeaderView,
    },
    packed::{self, Byte32, CellOutput, OutPoint},
    prelude::*,
    H256,
};

use super::{LightClientStorage, Storage};
use crate::{
    protocols::{Peers, PendingTxs},
    types::RwLock,
};

#[derive(Clone)]
pub struct StorageWithChainData {
    pub(crate) storage: Storage,
    pub(crate) peers: Arc<Peers>,
    pending_txs: Arc<RwLock<PendingTxs>>,
}

impl StorageWithChainData {
    pub fn new(storage: Storage, peers: Arc<Peers>, pending_txs: Arc<RwLock<PendingTxs>>) -> Self {
        Self {
            storage,
            peers,
            pending_txs,
        }
    }

    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    pub fn peers(&self) -> &Arc<Peers> {
        &self.peers
    }

    pub fn pending_txs(&self) -> &RwLock<PendingTxs> {
        &self.pending_txs
    }

    pub fn matched_blocks(
        &self,
    ) -> &tokio::sync::RwLock<HashMap<H256, (bool, Option<packed::Block>)>> {
        self.peers.matched_blocks()
    }

    /// return (added_ts, first_sent, missing)
    pub fn get_header_fetch_info(&self, block_hash: &H256) -> Option<(u64, u64, bool)> {
        self.peers.get_header_fetch_info(&block_hash.pack())
    }

    /// return (added_ts, first_sent, missing)
    pub fn get_tx_fetch_info(&self, tx_hash: &H256) -> Option<(u64, u64, bool)> {
        self.peers.get_tx_fetch_info(&tx_hash.pack())
    }

    pub fn add_fetch_header(&self, header_hash: H256, timestamp: u64) {
        self.peers.add_fetch_header(header_hash.pack(), timestamp);
    }

    pub fn add_fetch_tx(&self, tx_hash: H256, timestamp: u64) {
        self.peers.add_fetch_tx(tx_hash.pack(), timestamp);
    }

    /// Historical availability, including headers retained in verified peer state.
    pub(crate) fn get_cached_header(&self, hash: &Byte32) -> Option<HeaderView> {
        LightClientStorage::get_header(&self.storage, hash)
            .or_else(|| self.peers.find_header_in_proved_state(hash))
    }

    /// Helper method to get cell from pending transactions
    /// Centralizes the logic that was duplicated across platform-specific CellProvider impls
    fn cell_from_pending_txs(&self, out_point: &OutPoint) -> Option<CellMeta> {
        #[cfg(target_arch = "wasm32")]
        let pending_txs = self.pending_txs.blocking_read();
        #[cfg(not(target_arch = "wasm32"))]
        let pending_txs = self.pending_txs.read().expect("poisoned");

        pending_txs
            .get(&out_point.tx_hash())
            .and_then(|(tx, _, _)| {
                tx.raw()
                    .outputs()
                    .get(out_point.index().unpack())
                    .map(|cell_output| {
                        let output_data = tx
                            .raw()
                            .outputs_data()
                            .get(out_point.index().unpack())
                            .expect("output_data's index should be same as output")
                            .raw_data();
                        let output_data_data_hash = CellOutput::calc_data_hash(&output_data);
                        CellMeta {
                            out_point: out_point.clone(),
                            cell_output,
                            transaction_info: None,
                            data_bytes: output_data.len() as u64,
                            mem_cell_data: Some(output_data),
                            mem_cell_data_hash: Some(output_data_data_hash),
                        }
                    })
            })
    }
}

impl CellProvider for StorageWithChainData {
    fn cell(&self, out_point: &OutPoint, eager_load: bool) -> CellStatus {
        match self.storage.cell(out_point, eager_load) {
            CellStatus::Live(cell_meta) => CellStatus::Live(cell_meta),
            _ => self
                .cell_from_pending_txs(out_point)
                .map(CellStatus::Live)
                .unwrap_or(CellStatus::Unknown),
        }
    }
}

// Cell data is loaded eagerly in CellProvider::cell(), so these methods are never called
impl CellDataProvider for StorageWithChainData {
    fn get_cell_data(&self, _out_point: &OutPoint) -> Option<Bytes> {
        unreachable!()
    }

    fn get_cell_data_hash(&self, _out_point: &OutPoint) -> Option<Byte32> {
        unreachable!()
    }
}

impl HeaderProvider for StorageWithChainData {
    fn get_header(&self, hash: &Byte32) -> Option<HeaderView> {
        let header = self.get_cached_header(hash)?;
        match self.storage.engine().anchor_current(&header.data()) {
            Ok(true) => Some(header),
            Ok(false) => {
                // Cached historical bytes cannot satisfy a resolver dependency.
                // Reuse the ordinary proof queue instead of leaving cached legacy
                // headers impossible to recover through normal verification.
                let info = self.peers.get_header_fetch_info(hash);
                if info.is_none() || info.is_some_and(|(_, _, missing)| missing) {
                    self.peers
                        .add_fetch_header(hash.clone(), ckb_systemtime::unix_time_as_millis());
                }
                None
            }
            Err(_) => None,
        }
    }
}

impl ExtensionProvider for StorageWithChainData {
    fn get_block_extension(&self, hash: &Byte32) -> Option<packed::Bytes> {
        self.storage
            .engine()
            .block_extension(hash)
            .expect("db get should be ok")
    }
}

impl HeaderFieldsProvider for StorageWithChainData {
    fn get_header_fields(&self, hash: &Byte32) -> Option<HeaderFields> {
        self.get_header(hash).map(|header| HeaderFields {
            hash: header.hash(),
            number: header.number(),
            epoch: header.epoch(),
            timestamp: header.timestamp(),
            parent_hash: header.parent_hash(),
        })
    }
}
