//! Chain-data and network service facades (`LightClientChainService`, `LightClientNetworkService`).

use std::sync::Arc;

use ckb_chain_spec::consensus::Consensus;
use ckb_jsonrpc_types::{Transaction, Uint64};
use ckb_systemtime::unix_time_as_millis;
use ckb_types::{
    packed,
    prelude::{IntoBlockView, IntoHeaderView, IntoTransactionView, Pack, Unpack},
    H256,
};

use crate::{
    error::{Error, Result},
    service::{FetchStatus, Status, TransactionWithStatus, TxStatus},
    storage::{LightClientStorage, StorageWithChainData},
};

/// Extended Service Layer for Chain Data Operations
///
/// This service provides business logic for operations that require access to
/// StorageWithChainData (storage + peers + pending_txs), such as:
/// - Transaction operations (send, get, fetch)
/// - Header operations (get_tip, get_genesis, get, fetch)
/// - Cycle estimation
#[derive(Clone)]
pub struct LightClientChainService {
    swc: StorageWithChainData,
    consensus: Arc<Consensus>,
}

impl LightClientChainService {
    /// Create a new chain service instance
    pub fn new(swc: StorageWithChainData, consensus: Arc<Consensus>) -> Self {
        Self { swc, consensus }
    }

    /// Get tip header
    pub fn get_tip_header(&self) -> ckb_jsonrpc_types::HeaderView {
        self.swc.storage().get_tip_header().into_view().into()
    }

    /// Get genesis block
    pub fn get_genesis_block(&self) -> ckb_jsonrpc_types::BlockView {
        self.swc.storage().get_genesis_block().into_view().into()
    }

    /// Get header by block hash
    pub fn get_header(&self, block_hash: &H256) -> Option<ckb_jsonrpc_types::HeaderView> {
        self.swc
            .get_cached_header(&block_hash.pack())
            .map(Into::into)
    }

    /// Fetch header by block hash (with fetch status tracking)
    pub fn fetch_header(&self, block_hash: &H256) -> FetchStatus<ckb_jsonrpc_types::HeaderView> {
        if let Some(value) = self.swc.get_cached_header(&block_hash.pack()) {
            return FetchStatus::Fetched { data: value.into() };
        }

        let now = unix_time_as_millis();
        if let Some((added_ts, first_sent, missing)) = self.swc.get_header_fetch_info(block_hash) {
            if missing {
                // re-fetch the header
                self.swc.add_fetch_header(block_hash.clone(), now);
                return FetchStatus::NotFound;
            } else if first_sent > 0 {
                return FetchStatus::Fetching {
                    first_sent: first_sent.into(),
                };
            } else {
                return FetchStatus::Added {
                    timestamp: added_ts.into(),
                };
            }
        } else {
            self.swc.add_fetch_header(block_hash.clone(), now);
        }
        FetchStatus::Added {
            timestamp: now.into(),
        }
    }

    /// Send transaction
    pub fn send_transaction(&self, tx: Transaction) -> Result<H256> {
        let tx: packed::Transaction = tx.into();
        let tx = tx.into_view();
        let cycles = crate::verify::verify_tx(
            tx.clone(),
            &self.swc,
            Arc::clone(&self.consensus),
            &self.swc.storage().get_last_state().1.into_view(),
        )
        .map_err(|e| Error::runtime(format!("invalid transaction: {:?}", e)))?;

        #[cfg(target_arch = "wasm32")]
        self.swc
            .pending_txs()
            .blocking_write()
            .push(tx.clone(), cycles);
        #[cfg(not(target_arch = "wasm32"))]
        self.swc
            .pending_txs()
            .write()
            .expect("pending_txs lock is poisoned")
            .push(tx.clone(), cycles);

        Ok(tx.hash().unpack())
    }

    /// Get transaction by tx hash
    pub fn get_transaction(&self, tx_hash: &H256) -> TransactionWithStatus {
        if let Some((transaction, header)) = self
            .swc
            .storage()
            .get_transaction_with_header(&tx_hash.pack())
        {
            return TransactionWithStatus {
                transaction: Some(transaction.into_view().into()),
                cycles: None,
                tx_status: TxStatus {
                    block_hash: Some(header.into_view().hash().unpack()),
                    status: Status::Committed,
                },
            };
        }

        #[cfg(target_arch = "wasm32")]
        let pending_result = self.swc.pending_txs().blocking_read().get(&tx_hash.pack());
        #[cfg(not(target_arch = "wasm32"))]
        let pending_result = self
            .swc
            .pending_txs()
            .read()
            .expect("pending_txs lock is poisoned")
            .get(&tx_hash.pack());

        if let Some((transaction, cycles, _)) = pending_result {
            return TransactionWithStatus {
                transaction: Some(transaction.into_view().into()),
                cycles: Some(cycles.into()),
                tx_status: TxStatus {
                    block_hash: None,
                    status: Status::Pending,
                },
            };
        }

        // Historical/legacy bytes remain available without a membership assertion.
        TransactionWithStatus {
            transaction: self
                .swc
                .storage()
                .get_transaction(&tx_hash.pack())
                .map(|(_, _, tx)| tx.into_view().into()),
            cycles: None,
            tx_status: TxStatus {
                block_hash: None,
                status: Status::Unknown,
            },
        }
    }

    /// Fetch transaction by tx hash (with fetch status tracking)
    pub fn fetch_transaction(&self, tx_hash: &H256) -> FetchStatus<TransactionWithStatus> {
        let tws = self.get_transaction(tx_hash);
        if matches!(tws.tx_status.status, Status::Committed | Status::Pending) {
            return FetchStatus::Fetched { data: tws };
        }

        let now = unix_time_as_millis();
        if let Some((added_ts, first_sent, missing)) = self.swc.get_tx_fetch_info(tx_hash) {
            if missing {
                self.swc.add_fetch_tx(tx_hash.clone(), now);
                return FetchStatus::NotFound;
            } else if first_sent > 0 {
                return FetchStatus::Fetching {
                    first_sent: first_sent.into(),
                };
            } else {
                return FetchStatus::Added {
                    timestamp: added_ts.into(),
                };
            }
        } else {
            self.swc.add_fetch_tx(tx_hash.clone(), now);
        }
        FetchStatus::Added {
            timestamp: now.into(),
        }
    }

    /// Estimate cycles for a transaction
    pub fn estimate_cycles(&self, tx: Transaction) -> Result<Uint64> {
        let tx: packed::Transaction = tx.into();
        let tx = tx.into_view();
        let cycles = crate::verify::verify_tx(
            tx.clone(),
            &self.swc,
            Arc::clone(&self.consensus),
            &self.swc.storage().get_last_state().1.into_view(),
        )
        .map_err(|e| Error::runtime(format!("invalid transaction: {:?}", e)))?;
        Ok(cycles.into())
    }

    /// Fallibly set filter scripts with strict #315/#322 validation.
    pub fn try_set_scripts(
        &self,
        scripts: Vec<crate::service::ScriptStatus>,
        command: Option<crate::service::SetScriptsCommand>,
    ) -> Result<()> {
        #[cfg(target_arch = "wasm32")]
        let mut matched_blocks = self.swc.matched_blocks().blocking_write();
        #[cfg(not(target_arch = "wasm32"))]
        let mut matched_blocks =
            tokio::task::block_in_place(|| self.swc.matched_blocks().blocking_write());

        let scripts = scripts.into_iter().map(Into::into).collect();
        self.swc
            .storage()
            .try_update_filter_scripts(scripts, command.map(Into::into).unwrap_or_default())?;
        matched_blocks.clear();
        Ok(())
    }

    /// Set filter scripts
    pub fn set_scripts(
        &self,
        scripts: Vec<crate::service::ScriptStatus>,
        command: Option<crate::service::SetScriptsCommand>,
    ) {
        self.try_set_scripts(scripts, command)
            .expect("recover and register watched scripts");
    }

    /// Get filter scripts
    pub fn get_scripts(&self) -> Vec<crate::service::ScriptStatus> {
        let scripts = self.swc.storage().get_filter_scripts();
        scripts.into_iter().map(Into::into).collect()
    }
}

/// Network Service Layer
///
/// This service provides business logic for network operations that require access to
/// NetworkController and Peers, such as:
/// - Local node info
/// - Peer information
pub struct LightClientNetworkService {
    network_controller: ckb_network::NetworkController,
    peers: Arc<crate::protocols::Peers>,
}

impl LightClientNetworkService {
    /// Create a new network service instance
    pub fn new(
        network_controller: ckb_network::NetworkController,
        peers: Arc<crate::protocols::Peers>,
    ) -> Self {
        Self {
            network_controller,
            peers,
        }
    }

    /// Get local node info
    pub fn local_node_info(&self, max_addrs: usize) -> crate::service::LocalNode {
        crate::service::LocalNode {
            version: self.network_controller.version().to_owned(),
            node_id: self.network_controller.node_id(),
            active: self.network_controller.is_active(),
            addresses: self
                .network_controller
                .public_urls(max_addrs)
                .into_iter()
                .map(|(address, score)| ckb_jsonrpc_types::NodeAddress {
                    address,
                    score: u64::from(score).into(),
                })
                .collect(),
            protocols: self
                .network_controller
                .protocols()
                .into_iter()
                .map(
                    |(protocol_id, name, support_versions)| crate::service::LocalNodeProtocol {
                        id: (protocol_id.value() as u64).into(),
                        name,
                        support_versions,
                    },
                )
                .collect::<Vec<_>>(),
            connections: (self.network_controller.connected_peers().len() as u64).into(),
        }
    }

    /// Get peers
    pub fn get_peers(&self) -> Vec<crate::service::RemoteNode> {
        self.network_controller
            .connected_peers()
            .iter()
            .map(|(peer_index, peer)| {
                let mut addresses = vec![&peer.connected_addr];
                addresses.extend(peer.listened_addrs.iter());

                let node_addresses = addresses
                    .iter()
                    .map(|addr| {
                        let score = self
                            .network_controller
                            .addr_info(addr)
                            .map(|addr_info| addr_info.score)
                            .unwrap_or(1);
                        let non_negative_score = if score > 0 { score as u64 } else { 0 };
                        ckb_jsonrpc_types::NodeAddress {
                            address: addr.to_string(),
                            score: non_negative_score.into(),
                        }
                    })
                    .collect();

                crate::service::RemoteNode {
                    version: peer
                        .identify_info
                        .as_ref()
                        .map(|info| info.client_version.clone())
                        .unwrap_or_else(|| "unknown".to_string()),
                    node_id: ckb_network::extract_peer_id(&peer.connected_addr)
                        .map(|peer_id| peer_id.to_base58())
                        .unwrap_or_default(),
                    addresses: node_addresses,
                    connected_duration: {
                        #[cfg(target_arch = "wasm32")]
                        {
                            (ckb_systemtime::Instant::now()
                                .saturating_duration_since(peer.connected_time)
                                .as_millis() as u64)
                                .into()
                        }
                        #[cfg(not(target_arch = "wasm32"))]
                        {
                            (std::time::Instant::now()
                                .saturating_duration_since(peer.connected_time)
                                .as_millis() as u64)
                                .into()
                        }
                    },
                    sync_state: self.peers.get_state(peer_index).map(|state| {
                        crate::service::PeerSyncState {
                            requested_best_known_header: state.get_prove_request().map(|request| {
                                request.get_last_header().header().to_owned().into()
                            }),
                            proved_best_known_header: state.get_prove_state().map(|request| {
                                request.get_last_header().header().to_owned().into()
                            }),
                        }
                    }),
                    protocols: peer
                        .protocols
                        .iter()
                        .map(|(protocol_id, protocol_version)| {
                            ckb_jsonrpc_types::RemoteNodeProtocol {
                                id: (protocol_id.value() as u64).into(),
                                version: protocol_version.clone(),
                            }
                        })
                        .collect(),
                }
            })
            .collect()
    }
}
