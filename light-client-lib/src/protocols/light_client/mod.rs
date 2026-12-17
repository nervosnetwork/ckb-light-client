//! Client-side implementation for CKB light client protocol.
//!
//! TODO(light-client) More documentation.

use std::collections::HashMap;
use std::sync::Arc;

use ckb_chain_spec::consensus::Consensus;
use ckb_constant::{
    hardfork::{mainnet, testnet},
    sync::INIT_BLOCKS_IN_TRANSIT_PER_PEER,
};
use ckb_network::{
    async_trait, bytes::Bytes, BoxedCKBProtocolContext, CKBProtocolContext, CKBProtocolHandler,
    PeerIndex, SupportProtocols,
};
use ckb_types::{
    core::{BlockNumber, EpochNumber, HeaderView},
    packed,
    prelude::{Builder, Entity, IntoHeaderView, Pack, PackVec, Reader, Unpack},
    utilities::{compact_to_difficulty, merkle_mountain_range::VerifiableHeader},
    U256,
};

use ckb_systemtime::unix_time_as_millis;
use log::{debug, error, info, log_enabled, trace, warn, Level};

mod components;
pub mod constant;
mod peers;
pub(crate) mod prelude;
mod sampling;

#[cfg(test)]
mod tests;

pub use self::peers::FetchInfo;

use prelude::*;

pub use self::peers::{LastState, Peer};
pub use self::peers::{PeerState, Peers, ProveRequest, ProveState};
use super::{
    status::{Status, StatusCode},
    BAD_MESSAGE_BAN_TIME,
};

use crate::protocols::{GET_BLOCKS_PROOF_LIMIT, GET_TRANSACTIONS_PROOF_LIMIT, LAST_N_BLOCKS};
use crate::storage::{LightClientStorage, Storage};
use crate::utils::network::prove_or_download_matched_blocks;

pub(crate) const MAX_RECOVERY_SAMPLING_REQUESTS: u8 = 3;

fn authenticated_recent_suffix(tip: &packed::Header, proved: &[HeaderView]) -> Vec<HeaderView> {
    let tip = tip.clone().into_view();
    let by_position: HashMap<_, _> = proved
        .iter()
        .map(|header| ((header.number(), header.hash()), header.clone()))
        .collect();
    let mut suffix = Vec::new();
    let mut expected_hash = tip.parent_hash();
    let mut number = tip.number().checked_sub(1);
    while let Some(height) = number {
        let Some(header) = by_position.get(&(height, expected_hash.clone())) else {
            break;
        };
        expected_hash = header.parent_hash();
        suffix.push(header.clone());
        number = height.checked_sub(1);
    }
    suffix.reverse();
    suffix
}

pub struct LightClientProtocol {
    storage: Storage,
    peers: Arc<Peers>,
    consensus: Consensus,
    mmr_activated_epoch: EpochNumber,
    last_n_blocks: BlockNumber,
    init_blocks_in_transit_per_peer: usize,
    #[cfg(test)]
    recovery_proof_content_override: Option<packed::GetLastStateProof>,
}

#[async_trait]
impl CKBProtocolHandler for LightClientProtocol {
    async fn init(&mut self, nc: BoxedCKBProtocolContext) {
        info!("LightClient.protocol initialized");
        for (duration, token) in [
            (
                constant::REFRESH_PEERS_DURATION,
                constant::REFRESH_PEERS_TOKEN,
            ),
            (
                constant::FETCH_HEADER_TX_DURATION,
                constant::FETCH_HEADER_TX_TOKEN,
            ),
            (
                constant::GET_IDLE_BLOCKS_DURATION,
                constant::GET_IDLE_BLOCKS_TOKEN,
            ),
        ] {
            nc.set_notify(duration, token)
                .await
                .expect("set_notify should be ok");
        }
    }

    async fn connected(
        &mut self,
        nc: BoxedCKBProtocolContext,
        peer_index: PeerIndex,
        version: &str,
    ) {
        info!("LightClient({}).connected peer={}", version, peer_index);
        self.peers().add_peer(peer_index);
        if let Err(err) = self.get_last_state(nc.as_ref(), peer_index) {
            error!(
                "failed to request last state from peer={} since {}",
                peer_index, err
            );
        }
    }

    async fn disconnected(&mut self, _nc: BoxedCKBProtocolContext, peer_index: PeerIndex) {
        info!("LightClient.disconnected peer={}", peer_index);
        self.peers().remove_peer(peer_index).await;
    }

    async fn received(&mut self, nc: BoxedCKBProtocolContext, peer_index: PeerIndex, data: Bytes) {
        let msg = match packed::LightClientMessageReader::from_compatible_slice(&data) {
            Ok(msg) => msg.to_enum(),
            _ => {
                warn!(
                    "LightClient.received a malformed message from Peer({})",
                    peer_index
                );
                nc.ban_peer(
                    peer_index,
                    BAD_MESSAGE_BAN_TIME,
                    String::from("send us a malformed message"),
                );
                return;
            }
        };

        let item_name = msg.item_name();
        let status = self.try_process(&nc, peer_index, msg).await;
        status
            .process(nc, self.peers(), peer_index, "LightClient", item_name)
            .await;
    }

    async fn notify(&mut self, nc: BoxedCKBProtocolContext, token: u64) {
        match token {
            constant::REFRESH_PEERS_TOKEN => {
                self.refresh_all_peers(&nc).await;
            }
            constant::FETCH_HEADER_TX_TOKEN => {
                self.fetch_headers_txs(&nc).await;
            }
            constant::GET_IDLE_BLOCKS_TOKEN => {
                self.get_idle_blocks(&nc).await;
            }
            _ => unreachable!(),
        }
    }
}

impl LightClientProtocol {
    async fn try_process(
        &mut self,
        nc: &BoxedCKBProtocolContext,
        peer_index: PeerIndex,
        message: packed::LightClientMessageUnionReader<'_>,
    ) -> Status {
        match message {
            packed::LightClientMessageUnionReader::SendLastState(reader) => {
                components::SendLastStateProcess::new(reader, self, peer_index, nc)
                    .execute()
                    .await
            }
            packed::LightClientMessageUnionReader::SendLastStateProof(reader) => {
                components::SendLastStateProofProcess::new(reader, self, peer_index, nc)
                    .execute()
                    .await
            }
            packed::LightClientMessageUnionReader::SendBlocksProof(reader) => {
                components::SendBlocksProofProcess::new(reader, self, peer_index, nc)
                    .execute()
                    .await
            }
            packed::LightClientMessageUnionReader::SendTransactionsProof(reader) => {
                components::SendTransactionsProofProcess::new(reader, self, peer_index, nc)
                    .execute()
                    .await
            }
            _ => StatusCode::UnexpectedProtocolMessage.into(),
        }
    }

    fn get_last_state(
        &self,
        nc: &dyn CKBProtocolContext,
        peer_index: PeerIndex,
    ) -> Result<(), Status> {
        let content = packed::GetLastState::new_builder()
            .subscribe(true.pack())
            .build();
        let message = packed::LightClientMessage::new_builder()
            .set(content)
            .build();
        self.peers().request_last_state(peer_index)?;
        nc.reply(peer_index, &message);
        Ok(())
    }

    async fn get_last_state_proof(
        &self,
        nc: &BoxedCKBProtocolContext,
        peer_index: PeerIndex,
    ) -> Result<bool, Status> {
        let peer_state = self
            .peers()
            .get_state(&peer_index)
            .expect("checked: should have state");

        if let Some(last_state) = peer_state.get_last_state() {
            let last_header = last_state.as_ref();

            let is_proved = peer_state
                .get_prove_state()
                .map(|inner| inner.is_same_as(last_header))
                .unwrap_or(false);

            // Skipped is the state is proved.
            if is_proved {
                return Ok(false);
            }

            // Wait for any in-flight proof request to settle before issuing another,
            // preventing overlapping requests from racing out of phase on the wire.
            if peer_state.get_prove_request().is_some() {
                return Ok(false);
            }

            // Skipped if the header is proved in other peers.
            if let Some((peer_index_copied_from, prove_state)) =
                self.peers().find_if_a_header_is_proved(last_header)
            {
                trace!(
                    "peer {}: copy prove state from peer {}",
                    peer_index,
                    peer_index_copied_from
                );
                self.peers().update_prove_state(peer_index, prove_state)?;
                return Ok(false);
            }

            if let Some(content) = self
                .build_prove_request_content(&peer_state, last_header)
                .await
            {
                trace!("peer {}: send get last state proof", peer_index);
                let message = packed::LightClientMessage::new_builder()
                    .set(content.clone())
                    .build();
                nc.as_ref().reply(peer_index, &message);
                let prove_request = ProveRequest::new(last_state.clone(), content);
                self.peers()
                    .update_prove_request(peer_index, prove_request)?;
                Ok(true)
            } else {
                warn!("peer {}: build prove request failed", peer_index);
                Ok(false)
            }
        } else {
            warn!("peer {}: no last state for building request", peer_index);
            Ok(false)
        }
    }

    pub(crate) fn check_chain_root_for_headers<'a, T: Iterator<Item = &'a VerifiableHeader>>(
        &self,
        headers: T,
    ) -> Result<(), Status> {
        let mmr_activated_epoch = self.mmr_activated_epoch();
        for header in headers {
            if !header.patched_is_valid(mmr_activated_epoch) {
                let header = header.header();
                let errmsg = format!(
                    "failed to verify chain root for block#{}, hash: {:#x}",
                    header.number(),
                    header.hash()
                );
                return Err(StatusCode::InvalidChainRoot.with_context(errmsg));
            }
        }
        Ok(())
    }

    pub(crate) fn check_verifiable_header(
        &self,
        verifiable_header: &VerifiableHeader,
    ) -> Result<(), Status> {
        let header = verifiable_header.header();
        // Check PoW
        let pow_engine = self.consensus.pow_engine();
        self.check_header_pow(header, |data| pow_engine.verify(data))?;
        // Check Chain Root
        if (header.is_genesis() && !verifiable_header.parent_chain_root().is_default())
            || !verifiable_header.patched_is_valid(self.mmr_activated_epoch())
        {
            let errmsg = format!(
                "failed to verify chain root for block#{}, hash: {:#x}",
                header.number(),
                header.hash()
            );
            return Err(StatusCode::InvalidChainRoot.with_context(errmsg));
        }
        // Check Total Difficulty
        let parent_total_difficulty: U256 = verifiable_header
            .parent_chain_root()
            .total_difficulty()
            .into();
        let block_difficulty = compact_to_difficulty(header.compact_target());
        if parent_total_difficulty
            .checked_add(&block_difficulty)
            .is_none()
        {
            let errmsg = format!(
                "failed to verify total difficulty for block#{}, hash: {:#x}, \
                 parent total difficulty: {:#x}, block difficulty: {:#x}",
                header.number(),
                header.hash(),
                parent_total_difficulty,
                block_difficulty,
            );
            return Err(StatusCode::InvalidTotalDifficulty.with_context(errmsg));
        }
        Ok(())
    }

    /// Processes a new last state hint received from a peer without rewinding
    /// past a higher-work state already observed from that peer.
    fn process_last_state(
        &self,
        peer_index: PeerIndex,
        last_header: VerifiableHeader,
    ) -> Result<(), Status> {
        self.check_verifiable_header(&last_header)?;
        self.update_last_state_if_not_stale(peer_index, last_header)
    }

    fn update_last_state_if_not_stale(
        &self,
        peer_index: PeerIndex,
        last_header: VerifiableHeader,
    ) -> Result<(), Status> {
        let block_number = last_header.header().number();
        let last_state = LastState::new(last_header);
        if self
            .peers()
            .update_last_state_if_not_stale(peer_index, last_state)?
        {
            trace!("peer {}: update last state", peer_index);
        } else {
            debug!(
                "peer {}: ignore stale last state hint for block#{}",
                peer_index, block_number,
            );
        }
        Ok(())
    }

    /// Update the prove state base on the previous request.
    /// - Update the peer's cache.
    /// - Try to update the storage and handle potential fork.
    pub(crate) async fn commit_prove_state(
        &self,
        peer_index: PeerIndex,
        mut new_prove_state: ProveState,
    ) -> Result<bool, Status> {
        let mut matched_blocks = self.peers.matched_blocks().write().await;
        crate::storage::canonical::recover(&self.storage)
            .map_err(|error| StatusCode::InternalError.with_context(error.to_string()))?;
        let (old_work, previous) = self.storage.get_last_state();
        let work = new_prove_state.get_last_header().total_difficulty();
        if work > old_work {
            let tip = new_prove_state.get_last_header().header().data();
            let previous_view = previous.clone().into_view();
            let previous_hash = previous_view.hash();
            let candidate_hash = new_prove_state.get_last_header().header().hash();
            let active_recovery_request = self
                .peers
                .get_state(&peer_index)
                .and_then(|state| state.get_prove_request().cloned());
            let pending_recovery = self.peers.pending_continuity(peer_index);
            let pending_recovery_matches =
                pending_recovery
                    .as_ref()
                    .is_some_and(|(accepted_tip, candidate)| {
                        accepted_tip == &previous_hash
                            && candidate.get_last_header().header().hash() == candidate_hash
                    });
            let pending_rollback_boundary = pending_recovery
                .as_ref()
                .filter(|(accepted_tip, candidate)| {
                    accepted_tip == &previous_hash
                        && candidate.get_last_header().header().hash() == candidate_hash
                })
                .and_then(|(_, candidate)| {
                    candidate
                        .authenticated_rollback_boundary
                        .clone()
                        .filter(|boundary| boundary.matches(&previous_hash, &candidate_hash))
                });
            let replacement_work_verified = new_prove_state
                .verified_replacement_work
                .as_ref()
                .zip(active_recovery_request.as_ref())
                .is_some_and(|(verified, request)| {
                    pending_recovery_matches
                        && verified.rollback_boundary == pending_rollback_boundary
                        && verified.matches_request(&previous_hash, &candidate_hash, request)
                        && new_prove_state.recovery_accepted_tip.as_ref() == Some(&previous_hash)
                });
            if new_prove_state.verified_replacement_work.is_some() && !replacement_work_verified {
                return Ok(false);
            }
            let bridged = new_prove_state
                .proved_headers
                .iter()
                .any(|header| header.hash() == previous_hash);
            let tip_number: u64 = tip.raw().number().unpack();
            let direct_extension = previous_view.number().checked_add(1) == Some(tip_number)
                && tip.raw().parent_hash() == previous_hash;
            let candidate_at_previous_height = if tip_number == previous_view.number() {
                Some(tip.calc_header_hash())
            } else {
                new_prove_state
                    .proved_headers
                    .iter()
                    .find(|header| header.number() == previous_view.number())
                    .map(|header| header.hash())
            };
            let previous_parent_hash = previous_view.parent_hash();
            let extends_previous_height = candidate_at_previous_height
                .as_ref()
                .is_some_and(|hash| hash == &previous_hash);
            let detached_at_previous_parent =
                previous_view.number().checked_sub(1).is_some_and(|height| {
                    new_prove_state.proved_headers.iter().any(|header| {
                        header.number() == height && header.hash() != previous_parent_hash
                    })
                });
            let detached_previous_tip = tip_number < previous_view.number()
                || candidate_at_previous_height
                    .as_ref()
                    .is_some_and(|hash| hash != &previous_hash)
                || detached_at_previous_parent;
            let accepted_proved_headers = self
                .peers
                .get_all_prove_states()
                .into_iter()
                .filter(|(_, state)| state.get_last_header().header().hash() == previous_hash)
                .flat_map(|(_, state)| state.proved_headers)
                .collect::<Vec<_>>();
            let accepted_recent =
                crate::storage::canonical::accepted_recent_window(&self.storage, &previous)
                    .map_err(|error| StatusCode::InternalError.with_context(error.to_string()))?
                    .unwrap_or_default();
            let authenticated_common_ancestors = new_prove_state
                .proved_headers
                .iter()
                .filter_map(|header| {
                    let number = header.number();
                    let hash = header.hash();
                    let is_previous_tip = number == previous_view.number() && hash == previous_hash;
                    let is_previous_parent = previous_view
                        .number()
                        .checked_sub(1)
                        .is_some_and(|height| number == height && hash == previous_parent_hash);
                    let was_proved_under_accepted_tip = accepted_proved_headers
                        .iter()
                        .any(|accepted| accepted.number() == number && accepted.hash() == hash);
                    let was_in_accepted_recent = accepted_recent
                        .iter()
                        .any(|(height, accepted_hash)| *height == number && accepted_hash == &hash);
                    (is_previous_tip
                        || is_previous_parent
                        || was_proved_under_accepted_tip
                        || was_in_accepted_recent)
                        .then_some((number, hash))
                })
                .collect::<Vec<_>>();
            let work_anchor_is_common =
                new_prove_state
                    .work_anchor
                    .as_ref()
                    .and_then(|(number, hash)| {
                        authenticated_common_ancestors
                            .iter()
                            .any(|(ancestor_number, ancestor_hash)| {
                                ancestor_number == number && ancestor_hash == hash
                            })
                            .then_some((*number, hash.clone()))
                    });
            let direct_parent_work = direct_extension && {
                let parent_total_difficulty: U256 = new_prove_state
                    .get_last_header()
                    .parent_chain_root()
                    .total_difficulty()
                    .unpack();
                parent_total_difficulty == old_work
            };
            #[derive(Clone, Copy)]
            enum ChainEvidence {
                ProvenExtension,
                ProvenFork(u64),
                ConservativeRecovery,
                Insufficient,
            }
            let evidence = if replacement_work_verified {
                ChainEvidence::ConservativeRecovery
            } else if (bridged || direct_extension || extends_previous_height)
                && (work_anchor_is_common.is_some() || direct_parent_work)
            {
                ChainEvidence::ProvenExtension
            } else if detached_previous_tip {
                work_anchor_is_common
                    .clone()
                    .map(|(ancestor, _)| ChainEvidence::ProvenFork(ancestor))
                    .unwrap_or(ChainEvidence::Insufficient)
            } else {
                ChainEvidence::Insufficient
            };
            let recent = authenticated_recent_suffix(&tip, &new_prove_state.proved_headers);
            let recovery_rollback_number = pending_rollback_boundary
                .as_ref()
                .map(peers::AuthenticatedRollbackBoundary::number);
            let fork = match evidence {
                ChainEvidence::ProvenExtension => Some(previous_view.number()),
                ChainEvidence::ProvenFork(fork) => Some(fork),
                ChainEvidence::ConservativeRecovery => Some(recovery_rollback_number.unwrap_or(0)),
                ChainEvidence::Insufficient => None,
            };
            let Some(fork) = fork else {
                new_prove_state.needs_genesis_bridge |=
                    detached_previous_tip || bridged || extends_previous_height || direct_extension;
                new_prove_state.authenticated_rollback_boundary = authenticated_common_ancestors
                    .iter()
                    .filter(|(number, _)| *number < previous_view.number())
                    .max_by_key(|(number, _)| *number)
                    .map(|(number, hash)| {
                        peers::AuthenticatedRollbackBoundary::new(
                            previous_hash.clone(),
                            candidate_hash.clone(),
                            *number,
                            hash.clone(),
                        )
                    });
                // Missing continuity is pending evidence. Inherited recent-window
                // rows do not establish accepted-chain ancestry.
                self.peers
                    .update_prove_state(peer_index, new_prove_state.clone())?;
                self.peers
                    .queue_continuity(peer_index, previous_view.hash(), new_prove_state);
                return Ok(true);
            };
            if replacement_work_verified && pending_rollback_boundary.is_some() {
                if let Some((_, pending)) = pending_recovery.as_ref() {
                    new_prove_state
                        .set_reorg_last_headers(pending.get_reorg_last_headers().to_vec());
                }
            }
            if matches!(
                evidence,
                ChainEvidence::ProvenFork(_) | ChainEvidence::ConservativeRecovery
            ) {
                crate::storage::canonical::accept_with_rollback(
                    &self.storage,
                    &work,
                    &tip,
                    &recent,
                    fork,
                )
                .map_err(|error| StatusCode::InternalError.with_context(error.to_string()))?;
                self.peers()
                    .retire_proof_requests_anchored_at(&previous_view.hash());
                self.peers()
                    .invalidate_latest_block_filter_hashes(peer_index);
                matched_blocks.clear();
            } else {
                crate::storage::canonical::update_state(
                    &self.storage,
                    &work,
                    &tip,
                    &recent,
                    Some(previous_view.number()),
                )
                .map_err(|error| StatusCode::InternalError.with_context(error.to_string()))?;
            }
            self.peers.clear_continuity(peer_index);
            new_prove_state.needs_genesis_bridge = false;
            new_prove_state.continuity_retries = 0;
            new_prove_state.recovery_accepted_tip = None;
            new_prove_state.verified_replacement_work = None;
        }
        self.peers()
            .update_prove_state(peer_index, new_prove_state)?;
        Ok(true)
    }
}

impl LightClientProtocol {
    pub fn new(storage: Storage, peers: Arc<Peers>, consensus: Consensus) -> Self {
        // Ref: https://github.com/nervosnetwork/rfcs/blob/01f3bc64ef8f54c94c7b0dcf9d30c84b6c8418b0/rfcs/0044-ckb-light-client/0044-ckb-light-client.md#deployment
        let mmr_activated_epoch = match consensus.id.as_str() {
            mainnet::CHAIN_SPEC_NAME => 8651,
            testnet::CHAIN_SPEC_NAME => 5711,
            _ => 0,
        };
        Self {
            storage,
            peers,
            consensus,
            mmr_activated_epoch,
            last_n_blocks: LAST_N_BLOCKS,
            init_blocks_in_transit_per_peer: INIT_BLOCKS_IN_TRANSIT_PER_PEER,
            #[cfg(test)]
            recovery_proof_content_override: None,
        }
    }

    pub(crate) fn last_n_blocks(&self) -> BlockNumber {
        self.last_n_blocks
    }

    #[cfg(test)]
    pub(crate) fn set_last_n_blocks(&mut self, last_n_blocks: BlockNumber) {
        self.last_n_blocks = last_n_blocks;
    }

    #[cfg(test)]
    pub(crate) fn set_recovery_proof_content_override(
        &mut self,
        content: Option<packed::GetLastStateProof>,
    ) {
        self.recovery_proof_content_override = content;
    }

    pub(crate) fn init_blocks_in_transit_per_peer(&self) -> usize {
        self.init_blocks_in_transit_per_peer
    }

    #[cfg(test)]
    pub(crate) fn set_init_blocks_in_transit_per_peer(&mut self, value: usize) {
        self.init_blocks_in_transit_per_peer = value;
    }

    #[cfg(test)]
    pub(crate) fn set_mmr_activated_epoch(&mut self, mmr_activated_epoch: EpochNumber) {
        self.mmr_activated_epoch = mmr_activated_epoch;
    }

    pub(crate) fn mmr_activated_epoch(&self) -> EpochNumber {
        self.mmr_activated_epoch
    }

    fn check_header_pow<F>(&self, header: &HeaderView, verify_pow: F) -> Result<(), Status>
    where
        F: FnOnce(&packed::Header) -> bool,
    {
        if header.is_genesis() {
            // Testnet and mainnet genesis headers are configured by consensus
            // rather than mined with the active PoW engine; accept only the
            // exact trusted genesis header and reject forged block#0 headers.
            let genesis_header = self.consensus.genesis_block().header();
            if header.data().as_slice() != genesis_header.data().as_slice() {
                let errmsg = format!(
                    "failed to verify genesis header for block#{}, hash: {:#x}",
                    header.number(),
                    header.hash()
                );
                return Err(StatusCode::InvalidNonce.with_context(errmsg));
            }
            return Ok(());
        }
        if !verify_pow(&header.data()) {
            let errmsg = format!(
                "failed to verify nonce for block#{}, hash: {:#x}",
                header.number(),
                header.hash()
            );
            return Err(StatusCode::InvalidNonce.with_context(errmsg));
        }
        Ok(())
    }

    pub(crate) fn check_pow_for_headers<'a, T: Iterator<Item = &'a HeaderView>>(
        &self,
        headers: T,
    ) -> Result<(), Status> {
        let pow_engine = self.consensus.pow_engine();
        for header in headers {
            self.check_header_pow(header, |data| pow_engine.verify(data))?;
        }
        Ok(())
    }

    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    pub(crate) fn peers(&self) -> &Peers {
        &self.peers
    }

    pub(crate) fn get_peer(&self, peer_index: &PeerIndex) -> Result<Peer, Status> {
        if let Some(state) = self.peers().get_peer(peer_index) {
            Ok(state)
        } else {
            Err(StatusCode::PeerIsNotFound.into())
        }
    }

    pub(crate) fn get_peer_state(&self, peer_index: &PeerIndex) -> Result<PeerState, Status> {
        if let Some(state) = self.peers().get_state(peer_index) {
            Ok(state)
        } else {
            Err(StatusCode::PeerIsNotFound.into())
        }
    }

    async fn refresh_all_peers(&mut self, nc: &BoxedCKBProtocolContext) {
        let now = unix_time_as_millis();
        self.peers().expire_hinted_proof_requests(now);
        for peer_index in self.peers().get_peers_which_have_timeout(now) {
            self.peers().mark_fetching_headers_timeout(peer_index);
            self.peers().mark_fetching_txs_timeout(peer_index);

            warn!("peer {}: reach timeout", peer_index);
            if let Err(err) = nc.disconnect(peer_index, "reach timeout") {
                error!("disconnect peer({}) error: {}", peer_index, err);
            };
        }
        let before_ts = now - constant::REFRESH_PEERS_DURATION.as_millis() as u64;
        for index in self.peers().get_peers_which_require_new_state(before_ts) {
            if let Err(err) = self.get_last_state(nc.as_ref(), index) {
                error!(
                    "failed to request last state from peer={} since {}",
                    index, err
                );
            }
        }
        for index in self.peers().get_peers_which_require_new_proof() {
            if let Err(err) = self.get_last_state_proof(nc, index).await {
                error!(
                    "failed to request last state proof from peer={} since {}",
                    index, err
                );
            }
        }
        self.finalize_check_points(nc).await;
    }

    async fn finalize_check_points(&mut self, nc: &BoxedCKBProtocolContext) {
        let peers = self.peers();
        let required_peers_count = peers.required_peers_count();
        let mut peers_with_data = peers.get_all_proved_check_points();
        if log_enabled!(Level::Trace) {
            for (peer_index, (start_cpindex, check_points)) in peers_with_data.iter() {
                trace!(
                    "check points for peer {} in [{},{}]",
                    peer_index,
                    start_cpindex,
                    start_cpindex + check_points.len() as u32 - 1,
                );
            }
        }

        let (last_cpindex, last_check_point) = self.storage.get_last_check_point();
        trace!(
            "finalized check point is {}, {:#x}",
            last_cpindex,
            last_check_point
        );
        // Normalizing peers against an already finalized local check point does not require a
        // quorum. Do it before checking the peer count so a quorum loss cannot leave stale start
        // indexes that prevent block filter hash requests.
        {
            let mut peers_should_be_skipped = Vec::new();
            for (peer_index, (start_cpindex, check_points)) in peers_with_data.iter_mut() {
                if *start_cpindex > last_cpindex {
                    // Impossible, in fact.
                    error!(
                        "peer {} will be banned \
                        since start check point {} is later than finalized {}",
                        peer_index, start_cpindex, last_cpindex
                    );
                    peers_should_be_skipped.push((*peer_index, true));
                    continue;
                }
                let index = (last_cpindex - *start_cpindex) as usize;
                if index >= check_points.len() {
                    peers_should_be_skipped.push((*peer_index, false));
                    continue;
                }
                if check_points[index] != last_check_point {
                    info!(
                        "peer {} will be banned \
                        since its {}-th check point is {:#x} but finalized is {:#x}",
                        peer_index, last_cpindex, check_points[index], last_check_point
                    );
                    peers_should_be_skipped.push((*peer_index, true));
                    continue;
                }
                if index > 0 {
                    check_points.drain(..index);
                    *start_cpindex = last_cpindex;
                    peers.remove_first_n_check_points(*peer_index, index);
                    trace!(
                        "peer {} remove first {} check points, \
                        new start check point is {}, {:#x}",
                        peer_index,
                        index,
                        *start_cpindex,
                        check_points[0]
                    );
                }
            }
            for (peer_index, should_ban) in peers_should_be_skipped {
                if should_ban {
                    nc.ban_peer(
                        peer_index,
                        BAD_MESSAGE_BAN_TIME,
                        String::from("incorrect check points"),
                    );
                }
                peers_with_data.remove(&peer_index);
            }
        }
        if peers_with_data.len() < required_peers_count {
            debug!(
                "no enough peers for finalizing check points after cleaning, \
                requires {} but got {}",
                required_peers_count,
                peers_with_data.len()
            );
            return;
        }
        trace!(
            "requires {} peers for finalizing check points and got {}",
            required_peers_count,
            peers_with_data.len()
        );
        // Find a new check point to finalized.
        let check_point_opt =
            {
                let length_max = {
                    let mut check_points_sizes = peers_with_data
                        .values()
                        .map(|(_cpindex, check_points)| check_points.len())
                        .collect::<Vec<_>>();
                    check_points_sizes.sort();
                    check_points_sizes[required_peers_count - 1]
                };
                trace!(
                    "new last check point will be less than or equal to {}",
                    last_cpindex + length_max as u32 - 1
                );
                let mut check_point_opt = None;
                // Q. Why don't check from bigger to smaller?
                // A. We have to make sure if all check points are matched.
                //    To avoid that a bad peer sends us only start checkpoints and last points are correct.
                for index in 1..length_max {
                    let map = peers_with_data
                        .values()
                        .map(|(_cpindex, check_points)| check_points.get(index))
                        .fold(HashMap::new(), |mut map, cp_opt| {
                            if let Some(cp) = cp_opt {
                                *map.entry(cp.clone()).or_default() += 1;
                            }
                            map
                        });
                    let count_max = map.values().max().cloned().unwrap_or(0);
                    if count_max >= required_peers_count {
                        let cp_opt = map.into_iter().find_map(|(cp, count)| {
                            if count == count_max {
                                Some(cp)
                            } else {
                                None
                            }
                        });
                        let cp = cp_opt.expect("checked: must be found");
                        if count_max != peers_with_data.len() {
                            peers_with_data.retain(|_, (_, check_points)| {
                            matches!(check_points.get(index), Some(tmp) if *tmp == cp)
                        });
                        }
                        check_point_opt = Some((index, cp));
                    } else {
                        break;
                    }
                }
                check_point_opt
            };
        if let Some((index, check_point)) = check_point_opt {
            let new_last_cpindex = last_cpindex + index as u32;
            info!(
                "finalize {} new check points, stop at index {}, value {:#x}",
                index, new_last_cpindex, check_point
            );
            let (_, check_points) = peers_with_data.into_values().next().expect("always exists");
            self.storage
                .update_check_points(last_cpindex + 1, &check_points[1..=index]);
            self.storage.update_max_check_point_index(new_last_cpindex);
        } else {
            trace!("no check point is found which could be finalized");
        }
    }

    fn request_genesis_recovery(
        &self,
        peer: PeerIndex,
        previous: packed::Byte32,
        mut state: ProveState,
        nc: &BoxedCKBProtocolContext,
    ) {
        if state.recovery_sampling_requests >= MAX_RECOVERY_SAMPLING_REQUESTS {
            warn!("peer {peer}: genesis replacement-work retry budget exhausted");
            self.finish_genesis_recovery_attempt(peer);
            return;
        }

        let candidate = state.get_last_header().clone();
        #[cfg(test)]
        let content = self
            .recovery_proof_content_override
            .clone()
            .or_else(|| self.build_prove_request_content_from_genesis(&candidate));
        #[cfg(not(test))]
        let content = self.build_prove_request_content_from_genesis(&candidate);
        let Some(content) = content else {
            warn!("peer {peer}: could not build genesis replacement-work request");
            return;
        };

        state.recovery_sampling_requests += 1;
        let attempts = state.recovery_sampling_requests;
        self.peers.queue_continuity(peer, previous.clone(), state);

        let mut prove_request = ProveRequest::new(LastState::new(candidate), content.clone());
        prove_request.replacement_work_recovery(previous);
        if let Err(error) = self.peers.update_prove_request(peer, prove_request) {
            warn!("peer {peer}: could not record genesis replacement-work request: {error}");
            if attempts >= MAX_RECOVERY_SAMPLING_REQUESTS {
                self.finish_genesis_recovery_attempt(peer);
            } else {
                self.peers.clear_prove_request(peer);
            }
            return;
        }

        let message = packed::LightClientMessage::new_builder()
            .set(content)
            .build();
        if let Err(error) = nc.send_message(
            SupportProtocols::LightClient.protocol_id(),
            peer,
            message.as_bytes(),
        ) {
            warn!("genesis replacement-work request failed: {error:?}");
            if attempts >= MAX_RECOVERY_SAMPLING_REQUESTS {
                self.finish_genesis_recovery_attempt(peer);
            } else {
                self.peers.clear_prove_request(peer);
            }
        }
    }

    pub(crate) fn finish_genesis_recovery_attempt(&self, peer: PeerIndex) {
        self.peers.clear_continuity(peer);
        self.peers.clear_prove_request(peer);
        self.peers.clear_prove_state(peer);
    }

    pub(crate) fn request_continuity(&self, nc: &BoxedCKBProtocolContext) {
        for peer in self.peers.continuity_peers() {
            let Some((previous, state)) = self.peers.pending_continuity(peer) else {
                continue;
            };
            let tip = self.storage.get_tip_header();
            let Some(current) = self.peers.get_peer(&peer) else {
                self.peers.clear_continuity(peer);
                continue;
            };
            let has_prove_request = self
                .peers
                .get_state(&peer)
                .and_then(|state| state.get_prove_request().cloned())
                .is_some();
            if current.get_blocks_proof_request().is_some() || has_prove_request {
                continue;
            }
            if previous != tip.calc_header_hash()
                || !self
                    .peers
                    .get_state(&peer)
                    .and_then(|state| state.get_last_state().cloned())
                    .is_some_and(|observed| {
                        observed.as_ref().header().hash() == state.get_last_header().header().hash()
                    })
            {
                self.peers.clear_continuity(peer);
                continue;
            }
            if state.needs_genesis_bridge {
                self.request_genesis_recovery(peer, previous, state, nc);
                continue;
            }
            let request = packed::GetBlocksProof::new_builder()
                .last_hash(state.get_last_header().header().hash())
                .block_hashes(vec![previous].pack())
                .build();
            self.peers
                .update_blocks_proof_request(peer, Some(request.clone()), false);
            let message = packed::LightClientMessage::new_builder()
                .set(request)
                .build();
            if let Err(error) = nc.send_message(
                SupportProtocols::LightClient.protocol_id(),
                peer,
                message.as_bytes(),
            ) {
                warn!("continuity bridge request failed: {error:?}");
            }
        }
    }

    fn request_ordinal_bodies(&self, nc: &BoxedCKBProtocolContext) {
        let hashes = match crate::storage::canonical::ordinal_bodies(&self.storage) {
            Ok(hashes) => hashes,
            Err(error) => {
                warn!("ordinal recovery paused: {error}");
                return;
            }
        };
        for hash in hashes {
            if self.peers.get_peers_index().iter().any(|index| {
                self.peers
                    .get_peer(index)
                    .and_then(|peer| peer.get_blocks_request().cloned())
                    .is_some_and(|request| request.contains(&hash))
            }) {
                continue;
            }
            let tip = self.storage.get_tip_header();
            let peer = self
                .peers
                .get_best_proved_peers(&tip)
                .into_iter()
                .find(|index| {
                    self.peers
                        .get_peer(index)
                        .is_some_and(|peer| peer.get_blocks_request().is_none())
                });
            let Some(peer) = peer else {
                return;
            };
            self.peers
                .update_blocks_request(peer, Some(vec![hash.clone()]));
            let request = packed::GetBlocks::new_builder()
                .block_hashes(vec![hash].pack())
                .build();
            let message = packed::SyncMessage::new_builder().set(request).build();
            if let Err(error) = nc.send_message(
                SupportProtocols::Sync.protocol_id(),
                peer,
                message.as_bytes(),
            ) {
                warn!("ordinal body request failed: {error:?}");
            }
        }
    }

    async fn get_idle_blocks(&mut self, nc: &BoxedCKBProtocolContext) {
        self.request_continuity(nc);
        // Clean up old missing headers (uncle blocks) older than 1 hour
        // to prevent unbounded memory growth in fetching_headers
        const MAX_MISSING_AGE_MS: u64 = 3_600_000; // 1 hour
        self.peers.cleanup_old_missing_headers(MAX_MISSING_AGE_MS);

        let tip_header = self.storage.get_tip_header();
        let mut matched_blocks = self.peers.matched_blocks().write().await;
        if let Err(error) = crate::utils::network::index_downloaded_blocks(
            &self.storage,
            &self.peers,
            &mut matched_blocks,
        ) {
            warn!("watched indexing paused: {error}");
            return;
        }

        self.request_ordinal_bodies(nc);
        prove_or_download_matched_blocks(
            Arc::clone(&self.peers),
            &self.storage,
            &tip_header,
            &matched_blocks,
            nc.as_ref(),
            self.init_blocks_in_transit_per_peer(),
        );
    }

    async fn fetch_headers_txs(&mut self, nc: &BoxedCKBProtocolContext) {
        if !self.peers.has_fetching_info() {
            trace!("no fetching headers/transactions needed");
            return;
        }

        let tip_header = self.storage.get_tip_header();
        let best_peers: Vec<PeerIndex> = self
            .peers
            .get_best_proved_peers(&tip_header)
            .into_iter()
            .filter(|index| {
                self.peers
                    .can_request_proof(*index, &tip_header.calc_header_hash())
            })
            .collect();
        if best_peers.is_empty() {
            debug!("no peers found for fetch headers and transactions");
            return;
        }

        let now = unix_time_as_millis();
        let last_hash = tip_header.calc_header_hash();
        for block_hashes in self
            .peers
            .get_headers_to_fetch()
            .chunks(GET_BLOCKS_PROOF_LIMIT)
        {
            if let Some(peer_index) = best_peers.iter().find(|peer_index| {
                self.peers
                    .get_peer(peer_index)
                    .map(|peer| peer.get_blocks_proof_request().is_none())
                    .unwrap_or(false)
            }) {
                debug!("send block proof request to peer: {}", peer_index);
                if !block_hashes.is_empty() {
                    let content = packed::GetBlocksProof::new_builder()
                        .block_hashes(block_hashes.to_vec().pack())
                        .last_hash(last_hash.clone())
                        .build();
                    let message = packed::LightClientMessage::new_builder()
                        .set(content.clone())
                        .build()
                        .as_bytes();

                    self.peers
                        .update_blocks_proof_request(*peer_index, Some(content), false);
                    if let Err(err) = nc.send_message(
                        SupportProtocols::LightClient.protocol_id(),
                        *peer_index,
                        message,
                    ) {
                        let error_message =
                            format!("nc.send_message LightClientMessage, error: {:?}", err);
                        info!("{}", error_message);
                    }
                    self.peers.fetching_idle_headers(block_hashes, now);
                }
            } else {
                debug!("all valid peers are busy for fetching blocks proof (headers)");
                break;
            }
        }

        for tx_hashes in self
            .peers
            .get_txs_to_fetch()
            .chunks(GET_TRANSACTIONS_PROOF_LIMIT)
        {
            if let Some(peer_index) = best_peers.iter().find(|peer_index| {
                self.peers
                    .get_peer(peer_index)
                    .map(|peer| peer.get_txs_proof_request().is_none())
                    .unwrap_or(false)
            }) {
                debug!("send transaction proof request to peer: {}", peer_index);
                let dedup_hashes: Vec<_> = {
                    let mut seen = std::collections::HashSet::new();
                    tx_hashes
                        .iter()
                        .filter(|h| seen.insert(*h))
                        .cloned()
                        .collect()
                };
                let content = packed::GetTransactionsProof::new_builder()
                    .tx_hashes(dedup_hashes.clone().pack())
                    .last_hash(last_hash.clone())
                    .build();
                let message = packed::LightClientMessage::new_builder()
                    .set(content.clone())
                    .build();

                self.peers
                    .update_txs_proof_request(*peer_index, Some(content));
                if let Err(err) = nc.send_message(
                    SupportProtocols::LightClient.protocol_id(),
                    *peer_index,
                    message.as_bytes(),
                ) {
                    let error_message =
                        format!("nc.send_message LightClientMessage, error: {:?}", err);
                    info!("{}", error_message);
                }
                self.peers.fetching_idle_txs(&dedup_hashes, now);
            } else {
                debug!("all valid peers are busy for fetching transactions");
                break;
            }
        }
    }

    pub(crate) async fn build_prove_request_content(
        &self,
        peer_state: &PeerState,
        last_header: &VerifiableHeader,
    ) -> Option<packed::GetLastStateProof> {
        let last_n_blocks = self.last_n_blocks();
        let last_number = last_header.header().number();
        let last_total_difficulty = last_header.total_difficulty();
        let (start_hash, start_number, start_total_difficulty) =
            match peer_state.get_prove_state().map(|inner| {
                let last_header = inner.get_last_header();
                (
                    last_header.header().hash(),
                    last_header.header().number(),
                    last_header.total_difficulty(),
                )
            }) {
                Some((start_hash, start_number, start_total_difficulty)) => {
                    (start_hash, start_number, start_total_difficulty)
                }
                None => {
                    let (total_difficulty, last_tip) = self.storage.get_last_state();
                    if total_difficulty > last_total_difficulty {
                        warn!(
                            "total difficulty ({:#x}) in storage is greater than \
                            the total difficulty ({:#x}) which requires proving",
                            total_difficulty, last_total_difficulty
                        );
                    }
                    let start_number: BlockNumber = last_tip.raw().number().unpack();
                    if start_number >= last_number {
                        warn!(
                            "block number ({}) in storage is not less than \
                            the block number ({}) which requires proving",
                            start_number, last_number
                        );
                    }
                    (last_tip.calc_header_hash(), start_number, total_difficulty)
                }
            };

        if start_total_difficulty > last_total_difficulty || start_number >= last_number {
            return None;
        }
        let builder = packed::GetLastStateProof::new_builder()
            .last_hash(last_header.header().hash())
            .last_n_blocks(last_n_blocks);
        let content = if last_number - start_number <= last_n_blocks {
            let last_n_headers = self.storage.get_last_n_headers();

            let (real_start_number, real_start_hash) = last_n_headers
                .into_iter()
                .find(|(num, _)| *num < start_number && last_number <= num + last_n_blocks)
                .unwrap_or((start_number, start_hash));

            builder
                .start_hash(real_start_hash)
                .start_number(real_start_number)
                .difficulty_boundary(start_total_difficulty.pack())
        } else {
            let (difficulty_boundary, difficulties) = sampling::sample_blocks(
                start_number,
                &start_total_difficulty,
                last_number,
                &last_total_difficulty,
                last_n_blocks,
            );
            builder
                .start_hash(start_hash)
                .start_number(start_number)
                .difficulty_boundary(difficulty_boundary.pack())
                .difficulties(difficulties.into_iter().map(|inner| inner.pack()).pack())
        }
        .build();
        Some(content)
    }

    pub(crate) fn build_prove_request_content_from_genesis(
        &self,
        last_header: &VerifiableHeader,
    ) -> Option<packed::GetLastStateProof> {
        let last_n_blocks = self.last_n_blocks();
        let last_number = last_header.header().number();
        let last_total_difficulty = last_header.total_difficulty();
        let (start_hash, start_number, start_total_difficulty) = {
            let genesis = self.storage.get_genesis_block();
            (genesis.calc_header_hash(), 0, U256::zero())
        };
        if start_total_difficulty > last_total_difficulty || start_number >= last_number {
            return None;
        }
        let builder = packed::GetLastStateProof::new_builder()
            .last_hash(last_header.header().hash())
            .start_hash(start_hash)
            .start_number(start_number)
            .last_n_blocks(last_n_blocks);
        let content = if last_number - start_number <= last_n_blocks {
            builder.difficulty_boundary(start_total_difficulty.pack())
        } else {
            let (difficulty_boundary, difficulties) = sampling::sample_blocks(
                start_number,
                &start_total_difficulty,
                last_number,
                &last_total_difficulty,
                last_n_blocks,
            );
            builder
                .difficulty_boundary(difficulty_boundary.pack())
                .difficulties(difficulties.into_iter().map(|inner| inner.pack()).pack())
        }
        .build();
        Some(content)
    }
}
