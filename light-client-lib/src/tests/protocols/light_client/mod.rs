use std::sync::Arc;

use ckb_chain_spec::ChainSpec;
use ckb_network::{bytes::Bytes, CKBProtocolHandler, PeerIndex, SupportProtocols};
use ckb_resource::Resource;
use ckb_systemtime::unix_time_as_millis;
use ckb_types::{
    core::{BlockNumber, EpochNumberWithFraction, HeaderBuilder},
    packed,
    prelude::{Builder, Entity, Pack, PackVec, Unpack},
    utilities::{merkle_mountain_range::VerifiableHeader, DIFF_TWO},
    H256, U256,
};

use crate::{
    protocols::{
        light_client::constant::{
            GET_IDLE_BLOCKS_TOKEN, REFRESH_PEERS_DURATION, REFRESH_PEERS_TOKEN,
        },
        LightClientProtocol, PeerState, Peers, StatusCode, BAD_MESSAGE_BAN_TIME,
    },
    storage::LightClientStorage,
    tests::{
        prelude::*,
        utils::{faketime, new_storage, setup, MockChain, MockNetworkContext},
    },
};

mod send_blocks_proof;
mod send_last_state;
mod send_last_state_proof;
mod send_transactions_proof;

#[tokio::test]
async fn malformed_message() {
    let chain = MockChain::new_with_dummy_pow("test-light-client");
    let nc = MockNetworkContext::new(SupportProtocols::LightClient);

    let peers = chain.create_peers();
    let mut protocol = chain.create_light_client_protocol(peers);

    let peer_index = PeerIndex::new(3);
    let data = Bytes::from(vec![2, 3, 4, 5]);
    protocol.received(nc.context(), peer_index, data).await;

    assert_eq!(
        nc.has_banned(peer_index).map(|(duration, _)| duration),
        Some(BAD_MESSAGE_BAN_TIME)
    );
}

#[tokio::test]
async fn build_prove_request_content() {
    let chain = MockChain::new_with_dummy_pow("test-light-client");

    let peers = chain.create_peers();
    let protocol = chain.create_light_client_protocol(peers);
    let storage = chain.client_storage();

    let peer_state = PeerState::default();
    let default_compact_target = DIFF_TWO;
    let default_block_difficulty = 2u64;
    let last_number = 50;
    let last_total_difficulty = 500u64;
    let last_n_blocks = protocol.last_n_blocks();
    let epoch_length = last_n_blocks + last_number + 100;

    // Setup the storage.
    {
        let epoch = EpochNumberWithFraction::new(0, last_number, epoch_length);
        let header = HeaderBuilder::default()
            .number(last_number)
            .epoch(epoch.pack())
            .build();
        let last_total_difficulty = U256::from(last_total_difficulty);
        storage.update_last_state(&last_total_difficulty, &header.data(), &[]);
    }

    // Test different total difficulties.
    {
        let header = {
            let new_last_number = last_number + 1;
            let epoch = EpochNumberWithFraction::new(0, new_last_number, epoch_length);
            HeaderBuilder::default()
                .number(new_last_number)
                .epoch(epoch.pack())
                .compact_target(default_compact_target)
                .build()
        };
        for diff in 1u64..10 {
            let new_last_total_difficulty =
                U256::from(last_total_difficulty - default_block_difficulty - diff);
            let parent_chain_root = packed::HeaderDigest::new_builder()
                .total_difficulty(new_last_total_difficulty.pack())
                .build();
            let verifiable_header =
                VerifiableHeader::new(header.clone(), Default::default(), None, parent_chain_root);
            let prove_request = protocol
                .build_prove_request_content(&peer_state, &verifiable_header)
                .await;
            assert!(prove_request.is_none());
        }
        for diff in 0u64..10 {
            let new_last_total_difficulty =
                U256::from(last_total_difficulty - default_block_difficulty + diff);
            let parent_chain_root = packed::HeaderDigest::new_builder()
                .total_difficulty(new_last_total_difficulty.pack())
                .build();
            let verifiable_header =
                VerifiableHeader::new(header.clone(), Default::default(), None, parent_chain_root);
            let prove_request = protocol
                .build_prove_request_content(&peer_state, &verifiable_header)
                .await;
            assert!(prove_request.is_some());
            let start_number: BlockNumber = prove_request.expect("checked").start_number().unpack();
            assert_eq!(start_number, last_number);
        }
    }

    // Test different block numbers.
    {
        let new_last_total_difficulty =
            U256::from(last_total_difficulty + default_block_difficulty);

        for new_last_number in 1..=last_number {
            let verifiable_header = {
                let epoch = EpochNumberWithFraction::new(0, new_last_number, epoch_length);
                let header = HeaderBuilder::default()
                    .number(new_last_number)
                    .epoch(epoch.pack())
                    .build();
                let parent_chain_root = packed::HeaderDigest::new_builder()
                    .total_difficulty(new_last_total_difficulty.pack())
                    .build();
                VerifiableHeader::new(header, Default::default(), None, parent_chain_root)
            };
            let prove_request = protocol
                .build_prove_request_content(&peer_state, &verifiable_header)
                .await;
            assert!(prove_request.is_none());
        }

        for new_last_number in (last_number + 1)..=(last_number + last_n_blocks + 10) {
            let verifiable_header = {
                let epoch = EpochNumberWithFraction::new(0, new_last_number, epoch_length);
                let header = HeaderBuilder::default()
                    .number(new_last_number)
                    .epoch(epoch.pack())
                    .build();
                let parent_chain_root = packed::HeaderDigest::new_builder()
                    .total_difficulty(new_last_total_difficulty.pack())
                    .build();
                VerifiableHeader::new(header, Default::default(), None, parent_chain_root)
            };
            let prove_request = protocol
                .build_prove_request_content(&peer_state, &verifiable_header)
                .await;
            assert!(prove_request.is_some());
            let prove_request = prove_request.expect("checked");
            let start_number: BlockNumber = prove_request.start_number().unpack();
            assert_eq!(start_number, last_number);
            let difficulty_boundary: U256 = prove_request.difficulty_boundary().unpack();
            let difficulties = prove_request.difficulties();
            let expected_difficulty_boundary = U256::from(last_total_difficulty);
            if new_last_number - last_number <= last_n_blocks {
                assert!(difficulties.is_empty());
                assert_eq!(difficulty_boundary, expected_difficulty_boundary);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn accepted_state_proof_is_reusable_but_pending_candidate_proof_is_not() {
    let chain = MockChain::new_with_dummy_pow("accepted-state-proof-reuse").start();
    chain.mine_to(31);
    let snapshot = chain.shared().snapshot();
    let peers = chain.create_peers();
    let accepted_peer = PeerIndex::new(20);
    let candidate_peer = PeerIndex::new(21);
    peers.add_peer(accepted_peer);
    peers.add_peer(candidate_peer);

    let target: VerifiableHeader = snapshot
        .get_verifiable_header_by_number(31)
        .expect("accepted tip")
        .into();
    let accepted_work = snapshot
        .get_total_difficulty_by_number(31)
        .expect("accepted total difficulty");
    let accepted_history = (1..31)
        .map(|number| {
            snapshot
                .get_header_by_number(number)
                .expect("accepted history")
        })
        .collect::<Vec<_>>();
    chain.client_storage().update_last_state(
        &accepted_work,
        &target.header().data(),
        &accepted_history,
    );
    peers
        .mock_prove_state(accepted_peer, target.clone())
        .expect("accepted peer proof state");

    assert_eq!(
        peers
            .find_if_a_header_is_proved(&target)
            .map(|(peer, _)| peer),
        Some(accepted_peer),
        "proofs cached under the accepted tip remain reusable"
    );

    let mut pending_candidate = peers
        .get_state(&accepted_peer)
        .and_then(|state| state.get_prove_state().cloned())
        .expect("accepted proof state");
    pending_candidate.needs_genesis_bridge = true;
    peers.queue_continuity(
        accepted_peer,
        chain.client_storage().get_tip_header().calc_header_hash(),
        pending_candidate,
    );
    assert!(
        peers.find_if_a_header_is_proved(&target).is_none(),
        "proofs with pending continuity are never reused as accepted-state evidence"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn expanded_shallow_reorg_proof_covers_candidate_tips_31_to_35() {
    let chain = MockChain::new_with_dummy_pow("shallow-reorg-proof").start();
    chain.mine_to(35);
    let snapshot = chain.shared().snapshot();
    let peers = chain.create_peers();
    let peer = PeerIndex::new(3);
    let mut protocol = chain.create_light_client_protocol(peers.clone());
    protocol.set_last_n_blocks(10);
    let storage = chain.client_storage();
    let orphan = snapshot
        .get_header_by_number(30)
        .expect("old tip header")
        .as_advanced_builder()
        .nonce(123456u128)
        .build();
    let old_window = (1..30)
        .map(|number| {
            snapshot
                .get_header_by_number(number)
                .expect("old window header")
        })
        .collect::<Vec<_>>();
    let old_work = snapshot
        .get_total_difficulty_by_number(30)
        .expect("old tip work");
    let nc = MockNetworkContext::new(SupportProtocols::LightClient);

    for candidate_tip in 31..=35 {
        storage.update_last_state(&old_work, &orphan.data(), &old_window);
        peers.add_peer(peer);
        peers.request_last_state(peer).unwrap();
        peers.mock_latest_block_filter_hashes(
            peer,
            0,
            vec![snapshot.get_header_by_number(1).unwrap().hash()],
        );

        let target = snapshot
            .get_verifiable_header_by_number(candidate_tip)
            .expect("replacement branch tip");
        let target_view: VerifiableHeader = target.clone().into();
        let request = protocol
            .build_prove_request_content(&PeerState::default(), &target_view)
            .await
            .expect("request for the replacement tip");
        let request_start: BlockNumber = request.start_number().unpack();
        assert!(
            request_start <= 29,
            "request must cover the retained prefix"
        );
        assert_eq!(request.last_hash(), target.header().calc_header_hash());

        let last_state = crate::protocols::LastState::new(target.clone().into());
        peers.update_last_state(peer, last_state.clone()).unwrap();
        peers
            .update_prove_request(
                peer,
                crate::protocols::ProveRequest::new(last_state, request),
            )
            .unwrap();
        let headers = (request_start..candidate_tip)
            .map(|number| {
                snapshot
                    .get_verifiable_header_by_number(number)
                    .expect("replacement-chain proof header")
            })
            .collect::<Vec<_>>();
        let numbers = (request_start..candidate_tip).collect::<Vec<_>>();
        let proof = chain.build_proof_by_numbers(candidate_tip, &numbers);
        let response = packed::LightClientMessage::new_builder()
            .set(
                packed::SendLastStateProof::new_builder()
                    .last_header(target)
                    .headers(headers.pack())
                    .proof(proof)
                    .build(),
            )
            .build();
        protocol
            .received(nc.context(), peer, response.as_bytes())
            .await;

        assert_eq!(
            storage.get_tip_header().calc_header_hash(),
            snapshot.get_header_by_number(candidate_tip).unwrap().hash(),
            "candidate tip {candidate_tip} must replace orphaned block 30"
        );
        let prove_state = peers
            .get_state(&peer)
            .and_then(|state| state.get_prove_state().cloned())
            .expect("accepted candidate proof state");
        assert!(prove_state.get_reorg_last_headers().is_empty());
        assert!(peers.pending_continuity(peer).is_none());
        assert!(
            peers.get_latest_block_filter_hashes(0).is_empty(),
            "detected fork at tip {candidate_tip} must invalidate the peer cache"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn shallow_reorg_proof_uses_the_real_request_builder_and_accepts_new_tip() {
    let chain = MockChain::new_with_dummy_pow("original-shallow-reorg-proof").start();
    chain.mine_to(31);
    let snapshot = chain.shared().snapshot();
    let peers = chain.create_peers();
    let peer = PeerIndex::new(3);
    let mut protocol = chain.create_light_client_protocol(peers.clone());
    protocol.set_last_n_blocks(5);
    let storage = chain.client_storage();
    let orphan = snapshot
        .get_header_by_number(30)
        .expect("old tip header")
        .as_advanced_builder()
        .nonce(123456u128)
        .build();
    let old_window = (1..30)
        .map(|number| {
            snapshot
                .get_header_by_number(number)
                .expect("old window header")
        })
        .collect::<Vec<_>>();
    let old_work = snapshot
        .get_total_difficulty_by_number(30)
        .expect("old tip work");
    storage.update_last_state(&old_work, &orphan.data(), &old_window);
    peers.add_peer(peer);
    peers.request_last_state(peer).unwrap();
    peers.mock_latest_block_filter_hashes(
        peer,
        0,
        vec![snapshot.get_header_by_number(1).unwrap().hash()],
    );

    let target = snapshot
        .get_verifiable_header_by_number(31)
        .expect("replacement branch tip");
    let target_view: VerifiableHeader = target.clone().into();
    let request = protocol
        .build_prove_request_content(&PeerState::default(), &target_view)
        .await
        .expect("request for replacement tip");
    let request_start: BlockNumber = request.start_number().unpack();
    assert_eq!(request_start, 26);
    assert_eq!(request.last_hash(), target.header().calc_header_hash());
    let last_state = crate::protocols::LastState::new(target_view.clone());
    peers.update_last_state(peer, last_state.clone()).unwrap();
    peers
        .update_prove_request(
            peer,
            crate::protocols::ProveRequest::new(last_state, request),
        )
        .unwrap();

    let numbers = (26..31).collect::<Vec<_>>();
    let headers = numbers
        .iter()
        .map(|number| snapshot.get_verifiable_header_by_number(*number).unwrap())
        .collect::<Vec<_>>();
    let response = packed::LightClientMessage::new_builder()
        .set(
            packed::SendLastStateProof::new_builder()
                .last_header(target)
                .headers(headers.pack())
                .proof(chain.build_proof_by_numbers(31, &numbers))
                .build(),
        )
        .build();
    protocol
        .received(
            MockNetworkContext::new(SupportProtocols::LightClient).context(),
            peer,
            response.as_bytes(),
        )
        .await;

    assert_eq!(
        storage.get_tip_header().calc_header_hash(),
        snapshot.get_header_by_number(31).unwrap().hash()
    );
    let prove_state = peers
        .get_state(&peer)
        .and_then(|state| state.get_prove_state().cloned())
        .expect("accepted candidate proof state");
    assert!(prove_state.get_reorg_last_headers().is_empty());
    assert!(peers.pending_continuity(peer).is_none());
    assert!(peers.get_latest_block_filter_hashes(0).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn unbound_recent_window_cannot_authorize_a_shallow_fork() {
    let chain = MockChain::new_with_dummy_pow("unbound-recent-window").start();
    chain.mine_to(31);
    let snapshot = chain.shared().snapshot();
    let peers = chain.create_peers();
    let peer = PeerIndex::new(4);
    peers.add_peer(peer);
    peers.request_last_state(peer).unwrap();
    let mut protocol = chain.create_light_client_protocol(peers.clone());
    protocol.set_last_n_blocks(10);
    let storage = chain.client_storage();
    let orphan = snapshot
        .get_header_by_number(30)
        .expect("old tip header")
        .as_advanced_builder()
        .parent_hash(packed::Byte32::new([0xaa; 32]))
        .nonce(123456u128)
        .build();
    let old_window = (1..30)
        .map(|number| snapshot.get_header_by_number(number).expect("old window"))
        .collect::<Vec<_>>();
    let old_work = snapshot
        .get_total_difficulty_by_number(30)
        .expect("old tip work");
    storage.update_last_state(&old_work, &orphan.data(), &old_window);
    storage.update_last_n_headers(&old_window);
    assert_eq!(storage.get_tip_header().calc_header_hash(), orphan.hash());
    assert_eq!(
        storage.get_tip_header().raw().parent_hash(),
        packed::Byte32::new([0xaa; 32])
    );

    let target = snapshot
        .get_verifiable_header_by_number(31)
        .expect("replacement tip");
    let request = protocol
        .build_prove_request_content(&PeerState::default(), &target.clone().into())
        .await
        .expect("request for replacement tip");
    let request_start: BlockNumber = request.start_number().unpack();
    let last_state = crate::protocols::LastState::new(target.clone().into());
    peers.update_last_state(peer, last_state.clone()).unwrap();
    peers
        .update_prove_request(
            peer,
            crate::protocols::ProveRequest::new(last_state, request),
        )
        .unwrap();
    let numbers = (request_start..31).collect::<Vec<_>>();
    let headers = numbers
        .iter()
        .map(|number| snapshot.get_verifiable_header_by_number(*number).unwrap())
        .collect::<Vec<_>>();
    assert!(
        numbers.contains(&29),
        "the candidate proof includes cached match 29"
    );
    let response = packed::LightClientMessage::new_builder()
        .set(
            packed::SendLastStateProof::new_builder()
                .last_header(target)
                .headers(headers.pack())
                .proof(chain.build_proof_by_numbers(31, &numbers))
                .build(),
        )
        .build();
    protocol
        .received(
            MockNetworkContext::new(SupportProtocols::LightClient).context(),
            peer,
            response.as_bytes(),
        )
        .await;

    assert_eq!(storage.get_tip_header().calc_header_hash(), orphan.hash());
    let pending = peers
        .pending_continuity(peer)
        .expect("unbound window cannot establish a fork ancestor");
    assert!(pending.1.needs_genesis_bridge);
    let recovery_request = peers
        .get_state(&peer)
        .and_then(|state| state.get_prove_request().cloned())
        .expect("the unbound window requires fresh authenticated recovery");
    assert_eq!(
        recovery_request.recovery_accepted_tip(),
        Some(&orphan.hash())
    );
    assert_eq!(
        recovery_request.get_content().last_hash(),
        snapshot
            .get_verifiable_header_by_number(31)
            .unwrap()
            .header()
            .calc_header_hash()
    );
    assert!(peers
        .get_peer(&peer)
        .unwrap()
        .get_blocks_proof_request()
        .is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn earlier_authenticated_ancestor_without_previous_tip_membership_requires_continuity() {
    use ckb_merkle_mountain_range::{leaf_index_to_mmr_size, leaf_index_to_pos};
    use ckb_types::utilities::merkle_mountain_range::{MMRProof, VerifiableHeader};

    let chain = MockChain::new_with_dummy_pow("ancestor-without-detachment-proof").start();
    chain.mine_to(31);
    let snapshot = chain.shared().snapshot();
    let peers = chain.create_peers();
    let peer = PeerIndex::new(5);
    let mut protocol = chain.create_light_client_protocol(peers.clone());
    protocol.set_last_n_blocks(5);
    let storage = chain.client_storage();
    let orphan = snapshot
        .get_header_by_number(30)
        .expect("old tip header")
        .as_advanced_builder()
        .nonce(123456u128)
        .build();
    let old_window = (1..30)
        .map(|number| snapshot.get_header_by_number(number).expect("old window"))
        .collect::<Vec<_>>();
    let old_work = snapshot
        .get_total_difficulty_by_number(30)
        .expect("old tip work");
    storage.update_last_state(&old_work, &orphan.data(), &old_window);
    peers.add_peer(peer);
    peers.request_last_state(peer).unwrap();

    let target: VerifiableHeader = snapshot
        .get_verifiable_header_by_number(31)
        .expect("candidate tip")
        .into();
    let request_content = protocol
        .build_prove_request_content(&PeerState::default(), &target)
        .await
        .expect("candidate proof request");
    let ancestor = snapshot.get_header_by_number(29).expect("common ancestor");
    let proof = MMRProof::new(
        leaf_index_to_mmr_size(target.parent_chain_root().end_number().unpack()),
        chain
            .build_proof_by_numbers(31, &[29])
            .into_iter()
            .collect(),
    );
    assert!(proof
        .verify(
            target.parent_chain_root(),
            vec![(leaf_index_to_pos(29), ancestor.digest())]
        )
        .unwrap());

    let target_hash = target.header().hash();
    let last_state = crate::protocols::LastState::new(target.clone());
    let prove_request = crate::protocols::ProveRequest::new(last_state.clone(), request_content);
    peers.update_last_state(peer, last_state).unwrap();
    peers
        .update_prove_request(peer, prove_request.clone())
        .unwrap();
    let mut prove_state =
        crate::protocols::ProveState::new_from_request(prove_request, Vec::new(), Vec::new());
    prove_state.proved_headers.push(ancestor);
    protocol
        .commit_prove_state(peer, prove_state)
        .await
        .unwrap();
    let context = MockNetworkContext::new(SupportProtocols::LightClient);
    protocol.request_continuity(&context.context());

    for _ in 0..2 {
        assert_eq!(storage.get_tip_header().calc_header_hash(), orphan.hash());
        let pending = peers
            .pending_continuity(peer)
            .expect("candidate remains pending");
        assert_eq!(pending.1.get_last_header().header().hash(), target_hash);
        let connected_peer = peers.get_peer(&peer).unwrap();
        let request = connected_peer
            .get_blocks_proof_request()
            .expect("old-tip bridge request");
        assert_eq!(request.last_hash(), target_hash);
        assert_eq!(request.block_hashes(), vec![orphan.hash().unpack()]);
        let missing = packed::SendBlocksProofV1::new_builder()
            .last_header(snapshot.get_verifiable_header_by_number(31).unwrap())
            .missing_block_hashes(vec![orphan.hash()].pack())
            .build();
        let response = packed::LightClientMessage::new_builder()
            .set(missing)
            .build();
        protocol
            .received(context.context(), peer, response.as_bytes())
            .await;
    }
    assert_eq!(storage.get_tip_header().calc_header_hash(), orphan.hash());
    assert!(context.not_banned(peer));
    let recovery_request = peers
        .get_state(&peer)
        .and_then(|state| state.get_prove_request().cloned())
        .expect("genesis replacement-work request");
    assert_eq!(
        recovery_request.recovery_accepted_tip(),
        Some(&orphan.hash())
    );
    let recovery_start: BlockNumber = recovery_request.get_content().start_number().unpack();
    assert_eq!(recovery_start, 0);
    assert_eq!(recovery_request.get_content().last_hash(), target_hash);
    let second_peer = PeerIndex::new(6);
    peers.add_peer(second_peer);
    peers.request_last_state(second_peer).unwrap();
    peers
        .update_last_state(second_peer, crate::protocols::LastState::new(target))
        .unwrap();
    protocol
        .notify(context.context(), REFRESH_PEERS_TOKEN)
        .await;
    protocol.disconnected(context.context(), peer).await;

    assert!(peers.pending_continuity(peer).is_none());
    assert!(peers.pending_continuity(second_peer).is_none());
    assert_eq!(storage.get_tip_header().calc_header_hash(), orphan.hash());
    let second_state = peers.get_state(&second_peer).unwrap();
    assert!(
        second_state.get_prove_state().is_none(),
        "pending work must not be reused"
    );
    let second_request = second_state
        .get_prove_request()
        .expect("second peer can prove independently");
    assert_eq!(second_request.get_content().last_hash(), target_hash);
    assert!(second_request.recovery_accepted_tip().is_none());
}

#[tokio::test]
async fn test_light_client_get_idle_matched_blocks() {
    let chain = MockChain::new_with_dummy_pow("test-light-client");
    let nc = MockNetworkContext::new(SupportProtocols::LightClient);

    let peer_index = PeerIndex::new(3);
    let proved_header = HeaderBuilder::default()
        .number(2u64)
        .epoch(EpochNumberWithFraction::new(0, 2, 100))
        .build();
    let tip_header = VerifiableHeader::new(
        HeaderBuilder::default()
            .epoch(EpochNumberWithFraction::new(0, 0, 100).full_value())
            .number(3u64)
            .build(),
        Default::default(),
        None,
        Default::default(),
    );
    chain
        .client_storage()
        .update_last_state(&U256::one(), &tip_header.header().data(), &[]);
    let tip_hash = tip_header.header().hash();
    let peers = {
        let peers = chain.create_peers();
        peers.add_peer(peer_index);
        peers.mock_prove_state(peer_index, tip_header).unwrap();
        peers
    };
    let unproved_block_hash = H256(rand::random()).pack();
    let proved_block_hash = proved_header.hash();
    // Explicit trusted scheduler checkpoint. A cached boolean alone is not
    // authenticated membership or a durable watched coverage obligation.
    chain
        .client_storage()
        .engine()
        .store_proved_header(
            &crate::storage::HeaderWithExtension {
                header: proved_header.data(),
                extension: None,
            },
            &chain.client_storage().get_tip_header(),
        )
        .unwrap();
    chain.client_storage().add_positioned_matched_blocks(
        1,
        2,
        vec![
            (1, unproved_block_hash.clone()),
            (2, proved_block_hash.clone()),
        ],
    );
    let blocks = vec![
        (unproved_block_hash.clone(), false),
        (proved_block_hash.clone(), true),
    ];
    {
        let mut matched_blocks = peers.matched_blocks().write().await;
        peers.add_matched_blocks(&mut matched_blocks, blocks);
    }

    let mut protocol = chain.create_light_client_protocol(peers);
    protocol.notify(nc.context(), GET_IDLE_BLOCKS_TOKEN).await;

    let content = packed::GetBlocksProof::new_builder()
        .block_hashes(vec![unproved_block_hash].pack())
        .last_hash(tip_hash.clone())
        .build();
    let get_blocks_proof_message = packed::LightClientMessage::new_builder()
        .set(content.clone())
        .build()
        .as_bytes();
    let content = packed::GetBlocks::new_builder()
        .block_hashes(vec![proved_block_hash].pack())
        .build();
    let get_blocks_message = packed::SyncMessage::new_builder()
        .set(content.clone())
        .build()
        .as_bytes();
    assert_eq!(
        nc.sent_messages().borrow().clone(),
        vec![
            (
                SupportProtocols::LightClient.protocol_id(),
                peer_index,
                get_blocks_proof_message,
            ),
            (
                SupportProtocols::Sync.protocol_id(),
                peer_index,
                get_blocks_message,
            )
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn refresh_all_peers() {
    let faketime_guard = faketime();
    setup();

    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let nc = MockNetworkContext::new(SupportProtocols::LightClient);

    let peer_index = PeerIndex::new(1);
    let peers = {
        let peers = chain.create_peers();
        peers.add_peer(peer_index);
        peers.request_last_state(peer_index).unwrap();
        peers
    };
    let mut protocol = chain.create_light_client_protocol(peers);
    let storage = chain.client_storage();

    let mut num = 20;
    chain.mine_to(num);

    // Setup the storage.
    {
        let snapshot = chain.shared().snapshot();
        let header = snapshot.get_header_by_number(num).expect("block stored");
        let last_total_difficulty = U256::from(500u64);
        storage.update_last_state(&last_total_difficulty, &header.data(), &[]);
    }

    num -= 5;

    // A node, whose tip number is small than client, connect to the client.
    {
        let snapshot = chain.shared().snapshot();
        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let data = {
            let content = packed::SendLastState::new_builder()
                .last_header(last_header)
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
                .as_bytes()
        };

        let peer_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state");
        assert!(peer_state.get_last_state().is_none());
        assert!(nc.sent_messages().borrow().is_empty());

        protocol.received(nc.context(), peer_index, data).await;

        assert!(nc.not_banned(peer_index));

        let peer_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state");
        assert!(peer_state.get_last_state().is_some());
        assert!(nc.sent_messages().borrow().is_empty());
    }

    // Referesh all peers.
    {
        let start_ts = unix_time_as_millis();
        let timeout_ts = start_ts + REFRESH_PEERS_DURATION.as_millis() as u64 + 1;
        faketime_guard.set_faketime(timeout_ts);

        protocol.notify(nc.context(), REFRESH_PEERS_TOKEN).await;

        let content = packed::GetLastState::new_builder()
            .subscribe(true.pack())
            .build();
        let get_last_state_message = packed::LightClientMessage::new_builder()
            .set(content)
            .build()
            .as_bytes();
        assert_eq!(
            nc.sent_messages().borrow().clone(),
            vec![(
                SupportProtocols::LightClient.protocol_id(),
                peer_index,
                get_last_state_message
            )]
        );
    }
}

#[test]
fn genesis_header_pow_check_accepts_trusted_genesis_and_rejects_forged() {
    for spec in ["specs/testnet.toml", "specs/mainnet.toml"] {
        let chain_spec = ChainSpec::load_from(&Resource::bundled(spec.to_string()))
            .expect("load bundled chain spec");
        let consensus = chain_spec.build_consensus().expect("build consensus");
        let genesis = consensus.genesis_block();
        let genesis_header = genesis.header();

        let (storage, _tmp) = new_storage("genesis-pow-check");
        storage.init_genesis_block(genesis.data());
        let peers = Arc::new(Peers::new(8, 2000, storage.get_last_check_point(), 10));
        let protocol = LightClientProtocol::new(storage, peers, consensus);

        assert!(
            protocol
                .check_pow_for_headers(std::iter::once(&genesis_header))
                .is_ok(),
            "{spec} genesis header must pass check_pow_for_headers"
        );
        assert_eq!(
            genesis_header.extra_hash(),
            packed::Byte32::zero(),
            "{spec} genesis header has empty extra_hash"
        );

        let verifiable_genesis: VerifiableHeader = packed::VerifiableHeader::new_builder()
            .header(genesis_header.data())
            .build()
            .into();
        assert!(
            protocol
                .check_verifiable_header(&verifiable_genesis)
                .is_ok(),
            "{spec} trusted genesis with default parent_chain_root must pass"
        );

        let forged_chain_root: VerifiableHeader = packed::VerifiableHeader::new_builder()
            .header(genesis_header.data())
            .parent_chain_root(
                packed::HeaderDigest::new_builder()
                    .total_difficulty(U256::from(1u64).pack())
                    .build(),
            )
            .build()
            .into();
        let err = protocol
            .check_verifiable_header(&forged_chain_root)
            .expect_err("trusted genesis with non-default parent_chain_root must fail");
        assert_eq!(err.code(), StatusCode::InvalidChainRoot);

        let forged_genesis = genesis_header
            .as_advanced_builder()
            .timestamp(genesis_header.timestamp() + 1)
            .build();
        let err = protocol
            .check_pow_for_headers(std::iter::once(&forged_genesis))
            .expect_err("forged block#0 must fail PoW verification");
        assert_eq!(err.code(), StatusCode::InvalidNonce);
        assert!(
            err.to_string().contains("genesis header"),
            "expected genesis header error context, got: {err}"
        );
        let verifiable_forged: VerifiableHeader = packed::VerifiableHeader::new_builder()
            .header(forged_genesis.data())
            .build()
            .into();
        let err = protocol
            .check_verifiable_header(&verifiable_forged)
            .expect_err("forged verifiable block#0 must fail PoW verification");
        assert_eq!(err.code(), StatusCode::InvalidNonce);
        assert!(
            err.to_string().contains("genesis header"),
            "expected genesis header error context, got: {err}"
        );

        // Non-genesis headers must still pass real EaglesongBlake2b PoW verification.
        let unmined_block_1 = genesis_header
            .as_advanced_builder()
            .number(1u64)
            .epoch(EpochNumberWithFraction::new(0, 1, 10))
            .parent_hash(genesis_header.hash())
            .build();
        let err = protocol
            .check_pow_for_headers(std::iter::once(&unmined_block_1))
            .expect_err("unmined block#1 must fail real PoW verification");
        assert_eq!(err.code(), StatusCode::InvalidNonce);
        assert!(
            err.to_string().contains("nonce"),
            "expected nonce error context, got: {err}"
        );
    }
}
