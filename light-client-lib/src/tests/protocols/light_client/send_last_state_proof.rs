use std::{cmp, sync::Arc};

use ckb_network::{bytes::Bytes, CKBProtocolHandler, PeerIndex, SupportProtocols};
use ckb_types::{
    core::BlockNumber, packed, prelude::*, utilities::merkle_mountain_range::VerifiableHeader,
    H256, U256,
};
use log::debug;

use crate::{
    protocols::{
        light_client::prelude::*, LastState, LightClientProtocol, ProveRequest, ProveState,
        StatusCode,
    },
    storage::LightClientStorage,
    tests::{
        prelude::*,
        utils::{setup, MockChain, MockNetworkContext, MockRunningChain},
    },
};

fn sampling_between(start_number: BlockNumber, boundary_number: BlockNumber) -> Vec<BlockNumber> {
    let mut sampled_numbers = Vec::new();
    let mut diff = 1;
    let mut sampled_number = boundary_number;
    while sampled_number >= start_number + diff {
        sampled_number -= diff;
        sampled_numbers.push(sampled_number);
        diff += 1;
    }
    let sampled_numbers = sampled_numbers.into_iter().rev().collect::<Vec<_>>();
    assert!(!sampled_numbers.is_empty());
    sampled_numbers
}

fn replacement_work_proof(
    chain: &MockRunningChain,
    request: &packed::GetLastStateProof,
    last_header: &packed::VerifiableHeader,
    omit_first_sample: bool,
) -> packed::LightClientMessage {
    replacement_work_proof_with_mmr_numbers(chain, request, last_header, omit_first_sample, None)
}

fn replacement_work_proof_with_mmr_numbers(
    chain: &MockRunningChain,
    request: &packed::GetLastStateProof,
    last_header: &packed::VerifiableHeader,
    omit_first_sample: bool,
    mmr_numbers: Option<&[BlockNumber]>,
) -> packed::LightClientMessage {
    let snapshot = chain.shared().snapshot();
    let last_header_entity: VerifiableHeader = last_header.clone().into();
    let last_number = last_header_entity.header().number();
    let last_n_blocks: BlockNumber = request.last_n_blocks().unpack();
    let first_last_n_number = if last_number > last_n_blocks {
        last_number - last_n_blocks
    } else {
        1
    };
    let first_last_n_difficulty = snapshot
        .get_total_difficulty_by_number(first_last_n_number)
        .expect("first recent header has accumulated difficulty");
    let mut sampled_numbers = request
        .difficulties()
        .into_iter()
        .map(|item| item.unpack())
        .take_while(|difficulty: &U256| difficulty < &first_last_n_difficulty)
        .map(|difficulty| {
            (0..first_last_n_number)
                .find(|number| {
                    let parent = if *number == 0 {
                        U256::zero()
                    } else {
                        snapshot
                            .get_total_difficulty_by_number(*number - 1)
                            .expect("parent difficulty exists")
                    };
                    let current = snapshot
                        .get_total_difficulty_by_number(*number)
                        .expect("block difficulty exists");
                    parent < difficulty && difficulty <= current
                })
                .unwrap_or_else(|| {
                    panic!(
                        "sampled difficulty {difficulty} below last-n boundary {first_last_n_difficulty} has no replacement-history block before height {first_last_n_number}"
                    )
                })
        })
        .collect::<Vec<_>>();
    sampled_numbers.sort_unstable();
    sampled_numbers.dedup();
    if omit_first_sample {
        assert!(!sampled_numbers.is_empty(), "request includes sampled work");
        sampled_numbers.remove(0);
    }

    let mut numbers = Vec::new();
    if request.difficulties().is_empty() && last_number <= last_n_blocks {
        numbers.push(0);
    }
    numbers.extend(sampled_numbers);
    numbers.extend(first_last_n_number..last_number);
    let headers = numbers
        .iter()
        .map(|number| {
            snapshot
                .get_verifiable_header_by_number(*number)
                .expect("replacement header exists")
        })
        .collect::<Vec<_>>();
    let proof = chain.build_proof_by_numbers(last_number, mmr_numbers.unwrap_or(&numbers));
    let content = packed::SendLastStateProof::new_builder()
        .last_header(last_header.clone())
        .proof(proof)
        .headers(headers.pack())
        .build();
    packed::LightClientMessage::new_builder()
        .set(content)
        .build()
}

#[tokio::test]
async fn peer_state_is_not_found() {
    let chain = MockChain::new_with_dummy_pow("test-light-client");
    let nc = MockNetworkContext::new(SupportProtocols::LightClient);

    let peers = chain.create_peers();
    let mut protocol = chain.create_light_client_protocol(peers);

    let data = {
        let content = packed::SendLastStateProof::new_builder().build();
        packed::LightClientMessage::new_builder()
            .set(content)
            .build()
    }
    .as_bytes();

    let peer_index = PeerIndex::new(1);
    protocol.received(nc.context(), peer_index, data).await;

    assert!(nc.banned_since(peer_index, StatusCode::PeerIsNotFound));
}

#[tokio::test]
async fn no_matched_request() {
    let chain = MockChain::new_with_dummy_pow("test-light-client");
    let nc = MockNetworkContext::new(SupportProtocols::LightClient);

    let peer_index = PeerIndex::new(1);
    let peers = {
        let peers = chain.create_peers();
        peers.add_peer(peer_index);
        peers.request_last_state(peer_index).unwrap();
        peers
    };
    let mut protocol = chain.create_light_client_protocol(peers);

    let data = {
        let content = packed::SendLastStateProof::new_builder().build();
        packed::LightClientMessage::new_builder()
            .set(content)
            .build()
    }
    .as_bytes();

    protocol.received(nc.context(), peer_index, data).await;

    assert!(nc.not_banned(peer_index));

    let peer_state = protocol
        .get_peer_state(&peer_index)
        .expect("has peer state");
    assert!(peer_state.get_prove_state().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn update_last_state() {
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

    let mut num = 12;
    chain.mine_to(12 + 2);

    let snapshot = chain.shared().snapshot();

    // Setup the test fixture.
    {
        let peer_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state");
        let prove_request = {
            let last_header: VerifiableHeader = snapshot
                .get_verifiable_header_by_number(num)
                .expect("block stored")
                .into();
            let content = protocol
                .build_prove_request_content(&peer_state, &last_header)
                .await
                .expect("build prove request content");
            let last_state = LastState::new(last_header);
            protocol
                .peers()
                .update_last_state(peer_index, last_state.clone())
                .unwrap();
            ProveRequest::new(last_state, content)
        };
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();
    }

    num += 2;

    // Run the test.
    {
        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let last_hash = last_header.header().calc_header_hash();
        let data = {
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header)
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        assert!(nc.sent_messages().borrow().is_empty());

        protocol.received(nc.context(), peer_index, data).await;

        assert!(nc.not_banned(peer_index));

        assert_eq!(nc.sent_messages().borrow().len(), 1);

        let data = &nc.sent_messages().borrow()[0].2;
        let message = packed::LightClientMessageReader::new_unchecked(data);
        let content = if let packed::LightClientMessageUnionReader::GetLastStateProof(content) =
            message.to_enum()
        {
            content
        } else {
            panic!("unexpected message");
        };
        assert_eq!(content.last_hash().as_slice(), last_hash.as_slice());
    }
}

fn header_with_overflowing_total_difficulty(
    base: packed::VerifiableHeader,
) -> packed::VerifiableHeader {
    base.as_builder()
        .parent_chain_root(
            packed::HeaderDigest::new_builder()
                .total_difficulty(U256::max_value().pack())
                .build(),
        )
        .build()
}

#[tokio::test(flavor = "multi_thread")]
async fn reject_last_header_with_overflowing_total_difficulty() {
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

    let num = 12;
    chain.mine_to(num + 2);
    let snapshot = chain.shared().snapshot();

    // Set up an outstanding GetLastStateProof request for a real header.
    {
        let peer_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state");
        let prove_request = {
            let last_header: VerifiableHeader = snapshot
                .get_verifiable_header_by_number(num)
                .expect("block stored")
                .into();
            let content = protocol
                .build_prove_request_content(&peer_state, &last_header)
                .await
                .expect("build prove request content");
            let last_state = LastState::new(last_header);
            protocol
                .peers()
                .update_last_state(peer_index, last_state.clone())
                .unwrap();
            ProveRequest::new(last_state, content)
        };
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();
    }

    let last_header = header_with_overflowing_total_difficulty(
        snapshot
            .get_verifiable_header_by_number(1)
            .expect("block stored"),
    );
    let data = {
        let content = packed::SendLastStateProof::new_builder()
            .last_header(last_header)
            .build();
        packed::LightClientMessage::new_builder()
            .set(content)
            .build()
    }
    .as_bytes();

    protocol.received(nc.context(), peer_index, data).await;

    assert!(nc.banned_since(peer_index, StatusCode::InvalidTotalDifficulty));
}

#[tokio::test(flavor = "multi_thread")]
async fn reject_same_last_header_with_overwritten_total_difficulty() {
    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let nc = MockNetworkContext::new(SupportProtocols::LightClient);

    let peer_index = PeerIndex::new(1);
    let peers = chain.create_peers();
    peers.add_peer(peer_index);
    let mut protocol = chain.create_light_client_protocol(peers);

    chain.mine_to(3);
    let snapshot = chain.shared().snapshot();

    let outstanding_header = snapshot
        .get_verifiable_header_by_number(1)
        .expect("block stored");
    {
        let last_header: VerifiableHeader = outstanding_header.clone().into();
        let last_state = LastState::new(last_header);
        let prove_request = ProveRequest::new(last_state, Default::default());
        protocol
            .peers()
            .mock_prove_request(peer_index, prove_request)
            .unwrap();
    }

    let last_header = header_with_overflowing_total_difficulty(outstanding_header.clone());
    let data = {
        let content = packed::SendLastStateProof::new_builder()
            .last_header(last_header)
            .build();
        packed::LightClientMessage::new_builder()
            .set(content)
            .build()
    }
    .as_bytes();

    protocol.received(nc.context(), peer_index, data).await;

    assert!(nc.banned_since(peer_index, StatusCode::InvalidTotalDifficulty));
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_proof() {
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

    let mut num = 12;
    chain.mine_to(12 + 2);

    let snapshot = chain.shared().snapshot();

    // Setup the test fixture.
    {
        let peer_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state");
        let prove_request = {
            let last_header: VerifiableHeader = snapshot
                .get_verifiable_header_by_number(num)
                .expect("block stored")
                .into();
            let content = protocol
                .build_prove_request_content(&peer_state, &last_header)
                .await
                .expect("build prove request content");
            let last_state = LastState::new(last_header);
            protocol
                .peers()
                .update_last_state(peer_index, last_state.clone())
                .unwrap();
            ProveRequest::new(last_state, content)
        };
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();
    }

    num += 2;

    // Run the test.
    {
        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let data = {
            let item = packed::HeaderDigest::default();
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header)
                .proof(vec![item].pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        assert!(nc.sent_messages().borrow().is_empty());

        protocol.received(nc.context(), peer_index, data).await;

        assert!(nc.not_banned(peer_index));
        assert!(nc.sent_messages().borrow().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn headers_should_be_sorted() {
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

    let num = 20;
    chain.mine_to(20);

    let snapshot = chain.shared().snapshot();

    // Setup the test fixture.
    {
        let prove_request = {
            let last_header: VerifiableHeader = snapshot
                .get_verifiable_header_by_number(num)
                .expect("block stored")
                .into();
            let content = {
                let genesis_block = chain.consensus().genesis_block();
                packed::GetLastStateProof::new_builder()
                    .last_hash(last_header.header().hash())
                    .start_hash(genesis_block.hash())
                    .start_number(genesis_block.number())
                    .last_n_blocks(protocol.last_n_blocks())
                    .difficulty_boundary(U256::zero().pack())
                    .build()
            };
            let last_state = LastState::new(last_header);
            protocol
                .peers()
                .update_last_state(peer_index, last_state.clone())
                .unwrap();
            ProveRequest::new(last_state, content)
        };
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();
    }

    // Run the test.
    {
        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let data = {
            let item = packed::HeaderDigest::default();
            let headers = (1..num)
                .map(|mut n| {
                    if n == 1 {
                        n = num / 2;
                    } else if n == num / 2 {
                        n = 1;
                    }
                    snapshot
                        .get_verifiable_header_by_number(n)
                        .expect("block stored")
                })
                .collect::<Vec<_>>();
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header)
                .proof(vec![item].pack())
                .headers(headers.pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        protocol.received(nc.context(), peer_index, data).await;

        assert!(nc.banned_since(peer_index, StatusCode::MalformedProtocolMessage));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn valid_proof_with_boundary_not_in_last_n() {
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
    protocol.set_last_n_blocks(3);

    let num = 20;
    chain.mine_to(20);

    let snapshot = chain.shared().snapshot();

    let sampled_numbers = vec![3, 7, 11, 18];
    let boundary_number = num - protocol.last_n_blocks() - 2;

    // Setup the test fixture.
    {
        let prove_request = chain.build_prove_request(
            0,
            num,
            &sampled_numbers,
            boundary_number,
            protocol.last_n_blocks(),
        );
        let last_state = LastState::new(prove_request.get_last_header().to_owned());
        protocol
            .peers()
            .update_last_state(peer_index, last_state)
            .unwrap();
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();
    }

    // Run the test.
    {
        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let data = {
            let first_last_n_number = cmp::min(boundary_number, num - protocol.last_n_blocks());
            let headers = sampled_numbers
                .iter()
                .map(|n| *n as BlockNumber)
                .filter(|n| *n < first_last_n_number)
                .chain(first_last_n_number..num)
                .map(|n| {
                    snapshot
                        .get_verifiable_header_by_number(n)
                        .expect("block stored")
                })
                .collect::<Vec<_>>();
            let proof = {
                let last_number: BlockNumber = last_header.header().raw().number().unpack();
                let numbers = headers
                    .iter()
                    .map(|header| header.header().raw().number().unpack())
                    .collect::<Vec<BlockNumber>>();
                chain.build_proof_by_numbers(last_number, &numbers)
            };
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header.clone())
                .proof(proof)
                .headers(headers.pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        protocol.received(nc.context(), peer_index, data).await;

        assert!(nc.not_banned(peer_index));

        let prove_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state")
            .get_prove_state()
            .expect("has prove state")
            .to_owned();
        let last_header: VerifiableHeader = last_header.into();
        assert!(prove_state.is_same_as(&last_header));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn valid_proof_with_boundary_in_last_n() {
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
    protocol.set_last_n_blocks(3);

    let num = 20;
    chain.mine_to(20);

    let snapshot = chain.shared().snapshot();

    let sampled_numbers = vec![3, 7, 11, 18];
    let boundary_number = num - protocol.last_n_blocks() + 1;

    // Setup the test fixture.
    {
        let prove_request = chain.build_prove_request(
            0,
            num,
            &sampled_numbers,
            boundary_number,
            protocol.last_n_blocks(),
        );
        let last_state = LastState::new(prove_request.get_last_header().to_owned());
        protocol
            .peers()
            .update_last_state(peer_index, last_state)
            .unwrap();
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();
    }

    // Run the test.
    {
        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let data = {
            let first_last_n_number = cmp::min(boundary_number, num - protocol.last_n_blocks());
            let headers = sampled_numbers
                .iter()
                .map(|n| *n as BlockNumber)
                .filter(|n| *n < first_last_n_number)
                .chain(first_last_n_number..num)
                .map(|n| {
                    snapshot
                        .get_verifiable_header_by_number(n)
                        .expect("block stored")
                })
                .collect::<Vec<_>>();
            let proof = {
                let last_number: BlockNumber = last_header.header().raw().number().unpack();
                let numbers = headers
                    .iter()
                    .map(|header| header.header().raw().number().unpack())
                    .collect::<Vec<BlockNumber>>();
                chain.build_proof_by_numbers(last_number, &numbers)
            };
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header.clone())
                .proof(proof)
                .headers(headers.pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        protocol.received(nc.context(), peer_index, data).await;

        assert!(nc.not_banned(peer_index));

        let prove_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state")
            .get_prove_state()
            .expect("has prove state")
            .to_owned();
        let last_header: VerifiableHeader = last_header.into();
        assert!(prove_state.is_same_as(&last_header));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn valid_proof_with_no_matched_sample() {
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
    protocol.set_last_n_blocks(3);

    let num = 20;
    chain.mine_to(20);

    let snapshot = chain.shared().snapshot();

    let sampled_numbers = vec![3, 7, 11];
    let boundary_number = num - protocol.last_n_blocks() + 1;
    let first_last_n_number = cmp::min(boundary_number, num - protocol.last_n_blocks());

    // Setup the test fixture.
    {
        let prove_request = {
            let last_header: VerifiableHeader = snapshot
                .get_verifiable_header_by_number(num)
                .expect("block stored")
                .into();
            let content = {
                let start_header = snapshot.get_header_by_number(0).expect("block stored");
                let difficulties = {
                    let u256_one = &U256::from(1u64);
                    let total_diffs = (0..num)
                        .map(|num| snapshot.get_total_difficulty_by_number(num).unwrap())
                        .collect::<Vec<_>>();
                    let mut difficulties = Vec::new();
                    for n in &sampled_numbers {
                        let n = *n as usize;
                        difficulties.push(&total_diffs[n - 1] + u256_one);
                        difficulties.push(&total_diffs[n] - u256_one);
                        difficulties.push(total_diffs[n].to_owned());
                    }
                    let last_not_sampled_number = first_last_n_number as usize - 1;
                    difficulties.push(&total_diffs[last_not_sampled_number] + u256_one);
                    difficulties.sort();
                    difficulties.dedup();
                    difficulties.into_iter().map(|diff| diff.pack())
                };
                let difficulty_boundary = snapshot
                    .get_total_difficulty_by_number(boundary_number)
                    .unwrap();
                packed::GetLastStateProof::new_builder()
                    .last_hash(last_header.header().hash())
                    .start_hash(start_header.hash())
                    .start_number(start_header.number())
                    .last_n_blocks(protocol.last_n_blocks())
                    .difficulty_boundary(difficulty_boundary.pack())
                    .difficulties(difficulties.pack())
                    .build()
            };
            let last_state = LastState::new(last_header);
            ProveRequest::new(last_state, content)
        };
        let last_state = LastState::new(prove_request.get_last_header().to_owned());
        protocol
            .peers()
            .update_last_state(peer_index, last_state)
            .unwrap();
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();
    }

    // Run the test.
    {
        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let data = {
            let headers = sampled_numbers
                .iter()
                .map(|n| *n as BlockNumber)
                .filter(|n| *n < first_last_n_number)
                .chain(first_last_n_number..num)
                .map(|n| {
                    snapshot
                        .get_verifiable_header_by_number(n)
                        .expect("block stored")
                })
                .collect::<Vec<_>>();
            let proof = {
                let last_number: BlockNumber = last_header.header().raw().number().unpack();
                let numbers = headers
                    .iter()
                    .map(|header| header.header().raw().number().unpack())
                    .collect::<Vec<BlockNumber>>();
                chain.build_proof_by_numbers(last_number, &numbers)
            };
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header.clone())
                .proof(proof)
                .headers(headers.pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        protocol.received(nc.context(), peer_index, data).await;

        assert!(nc.not_banned(peer_index));

        let prove_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state")
            .get_prove_state()
            .expect("has prove state")
            .to_owned();
        let last_header: VerifiableHeader = last_header.into();
        assert!(prove_state.is_same_as(&last_header));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn valid_proof_with_prove_state() {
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
    protocol.set_last_n_blocks(3);

    let num = 30;
    chain.mine_to(30);

    let snapshot = chain.shared().snapshot();

    let prev_last_number = 15;
    let prev_sampled_numbers = vec![3, 4, 7, 10];
    let sampled_numbers = vec![17, 20, 22, 25, 28];
    let boundary_number = num - protocol.last_n_blocks() + 1;

    // Setup the test fixture.
    {
        let prev_boundary_number = prev_last_number - protocol.last_n_blocks() + 1;
        let prev_prove_request = chain.build_prove_request(
            0,
            prev_last_number,
            &prev_sampled_numbers,
            prev_boundary_number,
            protocol.last_n_blocks(),
        );
        let prev_last_state = LastState::new(prev_prove_request.get_last_header().to_owned());
        protocol
            .peers()
            .update_last_state(peer_index, prev_last_state)
            .unwrap();
        protocol
            .peers()
            .update_prove_request(peer_index, prev_prove_request.clone())
            .unwrap();
        let prove_state = {
            let prev_last_n_blocks_start_number = if prev_last_number > protocol.last_n_blocks() + 1
            {
                prev_last_number - protocol.last_n_blocks()
            } else {
                1
            };
            let last_n_headers = (prev_last_n_blocks_start_number..prev_last_number)
                .map(|num| snapshot.get_header_by_number(num).expect("block stored"))
                .collect::<Vec<_>>();
            let mut state =
                ProveState::new_from_request(prev_prove_request, Vec::new(), last_n_headers);
            let genesis = snapshot.get_header_by_number(0).expect("genesis header");
            state.work_anchor = Some((0, genesis.hash()));
            state.proved_headers.push(genesis);
            state
        };
        protocol
            .commit_prove_state(peer_index, prove_state)
            .await
            .unwrap();
        let prove_request = chain.build_prove_request(
            prev_last_number,
            num,
            &sampled_numbers,
            boundary_number,
            protocol.last_n_blocks(),
        );
        let last_state = LastState::new(prove_request.get_last_header().to_owned());
        protocol
            .peers()
            .update_last_state(peer_index, last_state)
            .unwrap();
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();
    }

    // Run the test.
    {
        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let data = {
            let first_last_n_number = cmp::min(boundary_number, num - protocol.last_n_blocks());
            let headers = sampled_numbers
                .iter()
                .map(|n| *n as BlockNumber)
                .filter(|n| *n < first_last_n_number)
                .chain(first_last_n_number..num)
                .map(|n| {
                    snapshot
                        .get_verifiable_header_by_number(n)
                        .expect("block stored")
                })
                .collect::<Vec<_>>();
            let proof = {
                let last_number: BlockNumber = last_header.header().raw().number().unpack();
                let numbers = headers
                    .iter()
                    .map(|header| header.header().raw().number().unpack())
                    .collect::<Vec<BlockNumber>>();
                chain.build_proof_by_numbers(last_number, &numbers)
            };
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header.clone())
                .proof(proof)
                .headers(headers.pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        protocol.received(nc.context(), peer_index, data).await;
        if let Some(request) = protocol
            .get_peer(&peer_index)
            .unwrap()
            .get_blocks_proof_request()
        {
            let previous_hash = snapshot
                .get_header_by_number(prev_last_number)
                .unwrap()
                .hash();
            assert_eq!(request.last_hash(), last_header.header().calc_header_hash());
            assert_eq!(request.block_hashes(), vec![previous_hash.unpack()]);
            let previous = snapshot.get_block_by_number(prev_last_number).unwrap();
            let bridge = packed::SendBlocksProofV1::new_builder()
                .last_header(last_header.clone())
                .proof(chain.build_proof_by_numbers(num, &[prev_last_number]))
                .headers(vec![previous.header().data()].pack())
                .blocks_uncles_hash(vec![previous.calc_uncles_hash()].pack())
                .blocks_extension(vec![packed::BytesOpt::new_builder()
                    .set(previous.extension())
                    .build()])
                .build();
            protocol
                .received(
                    nc.context(),
                    peer_index,
                    packed::LightClientMessage::new_builder()
                        .set(bridge)
                        .build()
                        .as_bytes(),
                )
                .await;
        }

        assert!(nc.not_banned(peer_index));

        let prove_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state")
            .get_prove_state()
            .expect("has prove state")
            .to_owned();
        let last_header: VerifiableHeader = last_header.into();
        assert!(prove_state.is_same_as(&last_header));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn valid_proof_with_reorg_blocks() {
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
    protocol.set_last_n_blocks(3);

    let num = 30;
    chain.mine_to(30);

    let snapshot = chain.shared().snapshot();

    let prev_last_number = 15;
    let prev_sampled_numbers = vec![3, 4, 7, 10];
    let sampled_numbers = vec![17, 20, 22, 25, 28];
    let boundary_number = num - protocol.last_n_blocks() + 1;

    // Setup the test fixture.
    {
        let prev_boundary_number = prev_last_number - protocol.last_n_blocks() + 1;
        let prev_prove_request = chain.build_prove_request(
            0,
            prev_last_number,
            &prev_sampled_numbers,
            prev_boundary_number,
            protocol.last_n_blocks(),
        );
        let prev_last_state = LastState::new(prev_prove_request.get_last_header().to_owned());
        protocol
            .peers()
            .update_last_state(peer_index, prev_last_state)
            .unwrap();
        protocol
            .peers()
            .update_prove_request(peer_index, prev_prove_request.clone())
            .unwrap();
        let prove_state = {
            let prev_last_n_blocks_start_number = if prev_last_number > protocol.last_n_blocks() + 1
            {
                prev_last_number - protocol.last_n_blocks()
            } else {
                1
            };
            let last_n_headers = (prev_last_n_blocks_start_number..prev_last_number)
                .map(|num| snapshot.get_header_by_number(num).expect("block stored"))
                .collect::<Vec<_>>();
            ProveState::new_from_request(prev_prove_request, Vec::new(), last_n_headers)
        };
        protocol
            .commit_prove_state(peer_index, prove_state)
            .await
            .unwrap();
        let prove_request = chain.build_prove_request(
            prev_last_number,
            num,
            &sampled_numbers,
            boundary_number,
            protocol.last_n_blocks(),
        );
        protocol
            .peers()
            .mock_prove_request(peer_index, prove_request)
            .unwrap();
    }

    // Run the test.
    {
        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let data = {
            let reorg_start_number = if prev_last_number > protocol.last_n_blocks() + 1 {
                prev_last_number - protocol.last_n_blocks()
            } else {
                1
            };
            let first_last_n_number = cmp::min(boundary_number, num - protocol.last_n_blocks());
            let headers = (reorg_start_number..prev_last_number)
                .chain(
                    sampled_numbers
                        .iter()
                        .map(|n| *n as BlockNumber)
                        .filter(|n| *n < first_last_n_number),
                )
                .chain(first_last_n_number..num)
                .map(|n| {
                    snapshot
                        .get_verifiable_header_by_number(n)
                        .expect("block stored")
                })
                .collect::<Vec<_>>();
            let proof = {
                let last_number: BlockNumber = last_header.header().raw().number().unpack();
                let numbers = headers
                    .iter()
                    .map(|header| header.header().raw().number().unpack())
                    .collect::<Vec<BlockNumber>>();
                chain.build_proof_by_numbers(last_number, &numbers)
            };
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header.clone())
                .proof(proof)
                .headers(headers.pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        protocol.received(nc.context(), peer_index, data).await;

        assert!(nc.not_banned(peer_index));

        let prove_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state")
            .get_prove_state()
            .expect("has prove state")
            .to_owned();
        let last_header: VerifiableHeader = last_header.into();
        assert!(!prove_state.get_reorg_last_headers().is_empty());
        assert!(prove_state.is_same_as(&last_header));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn valid_proof_with_the_genesis_block() {
    test_parent_chain_root_for_the_genesis_block(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_parent_chain_root_for_the_genesis_block() {
    test_parent_chain_root_for_the_genesis_block(false).await;
}

async fn test_parent_chain_root_for_the_genesis_block(should_passed: bool) {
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
    protocol.set_mmr_activated_epoch(0);
    protocol.set_last_n_blocks(3);

    let num = 10;
    chain.mine_to(num + 1);

    let snapshot = chain.shared().snapshot();

    let sampled_numbers = vec![];
    let boundary_number = 0;

    // Setup the test fixture.
    {
        let prove_request = chain.build_prove_request(
            0,
            num,
            &sampled_numbers,
            boundary_number,
            protocol.last_n_blocks(),
        );
        let last_state = LastState::new(prove_request.get_last_header().to_owned());
        protocol
            .peers()
            .update_last_state(peer_index, last_state)
            .unwrap();
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();
    }

    // Run the test.
    {
        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let data = {
            let headers = (0..num)
                .map(|n| {
                    if !should_passed && n == num / 2 {
                        // Set a wrong parent chain root:
                        // - Use n's chain root as n's parent chain root
                        let parent_chain_root = snapshot
                            .chain_root_mmr(n)
                            .get_root()
                            .expect("has chain root");
                        snapshot
                            .get_verifiable_header_by_number(n)
                            .expect("block stored")
                            .as_builder()
                            .parent_chain_root(parent_chain_root)
                            .build()
                    } else {
                        snapshot
                            .get_verifiable_header_by_number(n)
                            .expect("block stored")
                    }
                })
                .collect::<Vec<_>>();
            let proof = {
                let last_number: BlockNumber = last_header.header().raw().number().unpack();
                let numbers = headers
                    .iter()
                    .map(|header| header.header().raw().number().unpack())
                    .collect::<Vec<BlockNumber>>();
                chain.build_proof_by_numbers(last_number, &numbers)
            };
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header.clone())
                .proof(proof)
                .headers(headers.pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        protocol.received(nc.context(), peer_index, data).await;

        if should_passed {
            assert!(nc.not_banned(peer_index));

            let prove_state = protocol
                .get_peer_state(&peer_index)
                .expect("has peer state")
                .get_prove_state()
                .expect("has prove state")
                .to_owned();
            let last_header: VerifiableHeader = last_header.into();
            assert!(prove_state.is_same_as(&last_header));
        } else {
            assert!(nc.banned_since(peer_index, StatusCode::InvalidChainRoot));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_parent_chain_root_for_non_genesis_blocks() {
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
    protocol.set_mmr_activated_epoch(0);
    protocol.set_last_n_blocks(3);

    let num = 2;
    chain.mine_to(num);

    let snapshot = chain.shared().snapshot();

    let sampled_numbers = vec![1];
    let boundary_number = 0;

    // Setup the test fixture.
    {
        let prove_request = chain.build_prove_request(
            0,
            num,
            &sampled_numbers,
            boundary_number,
            protocol.last_n_blocks(),
        );
        let last_state = LastState::new(prove_request.get_last_header().to_owned());
        protocol
            .peers()
            .update_last_state(peer_index, last_state)
            .unwrap();
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();
    }

    // Run the test.
    {
        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let data = {
            let headers = (0..num)
                .map(|n| {
                    if n == 1 {
                        snapshot
                            .get_verifiable_header_by_number(n)
                            .expect("block stored")
                            .as_builder()
                            .parent_chain_root(ckb_types::packed::HeaderDigest::default())
                            .build()
                    } else {
                        snapshot
                            .get_verifiable_header_by_number(n)
                            .expect("block stored")
                    }
                })
                .collect::<Vec<_>>();
            let proof = {
                let last_number: BlockNumber = last_header.header().raw().number().unpack();
                let numbers = headers
                    .iter()
                    .map(|header| header.header().raw().number().unpack())
                    .collect::<Vec<BlockNumber>>();
                chain.build_proof_by_numbers(last_number, &numbers)
            };
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header.clone())
                .proof(proof)
                .headers(headers.pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        protocol.received(nc.context(), peer_index, data).await;

        assert!(nc.banned_since(peer_index, StatusCode::InvalidChainRoot));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_proof() {
    let last_number = 20;
    let last_n_blocks = 3;
    let boundary_number = last_number - last_n_blocks + 1;
    let sampled_numbers = vec![3, 7, 11];
    let update_proof_numbers_func = |mut numbers: Vec<BlockNumber>| {
        numbers.remove(0);
        numbers
    };
    let param = TestParameter {
        last_number,
        boundary_number,
        last_n_blocks,
        sampled_numbers_opt: Some(sampled_numbers),
        update_proof_numbers_func_opt: Some(Box::new(update_proof_numbers_func)),
        result: StatusCode::InvalidProof,
        ..Default::default()
    };
    test_send_last_state_proof(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_headers() {
    let last_number = 20;
    let last_n_blocks = 3;
    let boundary_number = last_number - last_n_blocks - 2;
    let param = TestParameter {
        last_number,
        boundary_number,
        last_n_blocks,
        returned_sampled_numbers_opt: Some(Default::default()),
        returned_last_n_numbers_opt: Some(Default::default()),
        result: StatusCode::MalformedProtocolMessage,
        ..Default::default()
    };
    test_send_last_state_proof(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn samples_are_incorrect() {
    let last_number = 20;
    let last_n_blocks = 3;
    let boundary_number = last_number - last_n_blocks - 2;
    let sampled_numbers = vec![3, 7, 11];
    let returned_sampled_numbers = vec![3, 5, 11];
    let param = TestParameter {
        last_number,
        boundary_number,
        last_n_blocks,
        sampled_numbers_opt: Some(sampled_numbers),
        returned_sampled_numbers_opt: Some(returned_sampled_numbers),
        result: StatusCode::InvalidSamples,
        ..Default::default()
    };
    test_send_last_state_proof(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn samples_are_redundant() {
    let last_number = 20;
    let last_n_blocks = 3;
    let boundary_number = last_number - last_n_blocks - 2;
    let sampled_numbers = vec![3, 7, 11];
    let returned_sampled_numbers = vec![3, 5, 7, 11];
    let param = TestParameter {
        last_number,
        boundary_number,
        last_n_blocks,
        sampled_numbers_opt: Some(sampled_numbers),
        returned_sampled_numbers_opt: Some(returned_sampled_numbers),
        result: StatusCode::InvalidSamples,
        ..Default::default()
    };
    test_send_last_state_proof(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn samples_are_not_enough_case_1() {
    let last_number = 20;
    let last_n_blocks = 3;
    let boundary_number = last_number - last_n_blocks + 1;
    let sampled_numbers = vec![3, 7, 11];
    let returned_sampled_numbers = vec![3, 11];
    let param = TestParameter {
        last_number,
        boundary_number,
        last_n_blocks,
        sampled_numbers_opt: Some(sampled_numbers),
        returned_sampled_numbers_opt: Some(returned_sampled_numbers),
        result: StatusCode::InvalidSamples,
        ..Default::default()
    };
    test_send_last_state_proof(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn samples_are_not_enough_case_2() {
    let last_number = 20;
    let last_n_blocks = 3;
    let boundary_number = last_number - last_n_blocks - 2;
    let sampled_numbers = vec![3, 7, 11, 12, 13, 14];
    let returned_sampled_numbers = vec![3, 7, 11, 12, 13];
    let param = TestParameter {
        last_number,
        boundary_number,
        last_n_blocks,
        sampled_numbers_opt: Some(sampled_numbers),
        returned_sampled_numbers_opt: Some(returned_sampled_numbers),
        result: StatusCode::InvalidSamples,
        ..Default::default()
    };
    test_send_last_state_proof(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn last_n_headers_is_not_continuous() {
    let last_number = 20;
    let last_n_blocks = 3;
    let boundary_number = last_number - last_n_blocks - 2;
    let returned_last_n_numbers = (boundary_number..last_number)
        .filter(|n| *n != boundary_number + 1)
        .collect();
    let param = TestParameter {
        last_number,
        boundary_number,
        last_n_blocks,
        returned_last_n_numbers_opt: Some(returned_last_n_numbers),
        result: StatusCode::InvalidParentBlock,
        ..Default::default()
    };
    test_send_last_state_proof(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn last_n_headers_is_not_continuous_in_middle_when_no_samples() {
    let last_number = 20;
    let last_n_blocks = 3;
    let boundary_number = last_number - last_n_blocks - 2;
    let returned_last_n_numbers = (boundary_number..last_number)
        .filter(|n| *n != boundary_number + 1)
        .collect();
    let param = TestParameter {
        last_number,
        boundary_number,
        last_n_blocks,
        returned_last_n_numbers_opt: Some(returned_last_n_numbers),
        result: StatusCode::InvalidParentBlock,
        ..Default::default()
    };
    test_send_last_state_proof(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn last_n_headers_is_not_continuous_with_start_when_no_samples() {
    let last_number = 20;
    let last_n_blocks = 3;
    let boundary_number = last_number - last_n_blocks - 2;
    let returned_last_n_numbers = ((boundary_number + 1)..last_number).collect();
    let param = TestParameter {
        last_number,
        boundary_number,
        last_n_blocks,
        returned_sampled_numbers_opt: Some(Default::default()),
        returned_last_n_numbers_opt: Some(returned_last_n_numbers),
        result: StatusCode::MalformedProtocolMessage,
        ..Default::default()
    };
    test_send_last_state_proof(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn last_n_headers_is_not_continuous_with_last_when_no_samples() {
    let last_number = 20;
    let last_n_blocks = 3;
    let boundary_number = last_number - last_n_blocks - 2;
    let returned_last_n_numbers = (boundary_number..(last_number - 1)).collect();
    let param = TestParameter {
        last_number,
        boundary_number,
        last_n_blocks,
        returned_sampled_numbers_opt: Some(Default::default()),
        returned_last_n_numbers_opt: Some(returned_last_n_numbers),
        result: StatusCode::MalformedProtocolMessage,
        ..Default::default()
    };
    test_send_last_state_proof(param).await;
}

#[derive(Default)]
struct TestParameter {
    last_number: BlockNumber,
    boundary_number: BlockNumber,
    last_n_blocks: BlockNumber,
    sampled_numbers_opt: Option<Vec<BlockNumber>>,
    returned_sampled_numbers_opt: Option<Vec<BlockNumber>>,
    returned_last_n_numbers_opt: Option<Vec<BlockNumber>>,
    expected_last_headers_count_opt: Option<BlockNumber>,
    update_proof_numbers_func_opt: Option<Box<dyn Fn(Vec<BlockNumber>) -> Vec<BlockNumber>>>,
    result: StatusCode,
}

async fn test_send_last_state_proof(param: TestParameter) {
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

    let last_n_blocks = param.last_n_blocks;
    protocol.set_last_n_blocks(last_n_blocks);

    let last_number = param.last_number;
    chain.mine_to(last_number);

    let boundary_number = param.boundary_number;
    let sampled_numbers = param
        .sampled_numbers_opt
        .unwrap_or_else(|| sampling_between(1, boundary_number));
    let returned_sampled_numbers = param
        .returned_sampled_numbers_opt
        .unwrap_or_else(|| sampled_numbers.clone());

    let snapshot = chain.shared().snapshot();

    // Setup the test fixture.
    {
        let prove_request = chain.build_prove_request(
            0,
            last_number,
            &sampled_numbers,
            boundary_number,
            last_n_blocks,
        );
        let last_state = LastState::new(prove_request.get_last_header().to_owned());
        protocol
            .peers()
            .update_last_state(peer_index, last_state)
            .unwrap();
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();
    }

    // Run the test.
    {
        let last_header = snapshot
            .get_verifiable_header_by_number(last_number)
            .expect("block stored");
        let data = {
            let first_last_n_number = cmp::min(boundary_number, last_number - last_n_blocks);
            let returned_last_n_numbers = param
                .returned_last_n_numbers_opt
                .unwrap_or_else(|| (first_last_n_number..last_number).collect());
            let headers = returned_sampled_numbers
                .iter()
                .map(|n| *n as BlockNumber)
                .filter(|n| *n < first_last_n_number)
                .chain(returned_last_n_numbers.into_iter())
                .map(|n| {
                    snapshot
                        .get_verifiable_header_by_number(n)
                        .expect("block stored")
                })
                .collect::<Vec<_>>();
            let proof = {
                let last_number: BlockNumber = last_header.header().raw().number().unpack();
                let numbers = {
                    let numbers = headers
                        .iter()
                        .map(|header| header.header().raw().number().unpack())
                        .collect::<Vec<BlockNumber>>();
                    if let Some(func) = param.update_proof_numbers_func_opt {
                        func(numbers)
                    } else {
                        numbers
                    }
                };
                chain.build_proof_by_numbers(last_number, &numbers)
            };
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header.clone())
                .proof(proof)
                .headers(headers.pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        protocol.received(nc.context(), peer_index, data).await;

        if param.result != StatusCode::OK {
            assert!(nc.banned_since(peer_index, param.result));
            return;
        }

        assert!(nc.not_banned(peer_index));

        let prove_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state")
            .get_prove_state()
            .expect("has prove state")
            .to_owned();
        let last_header: VerifiableHeader = last_header.into();
        assert!(prove_state.is_same_as(&last_header));
        let expected_last_headers_count = param
            .expected_last_headers_count_opt
            .unwrap_or(last_n_blocks) as usize;
        assert_eq!(
            prove_state.get_last_headers().len(),
            expected_last_headers_count
        );
        for pair in prove_state.get_last_headers().windows(2) {
            assert!(pair[0].is_parent_of(&pair[1]));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_blocks_is_less_than_last_n_blocks_case_1() {
    let param = ReorgTestParameter {
        last_number: 30,
        prev_last_number_opt: Some(5),
        rollback_blocks_count: 3,
        last_n_blocks: 10,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_blocks_is_less_than_last_n_blocks_case_2() {
    let param = ReorgTestParameter {
        last_number: 8,
        prev_last_number_opt: Some(5),
        rollback_blocks_count: 0,
        last_n_blocks: 10,
        expected_last_headers_count_opt: Some(7),
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_blocks_is_less_than_last_n_blocks_case_3() {
    let param = ReorgTestParameter {
        last_number: 8,
        prev_last_number_opt: Some(5),
        rollback_blocks_count: 3,
        last_n_blocks: 10,
        expected_last_headers_count_opt: Some(7),
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_blocks_is_less_than_last_n_blocks_case_4() {
    let param = ReorgTestParameter {
        last_number: 12,
        prev_last_number_opt: Some(8),
        rollback_blocks_count: 3,
        last_n_blocks: 10,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_blocks_is_less_than_last_n_blocks_case_5() {
    let param = ReorgTestParameter {
        last_number: 5,
        prev_last_number_opt: Some(1),
        rollback_blocks_count: 1,
        last_n_blocks: 10,
        expected_last_headers_count_opt: Some(4),
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_blocks_is_less_than_last_n_blocks_case_6() {
    let param = ReorgTestParameter {
        last_number: 2,
        prev_last_number_opt: Some(2),
        rollback_blocks_count: 0,
        last_n_blocks: 10,
        expected_last_headers_count_opt: Some(1),
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_blocks_is_not_continuous() {
    let reorg_blocks = vec![10, 11, 13, 14];
    let param = ReorgTestParameter {
        last_number: 30,
        prev_last_number_opt: Some(15),
        reorg_blocks_opt: Some(reorg_blocks),
        rollback_blocks_count: 3,
        last_n_blocks: 5,
        result: StatusCode::InvalidReorgHeaders,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_blocks_is_not_continuous_with_start() {
    let reorg_blocks = vec![11, 12, 13, 14, 15];
    let param = ReorgTestParameter {
        last_number: 30,
        prev_last_number_opt: Some(15),
        reorg_blocks_opt: Some(reorg_blocks),
        rollback_blocks_count: 3,
        last_n_blocks: 5,
        result: StatusCode::InvalidReorgHeaders,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_blocks_is_not_continuous_with_last() {
    let reorg_blocks = vec![9, 10, 11, 12, 13];
    let param = ReorgTestParameter {
        last_number: 30,
        prev_last_number_opt: Some(15),
        reorg_blocks_opt: Some(reorg_blocks),
        rollback_blocks_count: 3,
        last_n_blocks: 5,
        result: StatusCode::InvalidReorgHeaders,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

// No fork but reorg headers are sent.
//
// Since the light client only has a hash of the start header,
// the light client couldn't distinguish whether the reorg is required,
// so the light client just accept these reorg headers.
#[tokio::test(flavor = "multi_thread")]
async fn reorg_rollback_0_blocks() {
    let param = ReorgTestParameter {
        last_number: 30,
        rollback_blocks_count: 0,
        last_n_blocks: 5,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

// Only the last header is changed.
#[tokio::test(flavor = "multi_thread")]
async fn reorg_rollback_1_blocks() {
    let param = ReorgTestParameter {
        last_number: 30,
        rollback_blocks_count: 1,
        last_n_blocks: 5,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_rollback_2_blocks() {
    let param = ReorgTestParameter {
        last_number: 30,
        rollback_blocks_count: 2,
        last_n_blocks: 5,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_rollback_3_blocks() {
    let param = ReorgTestParameter {
        last_number: 30,
        rollback_blocks_count: 3,
        last_n_blocks: 5,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_rollback_4_blocks() {
    let param = ReorgTestParameter {
        last_number: 30,
        rollback_blocks_count: 4,
        last_n_blocks: 5,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_rollback_5_blocks() {
    let param = ReorgTestParameter {
        last_number: 30,
        rollback_blocks_count: 5,
        last_n_blocks: 5,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_rollback_after_restart_and_last_n_blocks_is_not_enough() {
    let param = ReorgTestParameter {
        last_number: 30,
        rollback_blocks_count: 3,
        last_n_blocks: 20,
        restart: true,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_detect_long_fork_turn_1() {
    let param = ReorgTestParameter {
        last_number: 30,
        rollback_blocks_count: 6,
        last_n_blocks: 5,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reorg_detect_long_fork_turn_2() {
    let param = ReorgTestParameter {
        last_number: 30,
        rollback_blocks_count: 6,
        last_n_blocks: 5,
        long_fork_detected: true,
        ..Default::default()
    };
    test_with_reorg_blocks(param).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn committed_transfer_is_revoked_after_a_verified_fork() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 48,
        prev_last_number_opt: Some(24),
        rollback_blocks_count: 4,
        last_n_blocks: 5,
        observe_transfer: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn proved_replacement_header_cannot_relabel_a_detached_transfer() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 48,
        prev_last_number_opt: Some(24),
        rollback_blocks_count: 4,
        last_n_blocks: 5,
        observe_transfer: true,
        prove_replacement_header: true,
        ..Default::default()
    })
    .await;
}

#[derive(Default)]
struct ReorgTestParameter {
    investigation_linear: bool,
    investigation_bounded_continuity: bool,
    investigation_positive_genesis: bool,
    investigation_include_previous_height_sample: bool,
    investigation_incomplete_recovery_proof: bool,
    investigation_genesis_inclusion_only: bool,
    investigation_full_genesis_recovery: bool,
    investigation_retry_exhaustion: bool,
    investigation_retry_send_failure: bool,
    investigation_invalid_genesis_mmr: bool,
    investigation_obsolete_genesis_response: bool,
    require_overlap_recheck: bool,
    last_number: BlockNumber,
    prev_last_number_opt: Option<BlockNumber>,
    earliest_matched_number_opt: Option<BlockNumber>,
    reorg_blocks_opt: Option<Vec<BlockNumber>>,
    rollback_blocks_count: BlockNumber,
    last_n_blocks: BlockNumber,
    long_fork_detected: bool,
    observe_transfer: bool,
    prove_replacement_header: bool,
    expected_last_headers_count_opt: Option<BlockNumber>,
    result: StatusCode,
    // Mock "restart" state: after restart, the first received "last state" is on a forked chain.
    restart: bool,
}

async fn test_with_reorg_blocks(param: ReorgTestParameter) {
    setup();

    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let nc = MockNetworkContext::new(SupportProtocols::LightClient);

    let peer_index = PeerIndex::new(1);
    let downloading_matched_block = H256(rand::random());
    let peers = {
        let peers = chain.create_peers();
        peers.add_peer(peer_index);
        peers.request_last_state(peer_index).unwrap();
        peers
            .matched_blocks()
            .write()
            .await
            .insert(downloading_matched_block.clone(), (false, None));
        peers
    };
    let mut protocol = chain.create_light_client_protocol(Arc::clone(&peers));

    let last_n_blocks = param.last_n_blocks;
    protocol.set_last_n_blocks(last_n_blocks);

    let storage = chain.client_storage();

    let last_number = param.last_number;
    let observed_tip = param.prev_last_number_opt.unwrap_or(last_number / 2);
    let mut transfer = None;
    {
        chain.mine_to_with(last_number, |block| {
            let block_number: u64 = block.header().raw().number().unpack();
            let mut builder = block.as_advanced_builder().timestamp(100 + block_number);
            if param.observe_transfer && block_number == observed_tip - 3 {
                let tx = chain.get_cellbase_as_input(13);
                builder = builder.proposal(tx.proposal_short_id());
                transfer = Some(tx);
            } else if param.observe_transfer && block_number == observed_tip - 1 {
                builder = builder.transaction(transfer.as_ref().unwrap().clone());
            }
            builder.build()
        });
        assert_eq!(chain.shared().snapshot().tip_number(), last_number);
    }

    let prev_last_number = param.prev_last_number_opt.unwrap_or(last_number / 2);
    assert!(prev_last_number >= 1);
    let boundary_number = if last_number > last_n_blocks + 1 {
        let boundary_number = last_number - last_n_blocks + 1;
        if boundary_number > prev_last_number {
            boundary_number
        } else {
            prev_last_number
        }
    } else {
        1
    };
    let mut sampled_numbers = if boundary_number == 1 || prev_last_number >= boundary_number {
        Default::default()
    } else {
        sampling_between(prev_last_number, boundary_number)
    };
    if param.investigation_include_previous_height_sample {
        sampled_numbers.push(prev_last_number);
        sampled_numbers.sort_unstable();
        sampled_numbers.dedup();
    }
    let rollback_blocks_count = param.rollback_blocks_count;
    let earliest_matched_number = param.earliest_matched_number_opt.unwrap_or_else(|| {
        if prev_last_number > rollback_blocks_count + 1 {
            prev_last_number - rollback_blocks_count
        } else {
            1
        }
    });
    assert!(prev_last_number >= earliest_matched_number);

    // Setup the client data.
    {
        let snapshot = chain.shared().snapshot();
        let prev_boundary_number = if prev_last_number > last_n_blocks + 1 {
            prev_last_number - last_n_blocks + 1
        } else {
            1
        };
        let prev_sampled_numbers = if prev_boundary_number == 1 {
            Default::default()
        } else {
            sampling_between(1, prev_boundary_number)
        };
        let prev_prove_request = chain.build_prove_request(
            0,
            prev_last_number,
            &prev_sampled_numbers,
            prev_boundary_number,
            last_n_blocks,
        );
        let prev_last_state = LastState::new(prev_prove_request.get_last_header().to_owned());
        protocol
            .peers()
            .update_last_state(peer_index, prev_last_state)
            .unwrap();
        protocol
            .peers()
            .update_prove_request(peer_index, prev_prove_request.clone())
            .unwrap();
        let mut prove_state = {
            let prev_last_n_blocks_start_number = if prev_last_number > last_n_blocks + 1 {
                prev_last_number - last_n_blocks
            } else {
                1
            };
            let last_n_headers = (prev_last_n_blocks_start_number..prev_last_number)
                .map(|n| snapshot.get_header_by_number(n).expect("block stored"))
                .collect::<Vec<_>>();
            ProveState::new_from_request(prev_prove_request, Vec::new(), last_n_headers)
        };
        let authenticated_recent = prove_state.get_last_headers().to_vec();
        prove_state
            .proved_headers
            .push(snapshot.get_header_by_number(0).expect("genesis header"));
        prove_state.proved_headers.extend(authenticated_recent);
        prove_state.work_anchor = Some((
            0,
            snapshot
                .get_header_by_number(0)
                .expect("genesis header")
                .hash(),
        ));
        protocol
            .commit_prove_state(peer_index, prove_state)
            .await
            .unwrap();
    }

    if param.investigation_linear {
        use crate::storage::HeaderWithExtension;
        let old = chain
            .shared()
            .snapshot()
            .get_header_by_number(prev_last_number - 1)
            .unwrap();
        storage
            .engine()
            .store_proved_header(
                &HeaderWithExtension {
                    header: old.data(),
                    extension: None,
                },
                &storage.get_tip_header(),
            )
            .unwrap();
        assert!(storage.engine().open_query_snapshot(None, false).is_ok());
    }

    if let Some(tx) = &transfer {
        use crate::{
            service::{FetchStatus, LightClientChainService, Status},
            storage::StorageWithChainData,
        };
        let snapshot = chain.shared().snapshot();
        let included = snapshot.get_block_by_number(prev_last_number - 1).unwrap();
        assert!(included
            .transactions()
            .iter()
            .any(|candidate| candidate.hash() == tx.hash()));
        assert_eq!(prev_last_number - included.number() + 1, 2);
        let service = LightClientChainService::new(
            StorageWithChainData::new(storage.clone(), peers.clone(), Default::default()),
            Arc::new(chain.consensus().clone()),
        );
        let hash = tx.hash().unpack();
        assert!(matches!(
            service.fetch_transaction(&hash),
            FetchStatus::Added { .. }
        ));
        protocol.notify(nc.context(), 1).await;
        let hashes = included
            .transactions()
            .iter()
            .map(|tx| tx.hash())
            .collect::<Vec<_>>();
        let index = included
            .transactions()
            .iter()
            .position(|candidate| candidate.hash() == tx.hash())
            .unwrap() as u32;
        let tx_proof = ckb_types::utilities::CBMT::build_merkle_proof(&hashes, &[index]).unwrap();
        let response = packed::SendTransactionsProofV1::new_builder()
            .last_header(
                snapshot
                    .get_verifiable_header_by_number(prev_last_number)
                    .unwrap(),
            )
            .proof(chain.build_proof_by_numbers(prev_last_number, &[included.number()]))
            .filtered_blocks(vec![packed::FilteredBlock::new_builder()
                .header(included.header().data())
                .witnesses_root(included.calc_witnesses_root())
                .transactions(vec![tx.data()].pack())
                .proof(
                    packed::MerkleProof::new_builder()
                        .indices(tx_proof.indices().to_vec().pack())
                        .lemmas(tx_proof.lemmas().to_vec().pack())
                        .build(),
                )
                .build()])
            .blocks_uncles_hash(vec![included.calc_uncles_hash()].pack())
            .blocks_extension(vec![packed::BytesOpt::new_builder()
                .set(included.extension())
                .build()])
            .build();
        protocol
            .received(
                nc.context(),
                peer_index,
                packed::LightClientMessage::new_builder()
                    .set(response)
                    .build()
                    .as_bytes(),
            )
            .await;
        let observed = service.get_transaction(&hash);
        assert_eq!(observed.tx_status.status, Status::Committed);
        assert_eq!(
            storage.get_block_hash(included.number()),
            Some(included.hash())
        );
        assert_eq!(
            observed.tx_status.block_hash,
            Some(included.hash().unpack())
        );
    }

    // Setup the storage data.
    {
        storage.update_min_filtered_block_number(prev_last_number);
        for matched_start_number in earliest_matched_number..=prev_last_number {
            debug!("storage add match block {}", matched_start_number);
            storage.add_matched_blocks(
                matched_start_number,
                4,
                vec![(downloading_matched_block.pack(), false)],
            );
        }

        assert_eq!(storage.get_min_filtered_block_number(), prev_last_number);
        assert_eq!(
            storage.get_earliest_matched_blocks().unwrap().start_number,
            earliest_matched_number
        );
        assert_eq!(
            storage.get_latest_matched_blocks().unwrap().start_number,
            prev_last_number
        );
    }

    // Create a fork chain.
    if rollback_blocks_count > 0 {
        let rollback_to = prev_last_number - rollback_blocks_count;
        chain.rollback_to(rollback_to, Default::default());
        assert_eq!(chain.shared().snapshot().tip_number(), rollback_to);
        if let Some(tx) = &transfer {
            chain.tx_pool().remove_local_tx(tx.hash()).unwrap();
        }

        chain.mine_to_with(last_number, |block| {
            let block_number: u64 = block.header().raw().number().unpack();
            let mut builder = block
                .clone()
                .as_advanced_builder()
                .timestamp(500 + block_number);
            if let Some(tx) = &transfer {
                // Same capacities, occupied sizes, inputs and fee; a different valid
                // output script produces a distinct spend on the replacement branch.
                let output = tx.outputs().get(0).unwrap();
                let lock = output
                    .lock()
                    .as_builder()
                    .hash_type(ckb_types::core::ScriptHashType::Data1)
                    .build();
                let alternate = tx
                    .as_advanced_builder()
                    .set_outputs(vec![output.as_builder().lock(lock).build()])
                    .build();
                assert_ne!(alternate.hash(), tx.hash());
                builder = builder.set_transactions(vec![block
                    .transactions()
                    .get(0)
                    .unwrap()
                    .into_view()]);
                if block_number == observed_tip - 3 {
                    builder = builder.set_proposals(vec![alternate.proposal_short_id()]);
                }
                if block_number == observed_tip - 1 {
                    builder = builder.transaction(alternate);
                }
            }
            builder.build()
        });
        assert_eq!(chain.shared().snapshot().tip_number(), last_number);
    }

    if param.restart {
        protocol.peers().mock_initialized(peer_index);
        protocol.peers().request_last_state(peer_index).unwrap();
    }

    // Run the test.
    {
        let mut prove_request = chain.build_prove_request(
            prev_last_number,
            last_number,
            &sampled_numbers,
            boundary_number,
            last_n_blocks,
        );
        if param.long_fork_detected {
            prove_request.long_fork_detected();
        }
        let last_state = LastState::new(prove_request.get_last_header().to_owned());
        protocol
            .peers()
            .update_last_state(peer_index, last_state)
            .unwrap();
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();

        let snapshot = chain.shared().snapshot();
        let last_header = snapshot
            .get_verifiable_header_by_number(last_number)
            .expect("block stored");
        let data = {
            let reorg_blocks = if param.long_fork_detected {
                Default::default()
            } else {
                param.reorg_blocks_opt.unwrap_or_else(|| {
                    let reorg_start_number = if prev_last_number > last_n_blocks + 1 {
                        prev_last_number - last_n_blocks
                    } else {
                        1
                    };
                    (reorg_start_number..prev_last_number).collect()
                })
            };
            let first_last_n_number = if last_number > last_n_blocks {
                cmp::min(boundary_number, last_number - last_n_blocks)
            } else {
                1
            };
            let headers = reorg_blocks
                .into_iter()
                .filter(|n| *n < first_last_n_number)
                .chain(
                    sampled_numbers
                        .iter()
                        .map(|n| *n as BlockNumber)
                        .filter(|n| *n < first_last_n_number),
                )
                .chain(first_last_n_number..last_number)
                .map(|n| {
                    snapshot
                        .get_verifiable_header_by_number(n)
                        .expect("block stored")
                })
                .collect::<Vec<_>>();
            let proof = {
                let last_number: BlockNumber = last_header.header().raw().number().unpack();
                let numbers = headers
                    .iter()
                    .map(|header| header.header().raw().number().unpack())
                    .collect::<Vec<BlockNumber>>();
                chain.build_proof_by_numbers(last_number, &numbers)
            };
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header.clone())
                .proof(proof)
                .headers(headers.pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        protocol.received(nc.context(), peer_index, data).await;
        if param.investigation_bounded_continuity || param.investigation_positive_genesis {
            let accepted_tip_hash = storage.get_tip_header().calc_header_hash();
            let genesis = chain.consensus().genesis_block();
            let miss = |hash: packed::Byte32| {
                packed::LightClientMessage::new_builder()
                    .set(
                        packed::SendBlocksProofV1::new_builder()
                            .last_header(last_header.clone())
                            .missing_block_hashes(vec![hash].pack())
                            .build(),
                    )
                    .build()
            };

            let old_tip_request = protocol
                .get_peer(&peer_index)
                .unwrap()
                .get_blocks_proof_request()
                .map(|request| request.block_hashes());
            if let Some(old_tip_request) = old_tip_request {
                assert_eq!(old_tip_request, vec![accepted_tip_hash.unpack()]);
                for attempt in 0..2 {
                    protocol
                        .received(
                            nc.context(),
                            peer_index,
                            miss(accepted_tip_hash.clone()).as_bytes(),
                        )
                        .await;
                    assert_eq!(
                        storage.get_tip_header().calc_header_hash(),
                        accepted_tip_hash,
                        "missing old-tip response {attempt} must not change the accepted chain"
                    );
                }
            } else {
                assert!(
                    protocol
                        .get_peer_state(&peer_index)
                        .unwrap()
                        .get_prove_request()
                        .is_some(),
                    "a detached-height sample directly starts sampled recovery"
                );
            }
            let pending = protocol
                .peers()
                .pending_continuity(peer_index)
                .expect("bounded retries proceed to genesis proof");
            assert!(pending.1.needs_genesis_bridge);
            let genesis_hash = genesis.header().hash();
            let recovery_request = protocol
                .get_peer_state(&peer_index)
                .expect("peer is registered")
                .get_prove_request()
                .cloned()
                .expect("replacement work is requested from genesis");
            assert_eq!(
                recovery_request.recovery_accepted_tip(),
                Some(&accepted_tip_hash),
                "the local recovery request is bound to the accepted tip"
            );
            let recovery_start_number: BlockNumber =
                recovery_request.get_content().start_number().unpack();
            assert_eq!(
                recovery_start_number, 0,
                "replacement work sampling starts at genesis"
            );
            assert_eq!(
                recovery_request.get_content().start_hash(),
                genesis_hash,
                "the sampled request is anchored to local genesis"
            );
            assert_eq!(
                recovery_request.get_content().last_hash(),
                last_header.header().calc_header_hash(),
                "the sampled request is bound to the exact candidate"
            );
            assert!(protocol
                .get_peer(&peer_index)
                .unwrap()
                .get_blocks_proof_request()
                .is_none());

            if param.investigation_positive_genesis {
                let prove_state = &pending.1;
                let has_previous_height_sample = prove_state
                    .proved_headers
                    .iter()
                    .any(|header| header.number() == prev_last_number);
                assert_eq!(
                    has_previous_height_sample,
                    param.investigation_include_previous_height_sample
                        || param.investigation_full_genesis_recovery
                );
                if param.investigation_include_previous_height_sample
                    || param.investigation_full_genesis_recovery
                {
                    let replacement_at_old_height = snapshot
                        .get_header_by_number(prev_last_number)
                        .expect("replacement header at the accepted tip height");
                    assert_ne!(replacement_at_old_height.hash(), accepted_tip_hash);
                    assert!(prove_state.proved_headers.iter().any(|header| {
                        header.number() == prev_last_number
                            && header.hash() == replacement_at_old_height.hash()
                    }));
                } else if !param.investigation_full_genesis_recovery {
                    let candidate_work: U256 =
                        last_header.parent_chain_root().total_difficulty().unpack();
                    assert!(candidate_work > storage.get_last_state().0);
                    assert!(!prove_state.proved_headers.iter().any(|header| {
                        header.number().checked_add(1) == Some(prev_last_number)
                    }));
                }

                use crate::storage::{engine::types::canonical_member_key, HeaderWithExtension};
                let previous_parent = snapshot
                    .get_header_by_number(prev_last_number - 1)
                    .expect("accepted tip parent");
                storage
                    .engine()
                    .store_proved_header(
                        &HeaderWithExtension {
                            header: previous_parent.data(),
                            extension: None,
                        },
                        &storage.get_tip_header(),
                    )
                    .unwrap();
                assert!(storage
                    .get(canonical_member_key(prev_last_number - 1))
                    .unwrap()
                    .is_some());

                if param.investigation_genesis_inclusion_only
                    || param.investigation_incomplete_recovery_proof
                {
                    let genesis_proof = packed::SendBlocksProofV1::new_builder()
                        .last_header(last_header.clone())
                        .proof(chain.build_proof_by_numbers(last_number, &[0]))
                        .headers(vec![genesis.header().data()].pack())
                        .blocks_uncles_hash(vec![genesis.calc_uncles_hash()].pack())
                        .blocks_extension(vec![packed::BytesOpt::new_builder()
                            .set(genesis.extension())
                            .build()])
                        .build();
                    protocol
                        .received(
                            nc.context(),
                            peer_index,
                            packed::LightClientMessage::new_builder()
                                .set(genesis_proof)
                                .build()
                                .as_bytes(),
                        )
                        .await;
                    assert_eq!(
                        storage.get_tip_header().calc_header_hash(),
                        accepted_tip_hash,
                        "genesis inclusion alone cannot authorize replacement history"
                    );
                    assert!(protocol.peers().pending_continuity(peer_index).is_some());
                    if param.investigation_genesis_inclusion_only {
                        return;
                    }
                }

                let replacement_work = replacement_work_proof(
                    &chain,
                    recovery_request.get_content(),
                    &last_header,
                    param.investigation_incomplete_recovery_proof,
                );
                protocol
                    .received(nc.context(), peer_index, replacement_work.as_bytes())
                    .await;
                if param.investigation_incomplete_recovery_proof {
                    assert_eq!(
                        storage.get_tip_header().calc_header_hash(),
                        accepted_tip_hash,
                        "an incomplete sampled proof leaves the accepted tip unchanged"
                    );
                    assert!(protocol.peers().pending_continuity(peer_index).is_some());
                    assert!(
                        storage
                            .get(canonical_member_key(prev_last_number - 1))
                            .unwrap()
                            .is_some(),
                        "membership remains live until replacement work is authenticated"
                    );
                    return;
                }

                assert_eq!(
                    storage.get_tip_header().calc_header_hash(),
                    last_header.header().calc_header_hash(),
                    "a valid genesis-based sampled proof authorizes the candidate"
                );
                assert!(protocol.peers().pending_continuity(peer_index).is_none());
                assert!(protocol
                    .get_peer(&peer_index)
                    .unwrap()
                    .get_blocks_proof_request()
                    .is_none());
                assert!(
                    storage
                        .get(canonical_member_key(prev_last_number - 1))
                        .unwrap()
                        .is_none(),
                    "successful recovery invalidates old sparse membership"
                );
                let prove_state = protocol
                    .get_peer_state(&peer_index)
                    .unwrap()
                    .get_prove_state()
                    .cloned()
                    .unwrap();
                assert!(!prove_state.needs_genesis_bridge);
                assert!(nc.not_banned(peer_index));

                let sent_count = nc.sent_messages().borrow().len();
                protocol.request_continuity(&nc.context());
                assert_eq!(
                    nc.sent_messages().borrow().len(),
                    sent_count,
                    "verified recovery does not repeat its genesis request"
                );
                assert!(protocol
                    .get_peer_state(&peer_index)
                    .unwrap()
                    .get_prove_request()
                    .is_none());
                eprintln!(
                    "sampled genesis recovery: candidate accepted, old membership revoked, no repeated request"
                );
            } else {
                protocol
                    .received(nc.context(), peer_index, miss(genesis_hash).as_bytes())
                    .await;
                assert!(protocol.peers().pending_continuity(peer_index).is_some());
                assert_eq!(
                    storage.get_tip_header().calc_header_hash(),
                    accepted_tip_hash
                );
                assert!(
                    protocol
                        .get_peer_state(&peer_index)
                        .unwrap()
                        .get_prove_request()
                        .is_some(),
                    "missing genesis inclusion is not replacement-work evidence"
                );
                assert_eq!(
                    storage.engine().meta().unwrap().map(|m| m.state),
                    Some(crate::storage::engine::IndexState::Ready)
                );
            }
            return;
        }
        if rollback_blocks_count > last_n_blocks {
            assert_eq!(
                storage.get_tip_header().into_view().number(),
                prev_last_number
            );
            let pending = protocol
                .peers()
                .pending_continuity(peer_index)
                .expect("deep fork awaits replacement work verification");
            assert!(pending.1.needs_genesis_bridge);
            let recovery_request = protocol
                .get_peer_state(&peer_index)
                .unwrap()
                .get_prove_request()
                .cloned()
                .expect("fresh genesis-based sampled work request");
            let recovery_start_number: BlockNumber =
                recovery_request.get_content().start_number().unpack();
            assert_eq!(recovery_start_number, 0);
            let replacement_work =
                replacement_work_proof(&chain, recovery_request.get_content(), &last_header, false);
            protocol
                .received(nc.context(), peer_index, replacement_work.as_bytes())
                .await;
            assert_eq!(storage.get_tip_header().into_view().number(), last_number);
            assert!(protocol.peers().pending_continuity(peer_index).is_none());
        }
        if param.require_overlap_recheck {
            let fork = prev_last_number - rollback_blocks_count;
            assert!(storage.get_min_filtered_block_number()<fork,
                "range starting at the fork contains a still-valid prefix that must be rechecked; got cursor {} at fork {}",storage.get_min_filtered_block_number(),fork);
            return;
        }
        if param.investigation_linear {
            assert_eq!(
                Unpack::<u64>::unpack(&storage.get_tip_header().raw().number()),
                prev_last_number
            );
            assert_eq!(
                storage.engine().meta().unwrap().map(|m| m.state),
                Some(crate::storage::engine::IndexState::Ready)
            );
            // A missing bridge is recoverable and must not claim any public miss.
            let miss = packed::SendBlocksProofV1::new_builder()
                .last_header(last_header.clone())
                .missing_block_hashes(
                    vec![snapshot
                        .get_header_by_number(prev_last_number)
                        .unwrap()
                        .hash()]
                    .pack(),
                )
                .build();
            protocol
                .received(
                    nc.context(),
                    peer_index,
                    packed::LightClientMessage::new_builder()
                        .set(miss)
                        .build()
                        .as_bytes(),
                )
                .await;
            protocol.notify(nc.context(), 2).await;
            let previous = snapshot.get_block_by_number(prev_last_number).unwrap();
            let bridge = packed::SendBlocksProofV1::new_builder()
                .last_header(last_header.clone())
                .proof(chain.build_proof_by_numbers(last_number, &[prev_last_number]))
                .headers(vec![previous.header().data()].pack())
                .blocks_uncles_hash(vec![previous.calc_uncles_hash()].pack())
                .blocks_extension(vec![packed::BytesOpt::new_builder()
                    .set(previous.extension())
                    .build()])
                .build();
            protocol
                .received(
                    nc.context(),
                    peer_index,
                    packed::LightClientMessage::new_builder()
                        .set(bridge)
                        .build()
                        .as_bytes(),
                )
                .await;
        }

        if let Some(tx) = transfer
            .as_ref()
            .filter(|_| rollback_blocks_count <= last_n_blocks)
        {
            use crate::{
                service::{LightClientChainService, Status},
                storage::StorageWithChainData,
            };
            let service = LightClientChainService::new(
                StorageWithChainData::new(storage.clone(), peers.clone(), Default::default()),
                Arc::new(chain.consensus().clone()),
            );
            assert_eq!(
                service
                    .get_transaction(&tx.hash().unpack())
                    .tx_status
                    .status,
                Status::Committed,
                "the previous transaction remains committed while replacement work is pending"
            );
            let accepted_tip = storage.get_tip_header();
            let accepted_tip_hash = accepted_tip.calc_header_hash();
            let accepted_tip_number: BlockNumber = accepted_tip.raw().number().unpack();
            assert_eq!(accepted_tip_number, prev_last_number);
            let pending = protocol
                .peers()
                .pending_continuity(peer_index)
                .expect("candidate remains pending until sampled replacement work succeeds");
            let candidate_hash = last_header.header().calc_header_hash();
            assert_eq!(pending.0, accepted_tip_hash);
            assert_eq!(pending.1.get_last_header().header().hash(), candidate_hash);
            assert!(pending.1.needs_genesis_bridge);
            assert!(
                pending.1.proved_headers.iter().any(|header| {
                    header.number() == prev_last_number - 1
                        && header.hash() != accepted_tip.raw().parent_hash()
                }),
                "the replacement proof authenticates a conflicting parent-height header"
            );
            let rollback_boundary = pending
                .1
                .authenticated_rollback_boundary
                .as_ref()
                .expect("authenticated common ancestor is preserved for recovery");
            assert!(rollback_boundary.matches(&accepted_tip_hash, &candidate_hash));
            assert_eq!(
                rollback_boundary.number(),
                prev_last_number - rollback_blocks_count
            );

            let recovery_request = protocol
                .get_peer_state(&peer_index)
                .expect("peer state")
                .get_prove_request()
                .cloned()
                .expect("sampled replacement work request is active");
            assert_eq!(
                recovery_request.recovery_accepted_tip(),
                Some(&accepted_tip_hash)
            );
            assert_eq!(recovery_request.get_content().last_hash(), candidate_hash);
            let recovery_start_number: BlockNumber =
                recovery_request.get_content().start_number().unpack();
            assert_eq!(recovery_start_number, 0);
            let recovery_proof =
                replacement_work_proof(&chain, recovery_request.get_content(), &last_header, false);
            protocol
                .received(nc.context(), peer_index, recovery_proof.as_bytes())
                .await;
            assert_eq!(
                storage.get_tip_header().calc_header_hash(),
                candidate_hash,
                "authenticated sampled work accepts the pending candidate"
            );
            assert!(protocol.peers().pending_continuity(peer_index).is_none());
            assert!(nc.not_banned(peer_index));
        }

        if param.result != StatusCode::OK {
            assert!(nc.banned_since(peer_index, param.result));
            return;
        }

        assert!(nc.not_banned(peer_index));

        let peer_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state");

        let prove_state = peer_state
            .get_prove_state()
            .expect("has prove state")
            .to_owned();
        let last_header: VerifiableHeader = last_header.into();
        if param.investigation_linear {
            assert!(prove_state.get_reorg_last_headers().is_empty());
            assert_eq!(storage.get_tip_header().into_view().number(), last_number);
            let state = storage.engine().meta().unwrap().map(|m| m.state);
            let member = storage
                .get(crate::storage::engine::types::canonical_member_key(
                    prev_last_number - 1,
                ))
                .unwrap();
            eprintln!("linear verified extension: old={}, new={}, recent={}, reorg={}, state={:?}, previous sparse member retained={}",
                prev_last_number, last_number, prove_state.get_last_headers().len(),
                prove_state.get_reorg_last_headers().len(), state, member.is_some());
            // Feasibility check only: the existing MMR format can certify the exact old tip.
            use ckb_merkle_mountain_range::{leaf_index_to_mmr_size, leaf_index_to_pos};
            use ckb_types::utilities::merkle_mountain_range::MMRProof;
            let snapshot = chain.shared().snapshot();
            let old = snapshot.get_header_by_number(prev_last_number).unwrap();
            let anchor: VerifiableHeader = snapshot
                .get_verifiable_header_by_number(last_number)
                .unwrap()
                .into();
            let bridge_items = chain.build_proof_by_numbers(last_number, &[prev_last_number]);
            let bridge = MMRProof::new(
                leaf_index_to_mmr_size(anchor.parent_chain_root().end_number().unpack()),
                bridge_items.into_iter().collect(),
            );
            assert!(bridge
                .verify(
                    anchor.parent_chain_root(),
                    vec![(leaf_index_to_pos(prev_last_number), old.digest())]
                )
                .unwrap());
            let wrong = old.as_advanced_builder().nonce(123456789u128).build();
            assert!(!bridge
                .verify(
                    anchor.parent_chain_root(),
                    vec![(leaf_index_to_pos(prev_last_number), wrong.digest())]
                )
                .unwrap());
            eprintln!("continuity feasibility: exact old-tip MMR inclusion passes; same-height changed-header digest fails");
            assert_eq!(
                state,
                Some(crate::storage::engine::IndexState::Ready),
                "normal linear downtime must not permanently poison watched queries"
            );
            assert!(
                member.is_some(),
                "verified linear extension must retain sparse membership"
            );
            return;
        }
        if prev_last_number <= 1
            || param.long_fork_detected
            || rollback_blocks_count > last_n_blocks
        {
            assert!(prove_state.get_reorg_last_headers().is_empty());
        } else {
            assert!(!prove_state.get_reorg_last_headers().is_empty());
        }
        assert!(prove_state.is_same_as(&last_header));
        let expected_last_headers_count = param
            .expected_last_headers_count_opt
            .unwrap_or(last_n_blocks) as usize;
        assert_eq!(
            prove_state.get_last_headers().len(),
            expected_last_headers_count
        );
        for pair in prove_state.get_last_headers().windows(2) {
            assert!(pair[0].is_parent_of(&pair[1]));
        }

        // If `last_number == prev_last_number`, the rollback will not be applied since total
        // difficulties are the same,

        if let Some(tx) = &transfer {
            use crate::{
                service::{LightClientChainService, Status},
                storage::StorageWithChainData,
            };
            let snapshot = chain.shared().snapshot();
            for number in 0..=last_number {
                assert!(
                    snapshot
                        .get_block_by_number(number)
                        .unwrap()
                        .transactions()
                        .iter()
                        .all(|candidate| candidate.hash() != tx.hash()),
                    "transfer must be absent from the replacement branch"
                );
            }
            let service = LightClientChainService::new(
                StorageWithChainData::new(storage.clone(), peers.clone(), Default::default()),
                Arc::new(chain.consensus().clone()),
            );
            if param.prove_replacement_header {
                let replacement = snapshot.get_block_by_number(prev_last_number - 1).unwrap();
                assert!(matches!(
                    service.fetch_header(&replacement.hash().unpack()),
                    crate::service::FetchStatus::Added { .. }
                ));
                protocol.notify(nc.context(), 1).await;
                let request = peers
                    .get_peer(&peer_index)
                    .and_then(|peer| peer.get_blocks_proof_request().cloned())
                    .expect("scheduler issued the replacement header proof request");
                assert_eq!(request.last_hash(), last_header.header().hash());
                assert!(request
                    .block_hashes()
                    .contains(&replacement.hash().unpack()));
                let requested_blocks = request
                    .block_hashes()
                    .iter()
                    .map(|hash| {
                        (0..=last_number)
                            .find_map(|number| {
                                snapshot.get_block_by_number(number).filter(|block| {
                                    let block_hash: H256 = block.hash().unpack();
                                    block_hash == *hash
                                })
                            })
                            .expect("every requested hash is on the replacement chain")
                    })
                    .collect::<Vec<_>>();
                let requested_numbers = requested_blocks
                    .iter()
                    .map(|block| block.number())
                    .collect::<Vec<_>>();
                let response = packed::SendBlocksProofV1::new_builder()
                    .last_header(
                        snapshot
                            .get_verifiable_header_by_number(last_number)
                            .expect("candidate tip is available for the issued request"),
                    )
                    .proof(chain.build_proof_by_numbers(last_number, &requested_numbers))
                    .headers(
                        requested_blocks
                            .iter()
                            .map(|block| block.header().data())
                            .collect::<Vec<_>>()
                            .pack(),
                    )
                    .blocks_uncles_hash(
                        requested_blocks
                            .iter()
                            .map(|block| block.calc_uncles_hash())
                            .collect::<Vec<_>>()
                            .pack(),
                    )
                    .blocks_extension(
                        requested_blocks
                            .iter()
                            .map(|block| {
                                packed::BytesOpt::new_builder()
                                    .set(block.extension())
                                    .build()
                            })
                            .collect::<Vec<_>>(),
                    )
                    .build();
                protocol
                    .received(
                        nc.context(),
                        peer_index,
                        packed::LightClientMessage::new_builder()
                            .set(response)
                            .build()
                            .as_bytes(),
                    )
                    .await;
                assert!(service.get_header(&replacement.hash().unpack()).is_some());
                assert_eq!(
                    storage.get_block_hash(replacement.number()),
                    Some(replacement.hash())
                );
                assert_ne!(service.get_transaction(&tx.hash().unpack()).tx_status.block_hash, Some(replacement.hash().unpack()), "a valid header proof cannot establish this transaction's inclusion in a different block");
            }
            let observed = service.get_transaction(&tx.hash().unpack());
            assert!(
                observed.transaction.is_some(),
                "historical bytes remain available"
            );
            assert_eq!(
                observed.tx_status.status,
                Status::Unknown,
                "detached transfer must not remain committed"
            );
            assert!(observed.tx_status.block_hash.is_none());
        }
        if rollback_blocks_count > last_n_blocks {
            assert_eq!(storage.get_min_filtered_block_number(), 0);
            assert!(storage.get_earliest_matched_blocks().is_none());
            assert_eq!(
                storage.engine().meta().unwrap().map(|m| m.state),
                Some(crate::storage::engine::IndexState::Ready)
            );
            return;
        }
        let no_reorg = rollback_blocks_count == 0;
        if let Some((accepted_hash, pending)) = protocol.peers().pending_continuity(peer_index) {
            assert_eq!(storage.get_tip_header().calc_header_hash(), accepted_hash);
            assert_eq!(
                pending.get_last_header().header().hash(),
                last_header.header().hash()
            );
            if no_reorg {
                let request = protocol
                    .get_peer(&peer_index)
                    .unwrap()
                    .get_blocks_proof_request()
                    .expect("linear extension requests its accepted anchor")
                    .clone();
                assert_eq!(request.block_hashes(), vec![accepted_hash.unpack()]);
                let previous = chain
                    .shared()
                    .snapshot()
                    .get_block_by_number(prev_last_number)
                    .unwrap();
                let bridge = packed::SendBlocksProofV1::new_builder()
                    .last_header(
                        chain
                            .shared()
                            .snapshot()
                            .get_verifiable_header_by_number(last_number)
                            .unwrap(),
                    )
                    .proof(chain.build_proof_by_numbers(last_number, &[prev_last_number]))
                    .headers(vec![previous.header().data()].pack())
                    .blocks_uncles_hash(vec![previous.calc_uncles_hash()].pack())
                    .blocks_extension(vec![packed::BytesOpt::new_builder()
                        .set(previous.extension())
                        .build()])
                    .build();
                protocol
                    .received(
                        nc.context(),
                        peer_index,
                        packed::LightClientMessage::new_builder()
                            .set(bridge)
                            .build()
                            .as_bytes(),
                    )
                    .await;
            } else {
                for _ in 0..2 {
                    let peer = protocol.get_peer(&peer_index).unwrap();
                    let Some(request) = peer.get_blocks_proof_request() else {
                        break;
                    };
                    assert_eq!(request.block_hashes(), vec![accepted_hash.unpack()]);
                    let snapshot = chain.shared().snapshot();
                    let missing = packed::SendBlocksProofV1::new_builder()
                        .last_header(
                            snapshot
                                .get_verifiable_header_by_number(last_number)
                                .unwrap(),
                        )
                        .missing_block_hashes(vec![accepted_hash.clone()].pack())
                        .build();
                    let message = packed::LightClientMessage::new_builder()
                        .set(missing)
                        .build();
                    protocol
                        .received(nc.context(), peer_index, message.as_bytes())
                        .await;
                }
                let request = protocol
                    .get_peer_state(&peer_index)
                    .unwrap()
                    .get_prove_request()
                    .expect("detached candidate requests sampled work")
                    .clone();
                let mut active_request = request.clone();
                assert_eq!(request.recovery_accepted_tip(), Some(&accepted_hash));
                if param.restart && last_number == 30 && last_n_blocks == 20 {
                    assert_eq!(prev_last_number, 15);
                    let recovery_start_number: BlockNumber =
                        request.get_content().start_number().unpack();
                    assert_eq!(recovery_start_number, 0);
                    assert_eq!(
                        chain
                            .shared()
                            .snapshot()
                            .get_total_difficulty_by_number(0)
                            .unwrap(),
                        U256::from(0x64u64)
                    );
                    let content = request
                        .get_content()
                        .clone()
                        .as_builder()
                        .difficulty_boundary(U256::from(0x409u64).pack())
                        .difficulties(vec![U256::from(0x9u64).pack()].pack())
                        .build();
                    let retry_content = request
                        .get_content()
                        .clone()
                        .as_builder()
                        .difficulty_boundary(U256::from(0x409u64).pack())
                        .difficulties(vec![U256::from(0x65u64).pack()].pack())
                        .build();
                    let original_rollback_boundary = protocol
                        .peers()
                        .pending_continuity(peer_index)
                        .and_then(|(_, state)| state.authenticated_rollback_boundary)
                        .expect("recovery carries an authenticated rollback boundary");
                    let configured_retry_content = if param.investigation_retry_exhaustion {
                        content.clone()
                    } else {
                        retry_content.clone()
                    };
                    protocol.set_recovery_proof_content_override(Some(
                        configured_retry_content.clone(),
                    ));
                    let mut fixed = ProveRequest::new(
                        LastState::new(request.get_last_header().clone()),
                        content.clone(),
                    );
                    fixed.replacement_work_recovery(accepted_hash.clone());
                    protocol
                        .peers()
                        .replace_prove_request(peer_index, fixed)
                        .unwrap();
                    let last_header = chain
                        .shared()
                        .snapshot()
                        .get_verifiable_header_by_number(last_number)
                        .unwrap();
                    let accepted_filter_cursor = storage.get_min_filtered_block_number();
                    if param.investigation_invalid_genesis_mmr {
                        let response = replacement_work_proof_with_mmr_numbers(
                            &chain,
                            &content,
                            &last_header,
                            false,
                            Some(&[1]),
                        );
                        let sent_count = nc.sent_messages().borrow().len();
                        protocol
                            .received(nc.context(), peer_index, response.as_bytes())
                            .await;
                        assert!(nc.banned_since(peer_index, StatusCode::InvalidProof));
                        assert_eq!(storage.get_tip_header().calc_header_hash(), accepted_hash);
                        assert_eq!(
                            storage.get_min_filtered_block_number(),
                            accepted_filter_cursor
                        );
                        let (pending_tip, pending_state) = protocol
                            .peers()
                            .pending_continuity(peer_index)
                            .expect("invalid MMR cannot consume pending recovery");
                        assert_eq!(pending_tip, accepted_hash);
                        assert_eq!(pending_state.recovery_sampling_requests, 1);
                        assert!(pending_state.verified_replacement_work.is_none());
                        let current_request = protocol
                            .get_peer_state(&peer_index)
                            .unwrap()
                            .get_prove_request()
                            .expect("invalid MMR leaves the active request intact")
                            .clone();
                        assert_eq!(current_request.get_content().as_bytes(), content.as_bytes());
                        assert_eq!(nc.sent_messages().borrow().len(), sent_count);
                        return;
                    }
                    let response = replacement_work_proof(&chain, &content, &last_header, false);
                    if param.investigation_retry_send_failure {
                        nc.fail_next_send();
                    }
                    protocol
                        .received(nc.context(), peer_index, response.as_bytes())
                        .await;
                    assert!(
                        nc.not_banned(peer_index),
                        "a valid genesis-only sample is inconclusive, not invalid total difficulty"
                    );
                    assert_eq!(
                        storage.get_tip_header().calc_header_hash(),
                        accepted_hash,
                        "an inconclusive sample cannot replace the accepted tip"
                    );
                    let (pending_tip, pending_state) = protocol
                        .peers()
                        .pending_continuity(peer_index)
                        .expect("the inconclusive response retains the recovery attempt");
                    assert_eq!(pending_tip, accepted_hash);
                    assert_eq!(
                        pending_state.get_last_header().header().hash(),
                        request.get_content().last_hash()
                    );
                    assert!(pending_state.verified_replacement_work.is_none());
                    assert!(
                        pending_state.authenticated_rollback_boundary.as_ref()
                            == Some(&original_rollback_boundary),
                        "the inconclusive response retains the authenticated rollback boundary"
                    );
                    let retry = if param.investigation_retry_send_failure {
                        assert!(protocol
                            .get_peer_state(&peer_index)
                            .unwrap()
                            .get_prove_request()
                            .is_none());
                        let (_, pending_state) = protocol
                            .peers()
                            .pending_continuity(peer_index)
                            .expect("send failure retains the bounded recovery attempt");
                        assert_eq!(pending_state.recovery_sampling_requests, 2);
                        protocol.request_continuity(&nc.context());
                        protocol
                            .get_peer_state(&peer_index)
                            .unwrap()
                            .get_prove_request()
                            .expect("continuity scheduler retries after a send failure")
                            .clone()
                    } else {
                        protocol
                            .get_peer_state(&peer_index)
                            .unwrap()
                            .get_prove_request()
                            .expect("inconclusive sample schedules another request")
                            .clone()
                    };
                    assert_eq!(retry.recovery_accepted_tip(), Some(&accepted_hash));
                    assert_eq!(
                        retry.get_content().as_bytes(),
                        configured_retry_content.as_bytes()
                    );
                    assert_eq!(
                        retry.get_content().last_hash(),
                        request.get_content().last_hash()
                    );
                    let retry_start_number: BlockNumber =
                        retry.get_content().start_number().unpack();
                    assert_eq!(retry_start_number, 0);
                    active_request = retry;
                    if !param.investigation_retry_exhaustion {
                        protocol.set_recovery_proof_content_override(None);
                    }
                    if param.investigation_obsolete_genesis_response {
                        let stale = replacement_work_proof(&chain, &content, &last_header, false);
                        let sent_count = nc.sent_messages().borrow().len();
                        protocol
                            .received(nc.context(), peer_index, stale.as_bytes())
                            .await;
                        assert!(nc.banned_since(peer_index, StatusCode::InvalidSamples));
                        assert_eq!(storage.get_tip_header().calc_header_hash(), accepted_hash);
                        let (pending_tip, pending_state) = protocol
                            .peers()
                            .pending_continuity(peer_index)
                            .expect("obsolete proof cannot consume pending recovery");
                        assert_eq!(pending_tip, accepted_hash);
                        assert_eq!(pending_state.recovery_sampling_requests, 2);
                        assert!(pending_state.verified_replacement_work.is_none());
                        let current_request = protocol
                            .get_peer_state(&peer_index)
                            .unwrap()
                            .get_prove_request()
                            .expect("obsolete proof leaves replacement request active")
                            .clone();
                        assert_eq!(
                            current_request.get_content().as_bytes(),
                            retry_content.as_bytes()
                        );
                        assert_eq!(nc.sent_messages().borrow().len(), sent_count);
                        return;
                    }
                    if param.investigation_retry_exhaustion {
                        assert_eq!(
                            storage.get_min_filtered_block_number(),
                            accepted_filter_cursor
                        );
                        for response_number in 0..2 {
                            let current_request = protocol
                                .get_peer_state(&peer_index)
                                .unwrap()
                                .get_prove_request()
                                .expect("each inconclusive reply before exhaustion has a request")
                                .clone();
                            let response = replacement_work_proof(
                                &chain,
                                current_request.get_content(),
                                &last_header,
                                false,
                            );
                            protocol
                                .received(nc.context(), peer_index, response.as_bytes())
                                .await;
                            assert!(nc.not_banned(peer_index));
                            assert_eq!(storage.get_tip_header().calc_header_hash(), accepted_hash);
                            assert_eq!(
                                storage.get_min_filtered_block_number(),
                                accepted_filter_cursor
                            );
                            if response_number == 0 {
                                let (_, pending_state) = protocol
                                    .peers()
                                    .pending_continuity(peer_index)
                                    .expect("retry budget remains after the second reply");
                                assert_eq!(pending_state.recovery_sampling_requests, 3);
                            } else {
                                assert!(protocol.peers().pending_continuity(peer_index).is_none());
                                assert!(protocol
                                    .get_peer_state(&peer_index)
                                    .unwrap()
                                    .get_prove_request()
                                    .is_none());
                            }
                        }
                        protocol.set_recovery_proof_content_override(None);
                        protocol
                            .notify(
                                nc.context(),
                                crate::protocols::light_client::constant::REFRESH_PEERS_TOKEN,
                            )
                            .await;
                        let next_attempt = protocol
                            .get_peer_state(&peer_index)
                            .unwrap()
                            .get_prove_request()
                            .expect("refresh schedules a fresh full proof after exhaustion")
                            .clone();
                        assert!(next_attempt.recovery_accepted_tip().is_none());
                        assert_eq!(
                            next_attempt.get_content().last_hash(),
                            request.get_content().last_hash()
                        );
                        let next_start_number: BlockNumber =
                            next_attempt.get_content().start_number().unpack();
                        assert!(next_start_number <= prev_last_number);
                        assert_ne!(
                            next_attempt.get_content().start_hash(),
                            storage.get_genesis_block().calc_header_hash(),
                            "the fresh full proof is rooted in the retained accepted history"
                        );
                        return;
                    }
                }
                let replacement = replacement_work_proof(
                    &chain,
                    active_request.get_content(),
                    &chain
                        .shared()
                        .snapshot()
                        .get_verifiable_header_by_number(last_number)
                        .unwrap(),
                    false,
                );
                protocol
                    .received(nc.context(), peer_index, replacement.as_bytes())
                    .await;
                assert!(nc.not_banned(peer_index));
                assert!(
                    protocol.peers().pending_continuity(peer_index).is_none(),
                    "sampled recovery must retire the pending candidate"
                );
            }
        }
        if last_number > prev_last_number {
            assert_eq!(
                storage.get_tip_header().calc_header_hash(),
                last_header.header().hash()
            );
        }
        let min_filtered_block_number = if rollback_blocks_count == 0 {
            if no_reorg {
                prev_last_number
            } else {
                prev_last_number - 1
            }
        } else {
            prev_last_number - rollback_blocks_count
        };
        let fork_number = prev_last_number - rollback_blocks_count;

        let expected_filter = if no_reorg || rollback_blocks_count == 0 {
            // This fixture seeded legacy hash-only ranges. Startup now retains
            // them behind a saved-target fence and requests positional refiltering.
            min_filtered_block_number.min(earliest_matched_number.saturating_sub(1))
        } else {
            let first_removed = earliest_matched_number.max(fork_number.saturating_sub(2));
            fork_number.min(first_removed.saturating_sub(1))
        };
        assert_eq!(storage.get_min_filtered_block_number(), expected_filter);

        // Matched blocks are removed if their range extends beyond the fork point.
        // The removal condition is: start_number + blocks_count > to_number + 1
        // Since blocks_count = 4, matched blocks are kept only if: start_number <= to_number - 3
        // where to_number is the fork point (prev_last_number - rollback_blocks_count)
        //
        // Special case: if last_number == prev_last_number and rollback_blocks_count == 0,
        // there's no reorg, so no matched blocks are removed.

        let earliest_matched_blocks_opt = storage.get_earliest_matched_blocks();
        let latest_matched_blocks_opt = storage.get_latest_matched_blocks();

        if no_reorg {
            // No reorg happened, so matched blocks should still exist
            assert!(earliest_matched_blocks_opt.is_some());
            assert_eq!(
                earliest_matched_blocks_opt.unwrap().start_number,
                earliest_matched_number
            );
            assert!(latest_matched_blocks_opt.is_some());
            assert_eq!(
                latest_matched_blocks_opt.unwrap().start_number,
                prev_last_number
            );
        } else {
            // Reorg happened, calculate which matched blocks were removed
            let to_number = fork_number;
            let blocks_count = 4u64;
            let latest_kept_matched_block = if to_number >= blocks_count - 1 {
                to_number - (blocks_count - 1)
            } else {
                0
            };

            if earliest_matched_number > latest_kept_matched_block {
                // All matched blocks were removed
                assert!(earliest_matched_blocks_opt.is_none());
                assert!(
                    latest_matched_blocks_opt.is_none(),
                    "prev: {}, earliest: {}, to_number: {}, latest_kept: {}",
                    prev_last_number,
                    earliest_matched_number,
                    to_number,
                    latest_kept_matched_block
                );
            } else {
                assert!(earliest_matched_blocks_opt.is_some());
                assert_eq!(
                    earliest_matched_blocks_opt.unwrap().start_number,
                    earliest_matched_number
                );
                assert!(latest_matched_blocks_opt.is_some());
                let expected_latest = cmp::min(prev_last_number, latest_kept_matched_block);
                assert_eq!(
                    latest_matched_blocks_opt.unwrap().start_number,
                    expected_latest
                );
            }
        }
        assert_eq!(
            peers.matched_blocks().read().await.is_empty(),
            !no_reorg && last_number > prev_last_number
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn multi_peers_override_last_headers() {
    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let nc = MockNetworkContext::new(SupportProtocols::LightClient);

    let peer_index_high = PeerIndex::new(1);
    let peer_index_low = PeerIndex::new(2);
    let peers = {
        let peers = chain.create_peers();
        peers.add_peer(peer_index_high);
        peers.add_peer(peer_index_low);
        peers.request_last_state(peer_index_high).unwrap();
        peers.request_last_state(peer_index_low).unwrap();
        peers
    };
    let mut protocol = chain.create_light_client_protocol(peers);
    protocol.set_last_n_blocks(5);

    let num = 30;
    chain.mine_to(num);
    let num_high = num;
    let num_low = num - 5;

    let snapshot = chain.shared().snapshot();

    let sampled_numbers = vec![3, 7, 11, 15];
    let boundary_number_high = num_high - protocol.last_n_blocks() + 1;
    let boundary_number_low = num_low - protocol.last_n_blocks() + 1;

    // Header only in the higher chain.
    let header_hash_for_test = snapshot
        .get_header_by_number((num_high + num_low) / 2)
        .expect("block stored")
        .hash();

    // Setup the test fixture.
    for (peer_index, num, boundary_number) in [
        (peer_index_high, num_high, boundary_number_high),
        (peer_index_low, num_low, boundary_number_low),
    ] {
        let prove_request = chain.build_prove_request(
            0,
            num,
            &sampled_numbers,
            boundary_number,
            protocol.last_n_blocks(),
        );
        let last_state = LastState::new(prove_request.get_last_header().to_owned());

        protocol
            .peers()
            .update_last_state(peer_index, last_state)
            .unwrap();
        protocol
            .peers()
            .update_prove_request(peer_index, prove_request)
            .unwrap();
    }

    // Received proof from higher chain.
    {
        let (peer_index, num, boundary_number) = (peer_index_high, num_high, boundary_number_high);

        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let data = {
            let first_last_n_number = cmp::min(boundary_number, num - protocol.last_n_blocks());
            let headers = sampled_numbers
                .iter()
                .map(|n| *n as BlockNumber)
                .filter(|n| *n < first_last_n_number)
                .chain(first_last_n_number..num)
                .map(|n| {
                    snapshot
                        .get_verifiable_header_by_number(n)
                        .expect("block stored")
                })
                .collect::<Vec<_>>();
            let proof = {
                let last_number: BlockNumber = last_header.header().raw().number().unpack();
                let numbers = headers
                    .iter()
                    .map(|header| header.header().raw().number().unpack())
                    .collect::<Vec<BlockNumber>>();
                chain.build_proof_by_numbers(last_number, &numbers)
            };
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header.clone())
                .proof(proof)
                .headers(headers.pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        protocol.received(nc.context(), peer_index, data).await;

        assert!(nc.not_banned(peer_index));

        let prove_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state")
            .get_prove_state()
            .expect("has prove state")
            .to_owned();
        let last_header: VerifiableHeader = last_header.into();
        assert!(prove_state.is_same_as(&last_header));
    }

    // Run the test: check last headers which is stored in memory.
    {
        assert!(protocol
            .peers()
            .find_header_in_proved_state(&header_hash_for_test)
            .is_some());
    }

    // Received proof from lower chain.
    {
        let (peer_index, num, boundary_number) = (peer_index_low, num_low, boundary_number_low);

        let last_header = snapshot
            .get_verifiable_header_by_number(num)
            .expect("block stored");
        let data = {
            let first_last_n_number = cmp::min(boundary_number, num - protocol.last_n_blocks());
            let headers = sampled_numbers
                .iter()
                .map(|n| *n as BlockNumber)
                .filter(|n| *n < first_last_n_number)
                .chain(first_last_n_number..num)
                .map(|n| {
                    snapshot
                        .get_verifiable_header_by_number(n)
                        .expect("block stored")
                })
                .collect::<Vec<_>>();
            let proof = {
                let last_number: BlockNumber = last_header.header().raw().number().unpack();
                let numbers = headers
                    .iter()
                    .map(|header| header.header().raw().number().unpack())
                    .collect::<Vec<BlockNumber>>();
                chain.build_proof_by_numbers(last_number, &numbers)
            };
            let content = packed::SendLastStateProof::new_builder()
                .last_header(last_header.clone())
                .proof(proof)
                .headers(headers.pack())
                .build();
            packed::LightClientMessage::new_builder()
                .set(content)
                .build()
        }
        .as_bytes();

        protocol.received(nc.context(), peer_index, data).await;

        assert!(nc.not_banned(peer_index));

        let prove_state = protocol
            .get_peer_state(&peer_index)
            .expect("has peer state")
            .get_prove_state()
            .expect("has prove state")
            .to_owned();
        let last_header: VerifiableHeader = last_header.into();
        assert!(prove_state.is_same_as(&last_header));
    }

    // Run the test: check last headers which is stored in memory, again.
    {
        assert!(protocol
            .peers()
            .find_header_in_proved_state(&header_hash_for_test)
            .is_some());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn investigation_verified_linear_230_block_offline_extension_must_stay_ready() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 350,
        prev_last_number_opt: Some(120),
        last_n_blocks: 100,
        rollback_blocks_count: 0,
        reorg_blocks_opt: Some(vec![]),
        restart: true,
        investigation_linear: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_verified_linear_extension_with_missing_then_valid_old_tip_bridge() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 350,
        prev_last_number_opt: Some(120),
        last_n_blocks: 100,
        rollback_blocks_count: 0,
        reorg_blocks_opt: Some(vec![]),
        restart: true,
        investigation_linear: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_missing_genesis_inclusion_cannot_authorize_the_pending_transition() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 350,
        prev_last_number_opt: Some(120),
        last_n_blocks: 100,
        reorg_blocks_opt: Some(vec![]),
        restart: true,
        investigation_bounded_continuity: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_positive_genesis_after_missing_old_tip_proves_a_fork() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 350,
        prev_last_number_opt: Some(120),
        rollback_blocks_count: 1,
        last_n_blocks: 100,
        reorg_blocks_opt: Some(vec![]),
        restart: true,
        investigation_positive_genesis: true,
        investigation_include_previous_height_sample: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_positive_genesis_requires_sampled_replacement_work() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 350,
        prev_last_number_opt: Some(120),
        last_n_blocks: 100,
        reorg_blocks_opt: Some(vec![]),
        restart: true,
        investigation_positive_genesis: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_incomplete_genesis_samples_preserve_the_accepted_state() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 350,
        prev_last_number_opt: Some(120),
        last_n_blocks: 100,
        reorg_blocks_opt: Some(vec![]),
        restart: true,
        investigation_positive_genesis: true,
        investigation_incomplete_recovery_proof: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_genesis_inclusion_without_sampled_work_preserves_the_accepted_state() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 350,
        prev_last_number_opt: Some(120),
        last_n_blocks: 100,
        reorg_blocks_opt: Some(vec![]),
        restart: true,
        investigation_positive_genesis: true,
        investigation_genesis_inclusion_only: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_full_genesis_history_verifies_exact_accumulated_work() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 30,
        prev_last_number_opt: Some(15),
        rollback_blocks_count: 15,
        last_n_blocks: 100,
        reorg_blocks_opt: Some(vec![]),
        restart: true,
        investigation_positive_genesis: true,
        investigation_full_genesis_recovery: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_genesis_only_sampling_retries_are_bounded() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 30,
        prev_last_number_opt: Some(15),
        rollback_blocks_count: 3,
        last_n_blocks: 20,
        restart: true,
        investigation_retry_exhaustion: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_genesis_retry_send_failure_resumes_through_continuity_scheduler() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 30,
        prev_last_number_opt: Some(15),
        rollback_blocks_count: 3,
        last_n_blocks: 20,
        restart: true,
        investigation_retry_send_failure: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_invalid_genesis_only_mmr_cannot_schedule_a_retry() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 30,
        prev_last_number_opt: Some(15),
        rollback_blocks_count: 3,
        last_n_blocks: 20,
        restart: true,
        investigation_invalid_genesis_mmr: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_obsolete_genesis_only_response_cannot_schedule_a_retry() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 30,
        prev_last_number_opt: Some(15),
        rollback_blocks_count: 3,
        last_n_blocks: 20,
        restart: true,
        investigation_obsolete_genesis_response: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_authenticated_fork_retains_valid_ranges_and_rewinds_overlap_prefix() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 48,
        prev_last_number_opt: Some(24),
        rollback_blocks_count: 4,
        last_n_blocks: 5,
        observe_transfer: true,
        prove_replacement_header: true,
        ..Default::default()
    })
    .await;
}
#[tokio::test(flavor = "multi_thread")]
async fn recovery_authenticated_deep_fork_keeps_history_without_database_replacement() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 48,
        prev_last_number_opt: Some(24),
        rollback_blocks_count: 6,
        last_n_blocks: 5,
        observe_transfer: true,
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_block_fork_overlap_requires_recheck_before_progress() {
    test_with_reorg_blocks(ReorgTestParameter {
        last_number: 30,
        rollback_blocks_count: 1,
        last_n_blocks: 5,
        require_overlap_recheck: true,
        ..Default::default()
    })
    .await;
}

fn build_continuous_send_last_state_proof(
    chain: &impl RunningChainExt,
    target_number: BlockNumber,
) -> Bytes {
    let snapshot = chain.shared().snapshot();
    let last_header = snapshot
        .get_verifiable_header_by_number(target_number)
        .expect("target header stored");
    let numbers = (0..target_number).collect::<Vec<_>>();
    let headers = numbers
        .iter()
        .map(|number| {
            snapshot
                .get_verifiable_header_by_number(*number)
                .expect("header stored")
        })
        .collect::<Vec<_>>();
    let proof = chain.build_proof_by_numbers(target_number, &numbers);
    assert!(
        proof.is_empty(),
        "continuous 0..{target_number} proof should have an empty MMR proof vector"
    );
    let content = packed::SendLastStateProof::new_builder()
        .last_header(last_header)
        .headers(headers.pack())
        .proof(proof)
        .build();
    packed::LightClientMessage::new_builder()
        .set(content)
        .build()
        .as_bytes()
}

fn sent_last_state_proof_target_hashes(nc: &MockNetworkContext) -> Vec<packed::Byte32> {
    nc.sent_messages()
        .borrow()
        .iter()
        .filter_map(|(_, _, data)| {
            let message = packed::LightClientMessageReader::new_unchecked(data);
            match message.to_enum() {
                packed::LightClientMessageUnionReader::GetLastStateProof(content) => {
                    Some(content.last_hash().to_entity())
                }
                _ => None,
            }
        })
        .collect()
}

fn setup_last_state_protocol(
    chain: &impl RunningChainExt,
    peer_index: PeerIndex,
) -> (LightClientProtocol, MockNetworkContext) {
    let nc = MockNetworkContext::new(SupportProtocols::LightClient);
    let peers = chain.create_peers();
    peers.add_peer(peer_index);
    peers.request_last_state(peer_index).unwrap();
    let protocol = chain.create_light_client_protocol(peers);
    (protocol, nc)
}

fn build_send_last_state_message(last_header: packed::VerifiableHeader) -> Bytes {
    packed::LightClientMessage::new_builder()
        .set(
            packed::SendLastState::new_builder()
                .last_header(last_header)
                .build(),
        )
        .build()
        .as_bytes()
}

fn build_empty_last_state_proof_message(last_header: packed::VerifiableHeader) -> Bytes {
    packed::LightClientMessage::new_builder()
        .set(
            packed::SendLastStateProof::new_builder()
                .last_header(last_header)
                .build(),
        )
        .build()
        .as_bytes()
}

fn peer_last_state_hash(protocol: &LightClientProtocol, peer_index: PeerIndex) -> packed::Byte32 {
    protocol
        .get_peer_state(&peer_index)
        .unwrap()
        .get_last_state()
        .unwrap()
        .as_ref()
        .header()
        .hash()
}

fn peer_prove_request_hash(
    protocol: &LightClientProtocol,
    peer_index: PeerIndex,
) -> Option<packed::Byte32> {
    protocol
        .get_peer_state(&peer_index)
        .unwrap()
        .get_prove_request()
        .map(|request| request.get_last_header().header().hash())
}

async fn prove_initial_tip(
    chain: &impl RunningChainExt,
    protocol: &mut LightClientProtocol,
    nc: &MockNetworkContext,
    peer_index: PeerIndex,
    height: BlockNumber,
) {
    let snapshot = chain.shared().snapshot();
    let header = snapshot.get_verifiable_header_by_number(height).unwrap();
    let expected_hash = header.header().calc_header_hash();
    protocol
        .received(
            nc.context(),
            peer_index,
            build_send_last_state_message(header),
        )
        .await;
    assert_eq!(
        sent_last_state_proof_target_hashes(nc),
        vec![expected_hash.clone()]
    );
    nc.sent_messages().borrow_mut().clear();

    for _ in 0..2 {
        let proof = build_continuous_send_last_state_proof(chain, height);
        protocol.received(nc.context(), peer_index, proof).await;
        if protocol.storage().get_tip_header().calc_header_hash() == expected_hash {
            nc.sent_messages().borrow_mut().clear();
            return;
        }
        assert_eq!(
            sent_last_state_proof_target_hashes(nc),
            vec![expected_hash.clone()]
        );
        nc.sent_messages().borrow_mut().clear();
    }
    panic!("initial tip {height} was not accepted");
}

#[tokio::test(flavor = "multi_thread")]
async fn overlapping_last_state_announcement_converges_without_livelock() {
    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let peer_index = PeerIndex::new(1);
    let (mut protocol, nc) = setup_last_state_protocol(&chain, peer_index);

    chain.mine_to(40);
    let snapshot = chain.shared().snapshot();

    // First prove block 5, matching issue #316's initial proved height.
    prove_initial_tip(&chain, &mut protocol, &nc, peer_index, 5).await;

    // Peer announces block 29 -> client sends GetLastStateProof(29).
    let header_29 = snapshot.get_verifiable_header_by_number(29).unwrap();
    let hash_29 = header_29.header().calc_header_hash();
    protocol
        .received(
            nc.context(),
            peer_index,
            build_send_last_state_message(header_29),
        )
        .await;
    assert_eq!(
        sent_last_state_proof_target_hashes(&nc),
        vec![hash_29.clone()]
    );
    nc.sent_messages().borrow_mut().clear();

    // Before Reply(29) arrives, peer announces block 40. Client must record
    // last_state = 40 without overwriting request = 29 or sending an overlapping request.
    let header_40 = snapshot.get_verifiable_header_by_number(40).unwrap();
    let hash_40 = header_40.header().calc_header_hash();
    protocol
        .received(
            nc.context(),
            peer_index,
            build_send_last_state_message(header_40),
        )
        .await;
    assert!(
        sent_last_state_proof_target_hashes(&nc).is_empty(),
        "must not send overlapping GetLastStateProof while block 29 is still in flight"
    );
    assert_eq!(peer_last_state_hash(&protocol, peer_index), hash_40);
    assert_eq!(
        peer_prove_request_hash(&protocol, peer_index),
        Some(hash_29.clone())
    );

    // Reply(29) arrives -> proves 29 and immediately issues a single request for 40.
    let proof_29 = build_continuous_send_last_state_proof(&chain, 29);
    protocol.received(nc.context(), peer_index, proof_29).await;
    assert_eq!(
        protocol.storage().get_tip_header().calc_header_hash(),
        hash_29
    );
    assert_eq!(
        sent_last_state_proof_target_hashes(&nc),
        vec![hash_40.clone()]
    );
    nc.sent_messages().borrow_mut().clear();

    // Reply(40) arrives -> converges to exact block 40 hash with no redundant requests.
    let proof_40 = build_continuous_send_last_state_proof(&chain, 40);
    protocol.received(nc.context(), peer_index, proof_40).await;
    assert!(nc.not_banned(peer_index));
    assert_eq!(
        protocol.storage().get_tip_header().calc_header_hash(),
        hash_40
    );
    assert_eq!(peer_prove_request_hash(&protocol, peer_index), None);
    let proved_hash = protocol
        .get_peer_state(&peer_index)
        .unwrap()
        .get_prove_state()
        .unwrap()
        .get_last_header()
        .header()
        .hash();
    assert_eq!(proved_hash, hash_40);
    assert!(
        sent_last_state_proof_target_hashes(&nc).is_empty(),
        "redundant GetLastStateProof must stop once tip 40 is proved"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn mismatched_continuous_proof_and_stale_empty_hint_do_not_rewind_request() {
    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let peer_index = PeerIndex::new(1);
    let (mut protocol, nc) = setup_last_state_protocol(&chain, peer_index);

    chain.mine_to(40);
    let snapshot = chain.shared().snapshot();

    // Start from proved block 5 so block 40 is accepted directly via block 4 parent continuity.
    prove_initial_tip(&chain, &mut protocol, &nc, peer_index, 5).await;

    // Put peer in state: last_state = 40, prove_request = 40.
    let header_40 = snapshot.get_verifiable_header_by_number(40).unwrap();
    let hash_40 = header_40.header().calc_header_hash();
    protocol
        .received(
            nc.context(),
            peer_index,
            build_send_last_state_message(header_40),
        )
        .await;
    assert_eq!(
        sent_last_state_proof_target_hashes(&nc),
        vec![hash_40.clone()]
    );
    nc.sent_messages().borrow_mut().clear();

    // 1. Late continuous proof for 29 (proof == [], headers == 0..29) arrives while expecting 40.
    let late_proof_29 = build_continuous_send_last_state_proof(&chain, 29);
    protocol
        .received(nc.context(), peer_index, late_proof_29)
        .await;
    assert!(nc.not_banned(peer_index));
    assert!(
        sent_last_state_proof_target_hashes(&nc).is_empty(),
        "late continuous proof must not trigger a re-request for block 29"
    );
    assert_eq!(peer_last_state_hash(&protocol, peer_index), hash_40);
    assert_eq!(
        peer_prove_request_hash(&protocol, peer_index),
        Some(hash_40.clone())
    );

    // 2. Stale empty-proof hint for 29 (proof == [], headers == []) arrives while expecting 40.
    let header_29 = snapshot.get_verifiable_header_by_number(29).unwrap();
    protocol
        .received(
            nc.context(),
            peer_index,
            build_empty_last_state_proof_message(header_29),
        )
        .await;
    assert!(nc.not_banned(peer_index));
    assert!(
        sent_last_state_proof_target_hashes(&nc).is_empty(),
        "stale empty hint must not rewind active request from 40 to 29"
    );

    // 3. Matching proof for 40 arrives and converges cleanly.
    let proof_40 = build_continuous_send_last_state_proof(&chain, 40);
    protocol.received(nc.context(), peer_index, proof_40).await;
    assert!(nc.not_banned(peer_index));
    assert_eq!(
        protocol.storage().get_tip_header().calc_header_hash(),
        hash_40
    );
    assert!(sent_last_state_proof_target_hashes(&nc).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn intermediate_empty_hint_requests_latest_known_last_state() {
    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let peer_index = PeerIndex::new(1);
    let (mut protocol, nc) = setup_last_state_protocol(&chain, peer_index);

    chain.mine_to(40);
    let snapshot = chain.shared().snapshot();

    // Request 29, then receive SendLastState(40) so request = 29 and last_state = 40.
    let header_29 = snapshot.get_verifiable_header_by_number(29).unwrap();
    protocol
        .received(
            nc.context(),
            peer_index,
            build_send_last_state_message(header_29),
        )
        .await;
    nc.sent_messages().borrow_mut().clear();

    let header_40 = snapshot.get_verifiable_header_by_number(40).unwrap();
    let hash_40 = header_40.header().calc_header_hash();
    protocol
        .received(
            nc.context(),
            peer_index,
            build_send_last_state_message(header_40),
        )
        .await;
    assert!(sent_last_state_proof_target_hashes(&nc).is_empty());

    // Full node answers Get(29) with an intermediate empty hint for 35.
    // Client must clear request=29, preserve last_state=40 (not rewind to 35),
    // and request GetLastStateProof(40).
    let header_35 = snapshot.get_verifiable_header_by_number(35).unwrap();
    protocol
        .received(
            nc.context(),
            peer_index,
            build_empty_last_state_proof_message(header_35),
        )
        .await;
    assert!(nc.not_banned(peer_index));
    assert_eq!(
        sent_last_state_proof_target_hashes(&nc),
        vec![hash_40.clone()]
    );
    assert_eq!(peer_last_state_hash(&protocol, peer_index), hash_40);
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_state_rejects_overlapping_prove_request() {
    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let peer_index = PeerIndex::new(1);
    let (protocol, _nc) = setup_last_state_protocol(&chain, peer_index);
    let peers = protocol.peers();

    chain.mine_to(20);
    let snapshot = chain.shared().snapshot();
    let header_10: VerifiableHeader = snapshot.get_verifiable_header_by_number(10).unwrap().into();
    let header_20: VerifiableHeader = snapshot.get_verifiable_header_by_number(20).unwrap().into();

    peers
        .update_last_state(peer_index, LastState::new(header_10.clone()))
        .unwrap();
    let request_10 = ProveRequest::new(LastState::new(header_10), Default::default());
    peers
        .update_prove_request(peer_index, request_10.clone())
        .unwrap();

    // Replacing an in-flight request via `replace_prove_request` is explicit and allowed.
    let request_20 = ProveRequest::new(LastState::new(header_20), Default::default());
    peers
        .replace_prove_request(peer_index, request_20.clone())
        .unwrap();
    assert_eq!(
        peer_prove_request_hash(&protocol, peer_index),
        Some(request_20.get_last_header().header().hash())
    );

    // Calling `update_prove_request` while another request is active must be rejected.
    let status = peers
        .update_prove_request(peer_index, request_10)
        .expect_err("overlapping prove request must fail at state machine level");
    assert_eq!(status.code(), StatusCode::IncorrectLastState);
}

#[tokio::test(flavor = "multi_thread")]
async fn equal_total_difficulty_empty_hint_does_not_reset_active_request() {
    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let peer_index = PeerIndex::new(1);
    let (mut protocol, nc) = setup_last_state_protocol(&chain, peer_index);

    chain.mine_to(40);
    let header_40 = chain
        .shared()
        .snapshot()
        .get_verifiable_header_by_number(40)
        .unwrap();
    let hash_40 = header_40.header().calc_header_hash();
    let total_difficulty_40 = VerifiableHeader::from(header_40.clone()).total_difficulty();

    protocol
        .received(
            nc.context(),
            peer_index,
            build_send_last_state_message(header_40),
        )
        .await;
    assert_eq!(
        sent_last_state_proof_target_hashes(&nc),
        vec![hash_40.clone()]
    );
    nc.sent_messages().borrow_mut().clear();

    // Build an alternate block 40' with the exact same total difficulty but a different hash.
    chain.rollback_to(39, Default::default());
    chain.mine_to_with(40, |block| {
        let timestamp: u64 = block.header().raw().timestamp().unpack();
        block.as_advanced_builder().timestamp(timestamp + 1).build()
    });
    let fork_header_40 = chain
        .shared()
        .snapshot()
        .get_verifiable_header_by_number(40)
        .unwrap();
    let fork_hash_40 = fork_header_40.header().calc_header_hash();
    assert_ne!(fork_hash_40, hash_40);
    assert_eq!(
        VerifiableHeader::from(fork_header_40.clone()).total_difficulty(),
        total_difficulty_40
    );

    protocol
        .received(
            nc.context(),
            peer_index,
            build_empty_last_state_proof_message(fork_header_40),
        )
        .await;
    assert!(nc.not_banned(peer_index));
    assert!(
        sent_last_state_proof_target_hashes(&nc).is_empty(),
        "equal-total-difficulty empty hint must not clear or re-send active request"
    );
    assert_eq!(
        peer_prove_request_hash(&protocol, peer_index),
        Some(hash_40.clone())
    );
    assert_eq!(peer_last_state_hash(&protocol, peer_index), hash_40);
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_blocks_proof_empty_hint_does_not_rewind_last_state() {
    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let peer_index = PeerIndex::new(1);
    let (mut protocol, nc) = setup_last_state_protocol(&chain, peer_index);

    chain.mine_to(40);
    let snapshot = chain.shared().snapshot();
    let header_29 = snapshot.get_verifiable_header_by_number(29).unwrap();
    let header_35 = snapshot.get_verifiable_header_by_number(35).unwrap();
    let header_40 = snapshot.get_verifiable_header_by_number(40).unwrap();
    let hash_29 = header_29.header().calc_header_hash();
    let hash_40 = header_40.header().calc_header_hash();

    protocol
        .peers()
        .update_last_state(peer_index, LastState::new(header_40.into()))
        .unwrap();
    let blocks_request = packed::GetBlocksProof::new_builder()
        .last_hash(hash_29.clone())
        .block_hashes(vec![hash_29].pack())
        .build();
    protocol
        .peers()
        .update_blocks_proof_request(peer_index, Some(blocks_request), false);

    // Delayed empty SendBlocksProof hint for block 35 arrives after peer.last_state moved to 40.
    let stale_blocks_hint = packed::LightClientMessage::new_builder()
        .set(
            packed::SendBlocksProof::new_builder()
                .last_header(header_35)
                .build(),
        )
        .build()
        .as_bytes();
    protocol
        .received(nc.context(), peer_index, stale_blocks_hint)
        .await;
    assert!(nc.not_banned(peer_index));
    assert_eq!(peer_last_state_hash(&protocol, peer_index), hash_40);
}

async fn enter_inflight_genesis_recovery(
    chain: &impl RunningChainExt,
    protocol: &mut LightClientProtocol,
    nc: &MockNetworkContext,
    peer_index: PeerIndex,
    height: BlockNumber,
) -> (packed::Byte32, Bytes) {
    let header = chain
        .shared()
        .snapshot()
        .get_verifiable_header_by_number(height)
        .unwrap();
    let hash = header.header().calc_header_hash();
    protocol
        .received(
            nc.context(),
            peer_index,
            build_send_last_state_message(header),
        )
        .await;
    nc.sent_messages().borrow_mut().clear();

    let proof = build_continuous_send_last_state_proof(chain, height);
    protocol
        .received(nc.context(), peer_index, proof.clone())
        .await;
    assert!(protocol.peers().pending_continuity(peer_index).is_some());
    assert_eq!(sent_last_state_proof_target_hashes(nc), vec![hash.clone()]);
    nc.sent_messages().borrow_mut().clear();
    (hash, proof)
}

async fn deliver_proof_and_assert_converged(
    chain: &impl RunningChainExt,
    protocol: &mut LightClientProtocol,
    nc: &MockNetworkContext,
    peer_index: PeerIndex,
    height: BlockNumber,
    expected_hash: &packed::Byte32,
) {
    let proof = build_continuous_send_last_state_proof(chain, height);
    protocol.received(nc.context(), peer_index, proof).await;
    assert!(nc.not_banned(peer_index));
    assert_eq!(
        protocol.storage().get_tip_header().calc_header_hash(),
        *expected_hash
    );
    assert!(sent_last_state_proof_target_hashes(nc).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn inflight_genesis_recovery_survives_newer_last_state_announcement() {
    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let peer_index = PeerIndex::new(1);
    let (mut protocol, nc) = setup_last_state_protocol(&chain, peer_index);

    chain.mine_to(40);
    let header_40 = chain
        .shared()
        .snapshot()
        .get_verifiable_header_by_number(40)
        .unwrap();
    let hash_40 = header_40.header().calc_header_hash();

    let (hash_29, proof_29) =
        enter_inflight_genesis_recovery(&chain, &mut protocol, &nc, peer_index, 29).await;

    // A newer SendLastState(40) arrives while the genesis recovery request for 29 is in flight,
    // and the periodic continuity scheduler ticks before Reply(29) arrives.
    protocol
        .received(
            nc.context(),
            peer_index,
            build_send_last_state_message(header_40),
        )
        .await;
    assert!(sent_last_state_proof_target_hashes(&nc).is_empty());
    protocol.request_continuity(&nc.context());
    assert!(
        protocol.peers().pending_continuity(peer_index).is_some(),
        "in-flight genesis recovery must retain pending_continuity across newer SendLastState"
    );

    // Valid recovery proof for 29 settles without InvalidSamples, accepts 29, and requests 40.
    protocol.received(nc.context(), peer_index, proof_29).await;
    assert!(nc.not_banned(peer_index));
    assert_eq!(
        protocol.storage().get_tip_header().calc_header_hash(),
        hash_29
    );
    assert_eq!(
        sent_last_state_proof_target_hashes(&nc),
        vec![hash_40.clone()]
    );
    nc.sent_messages().borrow_mut().clear();

    deliver_proof_and_assert_converged(&chain, &mut protocol, &nc, peer_index, 40, &hash_40).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn uncommitted_replacement_work_proof_clears_request_and_proves_newer_tip() {
    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let peer_1 = PeerIndex::new(1);
    let peer_2 = PeerIndex::new(2);
    let (mut protocol, nc) = setup_last_state_protocol(&chain, peer_1);
    protocol.peers().add_peer(peer_2);
    protocol.peers().request_last_state(peer_2).unwrap();

    chain.mine_to(40);
    let header_40 = chain
        .shared()
        .snapshot()
        .get_verifiable_header_by_number(40)
        .unwrap();
    let hash_40 = header_40.header().calc_header_hash();

    let (_, proof_29) =
        enter_inflight_genesis_recovery(&chain, &mut protocol, &nc, peer_1, 29).await;

    // Peer 1 announces block 40 while its recovery proof for 29 is still in flight.
    protocol
        .received(
            nc.context(),
            peer_1,
            build_send_last_state_message(header_40),
        )
        .await;
    assert!(sent_last_state_proof_target_hashes(&nc).is_empty());

    // Meanwhile Peer 2 advances storage tip from genesis to block 5, causing Peer 1's
    // genesis-anchored replacement-work commit to return Ok(false).
    prove_initial_tip(&chain, &mut protocol, &nc, peer_2, 5).await;

    // Peer 1's recovery proof for 29 arrives: commit returns Ok(false), so Peer 1 must
    // clear its obsolete recovery state and immediately request block 40 instead of wedging.
    protocol.received(nc.context(), peer_1, proof_29).await;
    assert!(nc.not_banned(peer_1));
    assert_eq!(
        sent_last_state_proof_target_hashes(&nc),
        vec![hash_40.clone()]
    );
    assert_eq!(
        peer_prove_request_hash(&protocol, peer_1),
        Some(hash_40.clone())
    );
    nc.sent_messages().borrow_mut().clear();

    deliver_proof_and_assert_converged(&chain, &mut protocol, &nc, peer_1, 40, &hash_40).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn uncommitted_replacement_work_proof_reproves_stationary_peer_tip() {
    let chain = MockChain::new_with_dummy_pow("test-light-client").start();
    let peer_1 = PeerIndex::new(1);
    let peer_2 = PeerIndex::new(2);
    let (mut protocol, nc) = setup_last_state_protocol(&chain, peer_1);
    protocol.peers().add_peer(peer_2);
    protocol.peers().request_last_state(peer_2).unwrap();

    chain.mine_to(29);

    // Peer 1 stays stationary at block 29 while entering genesis recovery anchored at genesis.
    let (hash_29, proof_29) =
        enter_inflight_genesis_recovery(&chain, &mut protocol, &nc, peer_1, 29).await;

    // Meanwhile Peer 2 advances storage tip from genesis to block 5.
    prove_initial_tip(&chain, &mut protocol, &nc, peer_2, 5).await;

    // Peer 1's obsolete recovery proof for 29 returns Ok(false). Because Peer 1's cached
    // prove_state(29) is also cleared, Peer 1 immediately re-requests block 29 against tip 5
    // rather than leaving storage stuck at block 5.
    protocol
        .received(nc.context(), peer_1, proof_29.clone())
        .await;
    assert!(nc.not_banned(peer_1));
    assert!(protocol
        .get_peer_state(&peer_1)
        .unwrap()
        .get_prove_state()
        .is_none());
    assert_eq!(
        sent_last_state_proof_target_hashes(&nc),
        vec![hash_29.clone()]
    );
    nc.sent_messages().borrow_mut().clear();

    deliver_proof_and_assert_converged(&chain, &mut protocol, &nc, peer_1, 29, &hash_29).await;
}
