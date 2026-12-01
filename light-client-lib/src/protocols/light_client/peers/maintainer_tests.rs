//! Review regressions run unchanged on the published production baseline first.
use super::*;
use ckb_merkle_mountain_range::{leaf_index_to_pos, util::MemMMR};
use ckb_types::{core, utilities::merkle_mountain_range::MergeHeaderDigest};

#[tokio::test]
async fn maintainer_matched_block_reorg_reaches_idle_scheduler_and_download() {
    use crate::protocols::light_client::constant::GET_IDLE_BLOCKS_TOKEN;
    let clock = faketime();
    clock.set_faketime(START);
    let mut f = Fixture::new();
    let hash = f.block.hash();
    // The integrated scheduler restores this cache from validated durable
    // coverage, so seed the fixture through the same production writer.
    let revision = crate::storage::canonical::coverage::scripts_revision(&f.storage).unwrap();
    crate::storage::canonical::coverage::save_filters(
        &f.storage,
        1,
        1,
        vec![(1, hash.clone())],
        revision,
    )
    .unwrap();
    f.protocol
        .notify(f.context.context(), GET_IDLE_BLOCKS_TOKEN)
        .await;
    assert!(!slot_is_empty(&f, Kind::Header, f.peer));
    let old_request = Captured::get(&f, Kind::Header, f.peer);
    let matched = f.peers.matched_blocks().read().await;
    assert_eq!(
        f.peers.get_matched_blocks_to_prove(&matched, 10),
        Vec::<packed::Byte32>::new(),
        "an active request must prevent duplicate scheduling"
    );
    assert_eq!(matched.get(&hash.unpack()), Some(&(false, None)));
    drop(matched);
    assert!(f
        .peers
        .get_peer(&f.peer)
        .unwrap()
        .get_blocks_proof_request()
        .unwrap()
        .should_get_blocks());
    f.receive(f.negative(Kind::Header, changed_hint(&f, 907), vec![]))
        .await;
    old_request.assert_same(&Captured::get(&f, Kind::Header, f.peer));
    let matched = f.peers.matched_blocks().read().await;
    assert_eq!(
        f.peers.get_matched_blocks_to_prove(&matched, 10),
        Vec::<packed::Byte32>::new(),
        "an active request must prevent duplicate scheduling"
    );
    assert_eq!(matched.get(&hash.unpack()), Some(&(false, None)));
    drop(matched);
    f.protocol
        .notify(f.context.context(), GET_IDLE_BLOCKS_TOKEN)
        .await;
    old_request.assert_same(&Captured::get(&f, Kind::Header, f.peer));

    clock.set_faketime(START + MESSAGE_TIMEOUT + 1);
    f.protocol
        .notify(f.context.context(), REFRESH_PEERS_TOKEN)
        .await;
    let expired_peer = f.peer;
    deliver_disconnects(&mut f, expired_peer).await;

    let survivor = PeerIndex::new(2);
    connect_proved(&mut f, survivor).await;
    f.protocol
        .notify(f.context.context(), GET_IDLE_BLOCKS_TOKEN)
        .await;
    assert!(!slot_is_empty(&f, Kind::Header, survivor));
    let reply = f.positive(Kind::Header, f.wire.clone(), false);
    f.protocol
        .received(f.context.context(), survivor, reply.as_bytes())
        .await;
    assert!(slot_is_empty(&f, Kind::Header, survivor));
    assert!(
        f.peers
            .matched_blocks()
            .read()
            .await
            .get(&hash.unpack())
            .unwrap()
            .0
    );
    assert!(f.context.sent_messages().borrow().iter().any(|(id, _, bytes)| {
        if *id != ckb_network::SupportProtocols::Sync.protocol_id() { return false; }
        matches!(packed::SyncMessageReader::from_compatible_slice(bytes).unwrap().to_enum(),
            packed::SyncMessageUnionReader::GetBlocks(request) if request.block_hashes().get(0).unwrap().to_entity() == hash)
    }), "verified matched block never reached the download scheduler");
    assert!(f.context.not_banned(f.peer));
    assert!(f.context.not_banned(survivor));
    assert!(f.context.take_disconnects().is_empty());
}

// Replace height two, extend the replacement, authenticate the new branch using
// the real last-state-proof handler, and retry with one connected peer only.
async fn single_peer_reorg(kind: Kind) {
    let clock = faketime();
    clock.set_faketime(START);
    let mut f = Fixture::new();
    let genesis = f.storage.get_genesis_block().header().into_view();
    let mut mmr = MemMMR::<packed::HeaderDigest, MergeHeaderDigest>::default();
    mmr.push(genesis.digest()).unwrap();
    let extension_one: packed::Bytes = mmr.get_root().unwrap().calc_mmr_hash().as_slice().pack();
    f.block = f
        .block
        .as_advanced_builder()
        .extension(Some(extension_one.clone()))
        .build();
    let header_one = packed::VerifiableHeader::new_builder()
        .header(f.block.header().data())
        .extension(
            packed::BytesOpt::new_builder()
                .set(Some(extension_one))
                .build(),
        )
        .parent_chain_root(mmr.get_root().unwrap())
        .build();
    mmr.push(f.block.header().digest()).unwrap();
    let root_two = mmr.get_root().unwrap();
    let extension_two: packed::Bytes = root_two.calc_mmr_hash().as_slice().pack();
    let extra_two = core::ExtraHashView::new(
        packed::Byte32::zero(),
        Some(extension_two.calc_raw_data_hash()),
    );
    let old_header = f
        .wire
        .header()
        .into_view()
        .as_advanced_builder()
        .parent_hash(f.block.hash())
        .extra_hash(extra_two.extra_hash())
        .build();
    f.wire = f
        .wire
        .as_builder()
        .header(old_header.data())
        .extension(
            packed::BytesOpt::new_builder()
                .set(Some(extension_two))
                .build(),
        )
        .parent_chain_root(root_two)
        .build();
    f.proof = mmr
        .gen_proof(vec![leaf_index_to_pos(1)])
        .unwrap()
        .proof_items()
        .to_vec()
        .pack();
    f.storage.update_last_state(
        &ckb_types::U256::from(3u64),
        &old_header.data(),
        &[f.block.header()],
    );
    let last = LastState::new(f.wire.clone().into());
    let prove_request = ProveRequest::new(last.clone(), Default::default());
    f.peers.update_last_state(f.peer, last).unwrap();
    f.peers
        .update_prove_request(f.peer, prove_request.clone())
        .unwrap();
    f.peers
        .update_prove_state(
            f.peer,
            ProveState::new_from_request(prove_request, vec![], vec![]),
        )
        .unwrap();
    let replacement = changed_hint(&f, 904);
    mmr.push(replacement.header().into_view().digest()).unwrap();
    let root = mmr.get_root().unwrap();
    let extension: packed::Bytes = root.calc_mmr_hash().as_slice().pack();
    let extra =
        core::ExtraHashView::new(packed::Byte32::zero(), Some(extension.calc_raw_data_hash()));
    let next = replacement
        .header()
        .into_view()
        .as_advanced_builder()
        .number(3u64)
        .parent_hash(replacement.header().calc_header_hash())
        .epoch(core::EpochNumberWithFraction::new(0, 3, 100))
        .extra_hash(extra.extra_hash())
        .build();
    let new_wire = packed::VerifiableHeader::new_builder()
        .header(next.data())
        .uncles_hash(packed::Byte32::zero())
        .extension(packed::BytesOpt::new_builder().set(Some(extension)).build())
        .parent_chain_root(root)
        .build();
    // The stored accepted checkpoint includes its real recent header history.
    let (difficulty, old_tip) = f.storage.get_last_state();
    f.storage
        .update_last_state(&difficulty, &old_tip, &[f.block.header()]);
    let hash = f.hash(kind);
    f.arm(kind, &hash).await;
    let old_request = Captured::get(&f, kind, f.peer);
    let old_fetch = fetch_state(&f, kind);
    f.receive(f.negative(kind, new_wire.clone(), vec![])).await;
    old_request.assert_same(&Captured::get(&f, kind, f.peer));
    assert_eq!(fetch_state(&f, kind), old_fetch);
    assert_eligible(&f, kind, false);
    f.tick().await;
    old_request.assert_same(&Captured::get(&f, kind, f.peer));
    f.protocol
        .notify(f.context.context(), REFRESH_PEERS_TOKEN)
        .await;
    assert!(f
        .peers
        .get_state(&f.peer)
        .unwrap()
        .get_prove_request()
        .is_some());
    let state_reply = packed::LightClientMessage::new_builder()
        .set(
            packed::SendLastStateProof::new_builder()
                .last_header(new_wire.clone())
                .headers(vec![header_one, replacement].pack())
                .proof(
                    mmr.gen_proof(vec![leaf_index_to_pos(1), leaf_index_to_pos(2)])
                        .unwrap()
                        .proof_items()
                        .to_vec()
                        .pack(),
                )
                .build(),
        )
        .build();
    f.receive(state_reply).await;
    assert_eq!(
        f.storage.get_tip_header().as_slice(),
        new_wire.header().as_slice(),
        "last-state proof did not accept reorg"
    );
    assert!(slot_is_empty(&f, kind, f.peer));
    assert_eligible(&f, kind, true);
    f.wire = new_wire;
    f.proof = mmr
        .gen_proof(vec![leaf_index_to_pos(1)])
        .unwrap()
        .proof_items()
        .to_vec()
        .pack();
    let index = f.peer;
    retry_and_complete(&mut f, kind, index).await;
    assert!(f.context.take_disconnects().is_empty());
    assert!(f.context.not_banned(index));
}

#[tokio::test]
async fn maintainer_one_peer_block_reorg_proves_new_tip_and_completes() {
    single_peer_reorg(Kind::Header).await;
}
#[tokio::test]
async fn maintainer_one_peer_transaction_reorg_proves_new_tip_and_completes() {
    single_peer_reorg(Kind::Transaction).await;
}

#[tokio::test]
async fn maintainer_block_handler_rechecks_owner_after_lock_await() {
    let clock = faketime();
    clock.set_faketime(START);
    let mut f = Fixture::new();
    let hash = f.hash(Kind::Header);
    f.arm(Kind::Header, &hash).await;
    let peer = f.peer;
    let peers = f.peers.clone();
    let request = peers
        .get_peer(&peer)
        .unwrap()
        .get_blocks_proof_request()
        .unwrap()
        .content
        .clone();
    peers.update_blocks_proof_request(peer, Some(request.clone()), true);
    let old = Captured::get(&f, Kind::Header, peer);
    let before = fetch_state(&f, Kind::Header);
    let mut lock = peers.matched_blocks().write().await;
    lock.insert(hash.unpack(), (false, None));
    let reply = f.positive(Kind::Header, f.wire.clone(), false);
    let context = f.context.context();
    {
        let receive = f.protocol.received(context, peer, reply.as_bytes());
        tokio::pin!(receive);
        tokio::select! {
            _ = &mut receive => panic!("handler did not wait for matched-block lock"),
            _ = tokio::task::yield_now() => {}
        }
        peers.update_blocks_proof_request(peer, Some(request), true);
        drop(lock);
        receive.await;
    }
    assert!(f.storage.get_header(&hash).is_none());
    assert_eq!(
        peers
            .matched_blocks()
            .read()
            .await
            .get(&hash.unpack())
            .unwrap(),
        &(false, None)
    );
    assert_eq!(fetch_state(&f, Kind::Header), before);
    assert!(!old.finish(&f, peer, true));
    assert!(!slot_is_empty(&f, Kind::Header, peer));
}

async fn reorg_request_recovers_after_bounded_timeout(kind: Kind) {
    let clock = faketime();
    clock.set_faketime(START);
    let mut f = Fixture::new();
    let hash = f.hash(kind);
    f.arm(kind, &hash).await;
    let old = Captured::get(&f, kind, f.peer);
    let accepted = accepted_state(&f);
    let hint = changed_hint(&f, 902);
    f.receive(f.negative(kind, hint.clone(), vec![])).await;
    assert_eq!(observed(&f), hint.header().as_slice());
    assert_eq!(accepted_state(&f), accepted);
    old.assert_same(&Captured::get(&f, kind, f.peer));
    assert_eligible(&f, kind, false);
    assert!(f.context.not_banned(f.peer));
    assert!(f.context.take_disconnects().is_empty());
    let before_hint_replay = fetch_state(&f, kind);
    f.context.sent_messages().borrow_mut().clear();
    for _ in 0..3 {
        f.receive(f.negative(kind, hint.clone(), vec![])).await;
        old.assert_same(&Captured::get(&f, kind, f.peer));
        assert_eq!(fetch_state(&f, kind), before_hint_replay);
        assert_eq!(accepted_state(&f), accepted);
    }
    clock.set_faketime(START + MESSAGE_TIMEOUT);
    f.protocol
        .notify(f.context.context(), REFRESH_PEERS_TOKEN)
        .await;
    assert!(f.context.take_disconnects().is_empty());
    assert_eligible(&f, kind, false);
    clock.set_faketime(START + MESSAGE_TIMEOUT + 1);
    let survivor = PeerIndex::new(2);
    connect_proved(&mut f, survivor).await;
    f.protocol
        .notify(f.context.context(), REFRESH_PEERS_TOKEN)
        .await;
    assert_eligible(&f, kind, true);
    let expired_peer = f.peer;
    deliver_disconnects(&mut f, expired_peer).await;
    retry_and_complete(&mut f, kind, survivor).await;
    assert!(f.context.take_disconnects().is_empty());
    assert!(!old.finish(&f, f.peer, true));
}

#[tokio::test]
async fn maintainer_block_reorg_recovers_after_bounded_timeout() {
    reorg_request_recovers_after_bounded_timeout(Kind::Header).await;
}
#[tokio::test]
async fn maintainer_transaction_reorg_recovers_after_bounded_timeout() {
    reorg_request_recovers_after_bounded_timeout(Kind::Transaction).await;
}

async fn reorg_request_recovers_after_timeout_with_reconnected_peer(kind: Kind) {
    let clock = faketime();
    clock.set_faketime(START);
    let mut f = Fixture::new();
    let hash = f.hash(kind);
    f.arm(kind, &hash).await;
    let old = Captured::get(&f, kind, f.peer);
    let hint = changed_hint(&f, 909);
    f.receive(f.negative(kind, hint.clone(), vec![])).await;
    old.assert_same(&Captured::get(&f, kind, f.peer));

    clock.set_faketime(START + MESSAGE_TIMEOUT + 1);
    f.protocol
        .notify(f.context.context(), REFRESH_PEERS_TOKEN)
        .await;
    let peer = f.peer;
    deliver_disconnects(&mut f, peer).await;
    assert_eligible(&f, kind, true);

    connect_proved(&mut f, peer).await;
    f.context.sent_messages().borrow_mut().clear();
    f.tick().await;
    assert!(f
        .context
        .sent_messages()
        .borrow()
        .iter()
        .any(|(_, index, bytes)| {
            if *index != peer {
                return false;
            }
            match (
                kind,
                packed::LightClientMessageReader::from_compatible_slice(bytes)
                    .unwrap()
                    .to_enum(),
            ) {
                (Kind::Header, packed::LightClientMessageUnionReader::GetBlocksProof(request)) => {
                    request.block_hashes().as_slice() == vec![hash.clone()].pack().as_slice()
                }
                (
                    Kind::Transaction,
                    packed::LightClientMessageUnionReader::GetTransactionsProof(request),
                ) => request.tx_hashes().as_slice() == vec![hash.clone()].pack().as_slice(),
                _ => false,
            }
        }));
    assert!(!old.finish(&f, peer, true));
    assert!(!slot_is_empty(&f, kind, peer));
    let reply = f.positive(kind, f.wire.clone(), false);
    f.protocol
        .received(f.context.context(), peer, reply.as_bytes())
        .await;
    assert!(slot_is_empty(&f, kind, peer));
    assert!(f.present(kind));
    assert!(f.context.not_banned(peer));
    assert!(f.context.take_disconnects().is_empty());
}

#[tokio::test]
async fn maintainer_block_reorg_recovers_after_timeout_and_reconnect() {
    reorg_request_recovers_after_timeout_with_reconnected_peer(Kind::Header).await;
}

#[tokio::test]
async fn maintainer_transaction_reorg_recovers_after_timeout_and_reconnect() {
    reorg_request_recovers_after_timeout_with_reconnected_peer(Kind::Transaction).await;
}

#[derive(Clone, Copy, Debug)]
enum Bad {
    ExtraData,
    InvalidHint,
    Extra,
    Subset,
    Unrelated,
    Duplicate,
    Overlap,
    Unsolicited,
    DifferentAnchor,
}

fn unwanted(f: &Fixture, kind: Kind, bad: Bad) -> packed::LightClientMessage {
    let hash = f.hash(kind);
    let extra = packed::Byte32::new([78; 32]);
    match bad {
        Bad::ExtraData => match f.positive(kind, f.wire.clone(), false).to_enum() {
            packed::LightClientMessageUnion::SendBlocksProof(m) => {
                let content =
                    packed::SendBlocksProofV1::from_compatible_slice(m.as_slice()).unwrap();
                let unrequested = f
                    .block
                    .header()
                    .as_advanced_builder()
                    .nonce(999u128)
                    .build();
                packed::LightClientMessage::new_builder()
                    .set(
                        content
                            .as_builder()
                            .headers(vec![f.block.header().data(), unrequested.data()].pack())
                            .blocks_uncles_hash(vec![f.block.calc_uncles_hash(); 2].pack())
                            .blocks_extension(vec![packed::BytesOpt::default(); 2])
                            .build(),
                    )
                    .build()
            }
            packed::LightClientMessageUnion::SendTransactionsProof(m) => {
                let content =
                    packed::SendTransactionsProofV1::from_compatible_slice(m.as_slice()).unwrap();
                let block = content.filtered_blocks().get(0).unwrap();
                let tx = f.block.transactions()[0]
                    .clone()
                    .as_advanced_builder()
                    .version(99u32)
                    .build();
                let block = block
                    .as_builder()
                    .transactions(vec![f.block.transactions()[0].data(), tx.data()].pack())
                    .build();
                packed::LightClientMessage::new_builder()
                    .set(content.as_builder().filtered_blocks(vec![block]).build())
                    .build()
            }
            _ => unreachable!(),
        },
        Bad::InvalidHint => f.negative(
            kind,
            changed_hint(f, 906)
                .as_builder()
                .extension(packed::BytesOpt::default())
                .build(),
            vec![],
        ),
        Bad::Extra => f.negative(kind, f.wire.clone(), vec![hash, extra]),
        Bad::Subset => f.negative(kind, f.wire.clone(), vec![]),
        Bad::Unrelated => f.negative(kind, f.wire.clone(), vec![extra]),
        Bad::Duplicate => f.negative(kind, f.wire.clone(), vec![hash.clone(), hash]),
        Bad::Unsolicited => large_positive(f, kind, f.wire.clone()),
        Bad::DifferentAnchor => large_positive(f, kind, changed_hint(f, 903)),
        Bad::Overlap => match f.positive(kind, f.wire.clone(), false).to_enum() {
            packed::LightClientMessageUnion::SendBlocksProof(m) => {
                packed::LightClientMessage::new_builder()
                    .set(
                        packed::SendBlocksProofV1::from_compatible_slice(m.as_slice())
                            .unwrap()
                            .as_builder()
                            .missing_block_hashes(vec![hash].pack())
                            .build(),
                    )
                    .build()
            }
            packed::LightClientMessageUnion::SendTransactionsProof(m) => {
                packed::LightClientMessage::new_builder()
                    .set(
                        packed::SendTransactionsProofV1::from_compatible_slice(m.as_slice())
                            .unwrap()
                            .as_builder()
                            .missing_tx_hashes(vec![hash].pack())
                            .build(),
                    )
                    .build()
            }
            _ => unreachable!(),
        },
    }
}

fn large_positive(
    f: &Fixture,
    kind: Kind,
    wire: packed::VerifiableHeader,
) -> packed::LightClientMessage {
    const COUNT: usize = 512;
    match f.positive(kind, wire, false).to_enum() {
        packed::LightClientMessageUnion::SendBlocksProof(m) => {
            let content = packed::SendBlocksProofV1::from_compatible_slice(m.as_slice()).unwrap();
            packed::LightClientMessage::new_builder()
                .set(
                    content
                        .as_builder()
                        .headers(vec![f.block.header().data(); COUNT].pack())
                        .blocks_uncles_hash(vec![f.block.calc_uncles_hash(); COUNT].pack())
                        .blocks_extension(vec![packed::BytesOpt::default(); COUNT])
                        .build(),
                )
                .build()
        }
        packed::LightClientMessageUnion::SendTransactionsProof(m) => {
            let content =
                packed::SendTransactionsProofV1::from_compatible_slice(m.as_slice()).unwrap();
            let block = content.filtered_blocks().get(0).unwrap();
            packed::LightClientMessage::new_builder()
                .set(
                    content
                        .as_builder()
                        .filtered_blocks(vec![block; COUNT])
                        .blocks_uncles_hash(vec![f.block.calc_uncles_hash(); COUNT].pack())
                        .blocks_extension(vec![packed::BytesOpt::default(); COUNT])
                        .build(),
                )
                .build()
        }
        _ => unreachable!(),
    }
}

async fn rejection(kind: Kind, cases: &[Bad]) {
    let clock = faketime();
    for &bad in cases {
        clock.set_faketime(START);
        let mut f = Fixture::new();
        let hash = f.hash(kind);
        f.arm(kind, &hash).await;
        if matches!(bad, Bad::Unsolicited) {
            f.receive(f.positive(kind, f.wire.clone(), false)).await;
            assert!(slot_is_empty(&f, kind, f.peer));
            // Put independent work on a second peer before the flood.
            let survivor = PeerIndex::new(2);
            connect_proved(&mut f, survivor).await;
        }
        let owner = (!matches!(bad, Bad::Unsolicited)).then(|| Captured::get(&f, kind, f.peer));
        let accepted = accepted_state(&f);
        let observed_before = observed(&f);
        let expected = match bad {
            Bad::Unsolicited => StatusCode::PeerIsNotOnProcess,
            Bad::InvalidHint => StatusCode::InvalidChainRoot,
            _ => StatusCode::UnexpectedResponse,
        };
        let message = unwanted(&f, kind, bad);
        let status = f
            .protocol
            .try_process(&f.context.context(), f.peer, message.as_reader().to_enum())
            .await;
        assert_eq!(status.code(), expected);
        for attempt in 0..=10 {
            f.receive(unwanted(&f, kind, bad)).await;
            if let Some(owner) = &owner {
                owner.assert_same(&Captured::get(&f, kind, f.peer));
                assert_eligible(&f, kind, false);
                assert!(!f.present(kind));
            } else {
                assert!(slot_is_empty(&f, kind, f.peer));
            }
            assert_eq!(accepted_state(&f), accepted);
            assert_eq!(observed(&f), observed_before);
            if attempt < 10 {
                assert!(f.context.not_banned(f.peer));
            }
        }
        assert!(
            f.context.banned_since(f.peer, expected),
            "{kind:?} {bad:?} flood escaped penalty"
        );
        deliver_ban(&mut f).await;
        let survivor = PeerIndex::new(2);
        if owner.is_some() {
            assert_eligible(&f, kind, true);
            connect_proved(&mut f, survivor).await;
            retry_and_complete(&mut f, kind, survivor).await;
        } else {
            // Completion survived the unsolicited flood; new work is schedulable.
            assert!(f.present(kind));
            let next = packed::Byte32::new([79; 32]);
            assert_eq!(f.fetch(kind, &next), "added");
            f.tick().await;
            assert!(!slot_is_empty(&f, kind, survivor));
            let reply = f.negative(kind, f.wire.clone(), vec![next.clone()]);
            f.protocol
                .received(f.context.context(), survivor, reply.as_bytes())
                .await;
            assert_eq!(f.fetch(kind, &next), "missing");
            assert!(slot_is_empty(&f, kind, survivor));
            assert!(f.context.not_banned(survivor));
        }
        println!("maintainer {kind:?} {bad:?}: limiter ban, delivered disconnect, preserved owner, survivor completion");
    }
}

#[tokio::test]
async fn maintainer_block_mismatched_sets_are_penalized() {
    rejection(
        Kind::Header,
        &[
            Bad::Extra,
            Bad::ExtraData,
            Bad::Subset,
            Bad::Unrelated,
            Bad::Duplicate,
            Bad::Overlap,
        ],
    )
    .await;
}
#[tokio::test]
async fn maintainer_transaction_mismatched_sets_are_penalized() {
    rejection(
        Kind::Transaction,
        &[
            Bad::Extra,
            Bad::ExtraData,
            Bad::Subset,
            Bad::Unrelated,
            Bad::Duplicate,
            Bad::Overlap,
        ],
    )
    .await;
}
#[tokio::test]
async fn maintainer_block_unsolicited_is_penalized() {
    rejection(Kind::Header, &[Bad::Unsolicited]).await;
}
#[tokio::test]
async fn maintainer_transaction_unsolicited_is_penalized() {
    rejection(Kind::Transaction, &[Bad::Unsolicited]).await;
}
#[tokio::test]
async fn maintainer_block_different_anchor_data_is_penalized() {
    rejection(Kind::Header, &[Bad::DifferentAnchor]).await;
}
#[tokio::test]
async fn maintainer_transaction_different_anchor_data_is_penalized() {
    rejection(Kind::Transaction, &[Bad::DifferentAnchor]).await;
}

#[tokio::test]
async fn maintainer_forged_and_replayed_hints_are_bounded() {
    for kind in KINDS {
        rejection(kind, &[Bad::InvalidHint]).await;
        let clock = faketime();
        clock.set_faketime(START);
        let mut f = Fixture::new();
        let hash = f.hash(kind);
        f.arm(kind, &hash).await;
        let owner = Captured::get(&f, kind, f.peer);
        let before_fetch = fetch_state(&f, kind);
        let before_accepted = accepted_state(&f);
        let hint = changed_hint(&f, 905);
        for _ in 0..11 {
            f.receive(f.negative(kind, hint.clone(), vec![])).await;
            owner.assert_same(&Captured::get(&f, kind, f.peer));
            assert_eq!(fetch_state(&f, kind), before_fetch);
            assert_eq!(accepted_state(&f), before_accepted);
            assert!(f.context.not_banned(f.peer));
            assert!(f.context.take_disconnects().is_empty());
        }
    }
}

#[tokio::test]
async fn maintainer_hashless_hint_after_replacement_preserves_current_owner() {
    let clock = faketime();
    clock.set_faketime(START);
    for kind in KINDS {
        // Exercise an identical replacement, an unrelated anchor, and a
        // replacement whose anchor equals the delayed hint's tip.
        for replacement_mode in 0..3 {
            let mut f = Fixture::new();
            let hash = f.hash(kind);
            f.arm(kind, &hash).await;
            let old = Captured::get(&f, kind, f.peer);
            let hint = changed_hint(&f, 908);
            assert_eq!(
                hint.header().into_view().number(),
                f.wire.header().into_view().number(),
                "competing hint must have the same height"
            );
            assert_eq!(
                hint.parent_chain_root().as_slice(),
                f.wire.parent_chain_root().as_slice(),
                "competing hint must share the same parent-chain work"
            );
            assert_eq!(
                hint.header().into_view().compact_target(),
                f.wire.header().into_view().compact_target(),
                "competing hint must have the same work"
            );
            assert_ne!(
                hint.header().calc_header_hash(),
                f.wire.header().calc_header_hash()
            );
            let hint_anchor = hint.header().calc_header_hash();
            let delayed_hint = f.negative(kind, hint, vec![]);
            match kind {
                Kind::Header => {
                    let original = match &old {
                        Captured::Header(request) => request.content.clone(),
                        _ => unreachable!(),
                    };
                    let replacement = match replacement_mode {
                        0 => original,
                        1 | 2 => {
                            let anchor = if replacement_mode == 1 {
                                packed::Byte32::new([255; 32])
                            } else {
                                hint_anchor.clone()
                            };
                            packed::GetBlocksProof::new_builder()
                                .last_hash(anchor)
                                .block_hashes(vec![hash].pack())
                                .build()
                        }
                        _ => unreachable!(),
                    };
                    f.peers
                        .update_blocks_proof_request(f.peer, Some(replacement), false);
                }
                Kind::Transaction => {
                    let original = match &old {
                        Captured::Transaction(request) => request.content.clone(),
                        _ => unreachable!(),
                    };
                    let replacement = match replacement_mode {
                        0 => original,
                        1 | 2 => {
                            let anchor = if replacement_mode == 1 {
                                packed::Byte32::new([255; 32])
                            } else {
                                hint_anchor.clone()
                            };
                            packed::GetTransactionsProof::new_builder()
                                .last_hash(anchor)
                                .tx_hashes(vec![hash].pack())
                                .build()
                        }
                        _ => unreachable!(),
                    };
                    f.peers.update_txs_proof_request(f.peer, Some(replacement));
                }
            }
            let current = Captured::get(&f, kind, f.peer);
            match (&old, &current) {
                (Captured::Header(old), Captured::Header(current)) => {
                    assert!(!Arc::ptr_eq(&old.owner, &current.owner));
                }
                (Captured::Transaction(old), Captured::Transaction(current)) => {
                    assert!(!Arc::ptr_eq(&old.owner, &current.owner));
                }
                _ => unreachable!(),
            }
            let before_fetch = fetch_state(&f, kind);
            let before_accepted = accepted_state(&f);
            f.receive(delayed_hint).await;
            current.assert_same(&Captured::get(&f, kind, f.peer));
            assert_eq!(fetch_state(&f, kind), before_fetch);
            assert_eq!(accepted_state(&f), before_accepted);
            assert!(f.context.not_banned(f.peer));
            assert!(f.context.take_disconnects().is_empty());
        }
    }
}

#[tokio::test]
async fn wo48_valid_matched_proof_from_before_script_change_does_not_ban_peer() {
    use super::{faketime, Captured, Fixture, Kind, START};
    use crate::protocols::light_client::constant::GET_IDLE_BLOCKS_TOKEN;
    use crate::storage::{
        canonical::coverage, LightClientStorage, ScriptStatus, ScriptType, SetScriptsCommand,
        StorageBackend,
    };
    use ckb_types::{
        packed,
        prelude::{Builder, Entity, Pack, Unpack},
    };

    let clock = faketime();
    clock.set_faketime(START);
    let mut f = Fixture::new();
    let hash = f.block.hash();
    let script_a = packed::Script::new_builder()
        .args(b"wo48-range-a".as_slice().pack())
        .build();
    f.storage.update_filter_scripts(
        vec![ScriptStatus {
            script: script_a,
            script_type: ScriptType::Lock,
            block_number: 0,
        }],
        SetScriptsCommand::All,
    );
    let revision_a = coverage::scripts_revision(&f.storage).unwrap();
    coverage::save_filters(&f.storage, 1, 1, vec![(1, hash.clone())], revision_a).unwrap();

    f.protocol
        .notify(f.context.context(), GET_IDLE_BLOCKS_TOKEN)
        .await;
    let Captured::Header(request_a) = Captured::get(&f, Kind::Header, f.peer) else {
        panic!("idle scheduler did not create a header proof request");
    };
    assert_eq!(request_a.block_hashes(), vec![hash.unpack()]);
    assert!(f
        .peers
        .get_peer(&f.peer)
        .unwrap()
        .get_blocks_proof_request()
        .unwrap()
        .should_get_blocks());

    let script_b = packed::Script::new_builder()
        .args(b"wo48-range-b".as_slice().pack())
        .build();
    f.storage.update_filter_scripts(
        vec![ScriptStatus {
            script: script_b,
            script_type: ScriptType::Lock,
            block_number: 0,
        }],
        SetScriptsCommand::All,
    );
    let revision_b = coverage::scripts_revision(&f.storage).unwrap();
    coverage::save_filters(
        &f.storage,
        2,
        1,
        vec![(2, f.wire.header().calc_header_hash())],
        revision_b,
    )
    .unwrap();
    let range_b_key = coverage::key(2);
    let range_b_before = StorageBackend::get(&f.storage, range_b_key.clone())
        .unwrap()
        .expect("durable range B");
    let range_b = f.storage.get_earliest_matched_blocks().unwrap();
    assert_eq!(range_b.start_number, 2);
    assert_eq!(range_b.blocks_count, 1);

    let response = f.positive(Kind::Header, f.wire.clone(), false);
    f.receive(response).await;
    let not_banned = f.context.not_banned(f.peer);
    let disconnects = f.context.take_disconnects();
    let range_b_after = StorageBackend::get(&f.storage, range_b_key).unwrap();
    let range_b_unchanged = range_b_after.as_deref() == Some(range_b_before.as_slice());
    assert!(
        not_banned && disconnects.is_empty() && range_b_unchanged,
        "range-A response affected peer or range B: not_banned={not_banned}, disconnects={disconnects:?}, range_b_unchanged={range_b_unchanged}"
    );
}
