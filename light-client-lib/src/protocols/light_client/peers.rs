use std::{
    collections::{HashMap, HashSet},
    fmt, mem,
    num::NonZeroU32,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use ckb_network::PeerIndex;
use ckb_systemtime::unix_time_as_millis;
use ckb_types::{
    core::{BlockNumber, HeaderView},
    packed,
    packed::Byte32,
    prelude::*,
    utilities::merkle_mountain_range::VerifiableHeader,
    H256,
};
use dashmap::DashMap;
use governor::{clock::DefaultClock, state::keyed::DefaultKeyedStateStore, Quota, RateLimiter};

use crate::{
    mutex_lock,
    protocols::{Status, StatusCode, BAD_MESSAGE_ALLOWED_EACH_HOUR, MESSAGE_TIMEOUT},
    read_lock,
    types::{Mutex, RwLock},
    write_lock,
};

pub type BadMessageRateLimiter<T> = RateLimiter<T, DefaultKeyedStateStore<T>, DefaultClock>;

pub struct Peers {
    pending_continuity: DashMap<PeerIndex, (Byte32, ProveState)>,
    inner: DashMap<PeerIndex, Peer>,
    // The headers are fetching, the value is:
    fetching_headers: DashMap<Byte32, FetchInfo>,
    // The transactions are fetching, the value is:
    fetching_txs: DashMap<Byte32, FetchInfo>,

    // The matched block filters to download, the key is the block hash, the value is:
    //   * if the block is proved
    //   * the downloaded block
    matched_blocks: tokio::sync::RwLock<HashMap<H256, (bool, Option<packed::Block>)>>,

    // Data:
    // - Cached check point index.
    // - Block filter hashes between current cached check point and next cached check point.
    //   - Exclude the cached check point.
    //   - Include at the next cached check point.
    cached_block_filter_hashes: RwLock<(u32, Vec<packed::Byte32>)>,

    #[cfg(not(test))]
    max_outbound_peers: u32,

    #[cfg(test)]
    max_outbound_peers: std::sync::RwLock<u32>,

    check_point_interval: BlockNumber,
    start_check_point: (u32, packed::Byte32),

    rate_limiter: Mutex<BadMessageRateLimiter<PeerIndex>>,

    #[cfg(test)]
    bad_message_allowed_each_hour: u32,
}

#[derive(Clone)]
pub struct Peer {
    // The peer is just discovered when it's `None`.
    state: PeerState,
    blocks_proof_request: Option<BlocksProofRequest>,
    blocks_request: Option<BlocksRequest>,
    // A proof hint reported this anchor absent from this peer's chain. Keep
    // requests off it until the accepted tip changes; do not retry in a loop.
    unavailable_proof_anchor: Option<Byte32>,
    txs_proof_request: Option<TransactionsProofRequest>,
    matched_misses: HashMap<H256, (Byte32, u64)>,
    check_points: CheckPoints,
    latest_block_filter_hashes: LatestBlockFilterHashes,
}

pub struct FetchInfo {
    // the added timestamp
    added_ts: u64,
    // the first fetch timestamp
    first_sent: u64,
    // whether the request is timeout
    timeout: bool,
    // whether the data to fetch is not on chain
    missing: bool,
}

#[derive(Clone)]
pub struct LastState {
    header: VerifiableHeader,
    update_ts: u64,
}

/*
 * ```plantuml
 * @startuml
 * state "Initialized"                as st1
 * state "RequestFirstLastState"      as st2
 * state "OnlyHasLastState"           as st3
 * state "RequestFirstLastStateProof" as st4
 * state "Ready"                      as st5
 * state "RequestNewLastState"        as st6
 * state "RequestNewLastStateProof"   as st7
 *
 * [*] ->   st1 : Connect Peer
 * st1 ->   st2 : Send    GetLastState
 * st2 -D-> st3 : Receive SendLastState
 * st3 ->   st4 : Send    GetLastStateProof
 * st4 ->   st5 : Receive SendLastStateProof
 * st5 -U-> st6 : Send    GetLastState
 * st6 ->   st5 : Receive SendLastState
 * st5 -D-> st7 : Send    GetLastStateProof
 * st7 ->   st5 : Receive SendLastStateProof
 * @endum
 * ```
 */
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Default)]
pub enum PeerState {
    #[default]
    Initialized,
    RequestFirstLastState {
        when_sent: u64,
    },
    OnlyHasLastState {
        last_state: LastState,
    },
    RequestFirstLastStateProof {
        last_state: LastState,
        request: ProveRequest,
        when_sent: u64,
    },
    Ready {
        last_state: LastState,
        prove_state: ProveState,
    },
    RequestNewLastState {
        last_state: LastState,
        prove_state: ProveState,
        when_sent: u64,
    },
    RequestNewLastStateProof {
        last_state: LastState,
        prove_state: ProveState,
        request: ProveRequest,
        when_sent: u64,
    },
}

#[derive(Clone)]
pub struct ProveRequest {
    last_state: LastState,
    content: packed::GetLastStateProof,
    skip_check_tau: bool,
    long_fork_detected: bool,
    recovery_accepted_tip: Option<Byte32>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AuthenticatedRollbackBoundary {
    accepted_tip: Byte32,
    candidate_tip: Byte32,
    number: BlockNumber,
    hash: Byte32,
}

impl AuthenticatedRollbackBoundary {
    pub(crate) fn new(
        accepted_tip: Byte32,
        candidate_tip: Byte32,
        number: BlockNumber,
        hash: Byte32,
    ) -> Self {
        Self {
            accepted_tip,
            candidate_tip,
            number,
            hash,
        }
    }

    pub(crate) fn matches(&self, accepted_tip: &Byte32, candidate_tip: &Byte32) -> bool {
        &self.accepted_tip == accepted_tip && &self.candidate_tip == candidate_tip
    }

    pub(crate) fn number(&self) -> BlockNumber {
        self.number
    }
}

#[derive(Clone)]
pub(crate) struct VerifiedReplacementWork {
    pub(crate) accepted_tip: Byte32,
    pub(crate) candidate_tip: Byte32,
    request_content: packed::GetLastStateProof,
    pub(crate) rollback_boundary: Option<AuthenticatedRollbackBoundary>,
}

#[derive(Clone)]
pub struct ProveState {
    pub(crate) proved_headers: Vec<HeaderView>,
    pub(crate) needs_genesis_bridge: bool,
    pub(crate) continuity_retries: u8,
    pub(crate) recovery_sampling_requests: u8,
    pub(crate) recovery_accepted_tip: Option<Byte32>,
    pub(crate) work_anchor: Option<(BlockNumber, Byte32)>,
    pub(crate) verified_replacement_work: Option<VerifiedReplacementWork>,
    pub(crate) authenticated_rollback_boundary: Option<AuthenticatedRollbackBoundary>,
    last_state: LastState,
    reorg_last_headers: Vec<HeaderView>,
    last_headers: Vec<HeaderView>,
}

#[derive(Clone)]
pub(crate) struct BlocksProofRequest {
    owner: Arc<()>,
    pub(crate) uncorrelated_hint: Arc<AtomicBool>,
    content: packed::GetBlocksProof,
    when_sent: u64,
    should_get_blocks: bool,
    range_ownership: Option<(u64, u64, u64)>,
}

#[derive(Clone)]
pub(crate) struct BlocksRequest {
    // the value indicate if the block is received
    hashes: HashMap<H256, bool>,
    when_sent: u64,
}

#[derive(Clone)]
pub(crate) struct TransactionsProofRequest {
    owner: Arc<()>,
    pub(crate) uncorrelated_hint: Arc<AtomicBool>,
    content: packed::GetTransactionsProof,
    when_sent: u64,
}

#[derive(Clone)]
pub(crate) struct CheckPoints {
    check_point_interval: BlockNumber,
    // The index of the first check point in the memory.
    index_of_first_check_point: u32,
    // Exists at least 1 check point.
    // N.B. Do NOT leak any API that could make this vector be empty.
    inner: Vec<packed::Byte32>,
}

#[derive(Clone)]
pub(crate) struct LatestBlockFilterHashes {
    // The previous block number of the first block filter hash.
    check_point_number: BlockNumber,
    inner: Vec<packed::Byte32>,
}

impl FetchInfo {
    pub fn new(added_ts: u64, first_sent: u64, timeout: bool, missing: bool) -> FetchInfo {
        FetchInfo {
            added_ts,
            first_sent,
            timeout,
            missing,
        }
    }
    #[cfg(test)]
    pub fn first_sent(&self) -> u64 {
        self.first_sent
    }
    #[cfg(test)]
    pub fn missing(&self) -> bool {
        self.missing
    }
    fn new_add(added_ts: u64) -> FetchInfo {
        FetchInfo {
            added_ts,
            first_sent: 0,
            timeout: false,
            missing: false,
        }
    }
}

impl AsRef<VerifiableHeader> for LastState {
    fn as_ref(&self) -> &VerifiableHeader {
        &self.header
    }
}

impl fmt::Display for LastState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let header = self.header.header();
        if f.alternate() {
            write!(
                f,
                "LastState {{ num: {}, hash: {:#x}, ts: {} }}",
                header.number(),
                header.hash(),
                self.update_ts
            )
        } else {
            write!(f, "{}", header.number())
        }
    }
}

impl LastState {
    pub fn new(header: VerifiableHeader) -> LastState {
        LastState {
            header,
            update_ts: unix_time_as_millis(),
        }
    }

    pub(crate) fn update_ts(&self) -> u64 {
        self.update_ts
    }

    pub(crate) fn is_same_as(&self, another: &Self) -> bool {
        if_verifiable_headers_are_same(&self.header, &another.header)
    }
}

impl fmt::Display for ProveRequest {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let tau_status = if self.skip_check_tau {
            "skipped"
        } else {
            "normal"
        };
        if f.alternate() {
            write!(
                f,
                "LastState {{ last_state: {:#}, tau: {}, fork: {}, recovery: {} }}",
                self.last_state,
                tau_status,
                self.long_fork_detected,
                self.recovery_accepted_tip.is_some(),
            )
        } else {
            write!(
                f,
                "{} (tau: {}, fork: {}, recovery: {})",
                self.last_state,
                tau_status,
                self.long_fork_detected,
                self.recovery_accepted_tip.is_some(),
            )
        }
    }
}

impl ProveRequest {
    pub fn new(last_state: LastState, content: packed::GetLastStateProof) -> Self {
        Self {
            last_state,
            content,
            skip_check_tau: false,
            long_fork_detected: false,
            recovery_accepted_tip: None,
        }
    }

    pub fn get_last_header(&self) -> &VerifiableHeader {
        self.last_state.as_ref()
    }

    pub(crate) fn is_same_as(&self, another: &VerifiableHeader) -> bool {
        if_verifiable_headers_are_same(self.get_last_header(), another)
    }

    pub(crate) fn get_content(&self) -> &packed::GetLastStateProof {
        &self.content
    }

    pub(crate) fn if_skip_check_tau(&self) -> bool {
        self.skip_check_tau
    }

    pub(crate) fn skip_check_tau(&mut self) {
        self.skip_check_tau = true;
    }

    #[cfg(test)]
    pub(crate) fn long_fork_detected(&mut self) {
        self.long_fork_detected = true;
    }

    pub(crate) fn replacement_work_recovery(&mut self, accepted_tip: Byte32) {
        self.long_fork_detected = true;
        self.recovery_accepted_tip = Some(accepted_tip);
    }

    pub(crate) fn recovery_accepted_tip(&self) -> Option<&Byte32> {
        self.recovery_accepted_tip.as_ref()
    }
}

impl VerifiedReplacementWork {
    pub(crate) fn new(
        accepted_tip: Byte32,
        candidate_tip: Byte32,
        request_content: packed::GetLastStateProof,
        rollback_boundary: Option<AuthenticatedRollbackBoundary>,
    ) -> Self {
        Self {
            accepted_tip,
            candidate_tip,
            request_content,
            rollback_boundary,
        }
    }

    pub(crate) fn matches_request(
        &self,
        accepted_tip: &Byte32,
        candidate_tip: &Byte32,
        request: &ProveRequest,
    ) -> bool {
        &self.accepted_tip == accepted_tip
            && &self.candidate_tip == candidate_tip
            && self
                .rollback_boundary
                .as_ref()
                .is_none_or(|boundary| boundary.matches(accepted_tip, candidate_tip))
            && request.recovery_accepted_tip() == Some(accepted_tip)
            && request.get_last_header().header().hash() == *candidate_tip
            && self.request_content.as_slice() == request.get_content().as_slice()
    }
}

impl fmt::Display for ProveState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if f.alternate() {
            write!(f, "ProveState {{ last_state: {:#}", self.last_state)?;
            if self.reorg_last_headers.is_empty() {
                write!(f, ", reorg: None")?;
            } else {
                let len = self.reorg_last_headers.len();
                let start = self.reorg_last_headers[0].number();
                let end = self.reorg_last_headers[len - 1].number();
                write!(f, ", reorg: [{}, {}]", start, end)?;
            }
            if self.last_headers.is_empty() {
                write!(f, ", last: None")?;
            } else {
                let len = self.last_headers.len();
                let start = self.last_headers[0].number();
                let end = self.last_headers[len - 1].number();
                write!(f, ", last: [{}, {}]", start, end)?;
            }
            write!(f, " }}")
        } else {
            write!(
                f,
                "{} (reorg: {}, last: {})",
                self.last_state,
                self.reorg_last_headers.len(),
                self.last_headers.len()
            )
        }
    }
}

impl ProveState {
    pub fn new_from_request(
        request: ProveRequest,
        reorg_last_headers: Vec<HeaderView>,
        last_headers: Vec<HeaderView>,
    ) -> Self {
        let ProveRequest {
            last_state,
            long_fork_detected,
            recovery_accepted_tip,
            ..
        } = request;
        Self {
            last_state,
            reorg_last_headers,
            last_headers,
            proved_headers: Vec::new(),
            needs_genesis_bridge: long_fork_detected || recovery_accepted_tip.is_some(),
            continuity_retries: 0,
            recovery_sampling_requests: 0,
            recovery_accepted_tip,
            work_anchor: None,
            verified_replacement_work: None,
            authenticated_rollback_boundary: None,
        }
    }

    pub fn get_last_header(&self) -> &VerifiableHeader {
        self.last_state.as_ref()
    }

    pub(crate) fn is_same_as(&self, another: &VerifiableHeader) -> bool {
        if_verifiable_headers_are_same(self.get_last_header(), another)
    }

    pub(crate) fn get_reorg_last_headers(&self) -> &[HeaderView] {
        &self.reorg_last_headers[..]
    }

    pub(crate) fn set_reorg_last_headers(&mut self, headers: Vec<HeaderView>) {
        self.reorg_last_headers = headers;
    }

    pub(crate) fn get_last_headers(&self) -> &[HeaderView] {
        &self.last_headers[..]
    }
}

impl BlocksProofRequest {
    pub(crate) fn new(
        content: packed::GetBlocksProof,
        when_sent: u64,
        should_get_blocks: bool,
        range_ownership: Option<(u64, u64, u64)>,
    ) -> Self {
        Self {
            content,
            when_sent,
            should_get_blocks,
            range_ownership,
            owner: Arc::new(()),
            uncorrelated_hint: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(crate) fn last_hash(&self) -> Byte32 {
        self.content.last_hash()
    }

    pub(crate) fn block_hashes(&self) -> Vec<H256> {
        self.content
            .block_hashes()
            .into_iter()
            .map(|v| v.unpack())
            .collect()
    }

    pub(crate) fn owns_saved_range(
        &self,
        range: &crate::storage::MatchedBlocks,
        revision: u64,
    ) -> bool {
        self.range_ownership
            .is_none_or(|(start, count, saved_revision)| {
                start == range.start_number
                    && count == range.blocks_count
                    && saved_revision == revision
                    && self.block_hashes().iter().all(|hash| {
                        range
                            .blocks
                            .iter()
                            .any(|block| Unpack::<H256>::unpack(&block.hash) == *hash)
                    })
            })
    }

    pub(crate) fn has_saved_range_binding(&self) -> bool {
        self.range_ownership.is_some()
    }

    pub(crate) fn check_block_hashes(
        &self,
        received_block_hashes: &[Byte32],
        missing_block_hashes: &[Byte32],
    ) -> bool {
        let requested_hashes = self.content.block_hashes().into_iter().collect::<Vec<_>>();
        let Some(response_len) = received_block_hashes
            .len()
            .checked_add(missing_block_hashes.len())
        else {
            return false;
        };
        if requested_hashes.len() != response_len {
            return false;
        }

        let requested = requested_hashes.iter().collect::<HashSet<_>>();
        let response = received_block_hashes
            .iter()
            .chain(missing_block_hashes)
            .collect::<HashSet<_>>();
        requested.len() == response_len && response.len() == response_len && requested == response
    }

    pub(crate) fn should_get_blocks(&self) -> bool {
        self.should_get_blocks
    }
}

impl BlocksRequest {
    pub(crate) fn contains(&self, hash: &Byte32) -> bool {
        self.hashes.contains_key(&hash.unpack())
    }
    fn new(hashes: Vec<Byte32>, when_sent: u64) -> Self {
        let hashes = hashes
            .into_iter()
            .map(|hash| (hash.unpack(), false))
            .collect::<HashMap<H256, _>>();
        Self { hashes, when_sent }
    }

    pub(crate) fn finished(&self) -> bool {
        self.hashes.values().all(|received| *received)
    }
}

impl TransactionsProofRequest {
    fn new(content: packed::GetTransactionsProof, when_sent: u64) -> Self {
        Self {
            content,
            when_sent,
            owner: Arc::new(()),
            uncorrelated_hint: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(crate) fn last_hash(&self) -> Byte32 {
        self.content.last_hash()
    }

    pub(crate) fn tx_hashes(&self) -> Vec<H256> {
        self.content
            .tx_hashes()
            .into_iter()
            .map(|v| v.unpack())
            .collect()
    }

    pub(crate) fn check_tx_hashes(
        &self,
        received_tx_hashes: &[Byte32],
        missing_tx_hashes: &[Byte32],
    ) -> bool {
        let requested_hashes = self.content.tx_hashes().into_iter().collect::<Vec<_>>();
        let Some(response_len) = received_tx_hashes
            .len()
            .checked_add(missing_tx_hashes.len())
        else {
            return false;
        };
        if requested_hashes.len() != response_len {
            return false;
        }

        let requested = requested_hashes.iter().collect::<HashSet<_>>();
        let response = received_tx_hashes
            .iter()
            .chain(missing_tx_hashes)
            .collect::<HashSet<_>>();
        requested.len() == response_len && response.len() == response_len && requested == response
    }
}

impl CheckPoints {
    fn new(
        check_point_interval: BlockNumber,
        index_of_first_check_point: u32,
        first_check_point: packed::Byte32,
    ) -> Self {
        Self {
            check_point_interval,
            index_of_first_check_point,
            inner: vec![first_check_point],
        }
    }

    fn get_start_index(&self) -> u32 {
        self.index_of_first_check_point
    }

    fn get_check_points(&self) -> Vec<packed::Byte32> {
        self.inner.clone()
    }

    fn number_of_first_check_point(&self) -> BlockNumber {
        self.check_point_interval * BlockNumber::from(self.index_of_first_check_point)
    }

    fn number_of_last_check_point(&self) -> BlockNumber {
        let first = self.number_of_first_check_point();
        let count = self.inner.len() as BlockNumber;
        first + self.check_point_interval * (count - 1)
    }

    fn number_of_next_check_point(&self) -> BlockNumber {
        self.number_of_last_check_point()
    }

    fn if_require_next_check_point(&self, last_proved_number: BlockNumber) -> bool {
        self.number_of_next_check_point() + self.check_point_interval * 2 <= last_proved_number
    }

    fn add_check_points(
        &mut self,
        last_proved_number: BlockNumber,
        start_number: BlockNumber,
        check_points: &[packed::Byte32],
    ) -> Result<Option<BlockNumber>, Status> {
        if check_points.is_empty() {
            return Err(StatusCode::CheckPointsIsEmpty.into());
        }
        if !start_number.is_multiple_of(self.check_point_interval) {
            let errmsg = format!(
                "check points should at `{} * N` but got {}",
                self.check_point_interval, start_number
            );
            return Err(StatusCode::CheckPointsIsUnaligned.with_context(errmsg));
        }
        let next_number = self.number_of_next_check_point();
        if start_number != next_number {
            let errmsg = format!(
                "expect starting from {} but got {}",
                next_number, start_number
            );
            return Err(StatusCode::CheckPointsIsUnexpected.with_context(errmsg));
        }
        let prev_last_check_point = &self.inner[self.inner.len() - 1];
        let curr_first_check_point = &check_points[0];
        if prev_last_check_point != curr_first_check_point {
            let errmsg = format!(
                "expect hash for number {} is {:#x} but got {:#x}",
                start_number, prev_last_check_point, curr_first_check_point
            );
            return Err(StatusCode::CheckPointsIsUnexpected.with_context(errmsg));
        }
        if check_points.len() < 2 {
            let errmsg = format!(
                "expect at least 2 check points but got only {}",
                check_points.len()
            );
            return Err(StatusCode::CheckPointsIsUnexpected.with_context(errmsg));
        }
        let check_points_len = check_points.len() as BlockNumber;
        if start_number + self.check_point_interval * check_points_len <= last_proved_number {
            self.inner.extend_from_slice(&check_points[1..]);
        } else if check_points.len() > 2 {
            let end = check_points.len() - 2;
            self.inner.extend_from_slice(&check_points[1..=end]);
        }
        if self.if_require_next_check_point(last_proved_number) {
            Ok(Some(self.number_of_next_check_point()))
        } else {
            Ok(None)
        }
    }

    fn remove_first_n_check_points(&mut self, n: usize) {
        self.index_of_first_check_point += n as u32;
        self.inner.drain(..n);
    }
}

impl LatestBlockFilterHashes {
    fn new(check_point_number: BlockNumber) -> Self {
        Self {
            check_point_number,
            inner: Vec::new(),
        }
    }

    #[cfg(test)]
    fn mock(check_point_number: BlockNumber, inner: Vec<packed::Byte32>) -> Self {
        Self {
            check_point_number,
            inner,
        }
    }

    fn get_check_point_number(&self) -> BlockNumber {
        self.check_point_number
    }

    fn get_last_number(&self) -> BlockNumber {
        self.get_check_point_number() + self.inner.len() as BlockNumber
    }

    fn get_hashes(&self) -> Vec<packed::Byte32> {
        self.inner.clone()
    }

    fn clear(&mut self) {
        self.inner.clear();
    }

    fn reset(&mut self, new_check_point_number: BlockNumber) {
        self.check_point_number = new_check_point_number;
        self.clear();
    }

    fn update_latest_block_filter_hashes(
        &mut self,
        last_proved_number: BlockNumber,
        finalized_check_point_number: BlockNumber,
        finalized_check_point: &packed::Byte32,
        start_number: BlockNumber,
        parent_block_filter_hash: &packed::Byte32,
        mut block_filter_hashes: &[packed::Byte32],
    ) -> Result<Option<BlockNumber>, Status> {
        if block_filter_hashes.is_empty() {
            return Err(StatusCode::BlockFilterHashesIsEmpty.into());
        }
        // Check block numbers.
        if finalized_check_point_number >= last_proved_number {
            let errmsg = format!(
                "finalized check point ({}) is not less than proved number ({})",
                finalized_check_point_number, last_proved_number
            );
            return Err(StatusCode::Ignore.with_context(errmsg));
        }
        let check_point_number = self.get_check_point_number();
        if finalized_check_point_number != check_point_number {
            let errmsg = format!(
                "finalized check point ({}) is not same as cached ({})",
                finalized_check_point_number, check_point_number
            );
            return Err(StatusCode::Ignore.with_context(errmsg));
        }
        if start_number > last_proved_number {
            let errmsg = format!(
                "start number ({}) is greater than the proved number ({})",
                start_number, last_proved_number
            );
            return Err(StatusCode::Ignore.with_context(errmsg));
        }
        let mut end_number = match block_filter_hashes
            .len()
            .checked_add(start_number as usize)
            .and_then(|v| v.checked_sub(1))
        {
            Some(v) => v as BlockNumber,
            None => {
                let errmsg = format!(
                    "overflow computing end number: start_number ({}) + len ({}) - 1",
                    start_number,
                    block_filter_hashes.len()
                );
                return Err(StatusCode::Ignore.with_context(errmsg));
            }
        };
        if finalized_check_point_number >= end_number {
            let errmsg = format!(
                "finalized check point ({}) is not less than end number ({})",
                finalized_check_point_number, end_number,
            );
            return Err(StatusCode::Ignore.with_context(errmsg));
        }
        let last_filter_number = self.get_last_number();
        if start_number > last_filter_number + 1 {
            let errmsg = format!(
                "start number ({}) is continuous with last filter block number ({})",
                start_number, last_filter_number
            );
            return Err(StatusCode::Ignore.with_context(errmsg));
        }
        if end_number > last_proved_number {
            let diff = end_number - last_proved_number;
            let new_length = block_filter_hashes.len() - diff as usize;
            block_filter_hashes = &block_filter_hashes[..new_length];
            end_number = last_proved_number;
        }
        // Check block filter hashes.
        let (start_index_for_old, start_index_for_new) = if start_number
            <= finalized_check_point_number
        {
            let diff = finalized_check_point_number - start_number;
            let index = diff as usize;
            let check_hash = &block_filter_hashes[index];
            if check_hash != finalized_check_point {
                let errmsg = format!(
                    "check point for block {} is {:#x} but check hash is {:#}",
                    finalized_check_point_number, finalized_check_point, check_hash
                );
                return Err(StatusCode::BlockFilterHashesIsUnexpected.with_context(errmsg));
            }
            (0, index + 1)
        } else if start_number == finalized_check_point_number + 1 {
            if parent_block_filter_hash != finalized_check_point {
                let errmsg = format!(
                    "check point for block {} is {:#x} but parent hash is {:#}",
                    finalized_check_point_number, finalized_check_point, parent_block_filter_hash
                );
                return Err(StatusCode::BlockFilterHashesIsUnexpected.with_context(errmsg));
            }
            (0, 0)
        } else {
            let diff = start_number - finalized_check_point_number;
            let index = diff as usize - 2;
            let Some(filter_hash) = self.inner.get(index) else {
                let errmsg = format!(
                    "filter hash index {index} out of bounds, inner len: {}",
                    self.inner.len()
                );
                return Err(StatusCode::Ignore.with_context(errmsg));
            };
            if filter_hash != parent_block_filter_hash {
                let errmsg = format!(
                    "filter hash for block {} is {:#x} but parent hash is {:#}",
                    start_number - 1,
                    filter_hash,
                    parent_block_filter_hash
                );
                return Err(StatusCode::BlockFilterHashesIsUnexpected.with_context(errmsg));
            }
            (index + 1, 0)
        };
        for (index, (old_hash, new_hash)) in self.inner[start_index_for_old..]
            .iter()
            .zip(block_filter_hashes[start_index_for_new..].iter())
            .enumerate()
        {
            if old_hash != new_hash {
                let number = start_number + (start_index_for_old + index) as BlockNumber;
                let errmsg = format!(
                    "old filter hash for block {} is {:#x} but new is {:#}",
                    number, old_hash, new_hash
                );
                return Err(StatusCode::Ignore.with_context(errmsg));
            }
        }
        // Update block filter hashes.
        let index = start_index_for_new + self.inner[start_index_for_old..].len();
        self.inner.extend_from_slice(&block_filter_hashes[index..]);
        if end_number < last_proved_number {
            Ok(Some(end_number + 1))
        } else {
            Ok(None)
        }
    }
}

impl fmt::Display for PeerState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let fullname = format!("PeerState::{}", self.name());
        if f.alternate() {
            match self {
                Self::Initialized => {
                    write!(f, "{}", fullname)
                }
                Self::RequestFirstLastState { when_sent } => {
                    write!(f, "{} {{ when_sent: {} }}", fullname, when_sent)
                }
                Self::OnlyHasLastState { last_state } => {
                    write!(f, "{} {{ last_state: {} }}", fullname, last_state)
                }
                Self::RequestFirstLastStateProof {
                    last_state,
                    request,
                    when_sent,
                } => {
                    write!(f, "{} {{ last_state: {}", fullname, last_state)?;
                    write!(f, ", request: {}", request)?;
                    write!(f, ", when_sent: {}", when_sent)?;
                    write!(f, "}}")
                }
                Self::Ready {
                    last_state,
                    prove_state,
                } => {
                    write!(f, "{} {{ last_state: {}", fullname, last_state)?;
                    write!(f, ", prove_state: {}", prove_state)?;
                    write!(f, "}}")
                }
                Self::RequestNewLastState {
                    last_state,
                    prove_state,
                    when_sent,
                } => {
                    write!(f, "{} {{ last_state: {}", fullname, last_state)?;
                    write!(f, ", prove_state: {}", prove_state)?;
                    write!(f, ", when_sent: {}", when_sent)?;
                    write!(f, "}}")
                }
                Self::RequestNewLastStateProof {
                    last_state,
                    prove_state,
                    request,
                    when_sent,
                } => {
                    write!(f, "{} {{ last_state: {}", fullname, last_state)?;
                    write!(f, ", prove_state: {}", prove_state)?;
                    write!(f, ", request: {}", request)?;
                    write!(f, ", when_sent: {}", when_sent)?;
                    write!(f, "}}")
                }
            }
        } else {
            match self {
                Self::Initialized | Self::RequestFirstLastState { .. } => {
                    write!(f, "{}", fullname)
                }
                Self::OnlyHasLastState { last_state, .. }
                | Self::RequestFirstLastStateProof { last_state, .. }
                | Self::Ready { last_state, .. }
                | Self::RequestNewLastState { last_state, .. }
                | Self::RequestNewLastStateProof { last_state, .. } => {
                    write!(f, "{} {{ last_state: {} }}", fullname, last_state)
                }
            }
        }
    }
}

impl PeerState {
    fn name(&self) -> &'static str {
        match self {
            Self::Initialized => "Initialized",
            Self::RequestFirstLastState { .. } => "RequestFirstLastState",
            Self::OnlyHasLastState { .. } => "OnlyHasLastState",
            Self::RequestFirstLastStateProof { .. } => "RequestFirstLastStateProof",
            Self::Ready { .. } => "Ready",
            Self::RequestNewLastState { .. } => "RequestNewLastState",
            Self::RequestNewLastStateProof { .. } => "RequestNewLastStateProof",
        }
    }

    fn take(&mut self) -> Self {
        let mut ret = Self::Initialized;
        mem::swap(self, &mut ret);
        ret
    }

    pub(crate) fn get_last_state(&self) -> Option<&LastState> {
        match self {
            Self::Initialized | Self::RequestFirstLastState { .. } => None,
            Self::OnlyHasLastState { ref last_state, .. }
            | Self::RequestFirstLastStateProof { ref last_state, .. }
            | Self::Ready { ref last_state, .. }
            | Self::RequestNewLastState { ref last_state, .. }
            | Self::RequestNewLastStateProof { ref last_state, .. } => Some(last_state),
        }
    }

    pub fn get_prove_request(&self) -> Option<&ProveRequest> {
        match self {
            Self::RequestFirstLastStateProof { ref request, .. }
            | Self::RequestNewLastStateProof { ref request, .. } => Some(request),
            Self::Initialized
            | Self::OnlyHasLastState { .. }
            | Self::RequestFirstLastState { .. }
            | Self::Ready { .. }
            | Self::RequestNewLastState { .. } => None,
        }
    }

    pub fn get_prove_state(&self) -> Option<&ProveState> {
        match self {
            Self::Ready {
                ref prove_state, ..
            }
            | Self::RequestNewLastState {
                ref prove_state, ..
            }
            | Self::RequestNewLastStateProof {
                ref prove_state, ..
            } => Some(prove_state),
            Self::Initialized
            | Self::RequestFirstLastState { .. }
            | Self::OnlyHasLastState { .. }
            | Self::RequestFirstLastStateProof { .. } => None,
        }
    }

    fn request_last_state(self, when_sent: u64) -> Result<Self, Status> {
        match self {
            Self::Initialized => {
                let new_state = Self::RequestFirstLastState { when_sent };
                Ok(new_state)
            }
            Self::OnlyHasLastState { .. } => Ok(self),
            Self::Ready {
                last_state,
                prove_state,
            } => {
                let new_state = Self::RequestNewLastState {
                    last_state,
                    prove_state,
                    when_sent,
                };
                Ok(new_state)
            }
            _ => {
                let errmsg = format!("{} request last state", self);
                Err(StatusCode::IncorrectLastState.with_context(errmsg))
            }
        }
    }

    fn receive_last_state(mut self, new_last_state: LastState) -> Result<Self, Status> {
        match self {
            Self::RequestFirstLastState { .. } => {
                let new_state = Self::OnlyHasLastState {
                    last_state: new_last_state,
                };
                Ok(new_state)
            }
            Self::RequestNewLastState { prove_state, .. } => {
                let new_state = Self::Ready {
                    last_state: new_last_state,
                    prove_state,
                };
                Ok(new_state)
            }
            Self::OnlyHasLastState { ref mut last_state }
            | Self::RequestFirstLastStateProof {
                ref mut last_state, ..
            }
            | Self::Ready {
                ref mut last_state, ..
            }
            | Self::RequestNewLastStateProof {
                ref mut last_state, ..
            } => {
                *last_state = new_last_state;
                Ok(self)
            }
            _ => {
                let errmsg = format!("{} receive last state", self);
                Err(StatusCode::IncorrectLastState.with_context(errmsg))
            }
        }
    }

    fn receive_last_state_if_not_stale(
        self,
        new_last_state: LastState,
    ) -> Result<(Self, bool), Status> {
        let should_update = self.get_last_state().is_none_or(|current| {
            new_last_state.as_ref().total_difficulty() >= current.as_ref().total_difficulty()
        });
        if !should_update {
            return Ok((self, false));
        }
        Ok((self.receive_last_state(new_last_state)?, true))
    }

    fn request_last_state_proof(
        self,
        new_request: ProveRequest,
        new_when_sent: u64,
    ) -> Result<Self, Status> {
        match self {
            Self::OnlyHasLastState { last_state, .. } => {
                let new_state = Self::RequestFirstLastStateProof {
                    last_state,
                    request: new_request,
                    when_sent: new_when_sent,
                };
                Ok(new_state)
            }
            Self::Ready {
                last_state,
                prove_state,
                ..
            } => {
                let new_state = Self::RequestNewLastStateProof {
                    last_state,
                    prove_state,
                    request: new_request,
                    when_sent: new_when_sent,
                };
                Ok(new_state)
            }
            _ => {
                let errmsg = format!("{} request last state proof", self);
                Err(StatusCode::IncorrectLastState.with_context(errmsg))
            }
        }
    }

    fn replace_last_state_proof(
        mut self,
        new_request: ProveRequest,
        new_when_sent: u64,
    ) -> Result<Self, Status> {
        match self {
            Self::RequestFirstLastStateProof {
                ref mut request,
                ref mut when_sent,
                ..
            }
            | Self::RequestNewLastStateProof {
                ref mut request,
                ref mut when_sent,
                ..
            } => {
                *request = new_request;
                *when_sent = new_when_sent;
                Ok(self)
            }
            _ => {
                let errmsg = format!("{} replace last state proof", self);
                Err(StatusCode::IncorrectLastState.with_context(errmsg))
            }
        }
    }

    fn receive_last_state_proof(self, new_prove_state: ProveState) -> Result<Self, Status> {
        match self {
            Self::OnlyHasLastState { last_state }
            | Self::RequestFirstLastStateProof { last_state, .. }
            | Self::Ready { last_state, .. }
            | Self::RequestNewLastStateProof { last_state, .. } => {
                let new_state = Self::Ready {
                    last_state,
                    prove_state: new_prove_state,
                };
                Ok(new_state)
            }
            _ => {
                let errmsg = format!("{} receive last state proof", self);
                Err(StatusCode::IncorrectLastState.with_context(errmsg))
            }
        }
    }

    fn clear_last_state_proof(self) -> Self {
        match self {
            Self::RequestFirstLastStateProof { last_state, .. } => {
                Self::OnlyHasLastState { last_state }
            }
            Self::RequestNewLastStateProof {
                last_state,
                prove_state,
                ..
            } => Self::Ready {
                last_state,
                prove_state,
            },
            state => state,
        }
    }

    fn clear_prove_state(self) -> Self {
        match self {
            Self::Ready { last_state, .. } => Self::OnlyHasLastState { last_state },
            state => state,
        }
    }

    fn require_new_last_state(&self, before_ts: u64) -> bool {
        match self {
            Self::Initialized => true,
            Self::OnlyHasLastState { ref last_state } | Self::Ready { ref last_state, .. } => {
                last_state.update_ts() < before_ts
            }
            Self::RequestFirstLastState { .. }
            | Self::RequestFirstLastStateProof { .. }
            | Self::RequestNewLastState { .. }
            | Self::RequestNewLastStateProof { .. } => false,
        }
    }

    fn require_new_last_state_proof(&self) -> bool {
        match self {
            Self::Ready {
                ref last_state,
                ref prove_state,
            } => !prove_state.is_same_as(last_state.as_ref()),
            Self::OnlyHasLastState { .. } => true,
            Self::Initialized
            | Self::RequestFirstLastState { .. }
            | Self::RequestFirstLastStateProof { .. }
            | Self::RequestNewLastState { .. }
            | Self::RequestNewLastStateProof { .. } => false,
        }
    }

    fn when_sent_request(&self) -> Option<u64> {
        match self {
            Self::Initialized | Self::OnlyHasLastState { .. } | Self::Ready { .. } => None,
            Self::RequestFirstLastState { when_sent }
            | Self::RequestFirstLastStateProof { when_sent, .. }
            | Self::RequestNewLastState { when_sent, .. }
            | Self::RequestNewLastStateProof { when_sent, .. } => Some(*when_sent),
        }
    }
}

impl Peer {
    fn new(check_point_interval: BlockNumber, start_check_point: (u32, packed::Byte32)) -> Self {
        let check_points = CheckPoints::new(
            check_point_interval,
            start_check_point.0,
            start_check_point.1,
        );
        let check_point_number = check_point_interval * BlockNumber::from(start_check_point.0);
        let latest_block_filter_hashes = LatestBlockFilterHashes::new(check_point_number);
        Self {
            state: Default::default(),
            blocks_proof_request: None,
            blocks_request: None,
            unavailable_proof_anchor: None,
            txs_proof_request: None,
            matched_misses: HashMap::new(),
            check_points,
            latest_block_filter_hashes,
        }
    }

    pub(crate) fn get_blocks_proof_request(&self) -> Option<&BlocksProofRequest> {
        self.blocks_proof_request.as_ref()
    }
    pub(crate) fn get_blocks_request(&self) -> Option<&BlocksRequest> {
        self.blocks_request.as_ref()
    }
    pub(crate) fn get_txs_proof_request(&self) -> Option<&TransactionsProofRequest> {
        self.txs_proof_request.as_ref()
    }

    fn add_block(&mut self, block_hash: &Byte32) {
        let finished = if let Some(request) = self.blocks_request.as_mut() {
            if let Some(received) = request.hashes.get_mut(&block_hash.unpack()) {
                *received = true;
            }
            request.finished()
        } else {
            false
        };
        if finished {
            self.blocks_request = None;
        }
    }
}

impl Peers {
    pub fn new(
        max_outbound_peers: u32,
        check_point_interval: BlockNumber,
        start_check_point: (u32, packed::Byte32),
        bad_message_allowed_each_hour: u32,
    ) -> Self {
        #[cfg(test)]
        let max_outbound_peers = std::sync::RwLock::new(max_outbound_peers);

        let rate_limiter = {
            let limit = if bad_message_allowed_each_hour == 0 {
                BAD_MESSAGE_ALLOWED_EACH_HOUR
            } else {
                bad_message_allowed_each_hour
            };
            let max_burst = unsafe { NonZeroU32::new_unchecked(limit) };
            let quota = Quota::per_hour(max_burst);
            Mutex::new(RateLimiter::keyed(quota))
        };

        Self {
            inner: Default::default(),
            pending_continuity: DashMap::new(),
            fetching_headers: DashMap::new(),
            fetching_txs: DashMap::new(),
            matched_blocks: Default::default(),
            cached_block_filter_hashes: Default::default(),
            max_outbound_peers,
            check_point_interval,
            start_check_point,
            rate_limiter,
            #[cfg(test)]
            bad_message_allowed_each_hour,
        }
    }

    pub(crate) fn required_peers_count(&self) -> usize {
        let required_peers_count = self.get_max_outbound_peers().div_ceil(2) as usize;
        if required_peers_count == 0 {
            panic!("max outbound peers shouldn't be zero!");
        }
        required_peers_count
    }

    pub(crate) fn calc_check_point_number(&self, index: u32) -> BlockNumber {
        self.check_point_interval * BlockNumber::from(index)
    }

    fn calc_cached_check_point_index_when_sync_at(&self, number: BlockNumber) -> u32 {
        // Examples of `input -> output`, denote `check_point_interval` as `i`:
        // - [0] -> 0
        // - [1, i] -> 0
        // - [i+1, 2i] -> 1
        // - ... ...
        // - [ki+1, (k+1)i] -> k
        (number.saturating_sub(1) / self.check_point_interval) as u32
    }

    pub fn fetching_headers(&self) -> &DashMap<Byte32, FetchInfo> {
        &self.fetching_headers
    }

    pub fn fetching_txs(&self) -> &DashMap<Byte32, FetchInfo> {
        &self.fetching_txs
    }
    pub(crate) fn has_fetching_info(&self) -> bool {
        !self.fetching_headers.is_empty() || !self.fetching_txs.is_empty()
    }
    pub(crate) fn add_fetch_header(&self, block_hash: Byte32, timestamp: u64) {
        self.fetching_headers
            .insert(block_hash, FetchInfo::new_add(timestamp));
    }
    pub(crate) fn add_fetch_tx(&self, tx_hash: Byte32, timestamp: u64) {
        self.fetching_txs
            .insert(tx_hash, FetchInfo::new_add(timestamp));
    }
    pub(crate) fn get_header_fetch_info(&self, block_hash: &Byte32) -> Option<(u64, u64, bool)> {
        self.fetching_headers.get(block_hash).map(|item| {
            let info = item.value();
            (info.added_ts, info.first_sent, info.missing)
        })
    }
    pub(crate) fn get_tx_fetch_info(&self, tx_hash: &Byte32) -> Option<(u64, u64, bool)> {
        self.fetching_txs.get(tx_hash).map(|item| {
            let info = item.value();
            (info.added_ts, info.first_sent, info.missing)
        })
    }
    pub(crate) fn mark_fetching_headers_missing(&self, block_hashes: &[Byte32]) {
        for block_hash in block_hashes {
            self.fetching_headers
                .entry(block_hash.clone())
                .and_modify(|info| {
                    // Block was already in fetching_headers, mark as missing
                    info.missing = true;
                })
                .or_insert_with(|| {
                    // Block not in fetching_headers (e.g., loaded from matched_blocks DB)
                    // Insert with missing=true to prevent infinite retry loop
                    // This will be cleaned up when the DB range is removed
                    FetchInfo {
                        added_ts: unix_time_as_millis(),
                        first_sent: 0,
                        timeout: false,
                        missing: true,
                    }
                });
        }
    }
    pub(crate) fn mark_fetching_txs_missing(&self, tx_hashes: &[Byte32]) {
        for tx_hash in tx_hashes {
            if let Some(mut value) = self.fetching_txs.get_mut(tx_hash) {
                value.missing = true;
            }
        }
    }

    /// Clean up old missing entries from fetching_headers to prevent unbounded memory growth
    /// This is called periodically to remove uncle blocks that were marked as missing
    /// but are no longer needed (older than max_age_ms)
    pub(crate) fn cleanup_old_missing_headers(&self, max_age_ms: u64) {
        let now = unix_time_as_millis();
        let mut removed_count = 0;

        self.fetching_headers.retain(|_hash, info| {
            if info.missing && now.saturating_sub(info.added_ts) > max_age_ms {
                removed_count += 1;
                false // Remove this entry
            } else {
                true // Keep this entry
            }
        });

        if removed_count > 0 {
            log::debug!(
                "Cleaned up {} old missing headers (age > {}ms)",
                removed_count,
                max_age_ms
            );
        }
    }

    // mark all fetching hashes (headers/txs) as timeout
    pub(crate) fn mark_fetching_headers_timeout(&self, peer_index: PeerIndex) {
        if let Some(peer) = self.get_peer(&peer_index) {
            if let Some(request) = peer.get_blocks_proof_request() {
                for block_hash in request.block_hashes() {
                    if let Some(mut pair) = self.fetching_headers.get_mut(&block_hash.pack()) {
                        pair.value_mut().timeout = true;
                    }
                }
            }
        }
    }
    pub(crate) fn mark_fetching_txs_timeout(&self, peer_index: PeerIndex) {
        if let Some(peer) = self.get_peer(&peer_index) {
            if let Some(request) = peer.get_txs_proof_request() {
                for tx_hash in request.tx_hashes() {
                    if let Some(mut pair) = self.fetching_txs.get_mut(&tx_hash.pack()) {
                        pair.value_mut().timeout = true;
                    }
                }
            }
        }
    }
    pub(crate) fn fetching_idle_headers(&self, block_hashes: &[Byte32], now: u64) {
        for block_hash in block_hashes {
            if let Some(mut value) = self.fetching_headers.get_mut(block_hash) {
                if value.first_sent == 0 {
                    value.first_sent = now;
                }
                value.timeout = false;
            }
        }
    }
    pub(crate) fn fetching_idle_txs(&self, tx_hashes: &[Byte32], now: u64) {
        for tx_hash in tx_hashes {
            if let Some(mut value) = self.fetching_txs.get_mut(tx_hash) {
                if value.first_sent == 0 {
                    value.first_sent = now;
                }
                value.timeout = false;
            }
        }
    }

    pub fn matched_blocks(
        &self,
    ) -> &tokio::sync::RwLock<HashMap<H256, (bool, Option<packed::Block>)>> {
        &self.matched_blocks
    }

    #[cfg(not(test))]
    pub(crate) fn get_max_outbound_peers(&self) -> u32 {
        self.max_outbound_peers
    }

    #[cfg(test)]
    pub(crate) fn get_max_outbound_peers(&self) -> u32 {
        *self.max_outbound_peers.read().expect("poisoned")
    }

    #[cfg(test)]
    pub(crate) fn set_max_outbound_peers(&self, max_outbound_peers: u32) {
        *self.max_outbound_peers.write().expect("poisoned") = max_outbound_peers;
    }

    pub(crate) fn queue_continuity(&self, peer: PeerIndex, previous: Byte32, state: ProveState) {
        self.pending_continuity.insert(peer, (previous, state));
    }
    pub(crate) fn pending_continuity(&self, peer: PeerIndex) -> Option<(Byte32, ProveState)> {
        self.pending_continuity
            .get(&peer)
            .map(|entry| entry.value().clone())
    }
    pub(crate) fn clear_continuity(&self, peer: PeerIndex) {
        self.pending_continuity.remove(&peer);
    }
    pub(crate) fn continuity_peers(&self) -> Vec<PeerIndex> {
        self.pending_continuity
            .iter()
            .map(|entry| *entry.key())
            .collect()
    }

    pub fn add_peer(&self, index: PeerIndex) {
        let peer = Peer::new(self.check_point_interval, self.start_check_point.clone());
        self.inner.insert(index, peer);
    }

    pub(crate) async fn remove_peer(&self, index: PeerIndex) {
        self.mark_fetching_headers_timeout(index);
        self.mark_fetching_txs_timeout(index);
        self.inner.remove(&index);
        self.pending_continuity.remove(&index);
        mutex_lock!(self.rate_limiter).retain_recent();
    }

    pub(crate) fn get_peers_index(&self) -> Vec<PeerIndex> {
        self.inner.iter().map(|kv| *kv.key()).collect()
    }

    // Peers is a DashMap, return an owned PeerState to avoid the dead lock when
    // also need to update Peers later.
    pub fn get_state(&self, index: &PeerIndex) -> Option<PeerState> {
        self.inner.get(index).map(|peer| peer.state.clone())
    }

    pub(crate) fn get_peer(&self, index: &PeerIndex) -> Option<Peer> {
        self.inner.get(index).map(|peer| peer.clone())
    }

    #[cfg(test)]
    pub(crate) fn mock_initialized(&self, index: PeerIndex) {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            _ = peer.state.take();
        }
    }

    #[cfg(test)]
    pub(crate) fn mock_prove_request(
        &self,
        index: PeerIndex,
        request: ProveRequest,
    ) -> Result<(), Status> {
        let last_state = LastState::new(request.get_last_header().to_owned());
        self.request_last_state(index)?;
        self.update_last_state(index, last_state)?;
        self.update_prove_request(index, request)
    }

    #[cfg(test)]
    pub(crate) fn mock_prove_state(
        &self,
        index: PeerIndex,
        tip_header: VerifiableHeader,
    ) -> Result<(), Status> {
        let last_state = LastState::new(tip_header);
        let request = ProveRequest::new(last_state.clone(), Default::default());
        let prove_state =
            ProveState::new_from_request(request.clone(), Default::default(), Default::default());
        self.request_last_state(index)?;
        self.update_last_state(index, last_state)?;
        self.update_prove_request(index, request)?;
        self.update_prove_state(index, prove_state)
    }

    pub fn request_last_state(&self, index: PeerIndex) -> Result<(), Status> {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            let now = unix_time_as_millis();
            peer.state = peer.state.take().request_last_state(now)?;
        }
        Ok(())
    }

    pub fn update_last_state(&self, index: PeerIndex, last_state: LastState) -> Result<(), Status> {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            peer.state = peer.state.take().receive_last_state(last_state)?;
        }
        Ok(())
    }

    pub(crate) fn update_last_state_if_not_stale(
        &self,
        index: PeerIndex,
        last_state: LastState,
    ) -> Result<bool, Status> {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            let (next_state, updated) = peer
                .state
                .take()
                .receive_last_state_if_not_stale(last_state)?;
            peer.state = next_state;
            return Ok(updated);
        }
        Ok(false)
    }

    /// Starts a new in-flight `GetLastStateProof` request for `index`.
    ///
    /// Returns `StatusCode::IncorrectLastState` if another proof request is already active.
    pub fn update_prove_request(
        &self,
        index: PeerIndex,
        request: ProveRequest,
    ) -> Result<(), Status> {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            let now = unix_time_as_millis();
            peer.state = peer.state.take().request_last_state_proof(request, now)?;
        }
        Ok(())
    }

    pub(crate) fn replace_prove_request(
        &self,
        index: PeerIndex,
        request: ProveRequest,
    ) -> Result<(), Status> {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            let now = unix_time_as_millis();
            peer.state = peer.state.take().replace_last_state_proof(request, now)?;
        }
        Ok(())
    }

    pub(crate) fn clear_prove_request(&self, index: PeerIndex) {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            peer.state = peer.state.take().clear_last_state_proof();
        }
    }

    pub(crate) fn clear_prove_state(&self, index: PeerIndex) {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            peer.state = peer.state.take().clear_prove_state();
        }
    }

    pub fn update_prove_state(&self, index: PeerIndex, state: ProveState) -> Result<(), Status> {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            let has_reorg = !state.reorg_last_headers.is_empty();
            peer.state = peer.state.take().receive_last_state_proof(state)?;
            if has_reorg {
                peer.latest_block_filter_hashes.clear();
            }
        }
        Ok(())
    }

    pub(crate) fn invalidate_latest_block_filter_hashes(&self, index: PeerIndex) {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            peer.latest_block_filter_hashes.clear();
        }
    }

    pub(crate) fn add_block(
        &self,
        matched_blocks: &mut HashMap<H256, (bool, Option<packed::Block>)>,
        block: packed::Block,
    ) -> Option<bool> {
        let block_hash = block.header().calc_header_hash();
        for mut pair in self.inner.iter_mut() {
            pair.value_mut().add_block(&block_hash);
        }
        matched_blocks.get_mut(&block_hash.unpack()).map(|value| {
            if value.0 {
                value.1 = Some(block);
            }
            value.0
        })
    }

    pub(crate) fn finish_ordinal_download(&self, hash: &Byte32) {
        for mut peer in self.inner.iter_mut() {
            peer.value_mut().add_block(hash);
        }
    }

    pub(crate) fn remove_fetching_header(&self, block_hash: &Byte32) -> bool {
        self.fetching_headers.remove(block_hash).is_some()
    }

    pub(crate) fn remove_fetching_transaction(
        &self,
        tx_hash: &Byte32,
        block_hash: &Byte32,
    ) -> bool {
        if self.fetching_txs.remove(tx_hash).is_some() {
            self.remove_fetching_header(block_hash);
            true
        } else {
            false
        }
    }

    // The headers to fetch are which the request never send or the request is timeout
    pub(crate) fn get_headers_to_fetch(&self) -> Vec<Byte32> {
        self.fetching_headers
            .iter()
            .filter(|pair| {
                let info = pair.value();
                info.first_sent == 0 || info.timeout
            })
            .map(|pair| pair.key().clone())
            .collect()
    }
    // The txs to fetch are which the request never send or the request is timeout
    pub(crate) fn get_txs_to_fetch(&self) -> Vec<Byte32> {
        self.fetching_txs
            .iter()
            .filter(|pair| {
                let info = pair.value();
                info.first_sent == 0 || info.timeout
            })
            .map(|pair| pair.key().clone())
            .collect()
    }

    pub fn add_matched_blocks(
        &self,
        matched_blocks: &mut HashMap<H256, (bool, Option<packed::Block>)>,
        block_hashes: Vec<(Byte32, bool)>,
    ) {
        for (block_hash, proved) in block_hashes {
            matched_blocks.insert(block_hash.unpack(), (proved, None));
        }
    }
    // mark block as proved to matched blocks
    pub(crate) fn mark_matched_blocks_proved(
        &self,
        matched_blocks: &mut HashMap<H256, (bool, Option<packed::Block>)>,
        block_hashes: &[Byte32],
    ) {
        for block_hash in block_hashes {
            if let Some(value) = matched_blocks.get_mut(&block_hash.unpack()) {
                value.0 = true;
            }
        }
    }

    // A filter's hash is not committed by its GCS bytes. If no currently
    // eligible peer can prove a required hash, recheck the filter positions;
    // this is a retry hint, never evidence of completed coverage or a fork.
    pub(crate) fn matched_hash_unavailable(
        &self,
        best_tip: &packed::Header,
        matched: &HashMap<H256, (bool, Option<packed::Block>)>,
    ) -> bool {
        let peers = self.get_best_proved_peers(best_tip);
        !peers.is_empty()
            && matched.iter().any(|(hash, (proved, _))| {
                !proved
                    && peers.iter().all(|index| {
                        let Some(peer) = self.get_peer(index) else {
                            return false;
                        };
                        let Some(state) = peer.state.get_prove_state() else {
                            return false;
                        };
                        let anchor = state.get_last_header().header().hash();
                        self.matched_blocks_for_peer(*index, &anchor, vec![hash.pack()])
                            .is_empty()
                    })
            })
    }

    // get matched blocks which not yet downloaded and not in any BlocksRequest
    pub(crate) fn get_matched_blocks_to_prove(
        &self,
        matched_blocks: &HashMap<H256, (bool, Option<packed::Block>)>,
        limit: usize,
    ) -> Vec<Byte32> {
        let mut proof_requested_hashes = HashSet::new();
        for pair in self.inner.iter() {
            let peer = &pair.value();
            if let Some(req) = peer.get_blocks_proof_request() {
                for hash in req.block_hashes() {
                    proof_requested_hashes.insert(hash);
                }
            }
        }
        matched_blocks
            .iter()
            .filter_map(|(key, value)| {
                // Skip if already in a proof request
                if proof_requested_hashes.contains(key) {
                    return None;
                }
                // Skip if already proved
                if value.0 {
                    return None;
                }
                Some(key.pack())
            })
            .take(limit)
            .collect()
    }
    // Peer availability is advisory, bounded to the pending set and current anchor.
    pub(crate) fn note_matched_misses(
        &self,
        index: PeerIndex,
        request: &BlocksProofRequest,
        hashes: &[Byte32],
    ) {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            if !peer
                .blocks_proof_request
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(&current.owner, &request.owner))
            {
                return;
            }
            let now = unix_time_as_millis();
            peer.matched_misses.retain(|_, (anchor, time)| {
                *anchor == request.last_hash() && now.saturating_sub(*time) < MESSAGE_TIMEOUT
            });
            for hash in hashes {
                peer.matched_misses
                    .insert(hash.unpack(), (request.last_hash(), now));
            }
        }
    }

    pub(crate) fn matched_blocks_for_peer(
        &self,
        index: PeerIndex,
        anchor: &Byte32,
        hashes: Vec<Byte32>,
    ) -> Vec<Byte32> {
        let Some(mut peer) = self.inner.get_mut(&index) else {
            return Vec::new();
        };
        let now = unix_time_as_millis();
        peer.matched_misses.retain(|_, (previous, time)| {
            previous == anchor && now.saturating_sub(*time) < MESSAGE_TIMEOUT
        });
        hashes
            .into_iter()
            .filter(|hash| !peer.matched_misses.contains_key(&hash.unpack()))
            .collect()
    }

    // get matched blocks which not yet downloaded and not in any BlocksRequest
    pub(crate) fn get_matched_blocks_to_download(
        &self,
        matched_blocks: &HashMap<H256, (bool, Option<packed::Block>)>,
        limit: usize,
    ) -> Vec<Byte32> {
        let mut block_requested_hashes = HashSet::new();
        for pair in self.inner.iter() {
            let peer = &pair.value();
            if let Some(req) = peer.get_blocks_request() {
                for hash in req.hashes.keys() {
                    block_requested_hashes.insert(hash.clone());
                }
            }
        }
        matched_blocks
            .iter()
            .filter_map(|(key, value)| {
                let (proved, block_opt) = value;
                if !block_requested_hashes.contains(key) && *proved && block_opt.is_none() {
                    Some(key.pack())
                } else {
                    None
                }
            })
            .take(limit)
            .collect()
    }

    pub(crate) fn all_matched_blocks_downloaded(
        &self,
        matched_blocks: &HashMap<H256, (bool, Option<packed::Block>)>,
    ) -> bool {
        matched_blocks
            .values()
            .all(|(_, block_opt)| block_opt.is_some())
    }

    // remove all matched blocks info and return the downloaded blocks (sorted by block number)
    pub(crate) fn clear_matched_blocks(
        &self,
        matched_blocks: &mut HashMap<H256, (bool, Option<packed::Block>)>,
    ) -> Vec<packed::Block> {
        let mut blocks = Vec::with_capacity(matched_blocks.len());
        for (_key, (_, block_opt)) in matched_blocks.iter_mut() {
            if let Some(block) = block_opt.take() {
                blocks.push(block);
            }
        }
        matched_blocks.clear();
        blocks.sort_by_key(|b| Unpack::<u64>::unpack(&b.header().raw().number()));
        blocks
    }

    pub(crate) fn update_blocks_proof_request(
        &self,
        index: PeerIndex,
        request: Option<packed::GetBlocksProof>,
        should_get_blocks: bool,
    ) {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            peer.blocks_proof_request = request.map(|content| {
                BlocksProofRequest::new(content, unix_time_as_millis(), should_get_blocks, None)
            });
        }
    }
    pub(crate) fn update_matched_blocks_proof_request(
        &self,
        index: PeerIndex,
        content: packed::GetBlocksProof,
        start: u64,
        count: u64,
        revision: u64,
    ) {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            peer.blocks_proof_request = Some(BlocksProofRequest::new(
                content,
                unix_time_as_millis(),
                true,
                Some((start, count, revision)),
            ));
        }
    }
    pub(crate) fn owns_blocks_proof_request(
        &self,
        index: PeerIndex,
        expected: &BlocksProofRequest,
    ) -> bool {
        self.inner.get(&index).is_some_and(|peer| {
            peer.blocks_proof_request
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(&current.owner, &expected.owner))
        })
    }

    /// Hints exclude only proof requests anchored at the unavailable tip.
    /// Ordinary downloads and filter scheduling retain their existing policy.
    pub(crate) fn can_request_proof(&self, index: PeerIndex, anchor: &Byte32) -> bool {
        self.inner
            .get(&index)
            .is_some_and(|peer| peer.unavailable_proof_anchor.as_ref() != Some(anchor))
    }

    pub(crate) fn retire_proof_requests_anchored_at(&self, anchor: &Byte32) {
        for mut item in self.inner.iter_mut() {
            let peer = item.value_mut();
            if let Some(request) = peer
                .blocks_proof_request
                .as_ref()
                .filter(|request| request.last_hash().as_slice() == anchor.as_slice())
                .cloned()
            {
                for hash in request.block_hashes() {
                    if let Some(mut info) = self.fetching_headers.get_mut(&hash.pack()) {
                        info.timeout = true;
                    }
                }
                peer.blocks_proof_request = None;
            }
            if let Some(request) = peer
                .txs_proof_request
                .as_ref()
                .filter(|request| request.last_hash().as_slice() == anchor.as_slice())
                .cloned()
            {
                for hash in request.tx_hashes() {
                    if let Some(mut info) = self.fetching_txs.get_mut(&hash.pack()) {
                        info.timeout = true;
                    }
                }
                peer.txs_proof_request = None;
            }
        }
    }

    /// Retire only the locally captured operation, including across handler awaits.
    /// Retry eligibility is recorded before its hash list is removed.
    pub(crate) fn finish_blocks_proof_request(
        &self,
        index: PeerIndex,
        expected: &BlocksProofRequest,
        retry: bool,
        unavailable_anchor: bool,
    ) -> bool {
        let Some(mut peer) = self.inner.get_mut(&index) else {
            return false;
        };
        if !peer
            .blocks_proof_request
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(&current.owner, &expected.owner))
        {
            return false;
        }
        if retry {
            for hash in expected.block_hashes() {
                if let Some(mut info) = self.fetching_headers.get_mut(&hash.pack()) {
                    info.timeout = true;
                }
            }
        }
        if unavailable_anchor {
            peer.unavailable_proof_anchor = Some(expected.last_hash());
        }
        peer.blocks_proof_request = None;
        true
    }

    pub(crate) fn finish_txs_proof_request(
        &self,
        index: PeerIndex,
        expected: &TransactionsProofRequest,
        retry: bool,
        unavailable_anchor: bool,
    ) -> bool {
        let Some(mut peer) = self.inner.get_mut(&index) else {
            return false;
        };
        if !peer
            .txs_proof_request
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(&current.owner, &expected.owner))
        {
            return false;
        }
        if retry {
            for hash in expected.tx_hashes() {
                if let Some(mut info) = self.fetching_txs.get_mut(&hash.pack()) {
                    info.timeout = true;
                }
            }
        }
        if unavailable_anchor {
            peer.unavailable_proof_anchor = Some(expected.last_hash());
        }
        peer.txs_proof_request = None;
        true
    }

    pub(crate) fn owns_txs_proof_request(
        &self,
        index: PeerIndex,
        expected: &TransactionsProofRequest,
    ) -> bool {
        self.inner.get(&index).is_some_and(|peer| {
            peer.txs_proof_request
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(&current.owner, &expected.owner))
        })
    }

    pub(crate) fn update_blocks_request(&self, index: PeerIndex, hashes: Option<Vec<Byte32>>) {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            peer.blocks_request =
                hashes.map(|hashes| BlocksRequest::new(hashes, unix_time_as_millis()));
        }
    }
    pub(crate) fn update_txs_proof_request(
        &self,
        index: PeerIndex,
        request: Option<packed::GetTransactionsProof>,
    ) {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            peer.txs_proof_request = request
                .map(|content| TransactionsProofRequest::new(content, unix_time_as_millis()));
        }
    }

    pub(crate) fn add_check_points(
        &self,
        index: PeerIndex,
        last_proved_number: BlockNumber,
        start_number: BlockNumber,
        check_points: &[packed::Byte32],
    ) -> Result<Option<BlockNumber>, Status> {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            peer.check_points
                .add_check_points(last_proved_number, start_number, check_points)
        } else {
            Err(StatusCode::PeerIsNotFound.into())
        }
    }

    pub(crate) fn remove_first_n_check_points(&self, index: PeerIndex, n: usize) {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            peer.check_points.remove_first_n_check_points(n);
            let number = peer.check_points.number_of_first_check_point();
            peer.latest_block_filter_hashes.reset(number);
        }
    }

    #[cfg(test)]
    pub(crate) fn mock_latest_block_filter_hashes(
        &self,
        index: PeerIndex,
        check_point_number: BlockNumber,
        block_filter_hashes: Vec<packed::Byte32>,
    ) {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            peer.latest_block_filter_hashes =
                LatestBlockFilterHashes::mock(check_point_number, block_filter_hashes);
        }
    }

    #[allow(clippy::too_many_arguments)] // TODO fix clippy
    pub(crate) fn update_latest_block_filter_hashes(
        &self,
        index: PeerIndex,
        last_proved_number: BlockNumber,
        finalized_check_point_index: u32,
        finalized_check_point: &packed::Byte32,
        start_number: BlockNumber,
        parent_block_filter_hash: &packed::Byte32,
        block_filter_hashes: &[packed::Byte32],
    ) -> Result<Option<BlockNumber>, Status> {
        if let Some(mut peer) = self.inner.get_mut(&index) {
            let finalized_check_point_number =
                self.calc_check_point_number(finalized_check_point_index);
            peer.latest_block_filter_hashes
                .update_latest_block_filter_hashes(
                    last_proved_number,
                    finalized_check_point_number,
                    finalized_check_point,
                    start_number,
                    parent_block_filter_hash,
                    block_filter_hashes,
                )
        } else {
            Err(StatusCode::PeerIsNotFound.into())
        }
    }
    pub(crate) async fn update_min_filtered_block_number(
        &self,
        min_filtered_block_number: BlockNumber,
    ) {
        let should_cached_check_point_index =
            self.calc_cached_check_point_index_when_sync_at(min_filtered_block_number + 1);
        let current_cached_check_point_index = read_lock!(self.cached_block_filter_hashes).0;
        if current_cached_check_point_index != should_cached_check_point_index {
            let mut tmp = write_lock!(self.cached_block_filter_hashes);
            tmp.0 = should_cached_check_point_index;
            tmp.1.clear();
        }
    }

    pub(crate) async fn get_cached_block_filter_hashes(&self) -> (u32, Vec<packed::Byte32>) {
        read_lock!(self.cached_block_filter_hashes).clone()
    }
    pub(crate) async fn update_cached_block_filter_hashes(&self, hashes: Vec<packed::Byte32>) {
        write_lock!(self.cached_block_filter_hashes).1 = hashes;
    }

    pub(crate) async fn if_cached_block_filter_hashes_require_update(
        &self,
        finalized_check_point_index: u32,
    ) -> Option<BlockNumber> {
        let (cached_index, cached_length) = {
            let tmp = read_lock!(self.cached_block_filter_hashes);
            (tmp.0, tmp.1.len())
        };
        if cached_index >= finalized_check_point_index {
            return None;
        }
        if cached_length as BlockNumber >= self.check_point_interval {
            return None;
        }
        let cached_last_number =
            self.calc_check_point_number(cached_index) + cached_length as BlockNumber;
        Some(cached_last_number + 1)
    }

    pub(crate) fn get_peers_which_require_new_state(&self, before_ts: u64) -> Vec<PeerIndex> {
        self.inner
            .iter()
            .filter_map(|item| {
                let (peer_index, peer) = item.pair();
                if peer.state.require_new_last_state(before_ts) {
                    Some(*peer_index)
                } else {
                    None
                }
            })
            .collect()
    }

    pub(crate) fn get_peers_which_require_new_proof(&self) -> Vec<PeerIndex> {
        self.inner
            .iter()
            .filter_map(|item| {
                let (peer_index, peer) = item.pair();
                if peer.state.require_new_last_state_proof() {
                    Some(*peer_index)
                } else {
                    None
                }
            })
            .collect()
    }

    pub(crate) fn get_peers_which_require_more_check_points(
        &self,
    ) -> Vec<(PeerIndex, BlockNumber)> {
        self.inner
            .iter()
            .filter_map(|item| {
                let (peer_index, peer) = item.pair();
                peer.state.get_prove_state().and_then(|state| {
                    let proved_number = state.get_last_header().header().number();
                    let check_points = &item.value().check_points;
                    if check_points.if_require_next_check_point(proved_number) {
                        let next_check_point_number = check_points.number_of_next_check_point();
                        Some((*peer_index, next_check_point_number))
                    } else {
                        None
                    }
                })
            })
            .collect()
    }

    pub(crate) fn get_peers_which_require_more_latest_block_filter_hashes(
        &self,
        finalized_check_point_index: u32,
    ) -> Vec<(PeerIndex, BlockNumber)> {
        self.inner
            .iter()
            .filter_map(|item| {
                let (peer_index, peer) = item.pair();
                peer.state.get_prove_state().and_then(|state| {
                    let latest_block_filter_hashes = &item.value().latest_block_filter_hashes;
                    let check_point_number = latest_block_filter_hashes.get_check_point_number();
                    let finalized_check_point_number =
                        self.calc_check_point_number(finalized_check_point_index);
                    if check_point_number == finalized_check_point_number {
                        let proved_number = state.get_last_header().header().number();
                        let last_number = latest_block_filter_hashes.get_last_number();
                        if last_number < proved_number
                            && proved_number - last_number < self.check_point_interval * 2
                        {
                            Some((*peer_index, last_number + 1))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
            })
            .collect()
    }

    pub(crate) fn get_latest_block_filter_hashes(
        &self,
        finalized_check_point_index: u32,
    ) -> Vec<packed::Byte32> {
        let finalized_check_point_number =
            self.calc_check_point_number(finalized_check_point_index);
        let mut peers_with_data = self
            .inner
            .iter()
            .filter_map(|item| {
                let (peer_index, peer) = item.pair();
                peer.state.get_prove_state().and_then(|_| {
                    let latest_block_filter_hashes = &item.value().latest_block_filter_hashes;
                    let check_point_number = latest_block_filter_hashes.get_check_point_number();
                    if finalized_check_point_number == check_point_number {
                        Some((*peer_index, latest_block_filter_hashes.get_hashes()))
                    } else {
                        None
                    }
                })
            })
            .collect::<HashMap<_, _>>();
        let required_peers_count = self.required_peers_count();
        if peers_with_data.len() < required_peers_count {
            return Vec::new();
        }
        let length_max = {
            let mut hashes_sizes = peers_with_data
                .values()
                .map(|hashes| hashes.len())
                .collect::<Vec<_>>();
            hashes_sizes.sort();
            hashes_sizes[required_peers_count - 1]
        };
        let mut result = Vec::new();
        for index in 0..length_max {
            let map = peers_with_data
                .values()
                .map(|hashes| hashes.get(index))
                .fold(HashMap::new(), |mut map, hash_opt| {
                    if let Some(h) = hash_opt {
                        *map.entry(h.clone()).or_default() += 1;
                    }
                    map
                });
            let count_max = map.values().max().cloned().unwrap_or(0);
            if count_max >= required_peers_count {
                let hash_opt =
                    map.into_iter().find_map(
                        |(hash, count)| {
                            if count == count_max {
                                Some(hash)
                            } else {
                                None
                            }
                        },
                    );
                let hash = hash_opt.expect("checked: must be found");
                if count_max != peers_with_data.len() {
                    peers_with_data
                        .retain(|_, hashes| matches!(hashes.get(index), Some(tmp) if *tmp == hash));
                }
                result.push(hash);
            } else {
                break;
            }
        }
        result
    }

    pub(crate) async fn could_request_more_block_filters(
        &self,
        finalized_check_point_index: u32,
        min_filtered_block_number: BlockNumber,
    ) -> bool {
        let should_cached_check_point_index =
            self.calc_cached_check_point_index_when_sync_at(min_filtered_block_number + 1);
        if should_cached_check_point_index >= finalized_check_point_index {
            let finalized_check_point_number =
                self.calc_check_point_number(finalized_check_point_index);
            let latest_block_filter_hashes_count = self
                .get_latest_block_filter_hashes(finalized_check_point_index)
                .len();
            finalized_check_point_number + latest_block_filter_hashes_count as BlockNumber
                > min_filtered_block_number
        } else {
            // Check:
            // - If cached block filter hashes is same check point as the required,
            // - If all block filter hashes in that check point are downloaded.
            let cached_data = self.get_cached_block_filter_hashes().await;

            let current_cached_check_point_index = cached_data.0;
            should_cached_check_point_index == current_cached_check_point_index
                && cached_data.1.len() as BlockNumber == self.check_point_interval
        }
    }

    /// A hashless hint grants timeout leniency, never request attribution. Even
    /// a replay cannot shorten or extend the captured owner's original deadline.
    /// Expiration releases retryable work without punishing an otherwise live peer.
    pub(crate) fn expire_hinted_proof_requests(&self, now: u64) {
        let peers: Vec<_> = self
            .inner
            .iter()
            .map(|item| (*item.key(), item.value().clone()))
            .collect();
        for (index, peer) in peers {
            if let Some(request) = peer.blocks_proof_request.filter(|request| {
                request.uncorrelated_hint.load(Ordering::Relaxed)
                    && now.saturating_sub(request.when_sent) > MESSAGE_TIMEOUT
            }) {
                self.finish_blocks_proof_request(index, &request, true, false);
            }
            if let Some(request) = peer.txs_proof_request.filter(|request| {
                request.uncorrelated_hint.load(Ordering::Relaxed)
                    && now.saturating_sub(request.when_sent) > MESSAGE_TIMEOUT
            }) {
                self.finish_txs_proof_request(index, &request, true, false);
            }
        }
    }

    pub(crate) fn get_peers_which_have_timeout(&self, now: u64) -> Vec<PeerIndex> {
        self.inner
            .iter()
            .filter_map(|item| {
                let (peer_index, peer) = item.pair();
                peer.state
                    .when_sent_request()
                    .and_then(|when_sent| {
                        if now > when_sent + MESSAGE_TIMEOUT {
                            Some(*peer_index)
                        } else {
                            None
                        }
                    })
                    .or_else(|| {
                        peer.state.get_last_state().and_then(|state| {
                            if now > state.update_ts + MESSAGE_TIMEOUT {
                                Some(*peer_index)
                            } else {
                                None
                            }
                        })
                    })
                    .or_else(|| {
                        peer.get_blocks_proof_request().and_then(|req| {
                            if now > req.when_sent + MESSAGE_TIMEOUT {
                                Some(*peer_index)
                            } else {
                                None
                            }
                        })
                    })
                    .or_else(|| {
                        peer.get_blocks_request().and_then(|req| {
                            if now > req.when_sent + MESSAGE_TIMEOUT {
                                Some(*peer_index)
                            } else {
                                None
                            }
                        })
                    })
                    .or_else(|| {
                        peer.get_txs_proof_request().and_then(|req| {
                            if now > req.when_sent + MESSAGE_TIMEOUT {
                                Some(*peer_index)
                            } else {
                                None
                            }
                        })
                    })
            })
            .collect()
    }

    pub(crate) fn get_all_proved_check_points(
        &self,
    ) -> HashMap<PeerIndex, (u32, Vec<packed::Byte32>)> {
        self.inner
            .iter()
            .filter_map(|item| {
                let (peer_index, peer) = item.pair();
                peer.state.get_prove_state().map(|_| {
                    let start_index = peer.check_points.get_start_index();
                    let check_points = peer.check_points.get_check_points();
                    (*peer_index, (start_index, check_points))
                })
            })
            .collect()
    }

    pub(crate) fn get_all_prove_states(&self) -> Vec<(PeerIndex, ProveState)> {
        self.inner
            .iter()
            .filter_map(|item| {
                let (peer_index, peer) = item.pair();
                peer.state
                    .get_prove_state()
                    .map(|state| (*peer_index, state.to_owned()))
            })
            .collect()
    }

    pub(crate) fn find_if_a_header_is_proved(
        &self,
        header: &VerifiableHeader,
    ) -> Option<(PeerIndex, ProveState)> {
        self.inner.iter().find_map(|item| {
            let (peer_index, peer) = item.pair();
            peer.state.get_prove_state().and_then(|prove_state| {
                if prove_state.is_same_as(header)
                    && !self.pending_continuity.contains_key(peer_index)
                {
                    Some((*peer_index, prove_state.clone()))
                } else {
                    None
                }
            })
        })
    }

    pub(crate) fn find_header_in_proved_state(&self, hash: &Byte32) -> Option<HeaderView> {
        self.inner.iter().find_map(|item| {
            let (_, peer) = item.pair();
            peer.state.get_prove_state().and_then(|prove_state| {
                // TODO Store last headers in an ordered hashmap could increase performance.
                prove_state
                    .get_last_headers()
                    .iter()
                    .find(|header| hash == &header.hash())
                    .cloned()
            })
        })
    }

    pub(crate) fn get_best_proved_peers(&self, best_tip: &packed::Header) -> Vec<PeerIndex> {
        self.get_all_prove_states()
            .into_iter()
            .filter(|(_, prove_state)| {
                Some(prove_state.get_last_header().header())
                    .into_iter()
                    .chain(prove_state.get_last_headers().iter())
                    .chain(prove_state.get_reorg_last_headers().iter())
                    .any(|header| header.data().as_slice() == best_tip.as_slice())
            })
            .map(|(peer_index, _)| peer_index)
            .collect()
    }

    pub(crate) async fn should_ban(&self, peer_index: PeerIndex) -> bool {
        #[cfg(test)]
        if self.bad_message_allowed_each_hour == 0 {
            return true;
        }
        mutex_lock!(self.rate_limiter)
            .check_key(&peer_index)
            .map_err(|_| ())
            .is_err()
    }
}

fn if_verifiable_headers_are_same(lhs: &VerifiableHeader, rhs: &VerifiableHeader) -> bool {
    lhs.header() == rhs.header()
        && lhs.uncles_hash() == rhs.uncles_hash()
        && lhs.extension().is_none() == rhs.extension().is_none()
        && (lhs.extension().is_none()
            || (lhs
                .extension()
                .as_ref()
                .expect("checked: is not none")
                .as_slice()
                == rhs
                    .extension()
                    .as_ref()
                    .expect("checked: is not none")
                    .as_slice()))
        && lhs.total_difficulty() == rhs.total_difficulty()
}

#[cfg(test)]
mod request_ownership_tests {
    use super::*;

    #[test]
    fn identical_block_request_replacement_is_not_retired_or_requeued_by_old_owner() {
        for retry in [false, true] {
            let peers = Peers::new(2, 2000, (0, Byte32::zero()), 10);
            let peer = PeerIndex::new(1);
            peers.add_peer(peer);
            let hash = Byte32::new([31; 32]);
            peers
                .fetching_headers
                .insert(hash.clone(), FetchInfo::new(1, 77, false, false));
            let wire = packed::GetBlocksProof::new_builder()
                .block_hashes(vec![hash.clone()].pack())
                .build();
            let old = BlocksProofRequest::new(wire.clone(), 77, false, None);
            let replacement = BlocksProofRequest::new(wire, 77, false, None);
            peers.inner.get_mut(&peer).unwrap().blocks_proof_request = Some(replacement.clone());
            assert!(!peers.finish_blocks_proof_request(peer, &old, true, false));
            assert!(!peers.finish_blocks_proof_request(peer, &old, true, true));
            assert!(peers.can_request_proof(peer, &old.last_hash()));
            assert!(!peers.fetching_headers.get(&hash).unwrap().timeout);
            assert!(peers.finish_blocks_proof_request(peer, &replacement, retry, false));
            assert_eq!(peers.fetching_headers.get(&hash).unwrap().timeout, retry);
            assert!(peers
                .get_peer(&peer)
                .unwrap()
                .get_blocks_proof_request()
                .is_none());
            assert_eq!(peers.get_headers_to_fetch().contains(&hash), retry);
        }
    }

    #[test]
    fn identical_transaction_request_replacement_is_not_retired_or_requeued_by_old_owner() {
        for retry in [false, true] {
            let peers = Peers::new(2, 2000, (0, Byte32::zero()), 10);
            let peer = PeerIndex::new(1);
            peers.add_peer(peer);
            let hash = Byte32::new([31; 32]);
            peers
                .fetching_txs
                .insert(hash.clone(), FetchInfo::new(1, 77, false, false));
            let wire = packed::GetTransactionsProof::new_builder()
                .tx_hashes(vec![hash.clone()].pack())
                .build();
            let old = TransactionsProofRequest::new(wire.clone(), 77);
            let replacement = TransactionsProofRequest::new(wire, 77);
            peers.inner.get_mut(&peer).unwrap().txs_proof_request = Some(replacement.clone());
            assert!(!peers.finish_txs_proof_request(peer, &old, true, false));
            assert!(!peers.finish_txs_proof_request(peer, &old, true, true));
            assert!(peers.can_request_proof(peer, &old.last_hash()));
            assert!(!peers.fetching_txs.get(&hash).unwrap().timeout);
            assert!(peers.finish_txs_proof_request(peer, &replacement, retry, false));
            assert_eq!(peers.fetching_txs.get(&hash).unwrap().timeout, retry);
            assert!(peers
                .get_peer(&peer)
                .unwrap()
                .get_txs_proof_request()
                .is_none());
            assert_eq!(peers.get_txs_to_fetch().contains(&hash), retry);
        }
    }
}

#[cfg(test)]
mod proof_hash_validation_tests {
    use super::*;

    fn assert_exact_hash_partition(mut check: impl FnMut(&[Byte32], &[Byte32]) -> bool) {
        let a = Byte32::new([1; 32]);
        let b = Byte32::new([2; 32]);
        let c = Byte32::new([3; 32]);
        let extra = Byte32::new([4; 32]);

        assert!(check(&[c.clone(), a.clone()], &[b.clone()]));
        assert!(!check(&[a.clone(), extra.clone()], &[c.clone()]));
        assert!(!check(&[a.clone(), b.clone()], &[extra.clone()]));
        assert!(!check(&[a.clone(), a.clone()], &[c.clone()]));
        assert!(!check(&[a.clone()], &[b.clone(), b.clone()]));
        assert!(!check(&[a.clone(), b.clone()], &[b.clone()]));
    }

    #[test]
    fn block_proof_hashes_must_be_an_exact_unique_partition_of_the_request() {
        let hashes = vec![
            Byte32::new([1; 32]),
            Byte32::new([2; 32]),
            Byte32::new([3; 32]),
        ];
        let request = BlocksProofRequest::new(
            packed::GetBlocksProof::new_builder()
                .block_hashes(hashes.pack())
                .build(),
            0,
            false,
            None,
        );

        assert_exact_hash_partition(|received, missing| {
            request.check_block_hashes(received, missing)
        });

        let duplicate_request = BlocksProofRequest::new(
            packed::GetBlocksProof::new_builder()
                .block_hashes(
                    vec![
                        Byte32::new([1; 32]),
                        Byte32::new([1; 32]),
                        Byte32::new([3; 32]),
                    ]
                    .pack(),
                )
                .build(),
            0,
            false,
            None,
        );
        assert!(!duplicate_request.check_block_hashes(
            &[Byte32::new([1; 32]), Byte32::new([2; 32])],
            &[Byte32::new([3; 32])]
        ));
    }

    #[test]
    fn transaction_proof_hashes_must_be_an_exact_unique_partition_of_the_request() {
        let hashes = vec![
            Byte32::new([1; 32]),
            Byte32::new([2; 32]),
            Byte32::new([3; 32]),
        ];
        let request = TransactionsProofRequest::new(
            packed::GetTransactionsProof::new_builder()
                .tx_hashes(hashes.pack())
                .build(),
            0,
        );

        assert_exact_hash_partition(|received, missing| request.check_tx_hashes(received, missing));

        let duplicate_request = TransactionsProofRequest::new(
            packed::GetTransactionsProof::new_builder()
                .tx_hashes(
                    vec![
                        Byte32::new([1; 32]),
                        Byte32::new([1; 32]),
                        Byte32::new([3; 32]),
                    ]
                    .pack(),
                )
                .build(),
            0,
        );
        assert!(!duplicate_request.check_tx_hashes(
            &[Byte32::new([1; 32]), Byte32::new([2; 32])],
            &[Byte32::new([3; 32])]
        ));
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "peers/recovery_tests.rs"]
mod recovery_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "peers/missing_tests.rs"]
mod missing_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod replacement_work_binding_tests {
    use super::{
        AuthenticatedRollbackBoundary, Byte32, LastState, ProveRequest, VerifiedReplacementWork,
    };
    use crate::tests::{
        prelude::{ChainExt, RunningChainExt, SnapshotExt},
        utils::MockChain,
    };
    use ckb_types::{
        packed,
        prelude::{Builder, Entity, Pack},
        utilities::merkle_mountain_range::VerifiableHeader,
        U256,
    };

    #[test]
    fn verified_replacement_work_is_bound_to_the_candidate_and_exact_request() {
        let chain = MockChain::new_with_dummy_pow("replacement-work-binding").start();
        chain.mine_to(3);
        let snapshot = chain.shared().snapshot();
        let genesis = chain.consensus().genesis_block();
        let accepted_tip = Byte32::new([7; 32]);
        let candidate: VerifiableHeader = snapshot
            .get_verifiable_header_by_number(2)
            .expect("candidate header")
            .into();
        let candidate_hash = candidate.header().hash();
        let start_number: packed::Uint64 = 0u64.pack();
        let last_n_blocks: packed::Uint64 = 1u64.pack();
        let content = packed::GetLastStateProof::new_builder()
            .last_hash(candidate_hash.clone())
            .start_hash(genesis.header().hash())
            .start_number(start_number)
            .last_n_blocks(last_n_blocks)
            .difficulty_boundary(U256::zero().pack())
            .build();
        let mut request = ProveRequest::new(LastState::new(candidate.clone()), content.clone());
        request.replacement_work_recovery(accepted_tip.clone());
        let verified = VerifiedReplacementWork::new(
            accepted_tip.clone(),
            candidate_hash.clone(),
            content.clone(),
            Some(AuthenticatedRollbackBoundary::new(
                accepted_tip.clone(),
                candidate_hash.clone(),
                1,
                genesis.header().hash(),
            )),
        );
        assert!(verified.matches_request(&accepted_tip, &candidate_hash, &request));

        let changed_content = content
            .clone()
            .as_builder()
            .difficulty_boundary(U256::one().pack())
            .build();
        let mut changed_request = ProveRequest::new(LastState::new(candidate), changed_content);
        changed_request.replacement_work_recovery(accepted_tip.clone());
        assert!(!verified.matches_request(&accepted_tip, &candidate_hash, &changed_request));

        let other_candidate: VerifiableHeader = snapshot
            .get_verifiable_header_by_number(3)
            .expect("replacement candidate")
            .into();
        let other_hash = other_candidate.header().hash();
        let mismatched_boundary_work = VerifiedReplacementWork::new(
            accepted_tip.clone(),
            candidate_hash.clone(),
            content.clone(),
            Some(AuthenticatedRollbackBoundary::new(
                accepted_tip.clone(),
                other_hash.clone(),
                1,
                genesis.header().hash(),
            )),
        );
        assert!(!mismatched_boundary_work.matches_request(
            &accepted_tip,
            &candidate_hash,
            &request
        ));
        let other_content = content
            .clone()
            .as_builder()
            .last_hash(other_hash.clone())
            .build();
        let mut other_request = ProveRequest::new(LastState::new(other_candidate), other_content);
        other_request.replacement_work_recovery(accepted_tip.clone());
        assert!(!verified.matches_request(&accepted_tip, &other_hash, &other_request));
    }
}
