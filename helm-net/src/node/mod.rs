mod behavior;
pub mod mempool;

use const_hex as hex;
use helm_core::{
    ledger::{BlockMetadata, Indexer, IndexerExt, Ledger, LedgerExt, OutputEntry, Query},
    *,
};
use mempool::*;

use libp2p::{Multiaddr, futures::StreamExt};
use libp2p::{
    PeerId, StreamProtocol, SwarmBuilder, gossipsub, mdns,
    request_response::{self, ProtocolSupport},
    swarm::{Swarm, SwarmEvent},
};
use tracing::{debug, error, info};

use crate::{config::Config, node::behavior::*, protocol::*};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;
use tokio::sync::mpsc;

/// Represents the synchronization state advertised by a peer.
#[derive(Clone, Debug)]
struct PeerSyncState {
    /// The exact cumulative work advertised by the peer.
    cumulative_work: CumulativeWork,
    /// The advertised Tip hash to fetch if its reported work exceeds local work.
    tip_hash: Hash,
}

/// Represents a full node in the Eupp network.
type RpcResponder = tokio::sync::oneshot::Sender<Result<RpcResponse, RpcError>>;
type RpcRequestMessage = (RpcRequest, RpcResponder);

/// Formats a Block hash for rejection logs without hashing an oversized Block.
#[derive(Debug, PartialEq, Eq)]
enum SyncProgress {
    Wait,
    Abort,
    Request(Vec<Hash>),
}

/// Decides what the sync state machine should do next for buffered Blocks:
/// request newly discovered missing parents, wait for already in-flight
/// requests, or abort only when no progress and no in-flight request exist.
fn plan_sync_requests(
    pending: &HashMap<Hash, Block>,
    requested: &HashSet<Hash>,
    mut parent_known: impl FnMut(&Hash) -> bool,
) -> SyncProgress {
    let mut missing = Vec::new();
    for block in pending.values() {
        let parent = block.prev_block_hash;
        if parent == [0u8; 32]
            || parent_known(&parent)
            || pending.contains_key(&parent)
            || requested.contains(&parent)
            || missing.contains(&parent)
        {
            continue;
        }
        missing.push(parent);
    }
    if !missing.is_empty() {
        SyncProgress::Request(missing)
    } else if !requested.is_empty() {
        SyncProgress::Wait
    } else {
        SyncProgress::Abort
    }
}

fn block_hash_for_log(block: &Block) -> String {
    if block.check_size().is_err() {
        "oversized".into()
    } else {
        hex::encode(block.header().hash())
    }
}

/// An RPC client to interact with the [`EuppNode`].
#[derive(Clone)]
pub struct RpcClient {
    inner: tokio::sync::mpsc::Sender<RpcRequestMessage>,
}

/// An handle to the synchronization state of the [`EuppNode`].
pub struct SyncHandle(Weak<RwLock<Option<PeerId>>>);

impl SyncHandle {
    pub fn is_syncing(&self) -> bool {
        self.0
            .upgrade()
            .map_or(false, |lock| lock.read().unwrap().is_some())
    }
}

impl RpcClient {
    /// Create a new RPC client that can send `RpcRequest` and await a `RpcResponse`.
    fn new(sender: tokio::sync::mpsc::Sender<RpcRequestMessage>) -> Self {
        Self { inner: sender }
    }

    /// Send a request and await the response.
    async fn request(&self, req: RpcRequest) -> Result<RpcResponse, RpcError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.inner
            .send((req, tx))
            .await
            .map_err(|_| RpcError::ChannelClosed)?;
        rx.await.map_err(|_| RpcError::ChannelClosed)?
    }

    /// Return node state and health (tip, supply, peers, reindex flag).
    pub async fn get_node_info(&self) -> Result<NodeInfo, RpcError> {
        match self.request(RpcRequest::GetNetworkInfo).await? {
            RpcResponse::NetworkInfo(info) => Ok(info),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Return the number of confirmations for a given transaction hash.
    ///
    /// Confirmations count blocks on the canonical chain from the block that
    /// contains the transaction through the tip, inclusive, so a transaction in
    /// the tip block has one confirmation. The result is `0` only when the
    /// transaction is not in a known block.
    pub async fn get_confirmations(&self, tx_hash: TransactionHash) -> Result<u64, RpcError> {
        match self
            .request(RpcRequest::GetConfirmations { tx_hash })
            .await?
        {
            RpcResponse::Confirmations(conf) => Ok(conf),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Query UTXOs matching `Query`.
    pub async fn get_outputs(&self, query: Query) -> Result<Vec<OutputEntry>, RpcError> {
        match self.request(RpcRequest::GetOutputs { query }).await? {
            RpcResponse::Outputs(outputs) => Ok(outputs),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Broadcast a raw transaction to the network.
    pub async fn broadcast_transaction(&self, tx: Transaction) -> Result<AddOutcome, RpcError> {
        match self
            .request(RpcRequest::BroadcastTransaction { tx })
            .await?
        {
            RpcResponse::TransactionAccepted(outcome) => Ok(outcome),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Broadcast a mined block to the network.
    pub async fn broadcast_block(&self, block: Block) -> Result<(), RpcError> {
        self.submit_block(block).await.map(|_| ())
    }

    /// Submit a candidate Block through shared admission and return its outcome.
    pub async fn submit_block(&self, block: Block) -> Result<BlockSubmission, RpcError> {
        match self.request(RpcRequest::BroadcastBlock { block }).await? {
            RpcResponse::BlockSubmitted(outcome) => Ok(outcome),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Dial a remote node by multiaddr.
    pub async fn dial(&self, remote_multiaddr: impl Into<String>) -> Result<(), RpcError> {
        match self
            .request(RpcRequest::Dial {
                remote_multiaddr: remote_multiaddr.into(),
            })
            .await?
        {
            RpcResponse::Ok => Ok(()),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Fetch a block header by its hash.
    pub async fn get_block_by_hash(&self, hash: Hash) -> Result<BlockSummary, RpcError> {
        match self.request(RpcRequest::GetBlockByHash { hash }).await? {
            RpcResponse::BlockSummary(summary) => Ok(summary),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Fetch a full Block body from the block store.
    pub async fn get_block_body(&self, hash: Hash) -> Result<Block, RpcError> {
        match self.request(RpcRequest::GetBlockBody { hash }).await? {
            RpcResponse::BlockBody(block) => Ok(block),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Fetch the canonical settlement view of a transaction.
    pub async fn get_transaction_settlement(
        &self,
        tx_hash: TransactionHash,
    ) -> Result<TransactionSettlement, RpcError> {
        match self
            .request(RpcRequest::GetTransactionSettlement { tx_hash })
            .await?
        {
            RpcResponse::TransactionSettlement(settlement) => Ok(settlement),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Fetch the canonical supply and Mint Pool snapshot at the Tip.
    pub async fn get_supply(&self) -> Result<SupplyInfo, RpcError> {
        match self.request(RpcRequest::GetSupply).await? {
            RpcResponse::Supply(supply) => Ok(supply),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Fetch a block header by a transaction hash.
    pub async fn get_block_by_tx_hash(
        &self,
        tx_hash: TransactionHash,
    ) -> Result<BlockSummary, RpcError> {
        match self
            .request(RpcRequest::GetBlockByTxHash { tx_hash })
            .await?
        {
            RpcResponse::BlockSummary(summary) => Ok(summary),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Fetch the transactions in the mempool, with their fees.
    pub async fn get_mempool(&self) -> Result<Vec<MempoolEntry>, RpcError> {
        match self.request(RpcRequest::GetMempool).await? {
            RpcResponse::Transactions(txs) => Ok(txs),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Fetch a transaction and its status.
    pub async fn get_transaction(
        &self,
        tx_hash: TransactionHash,
    ) -> Result<TransactionDetails, RpcError> {
        match self.request(RpcRequest::GetTransaction { tx_hash }).await? {
            RpcResponse::TransactionDetails(details) => Ok(details),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Fetch only a transaction's status.
    pub async fn get_transaction_status(
        &self,
        tx_hash: TransactionHash,
    ) -> Result<TransactionStatus, RpcError> {
        match self
            .request(RpcRequest::GetTransactionStatus { tx_hash })
            .await?
        {
            RpcResponse::TransactionStatus(status) => Ok(status),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Fetch a transaction's unspent outputs.
    pub async fn get_transaction_outputs(
        &self,
        tx_hash: TransactionHash,
    ) -> Result<Vec<WalletOutputEntry>, RpcError> {
        match self
            .request(RpcRequest::GetTransactionOutputs { tx_hash })
            .await?
        {
            RpcResponse::TxOutputs(outputs) => Ok(outputs),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Fetch the latest block summary.
    pub async fn get_latest_block(&self) -> Result<BlockSummary, RpcError> {
        match self.request(RpcRequest::GetLatestBlock).await? {
            RpcResponse::LatestBlock(summary) => Ok(summary),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Fetch one mempool entry.
    pub async fn get_mempool_entry(
        &self,
        tx_hash: TransactionHash,
    ) -> Result<MempoolEntry, RpcError> {
        match self
            .request(RpcRequest::GetMempoolEntry { tx_hash })
            .await?
        {
            RpcResponse::MempoolEntry(entry) => Ok(entry),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Validate a transaction without broadcasting it.
    pub async fn validate_transaction(
        &self,
        tx: Transaction,
    ) -> Result<ValidationResult, RpcError> {
        match self.request(RpcRequest::ValidateTransaction { tx }).await? {
            RpcResponse::Validation(result) => Ok(result),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Build an unsigned transaction plan.
    pub async fn plan_transaction(
        &self,
        request: TransactionPlanRequest,
    ) -> Result<TransactionPlan, RpcError> {
        match self
            .request(RpcRequest::PlanTransaction { request })
            .await?
        {
            RpcResponse::TransactionPlan(plan) => Ok(plan),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Return fee statistics.
    pub async fn get_fee_estimate(&self, tx_vsize: Option<u64>) -> Result<FeeEstimate, RpcError> {
        match self
            .request(RpcRequest::GetFeeEstimate { tx_vsize })
            .await?
        {
            RpcResponse::FeeEstimate(estimate) => Ok(estimate),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Return aggregate mempool statistics.
    pub async fn get_mempool_stats(&self) -> Result<MempoolStats, RpcError> {
        match self.request(RpcRequest::GetMempoolStats).await? {
            RpcResponse::MempoolStats(stats) => Ok(stats),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Return the balance summary for an address.
    pub async fn get_address_summary(&self, address: Hash) -> Result<AddressSummary, RpcError> {
        match self
            .request(RpcRequest::GetAddressSummary { address })
            .await?
        {
            RpcResponse::AddressSummary(summary) => Ok(summary),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Return every V1/V2/V3 UTXO for an address.
    pub async fn get_address_utxos(
        &self,
        address: Hash,
        min_amount: u64,
    ) -> Result<Vec<WalletOutputEntry>, RpcError> {
        match self
            .request(RpcRequest::GetAddressUtxos {
                address,
                min_amount,
            })
            .await?
        {
            RpcResponse::Utxos(outputs) => Ok(outputs),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }
}

/// Maximum number of metadata links a status canonicality walk may follow.
const STATUS_WALK_LIMIT: u32 = 100_000;

/// Maximum number of inputs or outputs a plan may select.
const PLAN_CAP: usize = 255;

/// Virtual size of one V1 input: `OutputId` (33) plus half of `32 + 64`.
const V1_INPUT_VSIZE: u64 = 81;

/// Virtual size of one non-zero V1 output.
const V1_OUTPUT_VSIZE: u64 = 73;

fn ceil_rate(rate: f64, vsize: u64) -> u64 {
    (rate * vsize as f64).ceil().max(0.0) as u64
}

fn is_canonical<I: Indexer>(
    indexer: &I,
    tip: &BlockMetadata,
    target_hash: Hash,
    target_height: u32,
) -> Result<bool, RpcError> {
    if target_height > tip.height {
        return Ok(false);
    }
    Ok(canonical_hash_at_height(indexer, tip, target_height)? == target_hash)
}

fn canonical_hash_at_height<I: Indexer>(
    indexer: &I,
    tip: &BlockMetadata,
    height: u32,
) -> Result<Hash, RpcError> {
    if height > tip.height {
        return Err(RpcError::BadRequest(
            "block height exceeds the chain tip".into(),
        ));
    }
    let steps = tip.height - height;
    if steps > STATUS_WALK_LIMIT {
        return Err(RpcError::StatusWalkTooLong);
    }
    let mut hash = tip.hash;
    for _ in 0..steps {
        let metadata = indexer
            .get_block_metadata(&hash)
            .ok_or_else(|| RpcError::NotFound {
                resource: "block",
                id: const_hex::encode(hash),
            })?;
        hash = metadata.prev_block_hash;
    }
    Ok(hash)
}

fn find_transaction<'a>(block: &'a Block, tx_hash: &TransactionHash) -> Option<&'a Transaction> {
    block
        .transactions
        .iter()
        .find(|transaction| transaction.hash() == *tx_hash)
}

fn transaction_status<I>(
    indexer: &I,
    mempool: &impl Mempool,
    tx_hash: TransactionHash,
) -> Result<TransactionStatus, RpcError>
where
    I: Indexer + TryAsRef<dyn Ledger>,
{
    let tip = indexer.get_last_block_metadata();
    let mapped_block = indexer.get_block_from_transaction(&tx_hash);
    let ledger = indexer.try_as_ref();

    // A block that is known but not canonical is only reported as orphaned
    // after the mempool is checked, because pending outranks orphaned.
    let mut orphan: Option<(Hash, u32, Option<u64>)> = None;
    let mut ambiguous = false;

    if let Some(block_hash) = mapped_block {
        if let Some(block_metadata) = indexer.get_block_metadata(&block_hash) {
            if let Some(tip) = tip.as_ref() {
                if block_metadata.height <= tip.height {
                    let canonical_hash =
                        canonical_hash_at_height(indexer, tip, block_metadata.height)?;

                    if canonical_hash == block_hash {
                        let vsize = ledger
                            .and_then(|ledger| ledger.get_block(&block_hash))
                            .and_then(|block| {
                                find_transaction(&block, &tx_hash).map(|tx| tx.vsize() as u64)
                            });
                        return Ok(TransactionStatus {
                            tx_hash,
                            status: TxStatus::Confirmed,
                            confirmations: tip.height.saturating_sub(block_metadata.height) as u64
                                + 1,
                            block_hash: Some(block_hash),
                            height: Some(block_metadata.height),
                            fee: None,
                            vsize,
                        });
                    }

                    // The last-writer block is not canonical. A full node can
                    // check the canonical block at the same height; a pruned
                    // node cannot, and waits until after the mempool check to
                    // report the ambiguity.
                    match ledger {
                        Some(ledger) => match ledger.get_block(&canonical_hash) {
                            Some(block) => {
                                if let Some(tx) = find_transaction(&block, &tx_hash) {
                                    return Ok(TransactionStatus {
                                        tx_hash,
                                        status: TxStatus::Confirmed,
                                        confirmations: tip
                                            .height
                                            .saturating_sub(block_metadata.height)
                                            as u64
                                            + 1,
                                        block_hash: Some(canonical_hash),
                                        height: Some(block_metadata.height),
                                        fee: None,
                                        vsize: Some(tx.vsize() as u64),
                                    });
                                }

                                let vsize = ledger.get_block(&block_hash).and_then(|block| {
                                    find_transaction(&block, &tx_hash).map(|tx| tx.vsize() as u64)
                                });
                                orphan = Some((block_hash, block_metadata.height, vsize));
                            }
                            None => ambiguous = true,
                        },
                        None => ambiguous = true,
                    }
                } else {
                    // A block above the tip can never be canonical.
                    let vsize = ledger
                        .and_then(|ledger| ledger.get_block(&block_hash))
                        .and_then(|block| {
                            find_transaction(&block, &tx_hash).map(|tx| tx.vsize() as u64)
                        });
                    orphan = Some((block_hash, block_metadata.height, vsize));
                }
            }
        }
    }

    if let Some(transaction) = mempool.get(&tx_hash) {
        return Ok(TransactionStatus {
            tx_hash,
            status: TxStatus::Pending,
            confirmations: 0,
            block_hash: None,
            height: None,
            fee: Some(
                transaction
                    .fee(indexer)
                    .map_err(|err| RpcError::InvalidTransaction(err.to_string()))?,
            ),
            vsize: Some(transaction.vsize() as u64),
        });
    }

    if let Some((block_hash, height, vsize)) = orphan {
        return Ok(TransactionStatus {
            tx_hash,
            status: TxStatus::Orphaned,
            confirmations: 0,
            block_hash: Some(block_hash),
            height: Some(height),
            fee: None,
            vsize,
        });
    }

    if ambiguous {
        return Err(RpcError::BlockBodyUnavailable);
    }

    Ok(TransactionStatus {
        tx_hash,
        status: TxStatus::Unknown,
        confirmations: 0,
        block_hash: None,
        height: None,
        fee: None,
        vsize: None,
    })
}

fn validate_standalone_transaction<I: Indexer>(
    tx: &Transaction,
    indexer: &I,
    profile: &NetworkProfile,
) -> Result<(), RpcError> {
    tx.verify(indexer, profile)
        .map_err(|err| RpcError::InvalidTransaction(err.to_string()))
}

fn transaction_settlement<I>(
    indexer: &I,
    mempool: &impl Mempool,
    tx_hash: TransactionHash,
) -> Result<TransactionSettlement, RpcError>
where
    I: Indexer,
{
    let tip = indexer.get_last_block_metadata();
    let mapped = indexer.get_block_from_transaction(&tx_hash);
    let mut orphan: Option<(Hash, u32)> = None;

    if let (Some(tip), Some(block_hash)) = (tip.as_ref(), mapped) {
        if let Some(metadata) = indexer.get_block_metadata(&block_hash) {
            if is_canonical(indexer, tip, block_hash, metadata.height)? {
                let confirmations = tip.height.saturating_sub(metadata.height) as u64 + 1;
                let suffix = tip
                    .cumulative_work
                    .checked_sub(&metadata.cumulative_work)
                    .map_err(|err| RpcError::BadRequest(err.to_string()))?;
                let credited_work = suffix
                    .checked_add(&metadata.work_credit)
                    .map_err(|err| RpcError::BadRequest(err.to_string()))?
                    .to_string();
                return Ok(TransactionSettlement {
                    tx_hash,
                    canonical: true,
                    block_hash: Some(block_hash),
                    confirmations,
                    credited_work,
                    included_height: Some(metadata.height),
                });
            }
            orphan = Some((block_hash, metadata.height));
        }
    }

    if mempool.get(&tx_hash).is_some() {
        return Ok(TransactionSettlement {
            tx_hash,
            canonical: false,
            block_hash: None,
            confirmations: 0,
            credited_work: "0".into(),
            included_height: None,
        });
    }

    if let Some((block_hash, height)) = orphan {
        return Ok(TransactionSettlement {
            tx_hash,
            canonical: false,
            block_hash: Some(block_hash),
            confirmations: 0,
            credited_work: "0".into(),
            included_height: Some(height),
        });
    }

    Err(RpcError::NotFound {
        resource: "transaction",
        id: const_hex::encode(tx_hash),
    })
}

fn supply_snapshot<I: Indexer>(
    indexer: &I,
    profile: &NetworkProfile,
) -> Result<SupplyInfo, RpcError> {
    let tip = indexer
        .get_last_block_metadata()
        .ok_or_else(|| RpcError::NotFound {
            resource: "block",
            id: "tip".into(),
        })?;
    Ok(SupplyInfo {
        tip_hash: tip.hash,
        network_id: const_hex::encode(profile.network_id),
        profile: profile.name.clone(),
        cumulative_work: tip.cumulative_work.to_string(),
        initial_supply: profile.initial_supply.to_string(),
        locked_supply: tip.locked_supply.to_string(),
        outside_pool: tip.outside_pool.to_string(),
        historical_available_supply: tip.historical_available_supply.to_string(),
        tip_solved_difficulty: tip.solved_difficulty,
        tip_announced_difficulty: tip.announced_difficulty,
    })
}

fn transaction_details<I>(
    indexer: &I,
    mempool: &impl Mempool,
    tx_hash: TransactionHash,
) -> Result<TransactionDetails, RpcError>
where
    I: Indexer + TryAsRef<dyn Ledger>,
{
    if let Some(transaction) = mempool.get(&tx_hash) {
        let status = transaction_status(indexer, mempool, tx_hash)?;
        return Ok(TransactionDetails {
            transaction: transaction.into_owned(),
            status,
        });
    }

    let block_hash = indexer
        .get_block_from_transaction(&tx_hash)
        .ok_or_else(|| RpcError::NotFound {
            resource: "transaction",
            id: const_hex::encode(tx_hash),
        })?;
    let ledger = indexer.try_as_ref().ok_or(RpcError::FullStoreRequired)?;
    let block = ledger
        .get_block(&block_hash)
        .ok_or(RpcError::BlockBodyUnavailable)?;
    let transaction =
        find_transaction(&block, &tx_hash)
            .cloned()
            .ok_or_else(|| RpcError::NotFound {
                resource: "transaction",
                id: const_hex::encode(tx_hash),
            })?;
    let status = transaction_status(indexer, mempool, tx_hash)?;
    Ok(TransactionDetails {
        transaction,
        status,
    })
}

fn transaction_outputs<I>(
    indexer: &I,
    mempool: &impl Mempool,
    tx_hash: TransactionHash,
) -> Vec<WalletOutputEntry>
where
    I: Indexer,
{
    if let Some(transaction) = mempool.get(&tx_hash) {
        return transaction
            .outputs
            .iter()
            .enumerate()
            .filter(|(_, output)| output.version() != Version::ZERO)
            .map(|(index, output)| {
                let id = OutputId::new(tx_hash, index as u8);
                WalletOutputEntry {
                    id,
                    output: *output,
                    spent_in_mempool: mempool.spender(&id).is_some(),
                    pending: true,
                }
            })
            .collect();
    }

    let mut entries: Vec<WalletOutputEntry> = indexer
        .query_outputs(&Query::TransactionID(tx_hash))
        .into_iter()
        .filter(|entry| entry.output.version() != Version::ZERO)
        .map(|entry| WalletOutputEntry {
            spent_in_mempool: mempool.spender(&entry.id).is_some(),
            id: entry.id,
            output: entry.output,
            pending: false,
        })
        .collect();

    // `Query::TransactionID` ranges over indices 0..255 and excludes 255.
    let last = OutputId::new(tx_hash, 255);
    if let Some(output) = indexer.get_output(&last) {
        if output.version() != Version::ZERO {
            entries.push(WalletOutputEntry {
                id: last,
                output,
                spent_in_mempool: mempool.spender(&last).is_some(),
                pending: false,
            });
        }
    }

    entries.sort_by_key(|entry| entry.id);
    entries
}

fn fee_estimate<I: Indexer>(
    indexer: &I,
    mempool: &impl Mempool,
    tx_vsize: Option<u64>,
) -> Result<FeeEstimate, RpcError> {
    let mut rates = Vec::new();
    let mut mempool_size = 0usize;
    let mut mempool_vsize = 0u64;

    for transaction in mempool.get_transactions() {
        mempool_size += 1;
        let vsize = transaction.vsize() as u64;
        mempool_vsize = mempool_vsize.saturating_add(vsize);
        if vsize > 0 {
            let fee = transaction
                .fee(indexer)
                .map_err(|err| RpcError::InvalidTransaction(err.to_string()))?;
            rates.push(fee as f64 / vsize as f64);
        }
    }

    let fallback = mempool.min_relay_fee_rate();
    let (min_fee_rate, median_fee_rate, max_fee_rate, suggested_fee_rate) = if rates.is_empty() {
        (fallback, fallback, fallback, fallback)
    } else {
        rates.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let min = rates[0];
        let max = rates[rates.len() - 1];
        let median = if rates.len() % 2 == 1 {
            rates[rates.len() / 2]
        } else {
            let mid = rates.len() / 2;
            (rates[mid - 1] + rates[mid]) / 2.0
        };
        (min, median, max, median)
    };

    Ok(FeeEstimate {
        mempool_size,
        mempool_vsize,
        min_fee_rate,
        median_fee_rate,
        max_fee_rate,
        suggested_fee_rate,
        suggested_fee: tx_vsize.map(|vsize| ceil_rate(suggested_fee_rate, vsize)),
    })
}

fn plan_transaction<I>(
    indexer: &I,
    mempool: &impl Mempool,
    request: &TransactionPlanRequest,
) -> Result<TransactionPlan, RpcError>
where
    I: Indexer + TryAsRef<dyn Ledger>,
{
    if request.recipients.is_empty() || request.recipients.iter().any(|p| p.amount == 0) {
        return Err(RpcError::BadRequest(
            "recipients must be non-empty with every amount > 0".into(),
        ));
    }
    if request.recipients.len() > PLAN_CAP {
        return Err(RpcError::TooManyOutputs {
            count: request.recipients.len(),
        });
    }
    if request.inputs.is_empty() && request.from_addresses.is_empty() {
        return Err(RpcError::BadRequest(
            "from_addresses or inputs is required".into(),
        ));
    }

    let fee_rate = match request.fee_rate {
        Some(rate) => {
            if !rate.is_finite() || !(0.0..=1_000_000.0).contains(&rate) {
                return Err(RpcError::BadRequest("invalid fee_rate".into()));
            }
            rate
        }
        None => fee_estimate(indexer, mempool, None)?.suggested_fee_rate,
    };

    let change_address = request
        .change_address
        .or_else(|| request.from_addresses.first().copied())
        .ok_or_else(|| RpcError::BadRequest("change_address is required".into()))?;

    let mut candidates: Vec<WalletOutputEntry> = Vec::new();

    if !request.inputs.is_empty() {
        let mut seen = Vec::new();
        for id in &request.inputs {
            if seen.contains(id) {
                continue;
            }
            seen.push(*id);
            match indexer.get_output(id) {
                Some(output) => {
                    if mempool.spender(id).is_some() {
                        return Err(RpcError::OutputSpent(*id));
                    }
                    if output.version() != Version::ONE {
                        return Err(RpcError::UnsupportedInputVersion(*id));
                    }
                    candidates.push(WalletOutputEntry {
                        id: *id,
                        output,
                        spent_in_mempool: false,
                        pending: false,
                    });
                }
                None => {
                    let Some(block_hash) = indexer.get_block_from_output(id) else {
                        return Err(RpcError::NotFound {
                            resource: "output",
                            id: id.to_string(),
                        });
                    };
                    let Some(ledger) = indexer.try_as_ref() else {
                        return Err(RpcError::OutputIndeterminate(*id));
                    };
                    let block = ledger
                        .get_block(&block_hash)
                        .ok_or(RpcError::BlockBodyUnavailable)?;
                    let transaction = block
                        .transactions
                        .iter()
                        .find(|transaction| transaction.hash() == id.tx_hash)
                        .ok_or_else(|| RpcError::NotFound {
                            resource: "output",
                            id: id.to_string(),
                        })?;
                    if (id.index as usize) < transaction.outputs.len() {
                        return Err(RpcError::OutputSpent(*id));
                    }
                    return Err(RpcError::NotFound {
                        resource: "output",
                        id: id.to_string(),
                    });
                }
            }
        }
    } else {
        for entry in indexer.query_outputs(&Query::Addresses(request.from_addresses.clone())) {
            if entry.output.version() != Version::ONE {
                continue;
            }
            if mempool.spender(&entry.id).is_some() {
                continue;
            }
            candidates.push(WalletOutputEntry {
                id: entry.id,
                output: entry.output,
                spent_in_mempool: false,
                pending: false,
            });
        }
        candidates.sort_by_key(|entry| entry.id);
        candidates.dedup_by(|a, b| a.id == b.id);
    }

    let recipient_outputs: Vec<Output> = request
        .recipients
        .iter()
        .map(|payment| {
            Output::to_address(
                Version::ONE,
                payment.amount,
                &payment.address,
                &payment.data,
            )
        })
        .collect();
    let recipient_total: u64 = request.recipients.iter().map(|p| p.amount).sum();
    let recipient_vsize: u64 = recipient_outputs
        .iter()
        .map(|output| output.vsize() as u64)
        .sum();

    let available: u64 = candidates.iter().map(|entry| entry.output.amount()).sum();
    let all_no_change_vsize = candidates.len() as u64 * V1_INPUT_VSIZE + recipient_vsize;
    let required = recipient_total.saturating_add(ceil_rate(fee_rate, all_no_change_vsize));

    let build = |selected: &[WalletOutputEntry], total_input: u64| -> Option<TransactionPlan> {
        let vsize_no_change = selected.len() as u64 * V1_INPUT_VSIZE + recipient_vsize;
        let fee_no_change = ceil_rate(fee_rate, vsize_no_change);
        let vsize_with_change = vsize_no_change + V1_OUTPUT_VSIZE;
        let fee_with_change = ceil_rate(fee_rate, vsize_with_change);

        // Spending everything with no change output: the fee is the remainder.
        let no_change = || {
            (
                recipient_outputs.clone(),
                total_input - recipient_total,
                vsize_no_change,
                0,
            )
        };

        let (outputs, fee, vsize, change) = if total_input
            >= recipient_total.saturating_add(fee_with_change)
        {
            let change = total_input - recipient_total - fee_with_change;
            if request.recipients.len() < PLAN_CAP && change > ceil_rate(fee_rate, V1_OUTPUT_VSIZE)
            {
                let mut outputs = recipient_outputs.clone();
                outputs.push(Output::to_address(
                    Version::ONE,
                    change,
                    &change_address,
                    &[0u8; 32],
                ));
                (outputs, fee_with_change, vsize_with_change, change)
            } else {
                no_change()
            }
        } else if total_input >= recipient_total.saturating_add(fee_no_change) {
            no_change()
        } else {
            return None;
        };

        let sighash = helm_core::sighash(selected.iter().map(|entry| &entry.id), outputs.iter());

        Some(TransactionPlan {
            inputs: selected.to_vec(),
            outputs,
            sighash,
            fee,
            vsize,
            total_input,
            change,
        })
    };

    match request.strategy {
        SelectionStrategy::All => {
            if candidates.len() > PLAN_CAP {
                return Err(RpcError::TooManyInputs {
                    count: candidates.len(),
                });
            }
            build(&candidates, available).ok_or(RpcError::InsufficientFunds {
                available,
                required,
            })
        }
        SelectionStrategy::LargestFirst | SelectionStrategy::SmallestFirst => {
            if request.strategy == SelectionStrategy::LargestFirst {
                candidates.sort_by(|a, b| {
                    b.output
                        .amount()
                        .cmp(&a.output.amount())
                        .then_with(|| a.id.cmp(&b.id))
                });
            } else {
                candidates.sort_by(|a, b| {
                    a.output
                        .amount()
                        .cmp(&b.output.amount())
                        .then_with(|| a.id.cmp(&b.id))
                });
            }

            let mut selected: Vec<WalletOutputEntry> = Vec::new();
            let mut total_input = 0u64;
            for candidate in &candidates {
                selected.push(candidate.clone());
                total_input = total_input.saturating_add(candidate.output.amount());
                if selected.len() > PLAN_CAP {
                    return Err(RpcError::TooManyInputs {
                        count: selected.len(),
                    });
                }
                if let Some(plan) = build(&selected, total_input) {
                    return Ok(plan);
                }
            }

            Err(RpcError::InsufficientFunds {
                available,
                required,
            })
        }
    }
}

fn address_utxos<I: Indexer>(
    indexer: &I,
    mempool: &impl Mempool,
    address: Hash,
    min_amount: u64,
) -> Vec<WalletOutputEntry> {
    let mut entries: Vec<WalletOutputEntry> = indexer
        .query_outputs(&Query::Addresses(vec![address]))
        .into_iter()
        .filter(|entry| entry.output.version() != Version::ZERO)
        .filter(|entry| entry.output.amount() >= min_amount)
        .map(|entry| WalletOutputEntry {
            spent_in_mempool: mempool.spender(&entry.id).is_some(),
            id: entry.id,
            output: entry.output,
            pending: false,
        })
        .collect();
    entries.sort_by_key(|entry| entry.id);
    entries
}

fn address_summary<I: Indexer>(
    indexer: &I,
    mempool: &impl Mempool,
    address: Hash,
) -> AddressSummary {
    let entries = address_utxos(indexer, mempool, address, 0);
    let balance: u64 = entries.iter().map(|entry| entry.output.amount()).sum();
    let spendable_balance: u64 = entries
        .iter()
        .filter(|entry| !entry.spent_in_mempool)
        .map(|entry| entry.output.amount())
        .sum();
    let pending_spend_count = entries
        .iter()
        .filter(|entry| entry.spent_in_mempool)
        .count();

    AddressSummary {
        address,
        balance,
        spendable_balance,
        utxo_count: entries.len(),
        pending_spend_count,
    }
}

/// Outcome of passing a block through the shared acceptance path.
#[derive(Debug)]
enum BlockAcceptance {
    /// The Block became the new canonical Tip.
    Accepted { tip_hash: Hash, height: u32 },
    /// The Block is valid but not strictly heavier; it is retained for later
    /// extension without changing canonical state.
    Retained {
        block_hash: Hash,
        tip_hash: Hash,
        height: u32,
    },
    Duplicate {
        block_hash: Hash,
        tip_hash: Hash,
        height: u32,
        canonical: bool,
    },
}

/// Represents a full node in the Helm network.
pub struct HelmNode<I, M: Mempool> {
    /// The indexer that maintains the blockchain state.
    indexer: Arc<RwLock<I>>,

    /// The mempool that holds transactions waiting to be included in a block.
    mempool: Arc<RwLock<M>>,

    /// The current peer selected as the synchronization target, if any.
    sync_target: Arc<RwLock<Option<PeerId>>>,

    /// A map that tracks the synchronization state of peers.
    peers_sync_state: HashMap<PeerId, PeerSyncState>,

    /// Out-of-order Blocks fetched while walking back to a known ancestor.
    pending_sync_blocks: HashMap<Hash, Block>,

    /// Block hashes already requested from the active sync peer.
    requested_sync_blocks: HashSet<Hash>,

    /// Advertised Tip hash that started the active sync, used to reconcile
    /// reported work with recomputed accepted work on completion.
    sync_goal_hash: Option<Hash>,

    /// Node configuration.
    config: Config,
}

impl<I: Send + Sync + 'static, M: Mempool + Send + Sync + 'static> HelmNode<I, M> {
    /// Creates a new instance of `EuppNode` with the given ledger and mempool.
    pub fn new(config: Config, indexer: I, mempool: M) -> Self {
        Self {
            config,
            indexer: Arc::new(RwLock::new(indexer)),
            mempool: Arc::new(RwLock::new(mempool)),
            pending_sync_blocks: HashMap::new(),
            requested_sync_blocks: HashSet::new(),
            sync_goal_hash: None,
            peers_sync_state: HashMap::new(),
            sync_target: Arc::new(RwLock::new(None)),
        }
    }

    /// Returns a shared handle to the indexer for local mining and tooling.
    pub fn indexer_handle(&self) -> Arc<RwLock<I>> {
        Arc::clone(&self.indexer)
    }

    /// Returns true if the node is currently syncing.
    pub fn is_syncing(&self) -> bool {
        self.sync_target.read().unwrap().is_some()
    }

    /// Returns an handle to the synchronization state of the Eupp node.
    pub fn sync_handle(&self) -> SyncHandle {
        SyncHandle(Arc::downgrade(&self.sync_target))
    }

    /// Shared block acceptance path used by RPC, gossip, and sync.
    ///
    /// The indexer validates against the parent branch, retains valid losing
    /// branches, and adopts strictly heavier branches atomically. Rejected
    /// candidates leave canonical state and the Mempool unchanged.
    fn accept_block(&mut self, block: &Block) -> Result<BlockAcceptance, RpcError>
    where
        I: Indexer,
    {
        let profile = self.config.network_profile().clone();

        if block.version != Version::ONE {
            return Err(RpcError::BadRequest(
                BlockError::UnsupportedBlockVersion(block.version.inner()).to_string(),
            ));
        }

        block
            .check_size()
            .map_err(|err| RpcError::BadRequest(err.to_string()))?;

        let block_hash = block.header().hash();
        let mut indexer = self.indexer.write().map_err(|_| RpcError::LockError)?;

        if indexer.get_block_metadata(&block_hash).is_some() {
            let tip_hash = indexer.get_tip().unwrap_or(block_hash);
            let height = indexer
                .get_block_metadata(&tip_hash)
                .map_or(0, |metadata| metadata.height);
            return Ok(BlockAcceptance::Duplicate {
                block_hash,
                tip_hash,
                height,
                canonical: tip_hash == block_hash,
            });
        }

        let prev = block.prev_block_hash;
        if prev == [0u8; 32] {
            if indexer.get_tip().is_some() {
                return Err(RpcError::BadRequest(
                    "invalid block hash: a second genesis is not allowed".into(),
                ));
            }
        } else if indexer.get_block_metadata(&prev).is_none() {
            return Err(RpcError::MissingParent(prev));
        }

        if let Err(err) = indexer.add_block(block) {
            return Err(RpcError::BadRequest(err.to_string()));
        }

        let metadata = indexer
            .get_block_metadata(&block_hash)
            .ok_or_else(|| RpcError::BadRequest("block metadata missing after write".into()))?;
        let canonical = indexer.get_tip() == Some(block_hash);
        let tip_hash = indexer.get_tip().unwrap_or(metadata.hash);
        let height = indexer
            .get_block_metadata(&tip_hash)
            .map(|tip| tip.height)
            .unwrap_or(metadata.height);

        if canonical {
            if let Ok(mut mempool) = self.mempool.write() {
                mempool.remove_transactions(block.transactions.iter().map(Transaction::hash));
                mempool.prune_invalid(&*indexer, &profile);
            }
        }
        drop(indexer);

        if canonical {
            Ok(BlockAcceptance::Accepted { tip_hash, height })
        } else {
            Ok(BlockAcceptance::Retained {
                block_hash,
                tip_hash,
                height,
            })
        }
    }

    /// Requests the chain tip from peers and initiates synchronization if a suitable peer is found.
    fn request_chain_tip(&mut self, swarm: &mut Swarm<EuppBehaviour>, topic: gossipsub::IdentTopic)
    where
        I: Indexer,
    {
        if self.is_syncing() {
            debug!(
                peer_id = ?self.sync_target.read().unwrap(),
                "sync_skip_chain_tip_request_already_syncing",
            );
            return;
        }
        if let Some((peer_id, state)) = self.find_sync_target() {
            info!(
                peer_id = %peer_id,
                local_tip = ?self
                    .indexer
                    .read()
                    .ok()
                    .and_then(|idxer| idxer.get_tip())
                    .map(hex::encode),
                remote_tip = %hex::encode(state.tip_hash),
                "sync_target_selected",
            );
            self.initiate_sync(swarm, peer_id, &state);
        }

        let msg = GossipMessage::GetChainTip {
            network_id: self.config.network_id(),
        };
        if let Err(err) = swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic.clone(), postcard::to_allocvec(&msg).unwrap())
        {
            debug!(?err, "Failed to publish GetChainTip via gossip");
        }
    }

    /// Identifies the best peer to sync with from the known peer states using
    /// exact reported Cumulative Work. Reported work only selects a fetch
    /// target; admission always recomputes and credits accepted work itself.
    fn find_sync_target(&self) -> Option<(PeerId, PeerSyncState)>
    where
        I: Indexer,
    {
        let idxer = self.indexer.read().ok()?;
        let local_work = idxer
            .get_last_block_metadata()
            .map(|m| m.cumulative_work.clone())
            .unwrap_or_default();

        self.peers_sync_state
            .iter()
            .filter(|(_, state)| {
                if state.cumulative_work <= local_work {
                    return false;
                }
                match idxer.get_block_metadata(&state.tip_hash) {
                    Some(metadata) => metadata.cumulative_work > local_work,
                    None => true,
                }
            })
            .max_by_key(|(_, state)| state.cumulative_work.clone())
            .map(|(peer_id, state)| (*peer_id, state.clone()))
    }

    /// Clears in-flight sync state without changing canonical chain state.
    fn clear_sync_state(&mut self) {
        self.pending_sync_blocks.clear();
        self.requested_sync_blocks.clear();
        self.sync_goal_hash = None;
        *self.sync_target.write().unwrap() = None;
    }

    /// Reconciles a peer's advertised work with the recomputed work of the
    /// accepted Tip that completed synchronization.
    fn finish_sync(&mut self, peer: PeerId)
    where
        I: Indexer,
    {
        if let Some(goal_hash) = self.sync_goal_hash {
            let actual = self.indexer.read().ok().and_then(|idxer| {
                idxer
                    .get_block_metadata(&goal_hash)
                    .map(|metadata| metadata.cumulative_work.clone())
            });
            match actual {
                Some(actual_work) => {
                    if let Some(state) = self.peers_sync_state.get_mut(&peer)
                        && state.tip_hash == goal_hash
                    {
                        state.cumulative_work = actual_work;
                    }
                }
                None => {
                    self.peers_sync_state.remove(&peer);
                }
            }
        }
        info!(peer_id = %peer, "sync_complete");
        self.clear_sync_state();
    }

    fn handle_cross_profile_sync_response(&mut self, peer: PeerId) {
        if *self.sync_target.read().unwrap() == Some(peer) {
            self.abort_sync(peer, "cross_profile_response");
        } else {
            debug!(peer_id = %peer, "cross_profile_message");
        }
    }

    fn abort_sync(&mut self, peer: PeerId, reason: &str) {
        error!(peer_id = %peer, reason = %reason, "sync_aborted");
        self.peers_sync_state.remove(&peer);
        self.clear_sync_state();
    }

    /// Sets the node to syncing state and requests the peer's advertised Tip
    /// by hash. Its ancestors are fetched as missing parents are discovered.
    fn initiate_sync(
        &mut self,
        swarm: &mut Swarm<EuppBehaviour>,
        peer_id: PeerId,
        state: &PeerSyncState,
    ) where
        I: Indexer,
    {
        self.clear_sync_state();
        *self.sync_target.write().unwrap() = Some(peer_id);
        self.sync_goal_hash = Some(state.tip_hash);
        self.requested_sync_blocks.insert(state.tip_hash);
        info!(peer_id = %peer_id, tip_hash = %hex::encode(state.tip_hash), "sync_start");
        swarm.behaviour_mut().sync.send_request(
            &peer_id,
            SyncRequest::GetBlockByHash {
                network_id: self.config.network_id(),
                hash: state.tip_hash,
            },
        );
    }

    /// Handles an out-of-order gossip Block whose parent is missing by storing
    /// the Block and fetching the missing parent chain from the gossip source.
    fn start_missing_parent_sync(
        &mut self,
        swarm: &mut Swarm<EuppBehaviour>,
        peer: PeerId,
        block: Block,
        missing_parent: Hash,
    ) where
        I: Indexer,
    {
        let block_hash = block.header().hash();
        if self.is_syncing() {
            if *self.sync_target.read().unwrap() != Some(peer) {
                debug!(peer_id = %peer, "gossip_block_missing_parent_ignored_during_other_sync");
                return;
            }
            self.sync_goal_hash = Some(block_hash);
        } else {
            self.clear_sync_state();
            *self.sync_target.write().unwrap() = Some(peer);
            self.sync_goal_hash = Some(block_hash);
        }
        info!(
            block_hash = %hex::encode(block_hash),
            missing_parent = %hex::encode(missing_parent),
            peer_id = %peer,
            "sync_missing_parent_fetch",
        );
        self.pending_sync_blocks.insert(block_hash, block);
        self.requested_sync_blocks.remove(&block_hash);
        if !self.pending_sync_blocks.contains_key(&missing_parent)
            && self.requested_sync_blocks.insert(missing_parent)
        {
            swarm.behaviour_mut().sync.send_request(
                &peer,
                SyncRequest::GetBlockByHash {
                    network_id: self.config.network_id(),
                    hash: missing_parent,
                },
            );
        }
    }

    fn block_metadata_known(&self, hash: &Hash) -> bool
    where
        I: Indexer,
    {
        self.indexer
            .read()
            .ok()
            .and_then(|idxer| idxer.get_block_metadata(hash).map(|_| ()))
            .is_some()
    }

    /// Processes a `SyncResponse::Block`, buffers out-of-order Blocks, drains
    /// Blocks whose ancestry is known through shared admission, and requests
    /// missing parents until the branch reaches a known ancestor.
    fn handle_sync_block_response(
        &mut self,
        swarm: &mut Swarm<EuppBehaviour>,
        peer: PeerId,
        block: Option<Block>,
    ) where
        I: Indexer + TryAsRef<dyn Ledger>,
    {
        if *self.sync_target.read().unwrap() != Some(peer) {
            debug!(peer_id = %peer, "sync_block_response_from_non_target_ignored");
            return;
        }
        let Some(block) = block else {
            self.abort_sync(peer, "missing_block_response");
            return;
        };
        let block_hash = block.header().hash();
        self.requested_sync_blocks.remove(&block_hash);
        if !self.block_metadata_known(&block_hash) {
            self.pending_sync_blocks.insert(block_hash, block);
        }
        self.drain_sync_pending(swarm, peer);
    }

    /// Retry buffered sync Blocks after an external admission path accepts an
    /// ancestor Block (for example via gossip or `POST /blocks`).
    fn retry_pending_sync(&mut self, swarm: &mut Swarm<EuppBehaviour>)
    where
        I: Indexer + TryAsRef<dyn Ledger>,
    {
        if self.pending_sync_blocks.is_empty() {
            return;
        }
        let Some(peer) = *self.sync_target.read().unwrap() else {
            return;
        };
        self.drain_sync_pending(swarm, peer);
    }

    fn drain_sync_pending(&mut self, swarm: &mut Swarm<EuppBehaviour>, peer: PeerId)
    where
        I: Indexer + TryAsRef<dyn Ledger>,
    {
        loop {
            let ready_hash = {
                let Ok(idxer) = self.indexer.read() else {
                    self.abort_sync(peer, "indexer_lock");
                    return;
                };
                self.pending_sync_blocks.iter().find_map(|(hash, pending)| {
                    let parent = pending.prev_block_hash;
                    (parent != [0u8; 32] && idxer.get_block_metadata(&parent).is_some())
                        .then_some(*hash)
                })
            };
            let Some(ready_hash) = ready_hash else {
                break;
            };
            let Some(pending) = self.pending_sync_blocks.remove(&ready_hash) else {
                continue;
            };
            match self.accept_block(&pending) {
                Ok(BlockAcceptance::Accepted { tip_hash, height }) => {
                    info!(
                        block_hash = %hex::encode(ready_hash),
                        tip_hash = %hex::encode(tip_hash),
                        height,
                        peer_id = %peer,
                        "sync_block_applied",
                    );
                }
                Ok(BlockAcceptance::Retained {
                    block_hash,
                    tip_hash,
                    height,
                }) => {
                    info!(
                        block_hash = %hex::encode(block_hash),
                        tip_hash = %hex::encode(tip_hash),
                        height,
                        peer_id = %peer,
                        "sync_block_retained",
                    );
                }
                Ok(BlockAcceptance::Duplicate { block_hash, .. }) => {
                    debug!(block_hash = %hex::encode(block_hash), peer_id = %peer, "sync_block_duplicate");
                }
                Err(err) => {
                    self.abort_sync(peer, &err.to_string());
                    return;
                }
            }
            self.requested_sync_blocks.remove(&ready_hash);
        }

        if self.pending_sync_blocks.is_empty() {
            self.finish_sync(peer);
            return;
        }

        let decision = {
            let Ok(idxer) = self.indexer.read() else {
                self.abort_sync(peer, "indexer_lock");
                return;
            };
            plan_sync_requests(
                &self.pending_sync_blocks,
                &self.requested_sync_blocks,
                |hash| idxer.get_block_metadata(hash).is_some(),
            )
        };
        match decision {
            SyncProgress::Wait => {
                debug!(peer_id = %peer, "sync_waiting_for_inflight_parent");
            }
            SyncProgress::Abort => {
                self.abort_sync(peer, "sync_no_progress");
            }
            SyncProgress::Request(missing) => {
                for parent in missing {
                    self.requested_sync_blocks.insert(parent);
                    debug!(
                        parent_hash = %hex::encode(parent),
                        peer_id = %peer,
                        "sync_fetch_missing_parent",
                    );
                    swarm.behaviour_mut().sync.send_request(
                        &peer,
                        SyncRequest::GetBlockByHash {
                            network_id: self.config.network_id(),
                            hash: parent,
                        },
                    );
                }
            }
        }
    }

    /// Handles incoming gossip messages and processes them based on their type.
    async fn handle_gossip_message(
        &mut self,
        message: gossipsub::Message,
        swarm: &mut Swarm<EuppBehaviour>,
        topic: gossipsub::IdentTopic,
    ) -> Result<(), Box<dyn std::error::Error>>
    where
        I: Indexer + TryAsRef<dyn Ledger>,
    {
        let msg: GossipMessage = postcard::from_bytes(&message.data)?;
        if msg.network_id() != self.config.network_id() {
            debug!(
                peer_id = ?message.source,
                received = %hex::encode(msg.network_id()),
                expected = %hex::encode(self.config.network_id()),
                "cross_profile_message",
            );
            return Ok(());
        }
        match msg {
            GossipMessage::Transaction {
                transaction: tx, ..
            } => {
                // Keep the shared lock order (indexer first, then mempool).
                let idxer = self.indexer.read().unwrap();
                let mut mp = self.mempool.write().unwrap();
                let tx_hash = tx.hash();
                let profile = self.config.network_profile();

                match mp.add(tx, &*idxer, profile) {
                    Ok(_) => {
                        info!(
                            tx_hash = %hex::encode(tx_hash),
                            peer_id = ?message.source,
                            "gossip_tx_received",
                        );
                    }
                    Err(err) => {
                        debug!(
                            tx_hash = %hex::encode(tx_hash),
                            peer_id = ?message.source,
                            error = ?err,
                            "gossip_tx_rejected",
                        );
                    }
                }
            }
            GossipMessage::NewBlock { block, .. } => match self.accept_block(&block) {
                Ok(BlockAcceptance::Accepted { tip_hash, height }) => {
                    info!(
                        block_hash = %hex::encode(block.header().hash()),
                        tip_hash = %hex::encode(tip_hash),
                        height,
                        peer_id = ?message.source,
                        "gossip_block_received",
                    );
                    self.retry_pending_sync(swarm);
                }
                Ok(BlockAcceptance::Retained {
                    block_hash,
                    tip_hash,
                    height,
                }) => {
                    info!(
                        block_hash = %hex::encode(block_hash),
                        tip_hash = %hex::encode(tip_hash),
                        height,
                        peer_id = ?message.source,
                        "gossip_block_retained",
                    );
                    self.retry_pending_sync(swarm);
                }
                Ok(BlockAcceptance::Duplicate { block_hash, .. }) => {
                    debug!(
                        block_hash = %hex::encode(block_hash),
                        peer_id = ?message.source,
                        "gossip_block_duplicate",
                    );
                    self.retry_pending_sync(swarm);
                }
                Err(RpcError::MissingParent(parent)) => {
                    let block_hash = block_hash_for_log(&block);
                    info!(
                        %block_hash,
                        parent_hash = %hex::encode(parent),
                        peer_id = ?message.source,
                        "gossip_block_missing_parent",
                    );
                    if let Some(source) = message.source {
                        self.start_missing_parent_sync(swarm, source, block, parent);
                    }
                }
                Err(err) => {
                    let block_hash = block_hash_for_log(&block);
                    error!(
                        %block_hash,
                        peer_id = ?message.source,
                        error = ?err,
                        "gossip_block_rejected",
                    );
                }
            },
            GossipMessage::GetChainTip { .. } => {
                debug!(peer_id = ?message.source, "gossip_chain_tip_requested");
                // Respond by publishing our ChainTip via gossipsub.
                if let Some(lg) = self
                    .indexer
                    .read()
                    .ok()
                    .filter(|idxer| idxer.try_as_ref().is_some())
                {
                    if let Some(meta) = lg.get_last_block_metadata() {
                        let msg = GossipMessage::ChainTip {
                            network_id: self.config.network_id(),
                            hash: meta.hash,
                            cumulative_work: meta.cumulative_work.clone(),
                        };

                        if let Err(err) = swarm
                            .behaviour_mut()
                            .gossipsub
                            .publish(topic.clone(), postcard::to_allocvec(&msg).unwrap())
                        {
                            debug!(
                                peer_id = ?message.source,
                                error = ?err,
                                "gossip_chain_tip_publish_failed",
                            );
                        }
                    }
                }
            }
            GossipMessage::ChainTip {
                hash,
                cumulative_work,
                ..
            } => {
                if let Some(source) = message.source {
                    info!(
                        peer_id = %source,
                        hash = %hex::encode(hash),
                        cumulative_work = ?cumulative_work,
                        "gossip_chain_tip_received",
                    );
                    self.peers_sync_state.insert(
                        source,
                        PeerSyncState {
                            cumulative_work,
                            tip_hash: hash,
                        },
                    );
                    if !self.is_syncing() {
                        if let Some((peer_id, state)) = self.find_sync_target() {
                            self.initiate_sync(swarm, peer_id, &state);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Handles mDNS discovery events.
    fn handle_mdns_event(
        &mut self,
        event: mdns::Event,
        swarm: &mut Swarm<EuppBehaviour>,
        topic: gossipsub::IdentTopic,
    ) {
        if let mdns::Event::Discovered(list) = event {
            for (peer_id, multiaddr) in list {
                info!(
                    peer_id = %peer_id,
                    multiaddr = %multiaddr,
                    "mdns_peer_discovered",
                );
                swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer_id);
                if let Err(err) = swarm.dial(multiaddr.clone()) {
                    debug!(
                        peer_id = %peer_id,
                        multiaddr = %multiaddr,
                        error = ?err,
                        "mdns_dial_failed",
                    );
                }
                // Ask peers to advertise their chain tip via gossip.
                let msg = GossipMessage::GetChainTip {
                    network_id: self.config.network_id(),
                };
                if let Err(err) = swarm
                    .behaviour_mut()
                    .gossipsub
                    .publish(topic.clone(), postcard::to_allocvec(&msg).unwrap())
                {
                    debug!(
                        peer_id = %peer_id,
                        error = ?err,
                        "gossip_chain_tip_request_failed",
                    );
                }
            }
        }
    }

    /// Handles synchronization events from the request-response protocol.
    async fn handle_sync_event(
        &mut self,
        event: request_response::Event<SyncRequest, SyncResponse>,
        swarm: &mut Swarm<EuppBehaviour>,
    ) where
        I: Indexer + TryAsRef<dyn Ledger>,
    {
        match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request {
                    request, channel, ..
                } => {
                    if request.network_id() != self.config.network_id() {
                        debug!(peer_id = %peer, "cross_profile_message");
                        let response = match &request {
                            SyncRequest::GetBlocks { .. } => SyncResponse::Blocks {
                                network_id: self.config.network_id(),
                                blocks: Vec::new(),
                            },
                            SyncRequest::GetBlockHeaders { .. } => SyncResponse::BlockHeaders {
                                network_id: self.config.network_id(),
                                headers: Vec::new(),
                            },
                            SyncRequest::GetBlockByHash { .. } => SyncResponse::Block {
                                network_id: self.config.network_id(),
                                block: None,
                            },
                        };
                        let _ = swarm.behaviour_mut().sync.send_response(channel, response);
                        return;
                    }
                    match request {
                        SyncRequest::GetBlockHeaders {
                            network_id: _,
                            from,
                            to,
                        } => {
                            debug!(
                                peer_id = %peer,
                                from = ?from.map(hex::encode),
                                to = ?to.map(hex::encode),
                                "recv_get_block_headers",
                            );
                            if let Ok(indexer) = self.indexer.read() {
                                let iter = match from {
                                    Some(from) => indexer.metadata_from(&from),
                                    None => indexer.metadata(),
                                };
                                let halt = to
                                    .and_then(|hash| indexer.get_block_metadata(&hash))
                                    .map(|meta| meta.prev_block_hash);
                                let headers: Vec<_> = iter
                                    .take_while(|meta| Some(meta.hash) != halt)
                                    .map(|meta| meta.header())
                                    .collect();
                                debug!(
                                    peer_id = %peer,
                                    from = ?from.map(hex::encode),
                                    to = ?to.map(hex::encode),
                                    headers_len = headers.len(),
                                    "send_block_headers_response",
                                );
                                match swarm.behaviour_mut().sync.send_response(
                                    channel,
                                    SyncResponse::BlockHeaders {
                                        network_id: self.config.network_id(),
                                        headers,
                                    },
                                ) {
                                    Ok(()) => {
                                        debug!(peer_id = %peer, "send_block_headers_response_ok");
                                    }
                                    Err(e) => {
                                        error!(
                                            peer_id = %peer,
                                            error = ?e,
                                            "send_block_headers_response_failed",
                                        );
                                    }
                                }
                            }
                        }
                        SyncRequest::GetBlocks {
                            network_id: _,
                            from,
                            to,
                        } => {
                            debug!(
                                peer_id = %peer,
                                from = ?from.map(hex::encode),
                                to = ?to.map(hex::encode),
                                "recv_get_blocks",
                            );
                            if let Ok(idxer) = self.indexer.read() {
                                if let Some(lg) = (*idxer).try_as_ref() {
                                    let from = from
                                        .or_else(|| {
                                            idxer.get_last_block_metadata().map(|meta| meta.hash)
                                        })
                                        .unwrap_or_default();
                                    let (block_iter, metadata_iter) =
                                        (lg.blocks_from(&from), idxer.metadata_from(&from));
                                    let halt = to
                                        .and_then(|hash| idxer.get_block_metadata(&hash))
                                        .map(|meta| meta.prev_block_hash);
                                    let blocks: Vec<Block> = block_iter
                                        .zip(metadata_iter)
                                        .take_while(|(_, meta)| Some(meta.hash) != halt)
                                        .map(|(block, _)| block.into_owned())
                                        .collect();

                                    debug!(
                                        peer_id = %peer,
                                        from = %hex::encode(from),
                                        to = ?to.map(hex::encode),
                                        blocks_len = blocks.len(),
                                        "send_blocks_response",
                                    );
                                    match swarm.behaviour_mut().sync.send_response(
                                        channel,
                                        SyncResponse::Blocks {
                                            network_id: self.config.network_id(),
                                            blocks,
                                        },
                                    ) {
                                        Ok(()) => {
                                            debug!(peer_id = %peer, "send_blocks_response_ok");
                                        }
                                        Err(e) => {
                                            error!(
                                                peer_id = %peer,
                                                error = ?e,
                                                "send_blocks_response_failed",
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        SyncRequest::GetBlockByHash {
                            network_id: _,
                            hash,
                        } => {
                            debug!(
                                peer_id = %peer,
                                hash = %hex::encode(hash),
                                "recv_get_block_by_hash",
                            );
                            let block = self.indexer.read().ok().and_then(|idxer| {
                                idxer.try_as_ref().and_then(|ledger| {
                                    ledger.get_block(&hash).map(|block| block.into_owned())
                                })
                            });
                            let found = block.is_some();
                            match swarm.behaviour_mut().sync.send_response(
                                channel,
                                SyncResponse::Block {
                                    network_id: self.config.network_id(),
                                    block,
                                },
                            ) {
                                Ok(()) => {
                                    debug!(peer_id = %peer, found, "send_block_response_ok");
                                }
                                Err(e) => {
                                    error!(
                                        peer_id = %peer,
                                        error = ?e,
                                        "send_block_response_failed",
                                    );
                                }
                            }
                        }
                    }
                }
                request_response::Message::Response { response, .. } => {
                    if response.network_id() != self.config.network_id() {
                        self.handle_cross_profile_sync_response(peer);
                        return;
                    }
                    match response {
                        SyncResponse::Block {
                            network_id: _,
                            block,
                        } => {
                            self.handle_sync_block_response(swarm, peer, block);
                        }
                        SyncResponse::Blocks {
                            network_id: _,
                            blocks,
                        } => {
                            if *self.sync_target.read().unwrap() == Some(peer) {
                                self.abort_sync(peer, "unexpected_blocks_response");
                                return;
                            }
                            debug!(
                                peer_id = %peer,
                                blocks_len = blocks.len(),
                                "unused_blocks_response",
                            );
                        }
                        SyncResponse::BlockHeaders {
                            network_id: _,
                            headers,
                        } => {
                            if *self.sync_target.read().unwrap() == Some(peer) {
                                self.abort_sync(peer, "unexpected_block_headers_response");
                                return;
                            }
                            debug!(
                                peer_id = %peer,
                                headers_len = headers.len(),
                                "unused_block_headers_response",
                            );
                        }
                    }
                }
            },
            request_response::Event::ResponseSent {
                peer, request_id, ..
            } => {
                debug!(
                    peer_id = %peer,
                    request_id = %request_id,
                    "sync_response_sent",
                );
            }
            request_response::Event::InboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                error!(
                    peer_id = %peer,
                    request_id = ?request_id,
                    error = ?error,
                    "sync_inbound_failure",
                );
            }
            request_response::Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                error!(
                    peer_id = %peer,
                    request_id = %request_id,
                    error = ?error,
                    "sync_outbound_failure",
                );
                if *self.sync_target.read().unwrap() == Some(peer) {
                    self.abort_sync(peer, "outbound_failure");
                }
            }
        }
    }

    /// Adds a transaction to the mempool, gossips it, and returns the outcome.
    async fn broadcast_transaction(
        &mut self,
        tx: Transaction,
        swarm: &mut Swarm<EuppBehaviour>,
        topic: &gossipsub::IdentTopic,
    ) -> Result<AddOutcome, RpcError>
    where
        I: Indexer,
    {
        let tx_hash = tx.hash();
        // Keep the lock order consistent with block processing
        // (indexer first, then mempool) to avoid deadlocks.
        let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
        let mut mempool = self.mempool.write().map_err(|_| RpcError::LockError)?;
        let profile = self.config.network_profile();
        match mempool.add(tx.clone(), &*idxer, profile) {
            Ok(outcome) => {
                let msg = GossipMessage::Transaction {
                    network_id: self.config.network_id(),
                    transaction: tx,
                };
                if let Err(err) = swarm
                    .behaviour_mut()
                    .gossipsub
                    .publish(topic.clone(), postcard::to_allocvec(&msg).unwrap())
                {
                    debug!(
                        tx_hash = %hex::encode(tx_hash),
                        error = ?err,
                        "gossip_tx_publish_failed",
                    );
                }
                info!(
                    tx_hash = %hex::encode(tx_hash),
                    fee = outcome.fee,
                    vsize = outcome.vsize,
                    replaced = outcome.replaced.len(),
                    "rpc_broadcast_tx_accepted",
                );
                Ok(outcome)
            }
            Err(err) => {
                debug!(
                    tx_hash = %hex::encode(tx_hash),
                    error = ?err,
                    "rpc_broadcast_tx_rejected",
                );
                match err {
                    MempoolError::Duplicate { tx_hash } => {
                        Err(RpcError::DuplicateTransaction(tx_hash))
                    }
                    MempoolError::Conflict { spent_by } => Err(RpcError::Conflict { spent_by }),
                    MempoolError::FailedVerification(msg) => Err(RpcError::InvalidTransaction(msg)),
                    MempoolError::FeeTooLow { .. } => {
                        Err(RpcError::InvalidTransaction(err.to_string()))
                    }
                }
            }
        }
    }

    /// Handles incoming internal RPC requests.
    async fn handle_rpc_event(
        &mut self,
        request: RpcRequest,
        swarm: &mut Swarm<EuppBehaviour>,
        topic: gossipsub::IdentTopic,
    ) -> Result<RpcResponse, RpcError>
    where
        I: Indexer + TryAsRef<dyn Ledger>,
    {
        match request {
            RpcRequest::GetBlockByHash { hash: block_hash } => {
                debug!(
                    block_hash = %hex::encode(block_hash),
                    "rpc_get_block_by_hash",
                );
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let block_metadata =
                    idxer
                        .get_block_metadata(&block_hash)
                        .ok_or_else(|| RpcError::NotFound {
                            resource: "block",
                            id: hex::encode(block_hash),
                        })?;
                Ok(RpcResponse::BlockSummary(block_metadata.into()))
            }
            RpcRequest::GetBlockBody { hash: block_hash } => {
                debug!(
                    block_hash = %hex::encode(block_hash),
                    "rpc_get_block_body",
                );
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                if idxer.get_block_metadata(&block_hash).is_none() {
                    return Err(RpcError::NotFound {
                        resource: "block",
                        id: hex::encode(block_hash),
                    });
                }
                let ledger = idxer.try_as_ref().ok_or(RpcError::FullStoreRequired)?;
                let block = ledger
                    .get_block(&block_hash)
                    .ok_or(RpcError::BlockBodyUnavailable)?;
                Ok(RpcResponse::BlockBody(block.into_owned()))
            }
            RpcRequest::GetTransactionSettlement { tx_hash } => {
                debug!(
                    tx_hash = %hex::encode(tx_hash),
                    "rpc_get_transaction_settlement",
                );
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let mp = self.mempool.read().map_err(|_| RpcError::LockError)?;
                Ok(RpcResponse::TransactionSettlement(transaction_settlement(
                    &*idxer, &*mp, tx_hash,
                )?))
            }
            RpcRequest::GetSupply => {
                debug!("rpc_get_supply");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                Ok(RpcResponse::Supply(supply_snapshot(
                    &*idxer,
                    self.config.network_profile(),
                )?))
            }
            RpcRequest::GetLatestBlock => {
                debug!("rpc_get_latest_block");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let metadata =
                    idxer
                        .get_last_block_metadata()
                        .ok_or_else(|| RpcError::NotFound {
                            resource: "block",
                            id: "tip".into(),
                        })?;
                Ok(RpcResponse::LatestBlock(metadata.into()))
            }
            RpcRequest::GetBlockByTxHash { tx_hash } => {
                debug!(
                    tx_hash = %hex::encode(tx_hash),
                    "rpc_get_block_by_tx_hash",
                );
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let block_hash = idxer.get_block_from_transaction(&tx_hash).ok_or_else(|| {
                    RpcError::BadRequest("Block not found for the given transaction hash".into())
                })?;
                let block_metadata = idxer.get_block_metadata(&block_hash).ok_or_else(|| {
                    RpcError::BadRequest("Block metadata not found for the given hash".into())
                })?;
                Ok(RpcResponse::BlockSummary(block_metadata.into()))
            }
            RpcRequest::GetNetworkInfo => {
                debug!("rpc_get_network_info");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let tip = idxer.get_last_block_metadata();
                let profile = self.config.network_profile();
                let genesis_announced =
                    u16::try_from(mask_difficulty(&profile.initial_mask)).unwrap_or(u16::MAX);
                Ok(RpcResponse::NetworkInfo(NodeInfo {
                    status: NodeStatus::Ok,
                    syncing: self.is_syncing(),
                    tip_hash: tip.as_ref().map_or([0u8; 32], |meta| meta.hash),
                    tip_height: tip.as_ref().map_or(0, |meta| meta.height as u64),
                    profile: profile.name.clone(),
                    network_id: hex::encode(profile.network_id),
                    genesis_hash: hex::encode(profile.genesis_hash),
                    initial_supply: profile.initial_supply.to_string(),
                    cumulative_work: tip.as_ref().map_or_else(
                        || CumulativeWork::ZERO.to_string(),
                        |meta| meta.cumulative_work.to_string(),
                    ),
                    tip_solved_difficulty: tip.as_ref().map_or(0, |meta| meta.solved_difficulty),
                    tip_announced_difficulty: tip
                        .as_ref()
                        .map_or(genesis_announced, |meta| meta.announced_difficulty),
                    locked_supply: tip
                        .as_ref()
                        .map_or(profile.initial_supply, |meta| meta.locked_supply)
                        .to_string(),
                    outside_pool: tip.as_ref().map_or(0, |meta| meta.outside_pool).to_string(),
                    historical_available_supply: tip
                        .as_ref()
                        .map_or(0, |meta| meta.historical_available_supply)
                        .to_string(),
                    public_key: self.config.public_key(),
                    peers: swarm
                        .connected_peers()
                        .map(|peer_id| peer_id.to_base58())
                        .collect(),
                }))
            }
            RpcRequest::GetConfirmations { tx_hash } => {
                debug!(
                    tx_hash = %hex::encode(tx_hash),
                    "rpc_get_confirmations",
                );
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let tip_metadata = idxer.get_last_block_metadata();
                let tx_block_hash = idxer.get_block_from_transaction(&tx_hash);
                let confirmations = match (tip_metadata, tx_block_hash) {
                    (Some(tip), Some(block_hash)) => match idxer.get_block_metadata(&block_hash) {
                        Some(block) if is_canonical(&*idxer, &tip, block_hash, block.height)? => {
                            tip.height.saturating_sub(block.height) as u64 + 1
                        }
                        _ => 0,
                    },
                    _ => 0,
                };
                Ok(RpcResponse::Confirmations(confirmations))
            }
            RpcRequest::GetTransaction { tx_hash } => {
                debug!(tx_hash = %hex::encode(tx_hash), "rpc_get_transaction");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let mp = self.mempool.read().map_err(|_| RpcError::LockError)?;
                Ok(RpcResponse::TransactionDetails(transaction_details(
                    &*idxer, &*mp, tx_hash,
                )?))
            }
            RpcRequest::GetTransactionStatus { tx_hash } => {
                debug!(tx_hash = %hex::encode(tx_hash), "rpc_get_transaction_status");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let mp = self.mempool.read().map_err(|_| RpcError::LockError)?;
                Ok(RpcResponse::TransactionStatus(transaction_status(
                    &*idxer, &*mp, tx_hash,
                )?))
            }
            RpcRequest::GetTransactionOutputs { tx_hash } => {
                debug!(
                    tx_hash = %hex::encode(tx_hash),
                    "rpc_get_transaction_outputs"
                );
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let mp = self.mempool.read().map_err(|_| RpcError::LockError)?;
                Ok(RpcResponse::TxOutputs(transaction_outputs(
                    &*idxer, &*mp, tx_hash,
                )))
            }
            RpcRequest::GetOutputs { query } => {
                debug!("rpc_get_outputs");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let outputs = idxer.query_outputs(&query);
                Ok(RpcResponse::Outputs(outputs))
            }
            RpcRequest::GetMempool => {
                debug!("rpc_get_mempool");
                // Keep the lock order consistent with block processing
                // (indexer first, then mempool) to avoid deadlocks.
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let mp = self.mempool.read().map_err(|_| RpcError::LockError)?;
                let mut mempool = Vec::new();
                for tx in mp.get_transactions() {
                    let fee = tx
                        .fee(&*idxer)
                        .map_err(|err| RpcError::InvalidTransaction(err.to_string()))?;
                    mempool.push(MempoolEntry {
                        fee,
                        transaction: tx.into_owned(),
                    });
                }
                Ok(RpcResponse::Transactions(mempool))
            }
            RpcRequest::GetMempoolEntry { tx_hash } => {
                debug!(tx_hash = %hex::encode(tx_hash), "rpc_get_mempool_entry");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let mp = self.mempool.read().map_err(|_| RpcError::LockError)?;
                let transaction = mp.get(&tx_hash).ok_or_else(|| RpcError::NotFound {
                    resource: "transaction",
                    id: hex::encode(tx_hash),
                })?;
                let entry = MempoolEntry {
                    fee: transaction
                        .fee(&*idxer)
                        .map_err(|err| RpcError::InvalidTransaction(err.to_string()))?,
                    transaction: transaction.into_owned(),
                };
                Ok(RpcResponse::MempoolEntry(entry))
            }
            RpcRequest::ValidateTransaction { tx } => {
                debug!(tx_hash = %hex::encode(tx.hash()), "rpc_validate_transaction");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let mp = self.mempool.read().map_err(|_| RpcError::LockError)?;
                validate_standalone_transaction(&tx, &*idxer, self.config.network_profile())?;
                let mut conflicts: Vec<TransactionHash> = tx
                    .inputs
                    .iter()
                    .filter_map(|input| mp.spender(&input.output_id()))
                    .collect();
                conflicts.sort();
                conflicts.dedup();
                Ok(RpcResponse::Validation(ValidationResult {
                    valid: true,
                    fee: tx
                        .fee(&*idxer)
                        .map_err(|err| RpcError::InvalidTransaction(err.to_string()))?,
                    vsize: tx.vsize() as u64,
                    conflicts,
                }))
            }
            RpcRequest::PlanTransaction { request } => {
                debug!("rpc_plan_transaction");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let mp = self.mempool.read().map_err(|_| RpcError::LockError)?;
                Ok(RpcResponse::TransactionPlan(plan_transaction(
                    &*idxer, &*mp, &request,
                )?))
            }
            RpcRequest::GetFeeEstimate { tx_vsize } => {
                debug!(?tx_vsize, "rpc_get_fee_estimate");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let mp = self.mempool.read().map_err(|_| RpcError::LockError)?;
                Ok(RpcResponse::FeeEstimate(fee_estimate(
                    &*idxer, &*mp, tx_vsize,
                )?))
            }
            RpcRequest::GetMempoolStats => {
                debug!("rpc_get_mempool_stats");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let mp = self.mempool.read().map_err(|_| RpcError::LockError)?;
                let mut count = 0usize;
                let mut total_vsize = 0u64;
                let mut total_fees = 0u64;
                for transaction in mp.get_transactions() {
                    count += 1;
                    total_vsize = total_vsize.saturating_add(transaction.vsize() as u64);
                    total_fees = total_fees.saturating_add(
                        transaction
                            .fee(&*idxer)
                            .map_err(|err| RpcError::InvalidTransaction(err.to_string()))?,
                    );
                }
                Ok(RpcResponse::MempoolStats(MempoolStats {
                    count,
                    total_vsize,
                    total_fees,
                }))
            }
            RpcRequest::GetAddressSummary { address } => {
                debug!(address = %hex::encode(address), "rpc_get_address_summary");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let mp = self.mempool.read().map_err(|_| RpcError::LockError)?;
                Ok(RpcResponse::AddressSummary(address_summary(
                    &*idxer, &*mp, address,
                )))
            }
            RpcRequest::GetAddressUtxos {
                address,
                min_amount,
            } => {
                debug!(address = %hex::encode(address), "rpc_get_address_utxos");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let mp = self.mempool.read().map_err(|_| RpcError::LockError)?;
                Ok(RpcResponse::Utxos(address_utxos(
                    &*idxer, &*mp, address, min_amount,
                )))
            }
            RpcRequest::BroadcastBlock { block } => {
                debug!("rpc_broadcast_block_received");
                let acceptance = self.accept_block(&block);
                if acceptance.is_ok() {
                    self.retry_pending_sync(swarm);
                }
                match acceptance {
                    Ok(BlockAcceptance::Accepted { tip_hash, height }) => {
                        let block_hash = block.header().hash();
                        let block_hash_hex = hex::encode(block_hash);
                        info!(
                            %block_hash_hex,
                            tip_hash = %hex::encode(tip_hash),
                            height,
                            "rpc_broadcast_block_accepted",
                        );

                        if self.config.block_propagation_delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(
                                self.config.block_propagation_delay_ms,
                            ))
                            .await;
                        }
                        // Broadcast new block via gossip
                        let msg = GossipMessage::NewBlock {
                            network_id: self.config.network_id(),
                            block,
                        };
                        if let Err(err) = swarm
                            .behaviour_mut()
                            .gossipsub
                            .publish(topic.clone(), postcard::to_allocvec(&msg).unwrap())
                        {
                            debug!(
                                %block_hash_hex,
                                error = ?err,
                                "gossip_block_publish_failed",
                            );
                        }
                        Ok(RpcResponse::BlockSubmitted(BlockSubmission {
                            block_hash,
                            status: BlockSubmissionStatus::Accepted,
                            tip_hash,
                            height,
                            canonical: true,
                        }))
                    }
                    Ok(BlockAcceptance::Retained {
                        block_hash,
                        tip_hash,
                        height,
                    }) => {
                        info!(
                            block_hash = %hex::encode(block_hash),
                            tip_hash = %hex::encode(tip_hash),
                            height,
                            "rpc_broadcast_block_retained",
                        );
                        let msg = GossipMessage::NewBlock {
                            network_id: self.config.network_id(),
                            block,
                        };
                        if let Err(err) = swarm
                            .behaviour_mut()
                            .gossipsub
                            .publish(topic.clone(), postcard::to_allocvec(&msg).unwrap())
                        {
                            debug!(
                                block_hash = %hex::encode(block_hash),
                                error = ?err,
                                "gossip_block_publish_failed",
                            );
                        }
                        Ok(RpcResponse::BlockSubmitted(BlockSubmission {
                            block_hash,
                            status: BlockSubmissionStatus::Accepted,
                            tip_hash,
                            height,
                            canonical: false,
                        }))
                    }
                    Ok(BlockAcceptance::Duplicate {
                        block_hash,
                        tip_hash,
                        height,
                        canonical,
                    }) => Ok(RpcResponse::BlockSubmitted(BlockSubmission {
                        block_hash,
                        status: BlockSubmissionStatus::Duplicate,
                        tip_hash,
                        height,
                        canonical,
                    })),
                    Err(err) => {
                        let block_hash = block_hash_for_log(&block);
                        error!(
                            %block_hash,
                            error = ?err,
                            "rpc_broadcast_block_failed",
                        );
                        Err(err)
                    }
                }
            }
            RpcRequest::BroadcastTransaction { tx } => {
                let outcome = self.broadcast_transaction(tx, swarm, &topic).await?;
                Ok(RpcResponse::TransactionAccepted(outcome))
            }
            RpcRequest::Dial { remote_multiaddr } => {
                let remote_multiaddr = remote_multiaddr
                    .parse::<Multiaddr>()
                    .map_err(|err| RpcError::BadRequest(err.to_string()))?;
                debug!(multiaddr = %remote_multiaddr, "rpc_dial_request");
                swarm
                    .dial(remote_multiaddr.clone())
                    .map_err(|err| RpcError::BadRequest(err.to_string()))?;
                Ok(RpcResponse::Ok)
            }
        }
    }

    /// Runs the main event loop for the node, handling network events and synchronization.
    pub async fn run<F>(mut self, f: F) -> Result<(), Box<dyn std::error::Error>>
    where
        F: FnOnce(RpcClient),
        I: Indexer + TryAsRef<dyn Ledger>,
    {
        let mdns_enabled = self.config.mdns_enabled;
        let mut swarm = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                Default::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )?
            .with_behaviour(move |key| {
                let gossip_config = gossipsub::ConfigBuilder::default().build()?;
                let mdns = if mdns_enabled {
                    Some(mdns::tokio::Behaviour::new(
                        mdns::Config::default(),
                        key.public().to_peer_id(),
                    )?)
                } else {
                    None
                };
                Ok(EuppBehaviour {
                    gossipsub: gossipsub::Behaviour::new(
                        gossipsub::MessageAuthenticity::Signed(key.clone()),
                        gossip_config,
                    )?,
                    mdns: libp2p::swarm::behaviour::toggle::Toggle::from(mdns),
                    sync: request_response::cbor::Behaviour::new(
                        [(StreamProtocol::new("/helm/sync/1"), ProtocolSupport::Full)],
                        request_response::Config::default(),
                    ),
                })
            })?
            .build();

        let topic = gossipsub::IdentTopic::new(self.config.gossipsub_topic());
        swarm.behaviour_mut().gossipsub.subscribe(&topic)?;
        let listen_addr = match self.config.p2p_port {
            Some(port) => format!("/ip4/0.0.0.0/tcp/{}", port),
            None => "/ip4/0.0.0.0/tcp/0".to_string(),
        };
        swarm.listen_on(listen_addr.parse()?)?;

        // RPC client channel
        let (rpc_tx, mut rpc_rx) = mpsc::channel::<RpcRequestMessage>(8);
        f(RpcClient::new(rpc_tx));

        let mut sync_check_interval = tokio::time::interval(Duration::from_secs(5)); // Periodic sync check

        loop {
            // Main event loop
            tokio::select! {
                event = swarm.select_next_some() => match event {
                    SwarmEvent::Behaviour(EuppBehaviourEvent::Mdns(event)) => {
                        if self.config.mdns_enabled {
                            self.handle_mdns_event(event, &mut swarm, topic.clone());
                        }
                    },
                    SwarmEvent::Behaviour(EuppBehaviourEvent::Gossipsub(gossipsub::Event::Message { message, .. })) => {
                        if let Err(e) = self.handle_gossip_message(message, &mut swarm, topic.clone()).await {
                             error!(?e, "gossip_message_handle_failed");
                        }
                    },
                    SwarmEvent::Behaviour(EuppBehaviourEvent::Sync(event)) => {
                        self.handle_sync_event(event, &mut swarm).await;
                    }
                    SwarmEvent::NewListenAddr { address, .. } => {
                        info!(address = %address, "node_listening");
                    }
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        info!(peer_id = %peer_id, "peer_connected");
                        swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer_id);
                    }
                    _ => {}
                },
                Some((request, responder)) = rpc_rx.recv() => {
                    let result = self.handle_rpc_event(request, &mut swarm, topic.clone()).await;
                    if let Err(e) = responder.send(result) {
                        error!(?e, "rpc_response_send_failed");
                    }
                }
                _ = sync_check_interval.tick() => {
                    // Broadcast GetChainTip periodically to gather peer chain tips
                    self.request_chain_tip(
                        &mut swarm,
                        topic.clone(),
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use helm_core::{
        BlockError, Version,
        ledger::{BlockMetadata, Ledger},
    };
    use std::borrow::Cow;
    use std::collections::HashMap;

    #[derive(Default)]
    struct MockIndexer {
        utxos: HashMap<OutputId, Output>,
        metadata: HashMap<Hash, BlockMetadata>,
        blocks: HashMap<Hash, Block>,
        tx_blocks: HashMap<TransactionHash, Hash>,
        tip: Option<Hash>,
    }

    impl MockIndexer {
        fn insert_utxo(&mut self, id: OutputId, output: Output) {
            self.utxos.insert(id, output);
        }

        fn insert_block(&mut self, metadata: BlockMetadata, block: Block) {
            for transaction in &block.transactions {
                self.tx_blocks.insert(transaction.hash(), metadata.hash);
            }
            self.tip = Some(metadata.hash);
            self.metadata.insert(metadata.hash, metadata.clone());
            self.blocks.insert(metadata.hash, block);
        }
    }

    impl Indexer for MockIndexer {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }
        fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            self.metadata.get(hash).map(Cow::Borrowed)
        }
        fn get_tip(&'_ self) -> Option<Hash> {
            self.tip
        }
        fn get_output(&self, id: &OutputId) -> Option<Output> {
            self.utxos.get(id).copied()
        }
        fn query_outputs(&self, query: &Query) -> Vec<OutputEntry> {
            self.utxos
                .iter()
                .filter(|(id, _)| match query {
                    Query::TransactionID(tx_hash) => id.tx_hash == *tx_hash && id.index < 255,
                    Query::Addresses(_) => true,
                })
                .map(|(id, output)| OutputEntry {
                    id: *id,
                    output: *output,
                })
                .collect()
        }
        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            None
        }
        fn get_block_from_transaction(&self, tx_hash: &TransactionHash) -> Option<Hash> {
            self.tx_blocks.get(tx_hash).copied()
        }
    }

    impl Ledger for MockIndexer {
        fn get_block(&'_ self, hash: &Hash) -> Option<Cow<'_, Block>> {
            self.blocks.get(hash).map(Cow::Borrowed)
        }
    }

    impl TryAsRef<dyn Ledger> for MockIndexer {
        fn try_as_ref(&self) -> Option<&(dyn Ledger + 'static)> {
            Some(self)
        }
    }

    /// Mempool stub with configurable transactions and spenders.
    struct StubMempool {
        transactions: Vec<Transaction>,
        spent: Vec<OutputId>,
        min_relay_fee_rate: f64,
    }

    impl Default for StubMempool {
        fn default() -> Self {
            Self {
                transactions: Vec::new(),
                spent: Vec::new(),
                min_relay_fee_rate: 1.0,
            }
        }
    }

    impl StubMempool {
        fn with_spent(spent: Vec<OutputId>) -> Self {
            Self {
                spent,
                ..Self::default()
            }
        }

        fn with_transactions(transactions: Vec<Transaction>) -> Self {
            Self {
                transactions,
                ..Self::default()
            }
        }
    }

    impl Mempool for StubMempool {
        fn add<L: Indexer>(
            &mut self,
            _tx: Transaction,
            _indexer: &L,
            _profile: &helm_core::NetworkProfile,
        ) -> Result<AddOutcome, MempoolError> {
            unimplemented!()
        }
        fn get(&self, tx_hash: &TransactionHash) -> Option<Cow<'_, Transaction>> {
            self.transactions
                .iter()
                .find(|tx| tx.hash() == *tx_hash)
                .map(Cow::Borrowed)
        }
        fn spender(&self, output_id: &OutputId) -> Option<TransactionHash> {
            self.spent.contains(output_id).then_some([0xAA; 32])
        }
        fn get_transactions(&'_ self) -> impl Iterator<Item = Cow<'_, Transaction>> {
            self.transactions.iter().map(Cow::Borrowed)
        }
        fn remove_transactions(&mut self, _tx_hashes: impl IntoIterator<Item = TransactionHash>) {}
        fn remove_spending(
            &mut self,
            _inputs: impl IntoIterator<Item = OutputId>,
        ) -> Vec<TransactionHash> {
            Vec::new()
        }
        fn prune_invalid<L: Indexer>(
            &mut self,
            _indexer: &L,
            _profile: &helm_core::NetworkProfile,
        ) -> Vec<TransactionHash> {
            Vec::new()
        }
        fn clear(&mut self) {}
        fn min_relay_fee_rate(&self) -> f64 {
            self.min_relay_fee_rate
        }
    }

    fn address(tag: u8) -> Hash {
        [tag; 32]
    }

    fn v1(id: OutputId, amount: u64, tag: u8) -> (OutputId, Output) {
        (
            id,
            Output::to_address(Version::ONE, amount, &address(tag), &[0; 32]),
        )
    }

    fn payment(tag: u8, amount: u64) -> Payment {
        Payment {
            address: address(tag),
            amount,
            data: [0; 32],
        }
    }

    fn request(from: Vec<Hash>, recipients: Vec<Payment>) -> TransactionPlanRequest {
        TransactionPlanRequest {
            from_addresses: from,
            recipients,
            change_address: None,
            inputs: Vec::new(),
            fee_rate: Some(1.0),
            strategy: SelectionStrategy::LargestFirst,
        }
    }

    fn indexer_with(entries: impl IntoIterator<Item = (OutputId, Output)>) -> MockIndexer {
        let mut indexer = MockIndexer::default();
        for (id, output) in entries {
            indexer.insert_utxo(id, output);
        }
        indexer
    }

    fn metadata(hash: Hash, prev: Hash, height: u32) -> BlockMetadata {
        BlockMetadata {
            version: Version::ONE,
            hash,
            prev_block_hash: prev,
            height,
            outside_pool: 0,
            lead_output: OutputId::new(hash, 0),
            cumulative_work: CumulativeWork::from(height as u64 + 1),
            work_credit: CumulativeWork::ZERO,
            solved_difficulty: 0,
            announced_difficulty: 0,
            locked_supply: 0,
            historical_available_supply: 0,
            net_issuance: 0,
            net_replenishment: 0,
            fees: 0,
            ordinary_mining_inputs: 0,
            merkle_root: [0; 32],
            cursor: None,
        }
    }

    fn block_with_vsize(target: usize) -> Block {
        const ZERO_OUTPUT_VSIZE: usize = 36;
        const POSITIVE_OUTPUT_VSIZE: usize = 73;
        const BLOCK_OVERHEAD: usize = 33;

        let transaction_bytes = target - BLOCK_OVERHEAD;
        let positive = (0..=ZERO_OUTPUT_VSIZE)
            .find(|&positive| {
                transaction_bytes >= positive * POSITIVE_OUTPUT_VSIZE
                    && (transaction_bytes - positive * POSITIVE_OUTPUT_VSIZE) % ZERO_OUTPUT_VSIZE
                        == 0
            })
            .expect("target virtual size is representable");
        let total_outputs =
            positive + (transaction_bytes - positive * POSITIVE_OUTPUT_VSIZE) / ZERO_OUTPUT_VSIZE;
        let mut block = Block::new(Version::ONE, [0xEE; 32]);
        let mut remaining_positive = positive;
        let mut remaining_zero = total_outputs - positive;
        while remaining_positive + remaining_zero > 0 {
            let count = (remaining_positive + remaining_zero).min(256);
            let positive_count = remaining_positive.min(count);
            remaining_positive -= positive_count;
            let zero_count = count - positive_count;
            remaining_zero -= zero_count;
            let mut outputs = Vec::with_capacity(count);
            outputs.extend(
                (0..positive_count)
                    .map(|_| Output::to_address(Version::ONE, 1, &[0; 32], &[0; 32])),
            );
            outputs.extend(
                (0..zero_count).map(|_| Output::to_address(Version::ONE, 0, &[0; 32], &[0; 32])),
            );
            block.transactions.push(Transaction::new(vec![], outputs));
        }
        assert_eq!(block.vsize(), target);
        block
    }

    fn planned(plan: &TransactionPlan) -> (usize, usize, u64, u64, u64) {
        (
            plan.inputs.len(),
            plan.outputs.len(),
            plan.fee,
            plan.vsize,
            plan.change,
        )
    }

    #[test]
    fn plan_one_input_matches_spec() {
        let indexer = indexer_with([v1(OutputId::new([1; 32], 0), 2_000, 1)]);
        let plan = plan_transaction(
            &indexer,
            &StubMempool::default(),
            &request(vec![address(1)], vec![payment(2, 1_500)]),
        )
        .unwrap();
        assert_eq!(planned(&plan), (1, 2, 227, 227, 273));
    }

    #[test]
    fn plan_two_inputs_matches_spec() {
        let indexer = indexer_with([
            v1(OutputId::new([1; 32], 0), 1_000, 1),
            v1(OutputId::new([2; 32], 0), 1_000, 1),
        ]);
        let plan = plan_transaction(
            &indexer,
            &StubMempool::default(),
            &request(vec![address(1)], vec![payment(2, 1_600)]),
        )
        .unwrap();
        assert_eq!(planned(&plan), (2, 2, 308, 308, 92));
    }

    #[test]
    fn plan_dust_change_is_dropped() {
        let indexer = indexer_with([v1(OutputId::new([1; 32], 0), 1_200, 1)]);
        let plan = plan_transaction(
            &indexer,
            &StubMempool::default(),
            &request(vec![address(1)], vec![payment(2, 1_000)]),
        )
        .unwrap();
        assert_eq!(planned(&plan), (1, 1, 200, 154, 0));
    }

    #[test]
    fn plan_reports_insufficient_funds() {
        let indexer = indexer_with([v1(OutputId::new([1; 32], 0), 1_000, 1)]);
        let err = plan_transaction(
            &indexer,
            &StubMempool::default(),
            &request(vec![address(1)], vec![payment(2, 1_000)]),
        )
        .unwrap_err();
        match err {
            RpcError::InsufficientFunds {
                available,
                required,
            } => {
                assert_eq!(available, 1_000);
                assert_eq!(required, 1_154);
            }
            other => panic!("expected insufficient funds, got {other:?}"),
        }
    }

    #[test]
    fn plan_excludes_mempool_spent_outputs() {
        let id = OutputId::new([1; 32], 0);
        let indexer = indexer_with([v1(id, 2_000, 1)]);
        let mempool = StubMempool::with_spent(vec![id]);
        let err = plan_transaction(
            &indexer,
            &mempool,
            &request(vec![address(1)], vec![payment(2, 1_000)]),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            RpcError::InsufficientFunds { available: 0, .. }
        ));
    }

    #[test]
    fn plan_requires_a_source() {
        let indexer = MockIndexer::default();
        let err = plan_transaction(
            &indexer,
            &StubMempool::default(),
            &request(Vec::new(), vec![payment(2, 1)]),
        )
        .unwrap_err();
        assert!(matches!(err, RpcError::BadRequest(_)));
    }

    #[test]
    fn plan_uses_pinned_inputs_and_explicit_change() {
        let id = OutputId::new([1; 32], 0);
        let indexer = indexer_with([v1(id, 2_000, 1)]);
        let mut req = request(Vec::new(), vec![payment(2, 1_500)]);
        req.inputs = vec![id];
        req.change_address = Some(address(3));

        let plan = plan_transaction(&indexer, &StubMempool::default(), &req).unwrap();
        assert_eq!(plan.inputs[0].id, id);
        assert_eq!(plan.outputs[1].address(), &address(3));
    }

    #[test]
    fn plan_defaults_change_to_first_from_address() {
        let id = OutputId::new([1; 32], 0);
        let indexer = indexer_with([v1(id, 2_000, 1)]);
        let plan = plan_transaction(
            &indexer,
            &StubMempool::default(),
            &request(vec![address(1)], vec![payment(2, 1_500)]),
        )
        .unwrap();
        assert_eq!(plan.outputs[1].address(), &address(1));
    }

    #[test]
    fn plan_all_strategy_selects_every_candidate() {
        let indexer = indexer_with([
            v1(OutputId::new([1; 32], 0), 1_000, 1),
            v1(OutputId::new([2; 32], 0), 1_000, 1),
            v1(OutputId::new([3; 32], 0), 1_000, 1),
        ]);
        let mut req = request(vec![address(1)], vec![payment(2, 1_000)]);
        req.strategy = SelectionStrategy::All;

        let plan = plan_transaction(&indexer, &StubMempool::default(), &req).unwrap();
        assert_eq!(plan.inputs.len(), 3);
    }

    #[test]
    fn plan_rejects_bad_fee_rate() {
        let indexer = indexer_with([v1(OutputId::new([1; 32], 0), 2_000, 1)]);
        for rate in [f64::NAN, -1.0, 2_000_000.0] {
            let mut req = request(vec![address(1)], vec![payment(2, 1_000)]);
            req.fee_rate = Some(rate);
            assert!(matches!(
                plan_transaction(&indexer, &StubMempool::default(), &req),
                Err(RpcError::BadRequest(_))
            ));
        }
    }

    #[test]
    fn plan_rejects_too_many_outputs() {
        let indexer = indexer_with([v1(OutputId::new([1; 32], 0), 100_000, 1)]);
        let recipients = (0..256).map(|_| payment(2, 1)).collect();
        let err = plan_transaction(
            &indexer,
            &StubMempool::default(),
            &request(vec![address(1)], recipients),
        )
        .unwrap_err();
        assert!(matches!(err, RpcError::TooManyOutputs { count: 256 }));
    }

    #[test]
    fn transaction_outputs_exclude_v0_and_include_index_255() {
        let tx_hash = [1; 32];
        let indexer = indexer_with([
            (
                OutputId::new(tx_hash, 0),
                Output::new_v0(1, &[0; 32], &[0; 32]),
            ),
            (
                OutputId::new(tx_hash, 1),
                Output::to_address(Version::ONE, 2, &[2; 32], &[0; 32]),
            ),
            (
                OutputId::new(tx_hash, 255),
                Output::to_address(Version::ONE, 3, &[3; 32], &[0; 32]),
            ),
        ]);

        let entries = transaction_outputs(&indexer, &StubMempool::default(), tx_hash);
        let ids: Vec<OutputId> = entries.iter().map(|entry| entry.id).collect();
        assert_eq!(
            ids,
            vec![OutputId::new(tx_hash, 1), OutputId::new(tx_hash, 255)]
        );
        assert!(entries.iter().all(|entry| !entry.pending));
    }

    #[test]
    fn transaction_outputs_mark_pending_transactions() {
        let tx = Transaction::new(
            Vec::new(),
            vec![
                Output::new_v0(0, &[0; 32], &[0; 32]),
                Output::to_address(Version::ONE, 7, &[2; 32], &[0; 32]),
            ],
        );
        let mempool = StubMempool::with_transactions(vec![tx.clone()]);

        let entries = transaction_outputs(&MockIndexer::default(), &mempool, tx.hash());
        assert_eq!(entries.len(), 1);
        assert!(entries[0].pending);
        assert!(!entries[0].spent_in_mempool);
    }

    #[test]
    fn fee_estimate_falls_back_to_relay_floor() {
        let indexer = MockIndexer::default();
        let estimate = fee_estimate(&indexer, &StubMempool::default(), Some(250)).unwrap();
        assert_eq!(estimate.min_fee_rate, 1.0);
        assert_eq!(estimate.median_fee_rate, 1.0);
        assert_eq!(estimate.max_fee_rate, 1.0);
        assert_eq!(estimate.suggested_fee_rate, 1.0);
        assert_eq!(estimate.suggested_fee, Some(250));
    }

    #[test]
    fn address_summary_counts_mempool_spends() {
        let a = OutputId::new([1; 32], 0);
        let b = OutputId::new([2; 32], 0);
        let c = OutputId::new([3; 32], 0);
        let indexer = indexer_with([v1(a, 1_000, 1), v1(b, 2_000, 1), v1(c, 3_000, 1)]);
        let summary = address_summary(&indexer, &StubMempool::with_spent(vec![a]), address(1));
        assert_eq!(summary.balance, 6_000);
        assert_eq!(summary.spendable_balance, 5_000);
        assert_eq!(summary.utxo_count, 3);
        assert_eq!(summary.pending_spend_count, 1);
    }

    #[test]
    fn address_utxos_filter_by_min_amount() {
        let a = OutputId::new([1; 32], 0);
        let b = OutputId::new([2; 32], 0);
        let indexer = indexer_with([v1(a, 10, 1), v1(b, 100, 1)]);
        let utxos = address_utxos(&indexer, &StubMempool::default(), address(1), 50);
        assert_eq!(utxos.len(), 1);
        assert_eq!(utxos[0].id, b);
    }

    #[test]
    fn status_confirmed_pending_and_unknown() {
        let genesis = metadata([10; 32], [0; 32], 0);
        let mut tip = metadata([11; 32], [10; 32], 1);
        let tx = Transaction::new(
            vec![],
            vec![Output::to_address(Version::ONE, 1, &[7; 32], &[0; 32])],
        );
        tip.lead_output = OutputId::new(tx.hash(), 0);
        let mut block = Block::new(Version::ONE, [10; 32]);
        block.transactions.push(tx.clone());

        let mut indexer = MockIndexer::default();
        indexer.metadata.insert(genesis.hash, genesis.clone());
        indexer.insert_block(tip.clone(), block);
        indexer.tx_blocks.insert(tx.hash(), tip.hash);

        let status = transaction_status(&indexer, &StubMempool::default(), tx.hash()).unwrap();
        assert_eq!(status.status, TxStatus::Confirmed);
        assert_eq!(status.confirmations, 1);
        assert_eq!(status.block_hash, Some(tip.hash));

        let pending = Transaction::new(
            vec![],
            vec![Output::to_address(Version::ONE, 2, &[8; 32], &[0; 32])],
        );
        let mempool = StubMempool::with_transactions(vec![pending.clone()]);
        let status = transaction_status(&indexer, &mempool, pending.hash()).unwrap();
        assert_eq!(status.status, TxStatus::Pending);
        assert_eq!(status.fee, Some(0));

        let status = transaction_status(&indexer, &StubMempool::default(), [0xEE; 32]).unwrap();
        assert_eq!(status.status, TxStatus::Unknown);
    }

    #[test]
    fn status_reports_orphaned_transactions() {
        let genesis = metadata([10; 32], [0; 32], 0);
        let tip = metadata([11; 32], [10; 32], 1);
        let fork = metadata([12; 32], [10; 32], 1);

        let canonical = Block::new(Version::ONE, [10; 32]);
        let tx = Transaction::new(
            vec![],
            vec![Output::to_address(Version::ONE, 1, &[7; 32], &[0; 32])],
        );
        let mut fork_block = Block::new(Version::ONE, [10; 32]);
        fork_block.transactions.push(tx.clone());

        let mut indexer = MockIndexer::default();
        indexer.metadata.insert(genesis.hash, genesis);
        indexer.insert_block(tip.clone(), canonical);
        indexer.metadata.insert(fork.hash, fork.clone());
        indexer.blocks.insert(fork.hash, fork_block);
        indexer.tx_blocks.insert(tx.hash(), fork.hash);

        let status = transaction_status(&indexer, &StubMempool::default(), tx.hash()).unwrap();
        assert_eq!(status.status, TxStatus::Orphaned);
        assert_eq!(status.confirmations, 0);
        assert_eq!(status.block_hash, Some(fork.hash));
    }

    #[test]
    fn status_prefers_the_canonical_block_over_a_fork_duplicate() {
        let genesis = metadata([10; 32], [0; 32], 0);
        let tip = metadata([11; 32], [10; 32], 1);
        let fork = metadata([12; 32], [10; 32], 1);

        let tx = Transaction::new(
            vec![],
            vec![Output::to_address(Version::ONE, 1, &[7; 32], &[0; 32])],
        );
        let mut canonical = Block::new(Version::ONE, [10; 32]);
        canonical.transactions.push(tx.clone());
        let mut fork_block = Block::new(Version::ONE, [10; 32]);
        fork_block.transactions.push(tx.clone());

        let mut indexer = MockIndexer::default();
        indexer.metadata.insert(genesis.hash, genesis);
        indexer.insert_block(tip.clone(), canonical);
        indexer.metadata.insert(fork.hash, fork.clone());
        indexer.blocks.insert(fork.hash, fork_block);
        // The last-writer transaction table points at the fork.
        indexer.tx_blocks.insert(tx.hash(), fork.hash);

        let status = transaction_status(&indexer, &StubMempool::default(), tx.hash()).unwrap();
        assert_eq!(status.status, TxStatus::Confirmed);
        assert_eq!(status.block_hash, Some(tip.hash));
        assert_eq!(status.confirmations, 1);
    }

    #[test]
    fn status_precedence_prefers_pending_over_orphaned() {
        let genesis = metadata([10; 32], [0; 32], 0);
        let tip = metadata([11; 32], [10; 32], 1);
        let fork = metadata([12; 32], [10; 32], 1);

        let canonical = Block::new(Version::ONE, [10; 32]);
        let tx = Transaction::new(
            vec![],
            vec![Output::to_address(Version::ONE, 1, &[7; 32], &[0; 32])],
        );
        let mut fork_block = Block::new(Version::ONE, [10; 32]);
        fork_block.transactions.push(tx.clone());

        let mut indexer = MockIndexer::default();
        indexer.metadata.insert(genesis.hash, genesis);
        indexer.insert_block(tip.clone(), canonical);
        indexer.metadata.insert(fork.hash, fork.clone());
        indexer.blocks.insert(fork.hash, fork_block);
        indexer.tx_blocks.insert(tx.hash(), fork.hash);

        let mempool = StubMempool::with_transactions(vec![tx.clone()]);
        let status = transaction_status(&indexer, &mempool, tx.hash()).unwrap();
        assert_eq!(status.status, TxStatus::Pending);
        assert_eq!(status.block_hash, None);
        assert_eq!(status.fee, Some(0));
    }

    #[test]
    fn rpc_preflight_and_mempool_agree_on_ordinary_validation() {
        let id = OutputId::new([1; 32], 0);
        let mut indexer = MockIndexer::default();
        let mut tip = metadata([9; 32], [0; 32], 1);
        tip.lead_output = id;
        indexer.metadata.insert(tip.hash, tip);
        indexer.tip = Some([9; 32]);
        indexer
            .utxos
            .insert(id, Output::new_v0(100, &[0; 32], &[0; 32]));
        let input = Input::builder()
            .with_output_id(id)
            .with_public_key([1; 32])
            .build()
            .unwrap();
        let tx = Transaction::new(vec![input], vec![Output::new_v1(100, &[0; 32], &[0; 32])]);

        assert!(matches!(
            validate_standalone_transaction(&tx, &indexer, &NetworkProfile::pilot()),
            Err(RpcError::InvalidTransaction(_))
        ));
        let mut mempool = SimpleMempool::new(MempoolConfig {
            min_relay_fee_rate: 0.0,
        });
        assert!(matches!(
            mempool.add(tx, &indexer, &NetworkProfile::pilot()),
            Err(MempoolError::FailedVerification(_))
        ));
        assert_eq!(mempool.get_transactions().count(), 0);

        // A Version 1 Output spend passes the same preflight and admission path.
        let ok_id = OutputId::new([2; 32], 0);
        let public_key = helm_core::keypair(&[7; 32]).verifying_key().to_bytes();
        indexer
            .utxos
            .insert(ok_id, Output::new_v1(100, &public_key, &[0; 32]));
        let outputs = vec![Output::new_v1(90, &[0; 32], &[0; 32])];
        let digest = sighash(&[ok_id], &outputs);
        let input = Input::builder()
            .with_output_id(ok_id)
            .sign(&[7; 32], digest)
            .build()
            .unwrap();
        let ok_tx = Transaction::new(vec![input], outputs);
        assert!(
            validate_standalone_transaction(&ok_tx, &indexer, &NetworkProfile::pilot()).is_ok()
        );
        assert!(
            mempool
                .add(ok_tx, &indexer, &NetworkProfile::pilot())
                .is_ok()
        );
    }

    #[test]
    fn find_sync_target_compares_reported_exact_work() {
        let mut local_work = CumulativeWork::ZERO;
        local_work.add_pow2(256).unwrap();
        let mut tip = metadata([10; 32], [0; 32], 0);
        tip.cumulative_work = local_work.clone();

        let mut indexer = MockIndexer::default();
        indexer.metadata.insert(tip.hash, tip);
        indexer.tip = Some([10; 32]);
        let config = Config {
            network_name: "test".into(),
            ..Config::default()
        };
        let mut node = HelmNode::new(config, indexer, StubMempool::default());

        let lower = PeerId::random();
        let equal = PeerId::random();
        let higher = PeerId::random();
        let inflated = PeerId::random();
        let lower_work = local_work.checked_sub(&CumulativeWork::from(1)).unwrap();
        let mut higher_work = local_work.clone();
        higher_work.add_pow2(0).unwrap();
        let mut inflated_work = local_work.clone();
        inflated_work.add_pow2(128).unwrap();
        for (peer, work, hash) in [
            (lower, lower_work, [1; 32]),
            (equal, local_work.clone(), [2; 32]),
            (higher, higher_work.clone(), [3; 32]),
            // Inflated claim for a Tip already known locally at lower work.
            (inflated, inflated_work, [10; 32]),
        ] {
            node.peers_sync_state.insert(
                peer,
                PeerSyncState {
                    cumulative_work: work,
                    tip_hash: hash,
                },
            );
        }

        let (selected, state) = node.find_sync_target().expect("higher peer selected");
        assert_eq!(selected, higher);
        assert_eq!(state.cumulative_work, higher_work);
        assert_eq!(state.tip_hash, [3; 32]);
    }

    #[test]
    fn finish_sync_reconciles_inflated_peer_work_and_clears_state() {
        let tip = metadata([10; 32], [0; 32], 1);
        assert_eq!(tip.cumulative_work.to_string(), "2");
        let mut indexer = MockIndexer::default();
        indexer.metadata.insert(tip.hash, tip);
        indexer.tip = Some([10; 32]);
        let config = Config {
            network_name: "test".into(),
            ..Config::default()
        };
        let mut node = HelmNode::new(config, indexer, StubMempool::default());
        let peer = PeerId::random();
        let mut inflated = CumulativeWork::ZERO;
        inflated.add_pow2(256).unwrap();
        node.peers_sync_state.insert(
            peer,
            PeerSyncState {
                cumulative_work: inflated,
                tip_hash: [10; 32],
            },
        );
        node.sync_goal_hash = Some([10; 32]);
        *node.sync_target.write().unwrap() = Some(peer);
        node.pending_sync_blocks
            .insert([99; 32], Block::new(Version::ONE, [10; 32]));

        node.finish_sync(peer);

        assert!(!node.is_syncing());
        assert!(node.pending_sync_blocks.is_empty());
        assert_eq!(
            node.peers_sync_state.get(&peer).unwrap().cumulative_work,
            CumulativeWork::from(2)
        );
    }

    #[test]
    fn sync_progress_waits_for_inflight_parents_and_requests_new_ones() {
        let mut pending = HashMap::new();
        let x2 = Block::new(Version::ONE, [1; 32]);
        let x2_hash = x2.header().hash();
        pending.insert(x2_hash, x2);
        let mut requested = HashSet::new();
        requested.insert([1; 32]);

        // A duplicate/retry while the parent request is in flight must wait,
        // not abort and discard the eventual parent response.
        assert_eq!(
            plan_sync_requests(&pending, &requested, |_| false),
            SyncProgress::Wait
        );

        // Out-of-order x3 -> x2 -> x1 buffered with x1 and x2 in flight waits.
        let x3 = Block::new(Version::ONE, x2_hash);
        let x3_hash = x3.header().hash();
        pending.insert(x3_hash, x3);
        requested.insert(x2_hash);
        assert_eq!(
            plan_sync_requests(&pending, &requested, |_| false),
            SyncProgress::Wait
        );

        // An unrequested parent is requested; a parent buffered in pending is
        // not requested again.
        let x1 = Block::new(Version::ONE, [0u8; 32]);
        let x1_hash = x1.header().hash();
        pending.insert(x1_hash, x1);
        let mut requested_out_of_order = HashSet::new();
        assert_eq!(
            plan_sync_requests(&pending, &requested_out_of_order, |_| false),
            SyncProgress::Request(vec![[1; 32]])
        );
        requested_out_of_order.insert([1; 32]);
        assert_eq!(
            plan_sync_requests(&pending, &requested_out_of_order, |_| false),
            SyncProgress::Wait
        );

        // No buffered parent can be resolved and nothing is in flight.
        let stuck = Block::new(Version::ONE, [0u8; 32]);
        let mut only_stuck = HashMap::new();
        only_stuck.insert(stuck.header().hash(), stuck);
        assert_eq!(
            plan_sync_requests(&only_stuck, &HashSet::new(), |_| false),
            SyncProgress::Abort
        );
    }

    #[test]
    fn cross_profile_sync_response_clears_active_sync_state() {
        let config = Config {
            network_name: "test".into(),
            ..Config::default()
        };
        let mut node = HelmNode::new(config, MockIndexer::default(), StubMempool::default());
        let peer = PeerId::random();
        *node.sync_target.write().unwrap() = Some(peer);
        node.pending_sync_blocks
            .insert([99; 32], Block::new(Version::ONE, [10; 32]));
        node.requested_sync_blocks.insert([99; 32]);
        node.peers_sync_state.insert(
            peer,
            PeerSyncState {
                cumulative_work: CumulativeWork::from(5),
                tip_hash: [98; 32],
            },
        );

        node.handle_cross_profile_sync_response(peer);

        assert!(!node.is_syncing());
        assert!(node.pending_sync_blocks.is_empty());
        assert!(node.requested_sync_blocks.is_empty());
        assert!(!node.peers_sync_state.contains_key(&peer));
    }

    #[test]
    fn accept_block_rejects_unknown_parents_without_quarantine() {
        let genesis = metadata([10; 32], [0; 32], 0);
        let mut indexer = MockIndexer::default();
        indexer.metadata.insert(genesis.hash, genesis.clone());
        indexer.tip = Some(genesis.hash);

        let config = Config {
            network_name: "test".into(),
            ..Config::default()
        };
        let mut node = HelmNode::new(config, indexer, StubMempool::default());
        let block = Block::new(Version::ONE, [0xEE; 32]);

        assert!(matches!(
            node.accept_block(&block),
            Err(RpcError::MissingParent(parent)) if parent == [0xEE; 32]
        ));
    }

    fn test_mask(difficulty: u8) -> Hash {
        let mut mask = [0u8; 32];
        if difficulty > 0 {
            mask[0] = (1u16.checked_shl(difficulty as u32).unwrap_or(0) - 1) as u8;
        }
        mask
    }

    #[allow(clippy::too_many_arguments)]
    fn test_block(
        parent_hash: Hash,
        parent_mask: Hash,
        lead_id: OutputId,
        lead_sk: &SecretKey,
        next_supply: u64,
        next_mask: Hash,
        payouts: Vec<Output>,
        extra_txs: Vec<Transaction>,
    ) -> Block {
        let miner_pk = helm_core::keypair(lead_sk).verifying_key().to_bytes();
        let mut outputs = vec![Output::new_v0(next_supply, &next_mask, &[0; 32])];
        outputs.extend(payouts);
        let digest = sighash([&lead_id], outputs.iter());
        let input = Input::builder()
            .with_output_id(lead_id)
            .sign(lead_sk, digest)
            .build()
            .unwrap();
        let mut transactions = vec![Transaction::new(vec![input], outputs)];
        transactions.extend(extra_txs);
        let mut block = Block::new(Version::ONE, parent_hash);
        block.transactions = transactions;
        let root = block.mining_root();
        let nonce = (0u64..2_000_000)
            .find_map(|attempt| {
                let mut nonce = [0u8; 32];
                nonce[..8].copy_from_slice(&attempt.to_be_bytes());
                let solution =
                    helm_core::miner::mining_solution(&parent_hash, &miner_pk, &root, &nonce);
                helm_core::matches_mask(&parent_mask, &solution).then_some(nonce)
            })
            .expect("test nonce");
        block.transactions[0].outputs[0] = Output::new_v0(next_supply, &next_mask, &nonce);
        let digest = sighash([&lead_id], block.transactions[0].outputs.iter());
        block.transactions[0].inputs[0] = Input::builder()
            .with_output_id(lead_id)
            .sign(lead_sk, digest)
            .build()
            .unwrap();
        block
    }

    #[test]
    fn branch_switch_revalidates_mempool_against_new_canonical_tip() {
        let profile = NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let genesis_lead = OutputId::new(genesis.transactions[0].hash(), 0);
        let miner_sk = [21u8; 32];
        let miner_pk = helm_core::keypair(&miner_sk).verifying_key().to_bytes();
        let owner_a_sk = [22u8; 32];
        let owner_a_pk = helm_core::keypair(&owner_a_sk).verifying_key().to_bytes();
        let owner_b_sk = [23u8; 32];
        let owner_b_pk = helm_core::keypair(&owner_b_sk).verifying_key().to_bytes();

        let mut indexer = helm_db::RedbIndexer::in_memory_experimental(&profile).unwrap();
        indexer.add_block(&genesis).unwrap();
        let mask1 = test_mask(1);
        let block1 = test_block(
            profile.genesis_hash,
            profile.initial_mask,
            genesis_lead,
            &miner_sk,
            998_000,
            mask1,
            vec![
                Output::new_v1(1_000, &owner_a_pk, &[0; 32]),
                Output::new_v1(1_000, &owner_b_pk, &[0; 32]),
            ],
            vec![],
        );
        indexer.add_block(&block1).unwrap();
        let block1_hash = block1.header().hash();
        let block1_meta = indexer
            .get_block_metadata(&block1_hash)
            .unwrap()
            .into_owned();
        let block1_lead = block1_meta.lead_output;

        let output_a = OutputId::new(block1.transactions[0].hash(), 1);
        let output_b = OutputId::new(block1.transactions[0].hash(), 2);
        let sign_spend = |id: OutputId, sk: &SecretKey, amount: u64, tag: u8| {
            let outputs = vec![Output::new_v1(amount, &[tag; 32], &[0; 32])];
            let digest = sighash([&id], outputs.iter());
            let input = Input::builder()
                .with_output_id(id)
                .sign(sk, digest)
                .build()
                .unwrap();
            Transaction::new(vec![input], outputs)
        };
        let tx_conflict = sign_spend(output_a, &owner_a_sk, 900, 0xC1);
        let tx_unrelated = sign_spend(output_b, &owner_b_sk, 900, 0x9E);
        let tx_branch_conflict = sign_spend(output_a, &owner_a_sk, 800, 0xC2);

        let config = Config {
            network_name: "test".into(),
            ..Config::default()
        };
        let mut mempool = SimpleMempool::new(MempoolConfig {
            min_relay_fee_rate: 0.0,
        });
        mempool
            .add(tx_conflict.clone(), &indexer, &profile)
            .unwrap();
        mempool
            .add(tx_unrelated.clone(), &indexer, &profile)
            .unwrap();
        let mut node = HelmNode::new(config, indexer, mempool);

        // Branch A: one extension block, work 16 + 2.
        let block2a = test_block(
            block1_hash,
            mask1,
            block1_lead,
            &miner_sk,
            997_000,
            mask1,
            vec![Output::new_v1(1_000, &miner_pk, &[0xA1; 32])],
            vec![],
        );
        assert!(matches!(
            node.accept_block(&block2a).unwrap(),
            BlockAcceptance::Accepted { .. }
        ));
        // Mempool transactions unrelated to block2a remain.
        assert_eq!(node.mempool.read().unwrap().get_transactions().count(), 2);

        // Invalid candidate leaves canonical Tip and Mempool untouched.
        let mut invalid = block2a.clone();
        invalid.transactions[0].inputs[0] = Input::builder()
            .with_output_id(OutputId::new([0xEE; 32], 0))
            .with_public_key(miner_pk)
            .build()
            .unwrap();
        assert!(node.accept_block(&invalid).is_err());
        {
            let indexer = node.indexer.read().unwrap();
            assert_eq!(indexer.get_tip(), Some(block2a.header().hash()));
            let mempool = node.mempool.read().unwrap();
            assert!(mempool.get(&tx_conflict.hash()).is_some());
            assert!(mempool.get(&tx_unrelated.hash()).is_some());
        }

        // Branch B extends from block1 with a conflicting spender; first block
        // ties branch A and is retained, then an extension becomes heavier.
        let block2b = test_block(
            block1_hash,
            mask1,
            block1_lead,
            &miner_sk,
            997_000,
            mask1,
            vec![Output::new_v1(1_200, &miner_pk, &[0xB2; 32])],
            vec![tx_branch_conflict.clone()],
        );
        assert!(matches!(
            node.accept_block(&block2b).unwrap(),
            BlockAcceptance::Retained { .. }
        ));
        assert_eq!(
            node.indexer.read().unwrap().get_tip(),
            Some(block2a.header().hash())
        );
        assert_eq!(node.mempool.read().unwrap().get_transactions().count(), 2);

        let block2b_hash = block2b.header().hash();
        let meta2b = node
            .indexer
            .read()
            .unwrap()
            .get_block_metadata(&block2b_hash)
            .unwrap()
            .into_owned();
        let block3b = test_block(
            block2b_hash,
            mask1,
            meta2b.lead_output,
            &miner_sk,
            996_000,
            mask1,
            vec![Output::new_v1(1_000, &miner_pk, &[0xB3; 32])],
            vec![],
        );
        assert!(matches!(
            node.accept_block(&block3b).unwrap(),
            BlockAcceptance::Accepted { .. }
        ));
        assert_eq!(
            node.indexer.read().unwrap().get_tip(),
            Some(block3b.header().hash())
        );
        {
            let mempool = node.mempool.read().unwrap();
            assert!(
                mempool.get(&tx_conflict.hash()).is_none(),
                "conflicting spender evicted after switch"
            );
            assert!(
                mempool.get(&tx_unrelated.hash()).is_some(),
                "unrelated valid transaction preserved"
            );
            assert!(mempool.get(&tx_branch_conflict.hash()).is_none());
        }
    }

    #[test]
    fn settlement_reports_exact_credited_work_confirmations_and_zero_for_orphans() {
        let tx = Transaction::new(
            vec![],
            vec![Output::to_address(Version::ONE, 1, &[7; 32], &[0; 32])],
        );
        let fork_tx = Transaction::new(
            vec![],
            vec![Output::to_address(Version::ONE, 2, &[8; 32], &[0; 32])],
        );

        let mut genesis = metadata([10; 32], [0; 32], 0);
        genesis.cumulative_work = CumulativeWork::ZERO;
        genesis.work_credit = CumulativeWork::ZERO;
        let mut first = metadata([11; 32], [10; 32], 1);
        first.cumulative_work = CumulativeWork::ZERO;
        first.cumulative_work.add_pow2(256).unwrap();
        first.work_credit = first.cumulative_work.clone();
        let mut tip = metadata([12; 32], [11; 32], 2);
        let second_credit = {
            let mut credit = CumulativeWork::ZERO;
            credit.add_pow2(200).unwrap();
            credit
        };
        tip.cumulative_work = first.cumulative_work.checked_add(&second_credit).unwrap();
        tip.work_credit = second_credit;
        tip.locked_supply = 950_000;
        tip.outside_pool = 50_000;
        tip.historical_available_supply = 70_000;
        tip.solved_difficulty = 13;
        tip.announced_difficulty = 15;

        let mut fork = metadata([13; 32], [10; 32], 1);
        fork.cumulative_work = first.cumulative_work.clone();

        let mut indexer = MockIndexer::default();
        indexer.metadata.insert(genesis.hash, genesis);
        indexer.metadata.insert(first.hash, first);
        indexer.metadata.insert(tip.hash, tip.clone());
        indexer.metadata.insert(fork.hash, fork.clone());
        indexer.tx_blocks.insert(tx.hash(), [11; 32]);
        indexer.tx_blocks.insert(fork_tx.hash(), fork.hash);
        indexer.tip = Some(tip.hash);

        let settlement =
            transaction_settlement(&indexer, &StubMempool::default(), tx.hash()).unwrap();
        assert!(settlement.canonical);
        assert_eq!(settlement.block_hash, Some([11; 32]));
        assert_eq!(settlement.confirmations, 2);
        assert_eq!(settlement.included_height, Some(1));
        assert_eq!(settlement.credited_work, tip.cumulative_work.to_string());
        assert!(tip.cumulative_work.to_be_bytes().len() > 32);

        let orphan =
            transaction_settlement(&indexer, &StubMempool::default(), fork_tx.hash()).unwrap();
        assert!(!orphan.canonical);
        assert_eq!(orphan.block_hash, Some(fork.hash));
        assert_eq!(orphan.confirmations, 0);
        assert_eq!(orphan.credited_work, "0");
        assert_eq!(orphan.included_height, Some(1));

        let pending_tx = Transaction::new(
            vec![],
            vec![Output::to_address(Version::ONE, 3, &[9; 32], &[0; 32])],
        );
        let mempool = StubMempool::with_transactions(vec![pending_tx.clone()]);
        let pending = transaction_settlement(&indexer, &mempool, pending_tx.hash()).unwrap();
        assert!(!pending.canonical);
        assert_eq!(pending.block_hash, None);
        assert_eq!(pending.confirmations, 0);
        assert_eq!(pending.credited_work, "0");
        assert_eq!(pending.included_height, None);

        let unknown = transaction_settlement(&indexer, &mempool, [0xEE; 32]).unwrap_err();
        assert!(matches!(
            unknown,
            RpcError::NotFound {
                resource: "transaction",
                ..
            }
        ));

        let supply = supply_snapshot(&indexer, &NetworkProfile::pilot()).unwrap();
        assert_eq!(supply.tip_hash, tip.hash);
        assert_eq!(supply.profile, "helm-revised-pilot-v1");
        assert_eq!(supply.cumulative_work, tip.cumulative_work.to_string());
        assert_eq!(supply.initial_supply, "1000000");
        assert_eq!(supply.locked_supply, "950000");
        assert_eq!(supply.outside_pool, "50000");
        assert_eq!(supply.historical_available_supply, "70000");
        assert_eq!(supply.tip_solved_difficulty, 13);
        assert_eq!(supply.tip_announced_difficulty, 15);

        let genesis_settlement = {
            let genesis_tx = Transaction::new(
                vec![],
                vec![Output::new_v0(
                    1_000_000,
                    &NetworkProfile::pilot().initial_mask,
                    &[0; 32],
                )],
            );
            let mut indexer = indexer;
            indexer.tx_blocks.insert(genesis_tx.hash(), [10; 32]);
            transaction_settlement(&indexer, &StubMempool::default(), genesis_tx.hash()).unwrap()
        };
        assert!(genesis_settlement.canonical);
        assert_eq!(genesis_settlement.confirmations, 3);
        assert_eq!(
            genesis_settlement.credited_work,
            tip.cumulative_work.to_string()
        );
        assert_eq!(genesis_settlement.included_height, Some(0));
    }

    #[test]
    fn accept_block_checks_vsize_limit_before_hashing_and_parent_lookup() {
        let genesis = metadata([10; 32], [0; 32], 0);
        let mut indexer = MockIndexer::default();
        indexer.metadata.insert(genesis.hash, genesis.clone());
        indexer.tip = Some(genesis.hash);
        let config = Config {
            network_name: "test".into(),
            ..Config::default()
        };
        let mut node = HelmNode::new(config, indexer, StubMempool::default());

        let at_limit = block_with_vsize(MAX_BLOCK_SIZE);
        match node.accept_block(&at_limit) {
            Err(RpcError::MissingParent(parent)) => assert_eq!(parent, [0xEE; 32]),
            other => panic!("expected the unknown parent rejection, got {other:?}"),
        }

        let above_limit = block_with_vsize(MAX_BLOCK_SIZE + 1);
        match node.accept_block(&above_limit) {
            Err(RpcError::BadRequest(message)) => assert!(
                message.contains("exceeds maximum allowed block size"),
                "unexpected error: {message}"
            ),
            other => panic!("expected oversized block rejection, got {other:?}"),
        }
    }
}
