mod behavior;
pub mod mempool;

use const_hex as hex;
use ethnum::U256;
use helm_core::{
    ledger::{Indexer, IndexerExt, Ledger, LedgerExt, OutputEntry, Query},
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
use std::collections::HashMap;
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;
use tokio::sync::mpsc;

/// Represents the synchronization state of a peer, including its advertised supply.
#[derive(Clone, Debug)]
struct PeerSyncState {
    /// The cumulative work advertised by the peer.
    cumulative_work: U256,
}

/// Represents a full node in the Eupp network.
type RpcResponder = tokio::sync::oneshot::Sender<Result<RpcResponse, RpcError>>;
type RpcRequestMessage = (RpcRequest, RpcResponder);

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

    /// Return basic node info (tip hash, height, available supply).
    pub async fn get_node_info(&self) -> Result<NodeInfo, RpcError> {
        match self.request(RpcRequest::GetNetworkInfo).await? {
            RpcResponse::NetworkInfo(info) => Ok(info),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Return confirmations for a given transaction hash.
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
    pub async fn broadcast_transaction(
        &self,
        tx: Transaction,
    ) -> Result<TransactionHash, RpcError> {
        match self
            .request(RpcRequest::BroadcastTransaction { tx })
            .await?
        {
            RpcResponse::TransactionHash(hash) => Ok(hash),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Broadcast a mined block to the network.
    pub async fn broadcast_block(&self, block: Block) -> Result<(), RpcError> {
        match self.request(RpcRequest::BroadcastBlock { block }).await? {
            RpcResponse::Ok => Ok(()),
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

    /// Build, sign, and broadcast a transaction funding a multisig policy.
    pub async fn create_multisig(
        &self,
        request: MultisigCreateRequest,
    ) -> Result<MultisigReceipt, RpcError> {
        match self.request(RpcRequest::CreateMultisig { request }).await? {
            RpcResponse::MultisigReceipt(receipt) => Ok(receipt),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Build a multisig spend and sign it with one policy key.
    pub async fn sign_multisig(
        &self,
        request: MultisigSignRequest,
    ) -> Result<MultisigSignedSpend, RpcError> {
        match self.request(RpcRequest::SignMultisig { request }).await? {
            RpcResponse::MultisigSignedSpend(signed) => Ok(signed),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }

    /// Aggregate independently created signatures into a multisig transaction.
    pub async fn spend_multisig(
        &self,
        request: MultisigSpendRequest,
    ) -> Result<Transaction, RpcError> {
        match self.request(RpcRequest::SpendMultisig { request }).await? {
            RpcResponse::Transaction(tx) => Ok(tx),
            resp => Err(RpcError::UnexpectedResponse(resp)),
        }
    }
}

fn multisig_policy(threshold: u8, keys: &[PublicKey]) -> Result<MultisigPolicy, MultisigError> {
    MultisigPolicy::new(threshold, keys.to_vec())
}

fn create_multisig(
    indexer: &impl Indexer,
    request: &MultisigCreateRequest,
) -> Result<(MultisigPlan, Transaction), MultisigError> {
    let policy = multisig_policy(request.threshold, &request.keys)?;
    let (plan, transaction) =
        helm_core::multisig::create(indexer, &policy, request.amount, &request.secret_key)?;
    Ok((plan.into(), transaction))
}

fn sign_multisig(
    indexer: &impl Indexer,
    request: &MultisigSignRequest,
) -> Result<MultisigSignedSpend, MultisigError> {
    let policy = multisig_policy(request.spend.threshold, &request.spend.keys)?;
    let plan = helm_core::multisig::prepare(
        indexer,
        &policy,
        request.spend.amount,
        &request.spend.recipient,
        &request.spend.inputs,
    )?;
    let (index, signature) = helm_core::multisig::sign(&plan, &request.secret_key)?;

    Ok(MultisigSignedSpend {
        plan: plan.into(),
        signature: MultisigSignature { index, signature },
    })
}

fn build_multisig_spend(
    indexer: &impl Indexer,
    request: &MultisigSpendRequest,
) -> Result<Transaction, MultisigError> {
    let policy = multisig_policy(request.spend.threshold, &request.spend.keys)?;
    let plan = helm_core::multisig::prepare(
        indexer,
        &policy,
        request.spend.amount,
        &request.spend.recipient,
        &request.spend.inputs,
    )?;
    let signatures: Vec<(u8, Signature)> = request
        .signatures
        .iter()
        .map(|entry| (entry.index, entry.signature))
        .collect();

    helm_core::multisig::build_spend(&plan, &signatures, request.expected_sighash)
}

fn multisig_error(error: MultisigError) -> RpcError {
    RpcError::BadRequest(error.to_string())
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

    /// A queue of block hashes that need to be fetched from peers during synchronization.
    block_fetch_queue: Vec<BlockHeader>,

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
            block_fetch_queue: Vec::new(),
            peers_sync_state: HashMap::new(),
            sync_target: Arc::new(RwLock::new(None)),
        }
    }

    /// Returns true if the node is currently syncing.
    pub fn is_syncing(&self) -> bool {
        self.sync_target.read().unwrap().is_some()
    }

    /// Returns an handle to the synchronization state of the Eupp node.
    pub fn sync_handle(&self) -> SyncHandle {
        SyncHandle(Arc::downgrade(&self.sync_target))
    }

    /// Requests the chain tip from peers and initiates synchronization if a suitable peer is found.
    fn request_chain_tip(&mut self, swarm: &mut Swarm<EuppBehaviour>, topic: gossipsub::IdentTopic)
    where
        I: Indexer,
    {
        // Exit early if its already syncing.
        if self.is_syncing() {
            debug!(
                peer_id = ?self.sync_target.read().unwrap(),
                "sync_skip_chain_tip_request_already_syncing",
            );
            return;
        }
        // Clear provisional sync target; we'll select the best peer after tip responses arrive.
        // self.sync_target.write().unwrap().take();
        if let Some((peer_id, _)) = self.find_sync_target() {
            info!(
                peer_id = %peer_id,
                "sync_target_selected",
            );
            self.initiate_sync(swarm, peer_id);
        }

        // Broadcast GetChainTip over gossipsub if there's a peer connected
        let msg = GossipMessage::GetChainTip;
        if let Err(err) = swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic.clone(), postcard::to_allocvec(&msg).unwrap())
        {
            debug!(?err, "Failed to publish GetChainTip via gossip");
        }
    }

    /// Identifies the best peer to sync with from the known peer states.
    fn find_sync_target(&self) -> Option<(PeerId, PeerSyncState)>
    where
        I: Indexer,
    {
        let idxer = self.indexer.read().ok()?;
        let local_work = idxer
            .get_last_block_metadata()
            .map(|m| m.cumulative_work)
            .unwrap_or_default();

        self.peers_sync_state
            .iter()
            .filter(|(_, state)| state.cumulative_work > local_work)
            .max_by_key(|(_, state)| state.cumulative_work)
            .map(|(peer_id, state)| (*peer_id, state.clone()))
    }

    /// Sets the node to syncing state and sends the initial GetBlocksHash request.
    fn initiate_sync(&mut self, swarm: &mut Swarm<EuppBehaviour>, peer_id: PeerId)
    where
        I: Indexer,
    {
        *self.sync_target.write().unwrap() = Some(peer_id);
        let idxer = self.indexer.read().unwrap();
        let to = idxer.get_last_block_metadata().map(|meta| meta.hash);

        info!(
            peer_id = %peer_id,
            local_tip = ?to.map(hex::encode),
            "sync_start",
        );

        let request_id = swarm
            .behaviour_mut()
            .sync
            .send_request(&peer_id, SyncRequest::GetBlockHeaders { from: None, to });
        debug!(
            peer_id = %peer_id,
            request_id = %request_id,
            to = ?to.map(hex::encode),
            "send_get_block_headers",
        );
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
        match msg {
            GossipMessage::Transaction(tx) => {
                let mut mp = self.mempool.write().unwrap();
                let idxer = self.indexer.read().unwrap();
                let tx_hash = tx.hash();

                match mp.add(tx, &*idxer) {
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
            GossipMessage::NewBlock(block) => {
                if !self.is_syncing() {
                    let added_res;
                    {
                        let mut idxer = self.indexer.write().unwrap();
                        added_res = idxer.add_block(&block);
                    }

                    match added_res {
                        Ok(_) => {
                            info!(
                                block_hash = %hex::encode(block.header().hash()),
                                peer_id = ?message.source,
                                "gossip_block_received",
                            );
                        }
                        Err(err) => {
                            error!(
                                block_hash = %hex::encode(block.header().hash()),
                                peer_id = ?message.source,
                                error = ?err,
                                "gossip_block_rejected",
                            );
                        }
                    }
                }
            }
            GossipMessage::GetChainTip => {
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
                            hash: meta.hash,
                            cumulative_work: meta.cumulative_work,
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
            } => {
                if let Some(source) = message.source {
                    info!(
                        peer_id = %source,
                        hash = %hex::encode(hash),
                        cumulative_work = ?cumulative_work,
                        "gossip_chain_tip_received",
                    );
                    self.peers_sync_state
                        .insert(source, PeerSyncState { cumulative_work });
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
                // Ask peers to advertise their chain tip via gossip.
                let msg = GossipMessage::GetChainTip;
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
            request_response::Event::Message { peer, message, .. } => {
                match message {
                    request_response::Message::Request {
                        request, channel, ..
                    } => match request {
                        SyncRequest::GetBlockHeaders { from, to } => {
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
                                match swarm
                                    .behaviour_mut()
                                    .sync
                                    .send_response(channel, SyncResponse::BlockHeaders(headers))
                                {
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
                        SyncRequest::GetBlocks { from, to } => {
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
                                        .unwrap_or_default(); // The hash of a non-existent block in the index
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
                                    match swarm
                                        .behaviour_mut()
                                        .sync
                                        .send_response(channel, SyncResponse::Blocks(blocks))
                                    {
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
                    },
                    request_response::Message::Response { response, .. } => match response {
                        SyncResponse::BlockHeaders(headers) => {
                            debug!(
                                peer_id = %peer,
                                headers_len = headers.len(),
                                "recv_block_headers",
                            );
                            if headers.len() <= 1 {
                                info!(peer_id = %peer, "sync_complete");
                                *self.sync_target.write().unwrap() = None;
                                return;
                            }
                            let from = headers.first().map(|h| h.hash()).map(hex::encode).unwrap();
                            let to = headers.last().map(|h| h.hash()).map(hex::encode).unwrap();
                            self.block_fetch_queue = headers;
                            // This will start the block fetch process
                            let request_id = swarm.behaviour_mut().sync.send_request(
                                &peer,
                                SyncRequest::GetBlocks {
                                    from: Some([0; 32]),
                                    to: None,
                                },
                            );
                            info!(
                                peer_id = %peer,
                                request_id = %request_id,
                                from = %from,
                                to = %to,
                                "send_get_blocks_initial",
                            );
                        }
                        SyncResponse::Blocks(blocks) => {
                            let sync_peer = *self.sync_target.read().unwrap();
                            match sync_peer {
                                Some(peer) => {
                                    debug!(
                                        peer_id = %peer,
                                        blocks_len = blocks.len(),
                                        "recv_blocks",
                                    );
                                    let mut idxer = self.indexer.write().unwrap();
                                    for block in blocks.iter().rev() {
                                        match idxer.add_block(block) {
                                            Ok(_) => {
                                                info!(
                                                    block_hash = %hex::encode(block.header().hash()),
                                                    peer_id = %peer,
                                                    "sync_block_applied",
                                                );
                                            }
                                            Err(err) => {
                                                error!(
                                                    block_hash = %hex::encode(block.header().hash()),
                                                    peer_id = %peer,
                                                    error = ?err,
                                                    "sync_block_apply_failed",
                                                );
                                                *self.sync_target.write().unwrap() = None;
                                                error!(peer_id = %peer, "sync_aborted");
                                                return;
                                            }
                                        }
                                    }
                                    // If there are no pending blocks, send a request to continue syncing
                                    if self.block_fetch_queue.is_empty() {
                                        let to = blocks.first().map(|block| block.header().hash());
                                        let request_id = swarm.behaviour_mut().sync.send_request(
                                            &peer,
                                            SyncRequest::GetBlockHeaders { from: None, to },
                                        );
                                        debug!(
                                            peer_id = %peer,
                                            request_id = %request_id,
                                            "send_get_block_headers_continue",
                                        );
                                        return;
                                    }
                                    // If there are pending blocks, send request the next chunk
                                    if let Some(chunk) = self
                                        .block_fetch_queue
                                        .rchunks(self.config.block_chunk_size)
                                        .next()
                                    {
                                        let from = chunk.first().map(|h| h.hash());
                                        let to = chunk.last().map(|h| h.hash());
                                        let request_id = swarm.behaviour_mut().sync.send_request(
                                            &peer,
                                            SyncRequest::GetBlocks { from, to },
                                        );
                                        debug!(
                                            peer_id = %peer,
                                            request_id = %request_id,
                                            from = ?from.map(hex::encode),
                                            to = ?to.map(hex::encode),
                                            "send_get_blocks_chunk",
                                        );
                                        self.block_fetch_queue.truncate(
                                            self.block_fetch_queue
                                                .len()
                                                .saturating_sub(self.config.block_chunk_size),
                                        );
                                    }
                                }
                                None => error!("sync_no_peer"),
                            }
                        }
                    },
                }
            }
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
            }
        }
    }

    /// Adds a transaction to the mempool, gossips it, and returns its hash.
    async fn broadcast_transaction(
        &mut self,
        tx: Transaction,
        swarm: &mut Swarm<EuppBehaviour>,
        topic: &gossipsub::IdentTopic,
    ) -> Result<TransactionHash, RpcError>
    where
        I: Indexer,
    {
        let tx_hash = tx.hash();
        // Keep the lock order consistent with block processing
        // (indexer first, then mempool) to avoid deadlocks.
        let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
        let mut mempool = self.mempool.write().map_err(|_| RpcError::LockError)?;
        match mempool.add(tx.clone(), &*idxer) {
            Ok(_) => {
                let msg = GossipMessage::Transaction(tx);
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
                    "rpc_broadcast_tx_accepted",
                );
                Ok(tx_hash)
            }
            Err(err) => {
                debug!(
                    tx_hash = %hex::encode(tx_hash),
                    error = ?err,
                    "rpc_broadcast_tx_rejected",
                );
                Err(RpcError::BadRequest(err.to_string()))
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
        I: Indexer,
    {
        match request {
            RpcRequest::GetBlockByHash { hash: block_hash } => {
                debug!(
                    block_hash = %hex::encode(block_hash),
                    "rpc_get_block_by_hash",
                );
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let block_metadata = idxer.get_block_metadata(&block_hash).ok_or_else(|| {
                    RpcError::BadRequest("Block not found for the given hash".into())
                })?;
                Ok(RpcResponse::BlockSummary(block_metadata.into()))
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
                let info = idxer
                    .get_last_block_metadata()
                    .map(|meta| NodeInfo {
                        tip_hash: meta.hash,
                        tip_height: meta.height as u64,
                        public_key: self.config.public_key(),
                        available_supply: meta.available_supply,
                        peers: swarm
                            .connected_peers()
                            .map(|peer_id| peer_id.to_base58())
                            .collect(),
                        cummulative_difficulty: meta.cumulative_work.to_le_bytes(),
                    })
                    .unwrap_or_default();

                Ok(RpcResponse::NetworkInfo(info))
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
                    (Some(tip), Some(block_hash)) => {
                        let block_metadata = idxer.get_block_metadata(&block_hash).unwrap();
                        tip.height.saturating_sub(block_metadata.height) as u64
                    }
                    _ => 0u64,
                };
                Ok(RpcResponse::Confirmations(confirmations))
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
                let mempool = mp
                    .get_transactions()
                    .map(|tx| MempoolEntry {
                        fee: tx.fee(&*idxer),
                        transaction: tx.into_owned(),
                    })
                    .collect();
                Ok(RpcResponse::Transactions(mempool))
            }
            RpcRequest::BroadcastBlock { block } => {
                let block_hash = hex::encode(block.header().hash());
                debug!(
                    %block_hash,
                    "rpc_broadcast_block_received",
                );
                let mut indexer = self.indexer.write().map_err(|_| RpcError::LockError)?;
                match indexer.add_block(&block) {
                    Ok(_) => {
                        info!(
                            %block_hash,
                            "rpc_broadcast_block_accepted",
                        );

                        // Remove transactions included in the block from the mempool
                        let mut mp = self.mempool.write().unwrap();
                        let added_tx_hashes = block.transactions.iter().map(Transaction::hash);
                        mp.remove_transactions(added_tx_hashes);

                        // Broadcast new block via gossip
                        let msg = GossipMessage::NewBlock(block);
                        if let Err(err) = swarm
                            .behaviour_mut()
                            .gossipsub
                            .publish(topic.clone(), postcard::to_allocvec(&msg).unwrap())
                        {
                            debug!(
                                %block_hash,
                                error = ?err,
                                "gossip_block_publish_failed",
                            );
                        }
                        Ok(RpcResponse::Ok)
                    }
                    Err(err) => {
                        // Clear mempool on other errors and log
                        self.mempool.write().unwrap().clear();
                        error!(
                            %block_hash,
                            error = ?err,
                            "rpc_broadcast_block_failed",
                        );
                        Err(RpcError::BadRequest(err.to_string()))
                    }
                }
            }
            RpcRequest::BroadcastTransaction { tx } => {
                let transaction_hash = self.broadcast_transaction(tx, swarm, &topic).await?;
                Ok(RpcResponse::TransactionHash(transaction_hash))
            }
            RpcRequest::CreateMultisig { request } => {
                debug!("rpc_create_multisig");
                let (plan, tx) = {
                    let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                    create_multisig(&*idxer, &request).map_err(multisig_error)?
                };
                let transaction_hash = self.broadcast_transaction(tx, swarm, &topic).await?;
                Ok(RpcResponse::MultisigReceipt(MultisigReceipt {
                    plan,
                    transaction_hash,
                }))
            }
            RpcRequest::SignMultisig { request } => {
                debug!("rpc_sign_multisig");
                let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                let signed = sign_multisig(&*idxer, &request).map_err(multisig_error)?;
                Ok(RpcResponse::MultisigSignedSpend(signed))
            }
            RpcRequest::SpendMultisig { request } => {
                debug!("rpc_spend_multisig");
                let tx = {
                    let idxer = self.indexer.read().map_err(|_| RpcError::LockError)?;
                    build_multisig_spend(&*idxer, &request).map_err(multisig_error)?
                };
                Ok(RpcResponse::Transaction(tx))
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
        let mut swarm = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                Default::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )?
            .with_behaviour(|key| {
                let gossip_config = gossipsub::ConfigBuilder::default().build()?;
                Ok(EuppBehaviour {
                    gossipsub: gossipsub::Behaviour::new(
                        gossipsub::MessageAuthenticity::Signed(key.clone()),
                        gossip_config,
                    )?,
                    mdns: mdns::tokio::Behaviour::new(
                        mdns::Config::default(),
                        key.public().to_peer_id(),
                    )?,
                    sync: request_response::cbor::Behaviour::new(
                        [(StreamProtocol::new("/helm/sync/1"), ProtocolSupport::Full)],
                        request_response::Config::default(),
                    ),
                })
            })?
            .build();

        let topic = gossipsub::IdentTopic::new(self.config.network_name());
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
                        self.handle_mdns_event(event, &mut swarm, topic.clone());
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
