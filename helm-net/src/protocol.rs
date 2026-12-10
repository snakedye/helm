//! Network protocol types used by the P2P layer.
//!
//! This module defines the wire-level message types exchanged between peers:
//! - Gossip messages (gossipsub): broadcast transactions, new blocks and chain-tip
//!   advertisements.
//! - Sync requests/responses: request and deliver block chunks and block headers
//!   during chain sync.
//! - RPC requests/responses: direct peer-to-peer RPCs for queries such as fetching
//!   network info, UTXOs, mempool contents, broadcasting transactions/blocks, and
//!   fetching block summaries.

use ethnum::U256;
use helm_core::{
    ledger::{BlockMetadata, OutputEntry, Query},
    *,
};
use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use utoipa::ToSchema;

fn zero_hash() -> Hash {
    [0u8; 32]
}

/// Hex decode a single 32-byte hash, accepting an optional `0x` prefix.
pub fn deserialize_hash_hex<'de, D>(deserializer: D) -> Result<Hash, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    const_hex::decode_to_array(value.trim_start_matches("0x")).map_err(serde::de::Error::custom)
}

/// Hex decode a list of 32-byte hashes, each accepting an optional `0x` prefix.
pub fn deserialize_hashes_from_hex_prefixed<'de, D>(deserializer: D) -> Result<Vec<Hash>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .map(|value| {
            const_hex::decode_to_array(value.trim_start_matches("0x"))
                .map_err(serde::de::Error::custom)
        })
        .collect()
}

/// Lifecycle state of a transaction relative to the chain tip and mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum TxStatus {
    Pending,
    Confirmed,
    Orphaned,
    Unknown,
}

/// Input selection order used when planning a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum SelectionStrategy {
    LargestFirst,
    SmallestFirst,
    All,
}

impl Default for SelectionStrategy {
    fn default() -> Self {
        Self::LargestFirst
    }
}

/// Status of a transaction, including the block that contains it when known.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct TransactionStatus {
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_hash_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    pub tx_hash: TransactionHash,
    pub status: TxStatus,
    pub confirmations: u64,
    #[serde(
        default,
        serialize_with = "serialize_opt_hex",
        deserialize_with = "deserialize_opt_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = Option<String>))]
    pub block_hash: Option<Hash>,
    pub height: Option<u32>,
    pub fee: Option<u64>,
    pub vsize: Option<u64>,
}

/// A transaction together with its status.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct TransactionDetails {
    #[cfg_attr(feature = "schema", schema(value_type = Object))]
    pub transaction: Transaction,
    pub status: TransactionStatus,
}

/// One output shape shared by UTXO listings, transaction outputs, and plan
/// inputs. V0 outputs are never returned by wallet listings; V1/V2/V3 are.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct WalletOutputEntry {
    #[cfg_attr(feature = "schema", schema(value_type = Object))]
    pub id: OutputId,
    #[cfg_attr(feature = "schema", schema(value_type = Object))]
    pub output: Output,
    pub spent_in_mempool: bool,
    pub pending: bool,
}

/// One recipient payment in a transaction plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct Payment {
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_hash_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    pub address: Hash,
    pub amount: u64,
    #[serde(
        default = "zero_hash",
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_hash_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    pub data: Hash,
}

/// Request to derive a V1 address from a public key and associated data.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct DeriveAddressRequest {
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_hash_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    pub public_key: PublicKey,
    #[serde(
        default = "zero_hash",
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_hash_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    pub data: Hash,
}

/// Derived address and the output version it is valid for.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct DeriveAddressResponse {
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_hash_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    pub address: Hash,
    pub version: u8,
}

/// One input outpoint for a sighash request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct SighashInput {
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_hash_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    pub tx_hash: TransactionHash,
    pub index: u8,
}

/// Request to compute a sighash over inputs and outputs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct SighashRequest {
    pub inputs: Vec<SighashInput>,
    #[cfg_attr(feature = "schema", schema(value_type = Vec<Object>))]
    pub outputs: Vec<Output>,
}

/// Computed sighash digest.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct SighashResponse {
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_hash_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    pub sighash: Hash,
}

/// Request to plan a V1 transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct TransactionPlanRequest {
    #[serde(
        default,
        serialize_with = "serialize_hashes_to_hex",
        deserialize_with = "deserialize_hashes_from_hex_prefixed"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = Vec<String>))]
    pub from_addresses: Vec<Hash>,
    pub recipients: Vec<Payment>,
    #[serde(
        default,
        serialize_with = "serialize_opt_hex",
        deserialize_with = "deserialize_opt_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = Option<String>))]
    pub change_address: Option<Hash>,
    #[serde(default)]
    #[cfg_attr(feature = "schema", schema(value_type = Vec<Object>))]
    pub inputs: Vec<OutputId>,
    /// Omitted means "use the node's current suggested fee rate".
    #[serde(default)]
    pub fee_rate: Option<f64>,
    #[serde(default)]
    pub strategy: SelectionStrategy,
}

/// An unsigned transaction plan built by the node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct TransactionPlan {
    #[cfg_attr(feature = "schema", schema(value_type = Vec<Object>))]
    pub inputs: Vec<WalletOutputEntry>,
    #[cfg_attr(feature = "schema", schema(value_type = Vec<Object>))]
    pub outputs: Vec<Output>,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_hash_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    pub sighash: Hash,
    pub fee: u64,
    pub vsize: u64,
    pub total_input: u64,
    pub change: u64,
}

/// Result of validating a transaction without broadcasting it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct ValidationResult {
    /// Always `true` for a `200`; invalid transactions return `422`.
    pub valid: bool,
    pub fee: u64,
    pub vsize: u64,
    #[serde(
        default,
        serialize_with = "serialize_hashes_to_hex",
        deserialize_with = "deserialize_hashes_from_hex_prefixed"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = Vec<String>))]
    pub conflicts: Vec<TransactionHash>,
}

/// Fee statistics derived from the current mempool.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct FeeEstimate {
    pub mempool_size: usize,
    pub mempool_vsize: u64,
    pub min_fee_rate: f64,
    pub median_fee_rate: f64,
    pub max_fee_rate: f64,
    pub suggested_fee_rate: f64,
    pub suggested_fee: Option<u64>,
}

/// Aggregate mempool statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct MempoolStats {
    pub count: usize,
    pub total_vsize: u64,
    pub total_fees: u64,
}

/// Balance and unspent-output counts for one address.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct AddressSummary {
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_hash_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    pub address: Hash,
    pub balance: u64,
    pub spendable_balance: u64,
    pub utxo_count: usize,
    pub pending_spend_count: usize,
}

/// Request to dial a peer by multiaddr.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct DialPeerRequest {
    pub multiaddr: String,
}

/// The result of adding a transaction to the mempool.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct AddOutcome {
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_hash_hex"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    pub hash: TransactionHash,
    pub fee: u64,
    pub vsize: u64,
    #[serde(
        serialize_with = "serialize_hashes_to_hex",
        deserialize_with = "deserialize_hashes_from_hex_prefixed"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = Vec<String>))]
    pub replaced: Vec<TransactionHash>,
}

/// Operational status of the node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    /// The node is serving requests normally.
    #[default]
    Ok,
    /// The node is quarantined pending a reindex.
    Quarantined,
}

/// An overview of the current state and health of the node.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(ToSchema))]
pub struct NodeInfo {
    /// Operational status of the node.
    pub status: NodeStatus,
    /// Whether the node is currently syncing.
    pub syncing: bool,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    /// The hash of the current tip block.
    pub tip_hash: Hash,
    /// The height of the current tip block.
    pub tip_height: u64,
    /// The currently available supply of coins.
    pub available_supply: u64,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    /// The public key of the node.
    pub public_key: PublicKey,
    /// The list of connected peers.
    pub peers: Vec<String>,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    #[cfg_attr(feature = "schema", schema(value_type = String))]
    /// The cummulative difficulty of the blockchain in the amount of bits used.
    pub cummulative_difficulty: [u8; 32],
}

/// The block summary is a lightweight representation of a block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockSummary {
    /// The block's version
    pub version: u8,

    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// The unique identifier of this block
    pub hash: Hash,

    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// Pointer to the parent for traversing the tree
    pub prev_block_hash: Hash,

    /// The vertical position in the chain (Genesis = 0)
    pub height: u32,

    /// The MAS Metric: Sum of all rewards from Genesis to this block.
    pub available_supply: u64,

    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// The hash of the mining transaction.
    pub lead_tx_hash: Hash,

    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// The merkle root of the transaction tree.
    pub merkle_root: Hash,
}

impl<T: AsRef<BlockMetadata>> From<T> for BlockSummary {
    fn from(value: T) -> Self {
        let metadata = value.as_ref();
        Self {
            version: metadata.version.inner(),
            hash: metadata.hash,
            prev_block_hash: metadata.prev_block_hash,
            lead_tx_hash: metadata.lead_output.tx_hash,
            height: metadata.height,
            available_supply: metadata.available_supply,
            merkle_root: metadata.merkle_root,
        }
    }
}

/// A mempool transaction together with the fee it pays.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MempoolEntry {
    /// The transaction waiting in the mempool.
    pub transaction: Transaction,
    /// The fee paid by the transaction.
    pub fee: u64,
}

/// A signature entry for a multisig witness.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultisigSignature {
    /// One-based index of the signing key in the sorted policy.
    pub index: u8,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// The Ed25519 signature over the transaction sighash.
    pub signature: Signature,
}

/// Policy, inputs, and outputs shared by multisig planning and aggregation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultisigSpend {
    /// Number of signatures required.
    pub threshold: u8,
    #[serde(
        serialize_with = "serialize_hashes_to_hex",
        deserialize_with = "deserialize_hashes_from_hex"
    )]
    /// Public keys taking part in the policy.
    pub keys: Vec<PublicKey>,
    /// Amount to send to the recipient.
    pub amount: u64,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// Recipient address (commitment hash).
    pub recipient: Hash,
    #[serde(default)]
    /// Optional inputs to pin. When empty the node selects every policy UTXO.
    pub inputs: Vec<OutputId>,
}

/// Request to aggregate signatures into a multisig spend.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultisigSpendRequest {
    /// The transaction authorized by the signatures.
    #[serde(flatten)]
    pub spend: MultisigSpend,
    #[serde(default)]
    /// Independently created signatures, one per required signer.
    pub signatures: Vec<MultisigSignature>,
    #[serde(
        default,
        serialize_with = "serialize_opt_hex",
        deserialize_with = "deserialize_opt_hex"
    )]
    /// Digest the signers used. The node rejects a mismatch before building.
    pub expected_sighash: Option<Hash>,
}

/// A multisig transaction plan built by the node.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultisigPlan {
    /// Number of signatures required.
    pub threshold: u8,
    #[serde(
        serialize_with = "serialize_hashes_to_hex",
        deserialize_with = "deserialize_hashes_from_hex"
    )]
    /// Sorted public keys with their one-based positions.
    pub keys: Vec<PublicKey>,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// Address (commitment) of the policy.
    pub address: Hash,
    /// Inputs selected for the transaction.
    pub inputs: Vec<OutputEntry>,
    /// Outputs the transaction will create.
    pub outputs: Vec<Output>,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// Sighash the inputs were signed against.
    pub sighash: Hash,
}

impl MultisigPlan {
    /// Builds a plan for `policy` from its selected inputs, outputs, and sighash.
    pub fn new(
        policy: &MultisigPolicy,
        inputs: Vec<OutputEntry>,
        outputs: Vec<Output>,
        sighash: Hash,
    ) -> Self {
        Self {
            threshold: policy.threshold(),
            keys: policy.keys().to_vec(),
            address: policy.address(),
            inputs,
            outputs,
            sighash,
        }
    }
}

impl From<helm_core::multisig::SpendPlan> for MultisigPlan {
    fn from(plan: helm_core::multisig::SpendPlan) -> Self {
        let (policy, inputs, outputs, sighash) = plan.into_parts();
        Self::new(&policy, inputs, outputs, sighash)
    }
}

fn serialize_opt_hex<S>(value: &Option<Hash>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match value {
        Some(value) => serializer.serialize_some(&const_hex::encode(value)),
        None => serializer.serialize_none(),
    }
}

fn deserialize_opt_hex<'de, D>(deserializer: D) -> Result<Option<Hash>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    value
        .map(|value| {
            const_hex::decode_to_array(value.trim_start_matches("0x"))
                .map_err(serde::de::Error::custom)
        })
        .transpose()
}

/// Messages broadcast over gossipsub for all peers to see.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum GossipMessage {
    /// Broadcast a transaction to peers.
    Transaction(Transaction),

    /// A new block has been mined.
    NewBlock(Block),

    /// Broadcast a request asking peers to advertise their current chain tip.
    /// Nodes receiving this message should respond by publishing a `ChainTip`
    /// message over gossipsub (not via request-response).
    GetChainTip,

    /// Advertise the peer's current chain tip: latest block hash and difficulty.
    ChainTip { hash: Hash, cumulative_work: U256 },
}

/// Requests sent directly to a peer for synchronization purposes.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum SyncRequest {
    /// Request a chunk of blocks in a given range.
    GetBlocks {
        from: Option<Hash>,
        to: Option<Hash>,
    },

    /// Request the header of blocks in a given range.
    GetBlockHeaders {
        from: Option<Hash>,
        to: Option<Hash>,
    },
}

/// Responses sent directly back to a peer for a [`SyncRequest`].
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum SyncResponse {
    /// A chunk of blocks in response to `GetBlocks`.
    Blocks(Vec<Block>),

    /// A chunk of block headers in response to `GetBlockHeaders`.
    BlockHeaders(Vec<BlockHeader>),
}

/// RPC requests sent directly to a peer.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum RpcRequest {
    /// Return node state and health (tip, supply, peers, reindex flag).
    GetNetworkInfo,

    /// Return the number of confirmations for a given transaction hash.
    ///
    /// The block containing the transaction counts as the first confirmation,
    /// so a transaction in the tip block has one confirmation. The response is
    /// `0` only when the transaction is not in a known block.
    GetConfirmations { tx_hash: TransactionHash },

    /// Return a transaction and its status.
    GetTransaction { tx_hash: TransactionHash },

    /// Return only the status of a transaction.
    GetTransactionStatus { tx_hash: TransactionHash },

    /// Return the unspent outputs of a transaction.
    GetTransactionOutputs { tx_hash: TransactionHash },

    /// Query UTXOs matching `Query`.
    GetOutputs { query: Query },

    /// Broadcast a raw transaction to the network.
    BroadcastTransaction { tx: Transaction },

    /// Broadcast a mined block to the network.
    BroadcastBlock { block: Block },

    /// Fetch a block header by its hash.
    GetBlockByHash { hash: Hash },

    /// Fetch the latest block summary.
    GetLatestBlock,

    /// Fetch a block header by a transaction hash.
    GetBlockByTxHash { tx_hash: TransactionHash },

    /// Fetch a single mempool entry by transaction hash.
    GetMempoolEntry { tx_hash: TransactionHash },

    /// Fetch the transactions in the mempool.
    GetMempool,

    /// Validate a transaction without adding it to the mempool.
    ValidateTransaction { tx: Transaction },

    /// Build an unsigned transaction plan.
    PlanTransaction { request: TransactionPlanRequest },

    /// Return fee statistics derived from the mempool.
    GetFeeEstimate { tx_vsize: Option<u64> },

    /// Return aggregate mempool statistics.
    GetMempoolStats,

    /// Return the balance summary for an address.
    GetAddressSummary { address: Hash },

    /// Return every V1/V2/V3 UTXO for an address.
    GetAddressUtxos { address: Hash, min_amount: u64 },

    /// Build an unsigned multisig spend plan for local signing.
    PlanMultisig { request: MultisigSpend },

    /// Aggregate independently created signatures into a multisig spend.
    SpendMultisig { request: MultisigSpendRequest },

    /// Dial a remote peer by multiaddr.
    Dial { remote_multiaddr: String },
}

/// RPC responses for [`RpcRequest`].
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum RpcResponse {
    /// Success.
    Ok,

    /// Detailed node state and health.
    NetworkInfo(NodeInfo),

    /// The number of confirmations for a given transaction hash, counting the
    /// containing block, or `0` when the transaction is not in a known block.
    Confirmations(u64),

    /// A transaction with its status.
    TransactionDetails(TransactionDetails),

    /// The status of a transaction.
    TransactionStatus(TransactionStatus),

    /// A list of outputs belonging to a transaction.
    TxOutputs(Vec<WalletOutputEntry>),

    /// A list of matched UTXOs.
    Outputs(Vec<OutputEntry>),

    /// A transaction built by the node but not broadcast.
    Transaction(Transaction),

    /// A single mempool entry.
    MempoolEntry(MempoolEntry),

    /// All transactions currently in the mempool, with their fees.
    Transactions(Vec<MempoolEntry>),

    /// The summary of a block.
    BlockSummary(BlockSummary),

    /// The latest block summary.
    LatestBlock(BlockSummary),

    /// The result of validating a transaction.
    Validation(ValidationResult),

    /// An unsigned transaction plan.
    TransactionPlan(TransactionPlan),

    /// Fee statistics.
    FeeEstimate(FeeEstimate),

    /// Aggregate mempool statistics.
    MempoolStats(MempoolStats),

    /// Balance summary for an address.
    AddressSummary(AddressSummary),

    /// UTXOs for an address.
    Utxos(Vec<WalletOutputEntry>),

    /// The result of accepting a broadcast transaction.
    TransactionAccepted(AddOutcome),

    /// An unsigned multisig spend plan.
    MultisigPlan(MultisigPlan),
}

/// Error returned by a request made with [`crate::RpcClient`].
#[derive(Debug)]
pub enum RpcError {
    /// The internal channel is closed (node shut down or receiver dropped).
    ChannelClosed,
    /// A shared lock (e.g. ledger or mempool) could not be acquired.
    LockError,
    /// Unexpected response from the RPC server.
    UnexpectedResponse(RpcResponse),
    /// The request was malformed.
    BadRequest(String),
    /// A hex path parameter was malformed.
    InvalidPath(String),
    /// A named resource was not found.
    NotFound { resource: &'static str, id: String },
    /// The transaction is already in the mempool.
    DuplicateTransaction(TransactionHash),
    /// A conflicting mempool spend at an equal or lower fee rate.
    Conflict { spent_by: TransactionHash },
    /// A pinned output is already spent on-chain or in the mempool.
    OutputSpent(OutputId),
    /// A spent-vs-invalid-index ambiguity with no block body available.
    OutputIndeterminate(OutputId),
    /// Transaction verification or policy rejected the transaction.
    InvalidTransaction(String),
    /// A plan cannot reach its target.
    InsufficientFunds { available: u64, required: u64 },
    /// A plan exceeds the input cap.
    TooManyInputs { count: usize },
    /// A plan exceeds the output cap.
    TooManyOutputs { count: usize },
    /// A pinned output is not a V1 output.
    UnsupportedInputVersion(OutputId),
    /// A body-dependent endpoint was called on a pruned node.
    FullStoreRequired,
    /// A full node's block file does not contain the requested body.
    BlockBodyUnavailable,
    /// The node is quarantined and requires a reindex.
    NodeRequiresReindex,
    /// A canonicality walk exceeded the confirmation cap.
    StatusWalkTooLong,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::ChannelClosed => write!(f, "RPC channel closed"),
            RpcError::LockError => write!(f, "failed to acquire internal lock"),
            RpcError::UnexpectedResponse(resp) => write!(f, "unexpected response: {:?}", resp),
            RpcError::BadRequest(err) => write!(f, "bad request: {}", err),
            RpcError::InvalidPath(err) => write!(f, "invalid path: {}", err),
            RpcError::NotFound { resource, id } => write!(f, "{} not found: {}", resource, id),
            RpcError::DuplicateTransaction(hash) => {
                write!(
                    f,
                    "transaction already in mempool: {}",
                    const_hex::encode(hash)
                )
            }
            RpcError::Conflict { spent_by } => {
                write!(
                    f,
                    "conflicts with mempool transaction: {}",
                    const_hex::encode(spent_by)
                )
            }
            RpcError::OutputSpent(id) => write!(f, "output already spent: {}", id),
            RpcError::OutputIndeterminate(id) => {
                write!(f, "cannot determine whether output is spent: {}", id)
            }
            RpcError::InvalidTransaction(msg) => write!(f, "invalid transaction: {}", msg),
            RpcError::InsufficientFunds {
                available,
                required,
            } => write!(f, "available {}, required {}", available, required),
            RpcError::TooManyInputs { count } => {
                write!(f, "too many inputs: {} (max 255)", count)
            }
            RpcError::TooManyOutputs { count } => {
                write!(f, "too many outputs: {} (max 255)", count)
            }
            RpcError::UnsupportedInputVersion(id) => {
                write!(f, "unsupported input version for {}", id)
            }
            RpcError::FullStoreRequired => write!(f, "a full block store is required"),
            RpcError::BlockBodyUnavailable => write!(f, "block body unavailable"),
            RpcError::NodeRequiresReindex => {
                write!(
                    f,
                    "node requires reindex; delete the index database and restart"
                )
            }
            RpcError::StatusWalkTooLong => write!(f, "canonicality walk exceeded the cap"),
        }
    }
}

impl std::error::Error for RpcError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multisig_requests_use_hex_on_the_wire() {
        let details = MultisigSpend {
            threshold: 2,
            keys: vec![[1u8; 32], [2u8; 32], [3u8; 32]],
            amount: 40,
            recipient: [4u8; 32],
            inputs: vec![OutputId::new([5u8; 32], 7)],
        };
        let request = MultisigSpendRequest {
            spend: details.clone(),
            signatures: vec![MultisigSignature {
                index: 1,
                signature: [6u8; 64],
            }],
            expected_sighash: Some([7u8; 32]),
        };

        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(value["keys"][0], const_hex::encode([1u8; 32]));
        assert_eq!(value["recipient"], const_hex::encode([4u8; 32]));
        assert_eq!(value["inputs"][0]["tx_hash"], const_hex::encode([5u8; 32]));
        assert_eq!(value["inputs"][0]["index"], 7);
        assert_eq!(
            value["signatures"][0]["signature"],
            const_hex::encode([6u8; 64])
        );
        assert_eq!(value["expected_sighash"], const_hex::encode([7u8; 32]));

        let decoded: MultisigSpendRequest = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.spend.threshold, details.threshold);
        assert_eq!(decoded.spend.keys, details.keys);
        assert_eq!(decoded.spend.recipient, details.recipient);
        assert_eq!(decoded.spend.inputs, details.inputs);
        assert_eq!(decoded.signatures[0].index, 1);
        assert_eq!(decoded.signatures[0].signature, [6u8; 64]);
        assert_eq!(decoded.expected_sighash, Some([7u8; 32]));

        let value = serde_json::to_value(&details).unwrap();
        assert!(value.get("secret_key").is_none());
        assert_eq!(value["keys"][0], const_hex::encode([1u8; 32]));

        let decoded: MultisigSpend = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.amount, 40);
    }

    #[test]
    fn multisig_plan_serializes_for_the_cli() {
        let plan = MultisigPlan {
            threshold: 2,
            keys: vec![[1u8; 32], [2u8; 32]],
            address: [3u8; 32],
            inputs: vec![OutputEntry {
                id: OutputId::new([4u8; 32], 0),
                output: Output::new_v1(10, &[5u8; 32], &[0u8; 32]),
            }],
            outputs: vec![Output::to_address(5, &[6u8; 32], &[0u8; 32])],
            sighash: [7u8; 32],
        };

        let value = serde_json::to_value(&plan).unwrap();
        assert_eq!(value["address"], const_hex::encode([3u8; 32]));
        assert_eq!(value["sighash"], const_hex::encode([7u8; 32]));
        assert_eq!(value["keys"][1], const_hex::encode([2u8; 32]));
        assert!(value["inputs"][0]["output"]["amount"].is_number());

        let decoded: MultisigPlan = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.sighash, [7u8; 32]);
    }

    #[test]
    fn transaction_status_round_trips_through_hex() {
        let status = TransactionStatus {
            tx_hash: [0xab; 32],
            status: TxStatus::Confirmed,
            confirmations: 3,
            block_hash: Some([0xcd; 32]),
            height: Some(2),
            fee: None,
            vsize: Some(154),
        };

        let value = serde_json::to_value(&status).unwrap();
        assert_eq!(value["tx_hash"], const_hex::encode([0xab; 32]));
        assert_eq!(value["block_hash"], const_hex::encode([0xcd; 32]));

        let decoded: TransactionStatus = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.tx_hash, [0xab; 32]);
        assert_eq!(decoded.block_hash, Some([0xcd; 32]));
        assert_eq!(decoded.status, TxStatus::Confirmed);
    }

    #[test]
    fn enum_casing_matches_the_contract() {
        assert_eq!(
            serde_json::to_value(TxStatus::Confirmed).unwrap(),
            "confirmed"
        );
        assert_eq!(
            serde_json::to_value(SelectionStrategy::LargestFirst).unwrap(),
            "largest_first"
        );
    }

    #[test]
    fn plan_request_accepts_prefixed_addresses_and_defaults_data() {
        let value = serde_json::json!({
            "from_addresses": [format!("0x{}", const_hex::encode([1u8; 32]))],
            "recipients": [{ "address": const_hex::encode([2u8; 32]), "amount": 10 }],
            "fee_rate": 1.0,
        });

        let request: TransactionPlanRequest = serde_json::from_value(value).unwrap();
        assert_eq!(request.from_addresses, vec![[1u8; 32]]);
        assert_eq!(request.recipients[0].data, [0u8; 32]);
        assert_eq!(request.strategy, SelectionStrategy::LargestFirst);
        assert!(request.inputs.is_empty());
    }

    #[test]
    fn add_outcome_serializes_hashes_as_hex() {
        let outcome = AddOutcome {
            hash: [0xaa; 32],
            fee: 100,
            vsize: 154,
            replaced: vec![[0xbb; 32]],
        };
        let value = serde_json::to_value(&outcome).unwrap();
        assert_eq!(value["hash"], const_hex::encode([0xaa; 32]));
        assert_eq!(value["replaced"][0], const_hex::encode([0xbb; 32]));
    }
}
