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

/// An overview of the current state for the node.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodeInfo {
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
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
    /// The public key of the node.
    pub public_key: PublicKey,
    /// The list of connected peers.
    pub peers: Vec<String>,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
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

/// Request to fund an m-of-n multisig policy output.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultisigCreateRequest {
    /// Number of signatures required.
    pub threshold: u8,
    #[serde(
        serialize_with = "serialize_hashes_to_hex",
        deserialize_with = "deserialize_hashes_from_hex"
    )]
    /// Public keys taking part in the policy.
    pub keys: Vec<PublicKey>,
    /// Amount to lock in the policy output.
    pub amount: u64,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// Secret key funding the transaction.
    pub secret_key: SecretKey,
}

/// Policy, inputs, and outputs shared by multisig signing and aggregation.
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

/// Request to sign a multisig spend with one policy key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultisigSignRequest {
    /// The transaction to sign.
    #[serde(flatten)]
    pub spend: MultisigSpend,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// Secret key of one signer in the policy.
    pub secret_key: SecretKey,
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
            address: *policy.script_output(0).address(),
            inputs,
            outputs,
            sighash,
        }
    }
}

impl From<helm_core::multisig::SpendPlan> for MultisigPlan {
    fn from(plan: helm_core::multisig::SpendPlan) -> Self {
        Self::new(&plan.policy, plan.inputs, plan.outputs, plan.sighash)
    }
}

/// One signer's authorization for a multisig spend.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultisigSignedSpend {
    /// The exact transaction plan that was signed.
    pub plan: MultisigPlan,
    /// The indexed signature to pass to the aggregation step.
    pub signature: MultisigSignature,
}

/// A broadcast multisig transaction together with its plan.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultisigReceipt {
    /// The transaction plan.
    pub plan: MultisigPlan,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// Hash of the broadcast transaction.
    pub transaction_hash: TransactionHash,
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
    /// Return basic network info (tip hash, height, available supply).
    GetNetworkInfo,

    /// Return confirmations for a given transaction hash.
    GetConfirmations { tx_hash: TransactionHash },

    /// Query UTXOs matching `Query`.
    GetOutputs { query: Query },

    /// Broadcast a raw transaction to the network.
    /// Expect a `TransactionHash` in the response on success.
    BroadcastTransaction { tx: Transaction },

    /// Broadcast a mined block to the network.
    BroadcastBlock { block: Block },

    /// Fetch a block header by its hash.
    GetBlockByHash { hash: Hash },

    /// Fetch a block header by a transaction hash.
    GetBlockByTxHash { tx_hash: TransactionHash },

    /// Fetch the transactions in the mempool.
    GetMempool,

    /// Fund an m-of-n multisig policy output and broadcast the transaction.
    CreateMultisig { request: MultisigCreateRequest },

    /// Build and sign a multisig spend with one policy key.
    SignMultisig { request: MultisigSignRequest },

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

    /// Detailed network information.
    NetworkInfo(NodeInfo),

    /// The number of confirmations for a given transaction hash.
    Confirmations(u64),

    /// A list of matched UTXOs.
    Outputs(Vec<OutputEntry>),

    /// A transaction built by the node but not broadcast.
    Transaction(Transaction),

    /// The hash of the broadcasted transaction.
    TransactionHash(TransactionHash),

    /// All transactions currently in the mempool, with their fees.
    Transactions(Vec<MempoolEntry>),

    /// The summary of a block.
    BlockSummary(BlockSummary),

    /// A multisig spend signed by one policy key.
    MultisigSignedSpend(MultisigSignedSpend),

    /// A broadcast multisig transaction and its plan.
    MultisigReceipt(MultisigReceipt),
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
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::ChannelClosed => write!(f, "RPC channel closed"),
            RpcError::LockError => write!(f, "failed to acquire internal lock"),
            RpcError::UnexpectedResponse(resp) => write!(f, "unexpected response: {:?}", resp),
            RpcError::BadRequest(err) => write!(f, "bad request: {}", err),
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

        let request = MultisigSignRequest {
            spend: details,
            secret_key: [8u8; 32],
        };
        let value = serde_json::to_value(&request).unwrap();
        assert!(value.get("spend").is_none());
        assert_eq!(value["secret_key"], const_hex::encode([8u8; 32]));
        assert_eq!(value["keys"][0], const_hex::encode([1u8; 32]));

        let decoded: MultisigSignRequest = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.secret_key, [8u8; 32]);
        assert_eq!(decoded.spend.amount, 40);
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
}
