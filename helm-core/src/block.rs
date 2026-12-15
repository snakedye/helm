/*!
This module defines block data structures and Merkle/header utilities.

A block contains transactions, a reference to the previous block, and a header
with metadata. Consensus validation lives in [`crate::validation`]; this module
provides the structures, size check, header hashing, Mining Root, and Merkle
roots and proofs.
*/

use std::error::Error;

use crate::{Version, transaction::TransactionError};

use super::{
    Hash, VirtualSize, deserialize_arr, serialize_to_hex,
    transaction::{Transaction, TransactionHash},
};
use blake2::{Blake2s256, Digest};
use const_hex as hex;
use serde::{Deserialize, Serialize};

/// The maximum block size in vbytes.
pub const MAX_BLOCK_SIZE: usize = 1_000_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// A block in the blockchain.
pub struct Block {
    /// The version of the block, used to indicate protocol changes.
    pub version: Version,
    /// The hash of the previous block in the blockchain.
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    pub prev_block_hash: Hash,
    /// A list of transactions included in the block.
    pub transactions: Vec<Transaction>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// The header of a block, offering an overview of the block.
pub struct BlockHeader {
    /// The version of the block, used to indicate protocol changes.
    pub version: Version,
    /// The hash of the previous block in the blockchain.
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    pub prev_block_hash: Hash,
    /// The Merkle root of the transactions in the block.
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    pub merkle_root: Hash,
}

/// Represents errors that can occur when validating blocks.
#[derive(Debug)]
pub enum BlockError {
    /// The previous block hash is invalid or not found.
    InvalidBlockHash(Hash),
    /// The parent Block is known but its required ancestor history is missing.
    MissingParentHistory,
    /// The block size exceeds the maximum allowed size.
    InvalidBlockSize(usize),
    /// The mining challenge was not solved correctly.
    ChallengeError,
    /// The Block Version is not supported by this validator.
    UnsupportedBlockVersion(u8),
    /// An error occurred in one of the block's transactions.
    TransactionError(super::transaction::TransactionError),
    /// An error occurred while indexing the block.
    Other(Box<dyn Error>),
    /// A candidate Genesis does not match the profile's pinned Genesis.
    GenesisMismatch,
    /// A second Genesis was presented to a chain that already has one.
    SecondGenesis,
    /// A Version 0 Input or Output is outside the permitted LUTXO position.
    InvalidLutxoPlacement,
    /// A Version 0 field required by the LUTXO transition has the wrong version.
    InvalidLutxoVersion,
    /// The LUTXO Input failed its fixed covenant or Sighash All signature.
    InvalidLutxoSignature,
    /// The block violates the exact Mint Pool conservation equation.
    ConservationError,
    /// The block draws more from the Mint Pool than the Reward Curve permits.
    RewardCeilingError,
    /// The successor Mask exceeds the profile's maximum Difficulty.
    MaskTooDifficult,
    /// The successor Mask increases Difficulty beyond the profile cap.
    MaskIncreaseTooLarge,
    /// Cumulative Work or a work credit cannot be represented.
    WorkOverflow,
    /// Block height would exceed the representable range.
    HeightOverflow,
}

impl PartialEq for BlockError {
    fn eq(&self, other: &Self) -> bool {
        self.to_string() == other.to_string()
    }
}

impl From<TransactionError> for BlockError {
    fn from(err: TransactionError) -> Self {
        BlockError::TransactionError(err)
    }
}

impl Error for BlockError {}

impl BlockError {
    pub fn other(err: impl std::error::Error + 'static) -> Self {
        Self::Other(Box::new(err))
    }
}

impl std::fmt::Display for BlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlockError::InvalidBlockHash(hash) => {
                write!(
                    f,
                    "Invalid block hash: {}",
                    hex::const_encode::<_, false>(hash).as_str()
                )
            }
            BlockError::MissingParentHistory => {
                write!(f, "Missing parent block history")
            }
            BlockError::InvalidBlockSize(size) => {
                write!(
                    f,
                    "{} exceeds maximum allowed block size ({} bytes)",
                    size, MAX_BLOCK_SIZE
                )
            }
            BlockError::ChallengeError => write!(f, "Mining challenge was not solved correctly"),
            BlockError::UnsupportedBlockVersion(version) => {
                write!(f, "Unsupported block version: {version}")
            }
            BlockError::TransactionError(err) => err.fmt(f),
            BlockError::Other(err) => err.fmt(f),
            BlockError::GenesisMismatch => write!(f, "Genesis block does not match pinned profile"),
            BlockError::SecondGenesis => write!(f, "Second Genesis block rejected"),
            BlockError::InvalidLutxoPlacement => write!(f, "Invalid LUTXO placement"),
            BlockError::InvalidLutxoVersion => write!(f, "Invalid LUTXO Version 0 field"),
            BlockError::InvalidLutxoSignature => write!(f, "Invalid LUTXO signature"),
            BlockError::ConservationError => write!(f, "Mint Pool conservation failed"),
            BlockError::RewardCeilingError => write!(f, "Mining Reward exceeds Reward Curve"),
            BlockError::MaskTooDifficult => write!(f, "Successor Mask is too difficult"),
            BlockError::MaskIncreaseTooLarge => {
                write!(f, "Successor Mask increases Difficulty too much")
            }
            BlockError::WorkOverflow => write!(f, "Cumulative Work overflow"),
            BlockError::HeightOverflow => write!(f, "Block height overflow"),
        }
    }
}

impl VirtualSize for Block {
    fn vsize(&self) -> usize {
        1 + self.prev_block_hash.len()
            + self.transactions.iter().map(|tx| tx.vsize()).sum::<usize>()
    }
}

impl BlockHeader {
    /// Returns the hash of the block header.
    pub fn hash(&self) -> Hash {
        let mut hasher = Blake2s256::new();

        hasher.update([self.version.inner()]);
        hasher.update(self.prev_block_hash);
        hasher.update(self.merkle_root);

        hasher.finalize().into()
    }
    /// Verifies a transaction using its Merkle proof.
    pub fn verify_transaction_with_proof(&self, proof: &[Leaf]) -> Option<()> {
        verify_proof(&self.merkle_root, proof)
    }
}

impl Block {
    /// Create a new `Block`.
    pub fn new(version: Version, prev_block_hash: Hash) -> Self {
        Self {
            version,
            prev_block_hash,
            transactions: Vec::new(),
        }
    }

    /// Returns the header of the block.
    pub fn header(&self) -> BlockHeader {
        self.header_with_root(self.merkle_root())
    }

    pub(crate) fn header_with_root(&self, merkle_root: Hash) -> BlockHeader {
        BlockHeader {
            version: self.version,
            prev_block_hash: self.prev_block_hash,
            merkle_root,
        }
    }

    /// Checks that the Block's Virtual Size does not exceed [`MAX_BLOCK_SIZE`].
    pub fn check_size(&self) -> Result<(), BlockError> {
        let vsize = self.vsize();
        if vsize > MAX_BLOCK_SIZE {
            Err(BlockError::InvalidBlockSize(vsize))
        } else {
            Ok(())
        }
    }

    /// Returns the merkle root of the transactions in the block.
    pub(crate) fn merkle_root(&self) -> TransactionHash {
        merkle_root(&self.transactions, &mut Vec::new()).1
    }

    /// Returns the nonce-blinded merkle root committed to by the proof of work.
    pub fn mining_root(&self) -> TransactionHash {
        let Some(first) = self.transactions.first() else {
            return [0; 32];
        };
        roots_with_first(&self.transactions, [first.mining_template_hash()])[0]
    }

    /// Returns the merkle proof for a given transaction hash.
    pub fn merkle_proof(&self, tx_hash: &TransactionHash) -> Option<Vec<Leaf>> {
        let mut proof = vec![Leaf::new(*tx_hash)];
        merkle_root(&self.transactions, &mut proof);
        if proof.len() > 1 { Some(proof) } else { None }
    }
}

/// A leaf node in the Merkle tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaf {
    dir: Option<Direction>,
    hash: TransactionHash,
}

/// The direction of a node in the Merkle tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Left,
    Right,
}

impl Leaf {
    fn new_with_dir(hash: TransactionHash, dir: Direction) -> Self {
        Leaf {
            hash,
            dir: Some(dir),
        }
    }
    pub fn new(hash: TransactionHash) -> Self {
        Leaf { hash, dir: None }
    }
}

fn hash_pair(left: Hash, right: Hash) -> Hash {
    Blake2s256::new()
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// Compute roots that differ only at leaf zero. All right subtrees are
/// identical for the Merkle Root and Mining Root, even for odd leaf counts.
pub(crate) fn roots_with_first<const N: usize>(
    transactions: &[Transaction],
    first: [Hash; N],
) -> [Hash; N] {
    if transactions.len() <= 1 {
        return first;
    }
    let (left, right) = transactions.split_at(transactions.len() / 2);
    let left_roots = roots_with_first(left, first);
    let right_root = merkle_root(right, &mut Vec::new()).1;
    left_roots.map(|root| hash_pair(root, right_root))
}

/// Hash leaves as we visit them, keeping only the current path in memory.
fn merkle_root(transactions: &[Transaction], proof: &mut Vec<Leaf>) -> (bool, TransactionHash) {
    match transactions {
        [] => (false, [0; 32]),
        [tx] => {
            let hash = tx.hash();
            (proof.first().is_some_and(|leaf| leaf.hash == hash), hash)
        }
        _ => {
            let (a, b) = transactions.split_at(transactions.len() / 2);
            let (found_a, root_a) = merkle_root(a, proof);
            let (found_b, root_b) = merkle_root(b, proof);
            if found_a {
                proof.push(Leaf::new_with_dir(root_b, Direction::Right));
            } else if found_b {
                proof.push(Leaf::new_with_dir(root_a, Direction::Left));
            }
            (found_a || found_b, hash_pair(root_a, root_b))
        }
    }
}

/// Verify a proof of inclusion for a given root hash and proof.
fn verify_proof(root: &Hash, proof: &[Leaf]) -> Option<()> {
    let calculated_root = proof
        .iter()
        .copied()
        .reduce(|leaf_a, leaf_b| {
            let mut hasher = Blake2s256::new();
            match leaf_b.dir {
                Some(Direction::Right) => {
                    hasher.update(leaf_a.hash);
                    hasher.update(leaf_b.hash);
                }
                Some(Direction::Left) => {
                    hasher.update(leaf_b.hash);
                    hasher.update(leaf_a.hash);
                }
                None => {}
            }
            Leaf::new(hasher.finalize().into())
        })
        .map(|leaf| leaf.hash)?;
    (calculated_root.eq(root)).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Version;
    use crate::transaction::{Input, Output, OutputId};

    fn lead_tx(nonce: &Hash) -> Transaction {
        let input = Input::builder()
            .with_output_id(OutputId::new([2; 32], 0))
            .with_public_key([1; 32])
            .build()
            .unwrap();
        Transaction::new(
            vec![input],
            vec![
                Output::new_v0(100, &[3; 32], nonce),
                Output::new_v1(1, &[5; 32], &[6; 32]),
            ],
        )
    }

    #[test]
    fn test_merkle_proof() {
        let transactions: Vec<Transaction> = (0..10)
            .map(|i| Transaction::new(vec![], vec![Output::new_v1(i, &[0; 32], &[0; 32])]))
            .collect();
        let tx_hash_n = transactions[2].hash();
        let mut proof = vec![Leaf::new(tx_hash_n)];
        let (found, merkle_root) = merkle_root(&transactions, &mut proof);
        assert!(found, "Transaction not found in the merkle tree");
        verify_proof(&merkle_root, &proof).unwrap();
    }

    #[test]
    fn shared_roots_match_separate_trees_for_odd_and_even_leaf_counts() {
        let mut block = Block::new(Version::ONE, [1; 32]);
        assert_eq!(block.mining_root(), [0; 32]);
        let mut first = lead_tx(&[9; 32]);
        first.inputs[0].witness = vec![1, 2, 3];
        let mut blinded = first.clone();
        blinded.outputs[0].commitment = [0; 32];
        assert_eq!(first.mining_template_hash(), blinded.hash());
        block.transactions.push(first);

        for count in 1..=33 {
            let txs = &block.transactions;
            let [root, mining] =
                roots_with_first(txs, [txs[0].hash(), txs[0].mining_template_hash()]);
            assert_eq!(root, block.header().merkle_root);
            assert_eq!(mining, block.mining_root());
            let mut reference = block.clone();
            reference.transactions[0] = blinded.clone();
            assert_eq!(mining, reference.header().merkle_root);
            if count > 1 {
                let proof = block.merkle_proof(&txs[count - 1].hash()).unwrap();
                block
                    .header()
                    .verify_transaction_with_proof(&proof)
                    .unwrap();
            }
            block.transactions.push(Transaction::new(
                vec![],
                vec![Output::new_v1(count as u64, &[5; 32], &[0; 32])],
            ));
        }
    }

    #[test]
    fn test_mining_root_blinds_nonce_and_binds_block_contents() {
        let mut block = Block::new(Version::ONE, [1; 32]);
        block.transactions.push(lead_tx(&[0; 32]));
        block.transactions.push(Transaction::new(
            vec![],
            vec![Output::new_v1(0, &[3; 32], &[4; 32])],
        ));

        let root = block.mining_root();
        block.transactions[0].outputs[0].commitment = [9; 32];
        assert_eq!(block.mining_root(), root);

        block.transactions[0].outputs[0].data = [8; 32];
        assert_ne!(block.mining_root(), root);

        let mut block = Block::new(Version::ONE, [1; 32]);
        block.transactions.push(lead_tx(&[0; 32]));
        block.transactions.push(Transaction::new(
            vec![],
            vec![Output::new_v1(0, &[3; 32], &[4; 32])],
        ));
        let root = block.mining_root();
        block.transactions[1].outputs[0].data = [5; 32];
        assert_ne!(block.mining_root(), root);
    }

    #[test]
    fn test_block_header_hash() {
        let block = Block::new(Version::ONE, [0; 32]);
        let header = block.header();
        let hash = header.hash();
        assert_eq!(hash.len(), 32);
        assert_ne!(hash, [0; 32]);

        let mut modified_header = header.clone();
        modified_header.version = Version::TWO;
        assert_ne!(hash, modified_header.hash());
    }

    fn block_with_vsize(target: usize) -> Block {
        const ZERO_OUTPUT_VSIZE: usize = 36;
        const POSITIVE_OUTPUT_VSIZE: usize = 73;
        const BLOCK_OVERHEAD: usize = 33;

        let transaction_bytes = target - BLOCK_OVERHEAD;
        let positive = (0..=ZERO_OUTPUT_VSIZE)
            .find(|&positive| {
                transaction_bytes >= positive * POSITIVE_OUTPUT_VSIZE
                    && (transaction_bytes - positive * POSITIVE_OUTPUT_VSIZE)
                        .is_multiple_of(ZERO_OUTPUT_VSIZE)
            })
            .expect("target virtual size is representable");
        let total_outputs =
            positive + (transaction_bytes - positive * POSITIVE_OUTPUT_VSIZE) / ZERO_OUTPUT_VSIZE;
        let mut block = Block::new(Version::ONE, [0; 32]);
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

    #[test]
    fn test_block_vsize_limit_and_first_byte_above() {
        let at_limit = block_with_vsize(MAX_BLOCK_SIZE);
        assert_eq!(at_limit.check_size(), Ok(()));

        let above_limit = block_with_vsize(MAX_BLOCK_SIZE + 1);
        assert_eq!(
            above_limit.check_size(),
            Err(BlockError::InvalidBlockSize(MAX_BLOCK_SIZE + 1))
        );
    }
}
