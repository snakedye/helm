/*!
This module defines the structure and validation logic for blocks in a blockchain.

A block is a fundamental unit in the blockchain, containing a list of transactions,
a reference to the previous block, and a header with metadata. The module also includes
utilities for calculating Merkle roots, verifying Merkle proofs, and validating blocks
against various rules.

# Key Components

- `Block`: Represents a block in the blockchain, containing transactions and metadata.
- `BlockHeader`: Contains metadata about the block, such as its version, previous block hash, and Merkle root.
- `BlockError`: Enumerates possible errors that can occur during block validation.
- `Leaf` and `Direction`: Represent nodes in the Merkle tree and their direction (left or right).

# Features

- Block validation, including checks for:
  - Validity of the previous block hash.
  - Correctness of the mining challenge.
  - Supply preservation and reward limits.
  - Transaction validity.
- Calculation of Merkle roots and proofs for transactions.
- Utilities for verifying Merkle proofs.

# Usage

This module is designed to be used in a blockchain implementation where blocks are
validated and added to the chain. It assumes the presence of an `Indexer` trait for
accessing blockchain data and a `Transaction` structure for representing transactions.
*/

use std::error::Error;

use crate::{
    Version,
    miner::{legacy_mining_solution, mining_solution},
    transaction::{OutputId, TransactionError, ensure_unique_spends},
};

use super::{
    Hash, VirtualSize, calculate_reward, deserialize_arr,
    ledger::Indexer,
    matches_mask, serialize_to_hex,
    transaction::{Output, Transaction, TransactionHash},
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
    /// The block size exceeds the maximum allowed size.
    InvalidBlockSize(usize),
    /// The mining challenge was not solved correctly.
    ChallengeError,
    /// The Block Version is not supported by this validator.
    UnsupportedBlockVersion(u8),
    /// The supply in the block is outside the allowed range.
    SupplyError { min_expected: u64, actual: u64 },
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
            BlockError::SupplyError {
                min_expected,
                actual,
            } => write!(
                f,
                "The block supply ({}) is lower than expected ({})",
                actual, min_expected
            ),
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

        hasher.update(&[self.version.inner()]);
        hasher.update(&self.prev_block_hash);
        hasher.update(&self.merkle_root);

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
        BlockHeader {
            version: self.version,
            prev_block_hash: self.prev_block_hash,
            merkle_root: self.merkle_root(),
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

    /// Verifies that the `Block` is valid.
    pub fn verify<L: Indexer>(&self, indexer: &L) -> Result<(), BlockError> {
        // Dispatch accepted Block Versions explicitly before any validation
        // effect or indexer lookup. Versions 0 and 1 keep their existing rules;
        // every other version is rejected with a structured error.
        match self.version {
            Version::ZERO | Version::ONE => {}
            version => return Err(BlockError::UnsupportedBlockVersion(version.inner())),
        }

        // A block with no transactions has no lead output and cannot be
        // indexed. Reject it before any caller can index `transactions[0]`.
        if self.transactions.is_empty() {
            return Err(TransactionError::MissingInputs.into());
        }

        // Check the block virtual size before hashing or consulting the
        // Indexer for Mining Root and Fee accounting.
        self.check_size()?;

        ensure_unique_spends(
            self.transactions
                .iter()
                .flat_map(|tx| tx.inputs.iter().map(|input| input.output_id())),
        )?;

        // If this block is not a genesis block
        if self.prev_block_hash != Hash::default() {
            let prev_block_hash = self.prev_block_hash;

            // Verify the previous block hash
            let prev_block_metadata = indexer
                .get_block_metadata(&prev_block_hash)
                .ok_or_else(|| BlockError::InvalidBlockHash(self.prev_block_hash))?;

            // Verify the challenge
            let lead_input = self
                .transactions
                .first()
                .and_then(|tx| tx.inputs.first())
                .ok_or(TransactionError::MissingInputs)?;
            let this_lead_utxo = self.lead_output().ok_or(BlockError::ChallengeError)?;
            let prev_lead_utxo = indexer
                .get_output(&lead_input.output_id)
                .ok_or_else(|| TransactionError::InvalidOutput(lead_input.output_id))?;

            // Check that the lead input references the previous block's lead output
            if lead_input.output_id() != prev_block_metadata.lead_output {
                return Err(TransactionError::InvalidOutput(lead_input.output_id()).into());
            }

            let (mask, nonce) = prev_lead_utxo
                .mask()
                .zip(this_lead_utxo.nonce())
                .ok_or_else(|| TransactionError::InvalidVersion(prev_lead_utxo.version.inner()))?;
            let solution = match self.version {
                Version::ZERO => {
                    legacy_mining_solution(&prev_block_hash, &lead_input.public_key, nonce)
                }
                Version::ONE => mining_solution(
                    &prev_block_hash,
                    &lead_input.public_key,
                    &self.mining_root(),
                    nonce,
                ),
                version => return Err(BlockError::UnsupportedBlockVersion(version.inner())),
            };
            if !matches_mask(mask, &solution) {
                return Err(BlockError::ChallengeError);
            }

            // Verify the new supply ie supply preservation
            let new_supply = self
                .transactions
                .first()
                .and_then(|tx| tx.outputs.first())
                .map(|o| o.amount)
                .unwrap_or_default();
            let fees = self.fees(indexer)?;
            let old_supply = prev_lead_utxo.amount as u128;
            let max_reward = calculate_reward(mask) as u128;
            let max_supply = old_supply
                .checked_add(fees as u128)
                .ok_or(TransactionError::AmountOverflow)?;
            let min_supply = old_supply.checked_sub(max_reward).unwrap_or(0);
            let new_supply_wide = new_supply as u128;
            if new_supply_wide < min_supply || new_supply_wide > max_supply {
                return Err(BlockError::SupplyError {
                    min_expected: u64::try_from(min_supply)
                        .map_err(|_| TransactionError::AmountOverflow)?,
                    actual: new_supply,
                });
            }

            // We verify the supply preservation on the mining transaction.
            let mut total_input = 0_u128;
            for input in &self.transactions[0].inputs {
                let output = indexer
                    .get_output(&input.output_id)
                    .ok_or(TransactionError::MissingOutput(input.output_id))?;
                total_input = total_input
                    .checked_add(output.amount as u128)
                    .ok_or(TransactionError::AmountOverflow)?;
            }
            let mut total_output = 0_u128;
            for output in &self.transactions[0].outputs {
                total_output = total_output
                    .checked_add(output.amount as u128)
                    .ok_or(TransactionError::AmountOverflow)?;
            }
            let max_mining_output = total_input
                .checked_add(fees as u128)
                .ok_or(TransactionError::AmountOverflow)?;
            if total_output > max_mining_output {
                Err(crate::transaction::TransactionError::InvalidBalance {
                    total_input: u64::try_from(total_input)
                        .map_err(|_| TransactionError::AmountOverflow)?,
                    total_output: u64::try_from(total_output)
                        .map_err(|_| TransactionError::AmountOverflow)?,
                })?;
            }

            // Verify that the new lead utxo is v0 only
            let new_lead_output = self.transactions.first().and_then(|tx| tx.outputs.first());
            if let Some(output) = new_lead_output {
                if !matches!(output.version, super::Version::ZERO) {
                    return Err(TransactionError::InvalidVersion(output.version.inner()).into());
                }
            }
        }

        self.transactions
            .iter()
            .try_for_each(|tx| tx.verify(indexer).map_err(BlockError::TransactionError))
    }

    /// Calculates the total fees.
    ///
    /// Aggregation is fallible so a missing referenced output or an
    /// unrepresentable total cannot be mistaken for a zero fee.
    pub fn fees<L: Indexer>(&self, indexer: &L) -> Result<u64, TransactionError> {
        let mut total = 0_u128;
        for transaction in self.transactions.iter().skip(1) {
            total = total
                .checked_add(transaction.fee(indexer)? as u128)
                .ok_or(TransactionError::AmountOverflow)?;
        }
        u64::try_from(total).map_err(|_| TransactionError::AmountOverflow)
    }

    /// Returns the lead (mint) Output if present.
    pub fn lead_output(&self) -> Option<&Output> {
        self.transactions.first().and_then(|tx| tx.outputs.first())
    }

    /// Returns the previous lead (mint) Output if present.
    pub fn prev_lead_output(&self) -> Option<&OutputId> {
        self.transactions
            .first()
            .and_then(|tx| tx.inputs.first())
            .map(|input| &input.output_id)
    }

    fn transaction_hashes(&self) -> Vec<TransactionHash> {
        self.transactions.iter().map(Transaction::hash).collect()
    }

    /// Returns the merkle root of the transactions in the block.
    pub(crate) fn merkle_root(&self) -> TransactionHash {
        merkle_root(&self.transaction_hashes(), &mut Vec::new()).1
    }

    /// Returns the nonce-blinded merkle root committed to by the proof of work.
    pub fn mining_root(&self) -> TransactionHash {
        let hashes = self
            .transactions
            .iter()
            .enumerate()
            .map(|(index, transaction)| {
                if index == 0 {
                    transaction.mining_template_hash()
                } else {
                    transaction.hash()
                }
            })
            .collect::<Vec<_>>();
        merkle_root(&hashes, &mut Vec::new()).1
    }

    /// Returns the merkle proof for a given transaction hash.
    pub fn merkle_proof(&self, tx_hash: &TransactionHash) -> Option<Vec<Leaf>> {
        let hashes = self.transaction_hashes();
        let mut proof = vec![Leaf::new(*tx_hash)];
        merkle_root(&hashes, &mut proof);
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

/// Computes a Merkle root from leaf hashes and generates a proof for a specific leaf.
pub(crate) fn merkle_root(
    hashes: &[TransactionHash],
    proof: &mut Vec<Leaf>,
) -> (bool, TransactionHash) {
    match hashes.len() {
        0 => (false, [0; 32]),
        1 => {
            let hash = hashes[0];
            (
                proof
                    .first()
                    .map(|leaf| hash.eq(&leaf.hash))
                    .unwrap_or_default(),
                hash,
            )
        }
        _ => {
            let mut hasher = Blake2s256::new();
            let (a, b) = hashes.split_at(hashes.len().div_euclid(2));
            let ((found_a, merkle_root_a), (found_b, merkle_root_b)) =
                (merkle_root(a, proof), merkle_root(b, proof));
            hasher.update(&merkle_root_a);
            hasher.update(&merkle_root_b);
            if found_a {
                proof.push(Leaf::new_with_dir(merkle_root_b, Direction::Right));
            } else if found_b {
                proof.push(Leaf::new_with_dir(merkle_root_a, Direction::Left));
            }
            let hash = hasher.finalize().into();
            (found_a || found_b, hash)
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
    use crate::{
        SecretKey, Version,
        block::BlockError,
        ledger::{BlockMetadata, Indexer, OutputEntry, Query},
        transaction::{Input, OutputId},
    };
    use std::{borrow::Cow, collections::HashMap};

    // A mock indexer for testing block logic without a real blockchain.
    #[derive(Default, Clone)]
    struct MockIndexer {
        utxos: HashMap<OutputId, Output>,
        metadata: HashMap<Hash, BlockMetadata>,
        tip: Option<Hash>,
    }

    impl MockIndexer {
        /// Populate the mock from a genesis block: registers its metadata,
        /// UTXOs, and sets the tip.
        fn with_genesis(mut self, block: &Block) -> Self {
            let header = block.header();
            let hash = header.hash();
            let lead_output = OutputId::new(block.transactions[0].hash(), 0);

            for tx in &block.transactions {
                let tx_hash = tx.hash();
                for (i, output) in tx.outputs.iter().enumerate() {
                    self.utxos.insert(OutputId::new(tx_hash, i as u8), *output);
                }
            }

            self.metadata.insert(
                hash,
                BlockMetadata {
                    version: header.version,
                    hash,
                    prev_block_hash: header.prev_block_hash,
                    height: 0,
                    available_supply: 0,
                    outside_pool: 0,
                    lead_output,
                    cumulative_work: crate::CumulativeWork::ZERO,
                    work_credit: crate::CumulativeWork::ZERO,
                    solved_difficulty: 0,
                    announced_difficulty: 0,
                    locked_supply: 0,
                    historical_available_supply: 0,
                    net_issuance: 0,
                    net_replenishment: 0,
                    fees: 0,
                    ordinary_mining_inputs: 0,
                    merkle_root: header.merkle_root,
                    cursor: None,
                },
            );
            self.tip = Some(hash);
            self
        }
    }

    impl Indexer for MockIndexer {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }

        fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            self.metadata.get(hash).map(Cow::Borrowed)
        }

        fn get_output(&self, id: &OutputId) -> Option<Output> {
            self.utxos.get(id).copied()
        }

        fn query_outputs(&self, _query: &Query) -> Vec<OutputEntry> {
            unimplemented!()
        }

        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            None
        }

        fn get_tip(&'_ self) -> Option<Hash> {
            self.tip
        }

        fn get_last_block_metadata(&'_ self) -> Option<Cow<'_, BlockMetadata>> {
            self.tip
                .as_ref()
                .and_then(|hash| self.metadata.get(hash))
                .map(Cow::Borrowed)
        }
    }

    struct PanicIndexer;

    impl Indexer for PanicIndexer {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }

        fn get_block_metadata(&'_ self, _hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            panic!("block metadata must not be looked up before the size check")
        }

        fn get_tip(&'_ self) -> Option<Hash> {
            panic!("tip must not be looked up before the size check")
        }

        fn get_output(&self, _output_id: &OutputId) -> Option<Output> {
            panic!("UTXO must not be looked up before the size check")
        }

        fn query_outputs(&self, _query: &Query) -> Vec<OutputEntry> {
            unimplemented!()
        }

        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            unimplemented!()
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
        let mut block = Block::new(Version::ZERO, [0; 32]);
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

    fn genesis_block(mask: [u8; 32]) -> Block {
        let prev_block_hash = [0; 32];
        let mut block = Block::new(Version::ZERO, prev_block_hash);
        block.transactions.push(Transaction::new(
            vec![],
            vec![Output::new_v0(calculate_reward(&mask), &mask, &[0; 32])],
        ));
        block
    }

    fn mining_transaction(new_supply: u64, tx_hash: Hash, sk: &SecretKey) -> Transaction {
        let output_id = OutputId::new(tx_hash, 0);
        let mut transaction = Transaction::new(vec![], vec![]);
        transaction.inputs.push(
            Input::builder()
                .with_output_id(output_id)
                .sign(sk, [0; 32])
                .build()
                .unwrap(),
        );
        transaction.outputs.push(Output {
            version: Version::ZERO,
            amount: new_supply,
            data: [0; 32],
            commitment: [0; 32],
        });
        transaction
    }

    fn new_indexer(sk: SecretKey) -> (MockIndexer, Transaction) {
        let genesis = genesis_block([0; 32]);
        let new_supply = genesis.transactions[0].outputs[0].amount;
        let prev_tx_hash = genesis.transactions[0].hash();
        let mining_tx = mining_transaction(new_supply, prev_tx_hash, &sk);
        let indexer = MockIndexer::default().with_genesis(&genesis);
        (indexer, mining_tx)
    }

    #[test]
    fn test_merkle_proof() {
        use crate::transaction::Transaction;

        // Create 5 dummy transactions
        let transactions: Vec<Transaction> = (0..10)
            .map(|i| Transaction::new(vec![], vec![Output::new_v1(i, &[0; 32], &[0; 32])]))
            .collect();

        // Hash one of the transactions (e.g., the third one)
        let tx_hash_n = transactions[2].hash();
        println!("tx_hash_n: {}", hex::encode(tx_hash_n));

        // Prepare the proof vector
        let mut proof = vec![Leaf::new(tx_hash_n)];

        // Call the merkle_proof function
        let hashes = transactions
            .iter()
            .map(Transaction::hash)
            .collect::<Vec<_>>();
        let (found, merkle_root) = merkle_root(&hashes, &mut proof);

        assert!(found, "Transaction not found in the merkle tree");

        // Verify the proof
        verify_proof(&merkle_root, &proof).unwrap();
    }

    #[test]
    fn test_mining_root_blinds_nonce_and_binds_block_contents() {
        let sk = [0; 32];
        let mut block = Block::new(Version::ONE, [1; 32]);
        block.transactions.push(mining_transaction(1, [2; 32], &sk));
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
        block.transactions.push(mining_transaction(1, [2; 32], &sk));
        block.transactions.push(Transaction::new(
            vec![],
            vec![Output::new_v1(0, &[3; 32], &[4; 32])],
        ));
        let root = block.mining_root();
        block.transactions[1].outputs[0].data = [5; 32];
        assert_ne!(block.mining_root(), root);
    }

    #[test]
    fn test_version_one_rejects_body_swap_after_mining() {
        let mut mask = [0; 32];
        mask[0] = 1;
        let genesis = genesis_block(mask);
        let first_tx_hash = genesis.transactions[0].hash();
        let lead_output = genesis.transactions[0].outputs[0];
        let indexer = MockIndexer::default().with_genesis(&genesis);
        let other = Transaction::new(vec![], vec![Output::new_v1(0, &[3; 32], &[4; 32])]);
        let other_hash = other.hash();
        let mining_tx = crate::miner::build_mining_tx(
            &[0; 32],
            &genesis.header().hash(),
            &first_tx_hash,
            &lead_output,
            0,
            None,
            &[other_hash],
            0..1_000,
        )
        .expect("one-bit challenge should be solved");

        let mut block = Block::new(Version::ONE, genesis.header().hash());
        block.transactions.push(mining_tx);
        block.transactions.push(other);
        assert_eq!(block.verify(&indexer), Ok(()));

        assert!(
            (0..=u8::MAX).any(|byte| {
                block.transactions[1].outputs[0].data = [byte; 32];
                block.verify(&indexer) == Err(BlockError::ChallengeError)
            }),
            "changing the block body should invalidate its proof of work"
        );
    }

    #[test]
    fn test_supported_block_versions_keep_existing_paths() {
        let genesis_v0 = genesis_block([0; 32]);
        assert_eq!(genesis_v0.verify(&MockIndexer::default()), Ok(()));

        let mut genesis_v1 = Block::new(Version::ONE, [0; 32]);
        genesis_v1.transactions.push(Transaction::new(
            vec![],
            vec![Output::new_v0(100, &[0; 32], &[0; 32])],
        ));
        assert_eq!(genesis_v1.verify(&MockIndexer::default()), Ok(()));
    }

    #[test]
    fn test_unsupported_block_version_rejected_before_indexer_access() {
        for version in [Version::TWO, Version::THREE, Version(255)] {
            let block = Block::new(version, [1; 32]);
            assert_eq!(
                block.verify(&PanicIndexer),
                Err(BlockError::UnsupportedBlockVersion(version.inner()))
            );
        }
    }

    #[test]
    fn test_block_with_invalid_prev_block_hash() {
        let (indexer, mining_transaction) = new_indexer([0; 32]);

        let mut block = Block::new(Version::ZERO, [1; 32]); // Invalid prev_block_hash
        block.transactions.push(mining_transaction);

        let result = block.verify(&indexer);
        match result {
            Err(BlockError::InvalidBlockHash(_)) => (),
            e => panic!("Expected BlockError::InvalidBlockHash, got {:?}", e),
        }
    }

    #[test]
    fn test_block_with_invalid_challenge() {
        let genesis = genesis_block([1; 32]);
        let genesis_hash = genesis.header().hash();
        let first_tx_hash = genesis.transactions[0].hash();
        let indexer = MockIndexer::default().with_genesis(&genesis);

        let mut block = Block::new(Version::ZERO, genesis_hash);
        block
            .transactions
            .push(mining_transaction(1, first_tx_hash, &[0; 32]));

        assert_eq!(block.verify(&indexer), Err(BlockError::ChallengeError));
    }

    #[test]
    fn test_block_with_valid_challenge() {
        let genesis = genesis_block([0; 32]);
        let first_tx_hash = genesis.transactions[0].hash();
        let indexer = MockIndexer::default().with_genesis(&genesis);

        let mut block = Block::new(Version::ZERO, genesis.header().hash());
        block
            .transactions
            .push(mining_transaction(1, first_tx_hash, &[1; 32]));

        match block.verify(&indexer) {
            Ok(()) | Err(BlockError::TransactionError(_)) => (),
            e => panic!("Expected Ok or BlockError::TransactionError, got {:?}", e),
        }
    }

    #[test]
    fn test_block_with_reward_above_max_reward() {
        let genesis = genesis_block([0; 32]);
        let first_tx_hash = genesis.transactions[0].hash();
        let indexer = MockIndexer::default().with_genesis(&genesis);

        let mut block = Block::new(Version::ZERO, genesis.header().hash());
        block
            .transactions
            .push(mining_transaction(2, first_tx_hash, &[1; 32]));

        match block.verify(&indexer) {
            Err(BlockError::SupplyError { .. }) => (),
            e => panic!("Expected BlockError::RewardError, got {:?}", e),
        }
    }

    #[test]
    fn test_block_with_invalid_lead_utxo_version() {
        let genesis = genesis_block([0; 32]);
        let first_tx_hash = genesis.transactions[0].hash();
        let indexer = MockIndexer::default().with_genesis(&genesis);

        let mut block = Block::new(Version::ZERO, genesis.header().hash());
        let mut transaction = mining_transaction(1, first_tx_hash, &[1; 32]);
        transaction.outputs[0].version = Version::ONE;
        block.transactions.push(transaction);

        match block.verify(&indexer) {
            Err(BlockError::TransactionError(TransactionError::InvalidVersion(_))) => (),
            e => panic!("Expected BlockError::InvalidVersion, got {:?}", e),
        }
    }

    #[test]
    fn test_block_with_wrong_lead_input() {
        // The lead input of a new block must reference the previous block's
        // lead output. Here we craft a block whose lead input spends a
        // *different* valid UTXO, which should be rejected.
        let genesis = genesis_block([0; 32]);
        let genesis_hash = genesis.header().hash();
        let genesis_tx_hash = genesis.transactions[0].hash();

        // Add a second (non-lead) UTXO to the indexer so the lead input can
        // reference a valid but wrong output.
        let wrong_output_id = OutputId::new(genesis_tx_hash, 1);
        let extra_output = Output::new_v0(1, &[0; 32], &[0; 32]);

        let mut indexer = MockIndexer::default().with_genesis(&genesis);
        indexer.utxos.insert(wrong_output_id, extra_output);

        // Build a mining transaction that spends the wrong UTXO instead of
        // the genesis lead output (index 0).
        let sk: SecretKey = [1; 32];
        let mut transaction = Transaction::new(vec![], vec![]);
        transaction.inputs.push(
            Input::builder()
                .with_output_id(wrong_output_id)
                .sign(&sk, [0; 32])
                .build()
                .unwrap(),
        );
        transaction
            .outputs
            .push(Output::new_v0(1, &[0; 32], &[0; 32]));

        let mut block = Block::new(Version::ZERO, genesis_hash);
        block.transactions.push(transaction);

        let result = block.verify(&indexer);
        assert_eq!(
            result,
            Err(BlockError::TransactionError(
                TransactionError::InvalidOutput(wrong_output_id)
            )),
            "Block whose lead input does not reference the previous block's lead output should be rejected"
        );
    }

    #[test]
    fn test_block_header_hash() {
        let block = genesis_block([0; 32]);
        let header = block.header();
        let hash = header.hash();

        // Ensure the hash is not empty and has the expected length
        assert_eq!(hash.len(), 32);
        assert_ne!(hash, [0; 32]);

        // Verify that the hash changes if the header changes
        let mut modified_header = header.clone();
        modified_header.version = Version::THREE;
        let modified_hash = modified_header.hash();
        assert_ne!(hash, modified_hash);
    }

    #[test]
    fn test_empty_non_genesis_block_is_rejected_without_panicking() {
        let genesis = genesis_block([0; 32]);
        let indexer = MockIndexer::default().with_genesis(&genesis);
        let block = Block::new(Version::ZERO, genesis.header().hash());

        assert!(matches!(
            block.verify(&indexer),
            Err(BlockError::TransactionError(
                TransactionError::MissingInputs
            ))
        ));
    }

    #[test]
    fn test_empty_prev_zero_block_is_rejected_without_panicking() {
        let genesis = genesis_block([0; 32]);
        let indexer = MockIndexer::default().with_genesis(&genesis);
        // A second genesis-shaped block has a zero parent but no transactions.
        let block = Block::new(Version::ZERO, [0; 32]);

        assert!(matches!(
            block.verify(&indexer),
            Err(BlockError::TransactionError(
                TransactionError::MissingInputs
            ))
        ));
    }

    #[test]
    fn test_block_accepts_max_mint_pool_with_fee_claim() {
        // The Mint Pool starts at the maximum u64 amount. A valid claim both
        // preserves supply and pays Fees, so the mining total exceeds u64::MAX
        // and only a widened comparison accepts it.
        let mask = [0; 32];
        let mut genesis = Block::new(Version::ZERO, [0; 32]);
        genesis.transactions.push(Transaction::new(
            vec![],
            vec![Output::new_v0(u64::MAX, &mask, &[0; 32])],
        ));
        let prev_block_hash = genesis.header().hash();
        let prev_tx_hash = genesis.transactions[0].hash();
        let lead_output = genesis.transactions[0].outputs[0];
        let fees = 7;
        let mut indexer = MockIndexer::default().with_genesis(&genesis);

        // A fee-paying transaction included after the mining transaction.
        let secret_key: SecretKey = [11; 32];
        let public_key = crate::keypair(&secret_key).verifying_key().to_bytes();
        let fee_utxo = OutputId::new([5; 32], 0);
        indexer
            .utxos
            .insert(fee_utxo, Output::new_v1(20, &public_key, &[0; 32]));
        let fee_outputs = vec![Output::new_v1(13, &[0; 32], &[0; 32])];
        let digest = crate::transaction::sighash(&[fee_utxo], &fee_outputs);
        let fee_input = Input::builder()
            .with_output_id(fee_utxo)
            .sign(&secret_key, digest)
            .build()
            .unwrap();
        let fee_tx = Transaction::new(vec![fee_input], fee_outputs);

        // Build the mining transaction by hand: the mining builder caps its
        // payout with saturating arithmetic, so it cannot construct the
        // u64::MAX + fees total that the validator must compare in u128.
        let reward = calculate_reward(&mask);
        let new_supply = lead_output.amount - reward;
        let miner_amount = reward + fees;
        let nonce = [0u8; 32];
        let mining_outputs = vec![
            Output::new_v0(new_supply, &mask, &nonce),
            Output::new_v1(miner_amount, &public_key, &[0; 32]),
        ];
        let lead_utxo_id = OutputId::new(prev_tx_hash, 0);
        let digest = crate::transaction::sighash(&[lead_utxo_id], &mining_outputs);
        let mining_input = Input::builder()
            .with_output_id(lead_utxo_id)
            .sign(&secret_key, digest)
            .build()
            .unwrap();
        let mining_tx = Transaction::new(vec![mining_input], mining_outputs);
        let total_output: u128 = mining_tx
            .outputs
            .iter()
            .map(|output| output.amount() as u128)
            .sum();
        assert!(
            total_output > u64::MAX as u128,
            "the mining total must exceed u64::MAX"
        );

        let mut block = Block::new(Version::ONE, prev_block_hash);
        block.transactions.push(mining_tx);
        block.transactions.push(fee_tx);

        assert_eq!(block.verify(&indexer), Ok(()));
    }

    #[test]
    fn test_block_vsize_limit_and_first_byte_above() {
        let at_limit = block_with_vsize(MAX_BLOCK_SIZE);
        assert_eq!(at_limit.verify(&MockIndexer::default()), Ok(()));

        let mut above_limit = block_with_vsize(MAX_BLOCK_SIZE + 1);
        above_limit.prev_block_hash = [1; 32];
        assert_eq!(
            above_limit.verify(&PanicIndexer),
            Err(BlockError::InvalidBlockSize(MAX_BLOCK_SIZE + 1))
        );
    }

    #[test]
    fn test_block_verify_rejects_repeated_spends_before_lookups() {
        let spent = OutputId::new([7; 32], 0);
        let input = Input::builder()
            .with_output_id(spent)
            .with_public_key([1; 32])
            .build()
            .unwrap();
        let outputs = || vec![Output::new_v1(1, &[0; 32], &[0; 32])];
        let mut block = Block::new(Version::ONE, [1; 32]);
        block
            .transactions
            .push(Transaction::new(vec![input.clone()], outputs()));
        block
            .transactions
            .push(Transaction::new(vec![input], outputs()));

        assert_eq!(
            block.verify(&PanicIndexer),
            Err(BlockError::TransactionError(TransactionError::DoubleSpend(
                spent
            )))
        );
    }

    #[test]
    fn test_block_fees_report_a_missing_output() {
        let missing = OutputId::new([1; 32], 0);
        let mut block = Block::new(Version::ZERO, [0; 32]);
        block.transactions.push(Transaction::new(vec![], vec![]));
        block.transactions.push(Transaction::new(
            vec![
                Input::builder()
                    .with_output_id(missing)
                    .with_public_key([1; 32])
                    .build()
                    .unwrap(),
            ],
            vec![],
        ));

        assert_eq!(
            block.fees(&MockIndexer::default()),
            Err(TransactionError::MissingOutput(missing))
        );
    }
}
