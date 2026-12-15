/*! This module provides the foundational structures and traits for managing and interacting
with a blockchain ledger. It includes definitions for block metadata, iterators for traversing
the blockchain, and traits for indexing and accessing blockchain data.
*/

pub mod branch;
mod iter;
mod query;
pub use branch::{BranchViewError, ReplayView};
pub use iter::{BlockIter, BlockMetadataIter};

use std::borrow::Cow;

pub use query::{OutputEntry, Query};
use serde::{Deserialize, Serialize};

use crate::{BlockHeader, CumulativeWork, Version};

use super::{
    Hash,
    block::{Block, BlockError},
    transaction::{Output, OutputId},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
/// Represents metadata for a block in the ledger.
pub struct BlockMetadata {
    /// The block's version
    pub version: Version,

    /// The unique identifier of this block
    pub hash: Hash,

    /// Pointer to the parent for traversing the tree
    pub prev_block_hash: Hash,

    /// The vertical position in the chain (Genesis = 0)
    pub height: u32,

    /// The exact cumulative work on this branch.
    pub cumulative_work: CumulativeWork,

    /// The exact work credited to this Block; Genesis contributes zero.
    pub work_credit: CumulativeWork,

    /// Difficulty solved by this Block (parent Mask Difficulty; Genesis 0).
    pub solved_difficulty: u16,

    /// Difficulty announced for the successor (successor LUTXO Mask
    /// Difficulty; Genesis = initial Mask Difficulty).
    pub announced_difficulty: u16,

    /// Amount held by this Block's LUTXO (the live Mint Pool).
    pub locked_supply: u64,

    /// Branch-relative value outside the Mint Pool: `initial_supply - locked_supply`.
    pub outside_pool: u64,

    /// Historical cumulative net issuance from Genesis; may exceed initial supply.
    pub historical_available_supply: u128,

    /// Positive issuance in this Block: `max(0, S - S')`.
    pub net_issuance: u64,

    /// Positive value returned to the pool in this Block: `max(0, S' - S)`.
    pub net_replenishment: u64,

    /// Validated non-mining Fees collected in this Block.
    pub fees: u128,

    /// Ordinary Mining Transaction Input total `A`.
    pub ordinary_mining_inputs: u128,

    /// The `OutputId` of the lead output
    pub lead_output: OutputId,

    /// The merkle root of the transaction tree.
    pub merkle_root: Hash,

    /// The position of the block in the ledger.
    pub cursor: Option<Cursor>,

    /// Legacy compatibility metric: sum of Mint Pool decreases on legacy
    /// profiles; on experimental profiles `min(historical_available_supply, u64::MAX)`.
    pub available_supply: u64,
}

/// The position of the block in the ledger.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct Cursor {
    /// The position of the block in the ledger.
    pub pos: usize,
    /// The length of the block.
    pub len: usize,
}

impl BlockMetadata {
    /// Return a `BlockHeader`.
    pub fn header(&self) -> BlockHeader {
        BlockHeader {
            version: self.version,
            prev_block_hash: self.prev_block_hash,
            merkle_root: self.merkle_root,
        }
    }
    /// Return the locked supply on the blockchain.
    pub fn locked_supply(&self, indexer: &impl Indexer) -> u64 {
        indexer
            .get_output(&self.lead_output)
            .map_or(0, |utxo| utxo.amount)
    }
}

/// An Indexer provides optimized views of the blockchain state.
/// This includes the UTXO set and block metadata needed for validation.
pub trait Indexer {
    /// Applies a block to the indexer's state (UTXOs, Metadata, etc.).
    fn add_block(&mut self, block: &Block) -> Result<(), BlockError>;

    /// Retrieves metadata for a block identified by its hash.
    fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>>;

    /// Retrieves the hash of block at the top of the blockchain.
    fn get_tip(&'_ self) -> Option<Hash>;

    /// Checks if a transaction output is spent.
    fn is_utxo_spent(&self, output_id: &OutputId) -> bool {
        self.get_output(output_id).is_none()
    }

    /// Fetches an unspent transaction output (UTXO) by its identifier.
    fn get_output(&self, output_id: &OutputId) -> Option<Output>;

    /// Returns a list of all outputs matching the given query.
    fn query_outputs(&self, query: &Query) -> Vec<OutputEntry>;

    /// Fetches the block hash of a UTXO by its identifier.
    fn get_block_from_output(&self, output_id: &OutputId) -> Option<Hash>;

    /// Retrieves metadata for the most recently added block.
    fn get_last_block_metadata(&'_ self) -> Option<Cow<'_, BlockMetadata>> {
        self.get_tip()
            .and_then(|hash| self.get_block_metadata(&hash))
    }

    /// Retrieves the hash of the block containing the given transaction.
    ///
    /// Canonical inclusion wins; otherwise implementations return the retained
    /// Block with the greatest exact Cumulative Work (tie-broken by lowest
    /// Block hash bytes).
    fn get_block_from_transaction(
        &self,
        tx_hash: &super::transaction::TransactionHash,
    ) -> Option<Hash> {
        self.get_block_from_output(&OutputId::new(*tx_hash, 0))
    }

    /// Returns every retained Block hash containing the given transaction.
    fn get_block_hashes_from_transaction(
        &self,
        tx_hash: &super::transaction::TransactionHash,
    ) -> Vec<Hash> {
        self.get_block_from_transaction(tx_hash)
            .into_iter()
            .collect()
    }
}

pub trait IndexerExt: Indexer {
    /// Returns an iterator over the [`BlockMetadata`] starting from the tip to the oldest block.
    fn metadata(&self) -> BlockMetadataIter<'_, Self> {
        BlockMetadataIter {
            current_hash: self.get_tip().unwrap_or_default(),
            indexer: self,
        }
    }

    /// Returns an iterator over the [`BlockMetadata`] starting from the given hash to the oldest block.
    fn metadata_from(&self, hash: &Hash) -> BlockMetadataIter<'_, Self> {
        BlockMetadataIter {
            current_hash: *hash,
            indexer: self,
        }
    }
}

impl<T: Indexer + ?Sized> IndexerExt for T {}

/// A Ledger represents the authoritative archival store of blocks.
/// It extends Indexer to provide access to full block data.
pub trait Ledger {
    /// Retrieves a full block by its hash.
    fn get_block(&'_ self, hash: &Hash) -> Option<Cow<'_, Block>>;
}

/// Provides utility functions for a [`Ledger`].
pub trait LedgerExt: Ledger {
    /// Returns an iterator over [`Block`] starting from the tip to the oldest block.
    fn blocks(&'_ self) -> BlockIter<'_, Self>
    where
        Self: Indexer,
    {
        BlockIter {
            current_hash: self.get_tip().unwrap_or_default(),
            ledger: self,
        }
    }

    /// Returns an iterator over [`Block`] starting from the given hash to the oldest block.
    fn blocks_from(&'_ self, hash: &Hash) -> BlockIter<'_, Self> {
        BlockIter {
            current_hash: *hash,
            ledger: self,
        }
    }
}

impl<T: Ledger + ?Sized> LedgerExt for T {}

impl<T> Indexer for T
where
    T: std::ops::DerefMut<Target = dyn Indexer>,
{
    fn add_block(&mut self, block: &Block) -> Result<(), BlockError> {
        self.deref_mut().add_block(block)
    }

    fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
        self.deref().get_block_metadata(hash)
    }

    fn get_tip(&'_ self) -> Option<Hash> {
        self.deref().get_tip()
    }

    fn is_utxo_spent(&self, output_id: &OutputId) -> bool {
        self.deref().is_utxo_spent(output_id)
    }

    fn get_output(&self, output_id: &OutputId) -> Option<Output> {
        self.deref().get_output(output_id)
    }

    fn query_outputs(&self, query: &Query) -> Vec<OutputEntry> {
        self.deref().query_outputs(query).into()
    }

    fn get_block_from_output(&self, output_id: &OutputId) -> Option<Hash> {
        self.deref().get_block_from_output(output_id)
    }

    fn get_last_block_metadata(&'_ self) -> Option<Cow<'_, BlockMetadata>> {
        self.deref().get_last_block_metadata()
    }

    fn get_block_from_transaction(
        &self,
        tx_hash: &super::transaction::TransactionHash,
    ) -> Option<Hash> {
        self.deref().get_block_from_transaction(tx_hash)
    }

    fn get_block_hashes_from_transaction(
        &self,
        tx_hash: &super::transaction::TransactionHash,
    ) -> Vec<Hash> {
        self.deref().get_block_hashes_from_transaction(tx_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct MockLedger {
        blocks: HashMap<Hash, Block>,
        metadata: HashMap<Hash, BlockMetadata>,
    }

    impl Indexer for MockLedger {
        fn add_block(&mut self, block: &Block) -> Result<(), BlockError> {
            let hash = block.header().hash();
            let lead_output = OutputId::new([0; 32], 0);
            self.blocks.insert(hash, block.clone());
            self.metadata.insert(
                hash,
                BlockMetadata {
                    version: block.version,
                    hash,
                    prev_block_hash: block.prev_block_hash,
                    merkle_root: [0; 32],
                    height: 0,
                    cumulative_work: CumulativeWork::ZERO,
                    work_credit: CumulativeWork::ZERO,
                    solved_difficulty: 0,
                    announced_difficulty: 0,
                    locked_supply: 0,
                    historical_available_supply: 0,
                    net_issuance: 0,
                    net_replenishment: 0,
                    fees: 0,
                    ordinary_mining_inputs: 0,
                    available_supply: 0,
                    outside_pool: 0,
                    cursor: None,
                    lead_output,
                },
            );
            Ok(())
        }

        fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            self.metadata.get(hash).map(Cow::Borrowed)
        }

        fn get_output(&self, _output_id: &OutputId) -> Option<Output> {
            None
        }

        fn query_outputs(&self, _query: &Query) -> Vec<OutputEntry> {
            unimplemented!()
        }

        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            None
        }

        fn get_tip(&'_ self) -> Option<Hash> {
            None
        }

        fn get_last_block_metadata(&'_ self) -> Option<Cow<'_, BlockMetadata>> {
            self.metadata.values().next().map(Cow::Borrowed)
        }
    }

    impl Ledger for MockLedger {
        fn get_block(&'_ self, hash: &Hash) -> Option<Cow<'_, Block>> {
            self.blocks.get(hash).map(Cow::Borrowed)
        }
    }

    #[test]
    fn test_block_iter() {
        let mut mock = MockLedger::default();
        let genesis_hash = Hash::default();
        let block = Block::new(Version::ZERO, genesis_hash);
        let block_hash = block.header().hash();
        mock.add_block(&block).unwrap();

        let mut iter = mock.blocks_from(&block_hash);
        assert_eq!(iter.next().unwrap().header().hash(), block_hash);
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn test_block_metadata_iter() {
        let mut mock = MockLedger::default();
        let block_hash = [1; 32];
        let metadata = BlockMetadata {
            version: Version::ZERO,
            hash: block_hash,
            prev_block_hash: [0; 32],
            height: 0,
            available_supply: 0,
            outside_pool: 0,
            merkle_root: [0; 32],
            cumulative_work: CumulativeWork::ZERO,
            work_credit: CumulativeWork::ZERO,
            solved_difficulty: 0,
            announced_difficulty: 0,
            locked_supply: 0,
            historical_available_supply: 0,
            net_issuance: 0,
            net_replenishment: 0,
            fees: 0,
            ordinary_mining_inputs: 0,
            lead_output: OutputId::new([0; 32], 0),
            cursor: None,
        };
        mock.metadata.insert(block_hash, metadata);

        let mut iter = mock.metadata_from(&block_hash);
        assert_eq!(iter.next().unwrap().hash, block_hash);
        assert_eq!(iter.next(), None);
    }
}
