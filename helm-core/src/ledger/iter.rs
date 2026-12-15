use std::borrow::Cow;

use super::{BlockMetadata, Indexer, Ledger};
use crate::Hash;
use crate::block::Block;

/// Iterator over [`Block`] from the tip to genesis.
#[derive(Clone, Copy)]
pub struct BlockIter<'a, L: ?Sized> {
    pub current_hash: Hash,
    pub ledger: &'a L,
}

/// Iterator over [`BlockMetadata`] from the tip to genesis.
#[derive(Clone, Copy)]
pub struct BlockMetadataIter<'a, I: ?Sized> {
    pub current_hash: Hash,
    pub indexer: &'a I,
}

impl<'a, I: Indexer + ?Sized> Iterator for BlockMetadataIter<'a, I> {
    type Item = Cow<'a, BlockMetadata>;

    fn next(&mut self) -> Option<Self::Item> {
        self.indexer
            .get_block_metadata(&self.current_hash)
            .inspect(|meta| self.current_hash = meta.prev_block_hash)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        // The remaining length depends on where this iterator started and how
        // much metadata exists, not on the current Tip height. A missing entry
        // also ends iteration early. Report nothing exact.
        (0, None)
    }
}

impl<'a, L: Ledger + ?Sized> Iterator for BlockIter<'a, L> {
    type Item = Cow<'a, Block>;

    fn next(&mut self) -> Option<Self::Item> {
        self.ledger
            .get_block(&self.current_hash)
            .inspect(|block| self.current_hash = block.prev_block_hash)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        // Archival data may be missing even when metadata exists, so the
        // remaining length is not knowable in advance.
        (0, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Version,
        block::BlockError,
        ledger::{IndexerExt, LedgerExt, OutputId, Query},
    };
    use std::collections::HashMap;

    const GENESIS: Hash = [10; 32];
    const BLOCK_ONE: Hash = [11; 32];
    const BLOCK_TWO: Hash = [12; 32];

    #[derive(Default)]
    struct Chain {
        blocks: HashMap<Hash, Block>,
        metadata: HashMap<Hash, BlockMetadata>,
        tip: Option<Hash>,
    }

    impl Chain {
        fn push(&mut self, hash: Hash, prev_block_hash: Hash, height: u32, with_block: bool) {
            self.metadata
                .insert(hash, metadata(hash, prev_block_hash, height));
            if with_block {
                self.blocks
                    .insert(hash, Block::new(Version::ZERO, prev_block_hash));
            }
            self.tip = Some(hash);
        }

        fn with_genesis() -> Self {
            let mut chain = Self::default();
            chain.push(GENESIS, Hash::default(), 0, true);
            chain
        }

        fn with_three_blocks() -> Self {
            let mut chain = Self::with_genesis();
            chain.push(BLOCK_ONE, GENESIS, 1, true);
            chain.push(BLOCK_TWO, BLOCK_ONE, 2, true);
            chain
        }
    }

    fn metadata(hash: Hash, prev_block_hash: Hash, height: u32) -> BlockMetadata {
        BlockMetadata {
            version: Version::ZERO,
            hash,
            prev_block_hash,
            height,
            available_supply: 0,
            outside_pool: 0,
            lead_output: OutputId::new([0; 32], 0),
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
            merkle_root: [0; 32],
            cursor: None,
        }
    }

    impl Indexer for Chain {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }

        fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            self.metadata.get(hash).map(Cow::Borrowed)
        }

        fn get_output(&self, _output_id: &OutputId) -> Option<crate::Output> {
            None
        }

        fn query_outputs(&self, _query: &Query) -> Vec<crate::ledger::OutputEntry> {
            unimplemented!()
        }

        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            None
        }

        fn get_tip(&'_ self) -> Option<Hash> {
            self.tip
        }
    }

    impl Ledger for Chain {
        fn get_block(&'_ self, hash: &Hash) -> Option<Cow<'_, Block>> {
            self.blocks.get(hash).map(Cow::Borrowed)
        }
    }

    fn conservative_hint(iter: &impl Iterator) -> (usize, Option<usize>) {
        assert_eq!(iter.size_hint(), (0, None));
        iter.size_hint()
    }

    #[test]
    fn metadata_iterator_reports_conservative_length_for_genesis_only_chain() {
        let chain = Chain::with_genesis();
        let mut iter = chain.metadata();

        conservative_hint(&iter);
        assert_eq!(iter.next().unwrap().hash, GENESIS);
        conservative_hint(&iter);
        assert!(iter.next().is_none());
        conservative_hint(&iter);
    }

    #[test]
    fn block_iterator_reports_conservative_length_for_genesis_only_chain() {
        let chain = Chain::with_genesis();
        let mut iter = chain.blocks();

        conservative_hint(&iter);
        assert_eq!(iter.next().unwrap().prev_block_hash, Hash::default());
        conservative_hint(&iter);
        assert!(iter.next().is_none());
    }

    #[test]
    fn iterators_report_the_length_from_their_own_starting_point() {
        let chain = Chain::with_three_blocks();

        let mut from_tip = chain.metadata();
        conservative_hint(&from_tip);
        assert_eq!(from_tip.next().unwrap().hash, BLOCK_TWO);
        conservative_hint(&from_tip);
        assert_eq!(from_tip.next().unwrap().hash, BLOCK_ONE);
        conservative_hint(&from_tip);
        assert_eq!(from_tip.next().unwrap().hash, GENESIS);
        conservative_hint(&from_tip);
        assert!(from_tip.next().is_none());

        let mut from_block_one = chain.metadata_from(&BLOCK_ONE);
        conservative_hint(&from_block_one);
        assert_eq!(from_block_one.next().unwrap().hash, BLOCK_ONE);
        conservative_hint(&from_block_one);
        assert_eq!(from_block_one.next().unwrap().hash, GENESIS);
        assert!(from_block_one.next().is_none());

        let mut blocks_from_block_one = chain.blocks_from(&BLOCK_ONE);
        conservative_hint(&blocks_from_block_one);
        assert_eq!(
            blocks_from_block_one.next().unwrap().header().hash(),
            chain.blocks.get(&BLOCK_ONE).unwrap().header().hash()
        );
        conservative_hint(&blocks_from_block_one);
        assert!(blocks_from_block_one.next().is_some());
        assert!(blocks_from_block_one.next().is_none());
    }

    #[test]
    fn iterators_stop_conservatively_when_data_is_missing() {
        let mut chain = Chain::with_three_blocks();
        chain.blocks.remove(&BLOCK_ONE);

        let mut blocks = chain.blocks_from(&BLOCK_TWO);
        conservative_hint(&blocks);
        assert!(blocks.next().is_some());
        conservative_hint(&blocks);
        assert!(blocks.next().is_none());

        let mut metadata = chain.metadata_from(&[99; 32]);
        conservative_hint(&metadata);
        assert!(metadata.next().is_none());
    }
}
