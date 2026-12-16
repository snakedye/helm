//! Read-only parent-branch snapshots for validation and mining.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fmt,
    sync::Arc,
};

use crate::{
    Block, BlockError, Hash, NetworkProfile, Output, OutputId, TransactionError,
    ledger::{BlockMetadata, Indexer, OutputEntry, Query},
    validation::verify_candidate_block,
};

/// Errors from constructing a [`ReplayView`].
#[derive(Debug, PartialEq)]
pub enum BranchViewError {
    /// A required ancestor Block body is missing from the Ledger.
    MissingHistory,
    /// The replayed chain does not start at the profile's pinned Genesis.
    GenesisMismatch,
    /// A stored Block failed experimental validation during replay.
    InvalidBlock(BlockError),
}

impl fmt::Display for BranchViewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHistory => write!(f, "missing ancestor block history"),
            Self::GenesisMismatch => write!(f, "replayed chain does not match pinned Genesis"),
            Self::InvalidBlock(err) => write!(f, "invalid stored block during replay: {err}"),
        }
    }
}

impl std::error::Error for BranchViewError {}

/// Read-only candidate-parent view containing that branch's metadata, UTXO
/// set, and creating-Block map. Constructing or validating with it never
/// mutates active Ledger state.
#[derive(Clone, Debug)]
pub struct ReplayView(Arc<ReplayState>);

// Mining templates share the completed snapshot without copying Block Metadata
// or the captured UTXOs.
#[derive(Debug)]
struct ReplayState {
    parent_hash: Hash,
    metadata_by_hash: HashMap<Hash, BlockMetadata>,
    utxos: HashMap<OutputId, Output>,
    creators: HashMap<OutputId, Hash>,
}

impl ReplayView {
    /// Snapshot the current Tip, its LUTXO, and the specified inputs and their
    /// creating Block metadata for mining without access to Block bodies.
    pub fn from_tip<I: Indexer>(
        indexer: &I,
        inputs: impl IntoIterator<Item = OutputId>,
    ) -> Option<Self> {
        let tip = indexer.get_last_block_metadata()?.into_owned();
        let parent_hash = tip.hash;
        let lead_output = tip.lead_output;
        let mut state = ReplayState {
            parent_hash,
            metadata_by_hash: HashMap::from([(parent_hash, tip)]),
            utxos: HashMap::new(),
            creators: HashMap::new(),
        };
        for id in std::iter::once(lead_output).chain(inputs) {
            let Some(output) = indexer.get_output(&id) else {
                continue;
            };
            state.utxos.insert(id, output);

            let Some(hash) = indexer.get_block_from_output(&id) else {
                continue;
            };
            state.creators.insert(id, hash);
            if let std::collections::hash_map::Entry::Vacant(entry) =
                state.metadata_by_hash.entry(hash)
                && let Some(metadata) = indexer.get_block_metadata(&hash)
            {
                entry.insert(metadata.into_owned());
            }
        }
        Some(Self(Arc::new(state)))
    }

    /// Replay stored Blocks from the pinned Genesis to `parent_hash` in memory.
    ///
    /// Requires every ancestor body via `Ledger::get_block`; never reads or
    /// mutates active canonical Tip/UTXO state.
    pub fn from_ledger<L: crate::ledger::Ledger + Indexer>(
        ledger: &L,
        profile: &NetworkProfile,
        parent_hash: &Hash,
    ) -> Result<Self, BranchViewError> {
        let mut chain = Vec::new();
        let mut visited = HashSet::new();
        let mut cursor = *parent_hash;
        loop {
            if !visited.insert(cursor) {
                return Err(BranchViewError::InvalidBlock(BlockError::InvalidBlockHash(
                    cursor,
                )));
            }
            let block = ledger
                .get_block(&cursor)
                .ok_or(BranchViewError::MissingHistory)?;
            let prev = block.prev_block_hash;
            chain.push(block);
            if prev == [0; 32] {
                break;
            }
            cursor = prev;
        }
        drop(visited);
        let first = chain
            .last()
            .ok_or(BranchViewError::MissingHistory)?
            .as_ref();
        if first.version != crate::Version::ONE {
            return Err(BranchViewError::InvalidBlock(
                BlockError::UnsupportedBlockVersion(first.version.inner()),
            ));
        }
        if first.prev_block_hash != [0; 32]
            || first.header().hash() != profile.genesis_hash()
            || first != &profile.genesis_block()
        {
            return Err(BranchViewError::GenesisMismatch);
        }

        let mut view = Self(Arc::new(ReplayState {
            parent_hash: [0; 32],
            metadata_by_hash: HashMap::with_capacity(chain.len()),
            utxos: HashMap::new(),
            creators: HashMap::new(),
        }));

        for block in chain.into_iter().rev() {
            let is_genesis = block.prev_block_hash == [0; 32];
            let validated = verify_candidate_block(&block, profile, &view, is_genesis)
                .map_err(BranchViewError::InvalidBlock)?;
            let state = Arc::get_mut(&mut view.0).expect("view is private during replay");
            state
                .apply_block(&block, &validated.metadata)
                .map_err(BranchViewError::InvalidBlock)?;
            state
                .metadata_by_hash
                .insert(validated.hash, validated.metadata);
            state.parent_hash = validated.hash;
        }

        if view.parent_hash() != *parent_hash {
            return Err(BranchViewError::MissingHistory);
        }
        Ok(view)
    }

    /// Hash of the parent Block at the tip of this branch view.
    pub fn parent_hash(&self) -> Hash {
        self.0.parent_hash
    }

    /// Metadata of the parent Block at the tip of this branch view.
    pub fn metadata(&self) -> &BlockMetadata {
        self.0
            .metadata_by_hash
            .get(&self.0.parent_hash)
            .expect("a completed view always has parent metadata")
    }
}

impl ReplayState {
    fn apply_block(&mut self, block: &Block, metadata: &BlockMetadata) -> Result<(), BlockError> {
        for transaction in &block.transactions {
            for input in &transaction.inputs {
                let output_id = input.output_id();
                if self.utxos.remove(&output_id).is_none() {
                    return Err(TransactionError::InvalidOutput(output_id).into());
                }
            }
        }
        for (tx_index, transaction) in block.transactions.iter().enumerate() {
            let tx_hash = if tx_index == 0 {
                metadata.lead_output.tx_hash
            } else {
                transaction.hash()
            };
            for (index, output) in transaction.outputs.iter().enumerate() {
                let output_id = OutputId::new(tx_hash, index as u8);
                self.utxos.insert(output_id, *output);
                self.creators.insert(output_id, metadata.hash);
            }
        }
        Ok(())
    }
}

impl Indexer for ReplayView {
    fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
        Err(BlockError::Other(Box::new(std::io::Error::other(
            "ReplayView is read-only",
        ))))
    }

    fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
        self.0.metadata_by_hash.get(hash).map(Cow::Borrowed)
    }

    fn get_tip(&'_ self) -> Option<Hash> {
        (!self.0.metadata_by_hash.is_empty()).then_some(self.0.parent_hash)
    }

    fn get_output(&self, output_id: &OutputId) -> Option<Output> {
        self.0.utxos.get(output_id).copied()
    }

    fn query_outputs(&self, _query: &Query) -> Vec<OutputEntry> {
        Vec::new()
    }

    fn get_block_from_output(&self, output_id: &OutputId) -> Option<Hash> {
        self.0.creators.get(output_id).copied()
    }

    fn get_last_block_metadata(&'_ self) -> Option<Cow<'_, BlockMetadata>> {
        self.get_block_metadata(&self.0.parent_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CumulativeWork, SecretKey, Transaction, Version, ledger::Ledger, transaction::sighash,
        vm::op::r#const::*,
    };
    use std::collections::HashMap;

    #[derive(Default, Clone)]
    struct MockLedger {
        blocks: HashMap<Hash, Block>,
        metadata: HashMap<Hash, BlockMetadata>,
        utxos: HashMap<OutputId, Output>,
        tip: Option<Hash>,
    }

    impl MockLedger {
        fn insert_block(&mut self, block: Block, metadata: BlockMetadata) {
            let hash = metadata.hash;
            for tx in &block.transactions {
                let tx_hash = tx.hash();
                for (index, output) in tx.outputs.iter().enumerate() {
                    self.utxos
                        .insert(OutputId::new(tx_hash, index as u8), *output);
                }
            }
            self.blocks.insert(hash, block);
            self.metadata.insert(hash, metadata);
            self.tip = Some(hash);
        }
    }

    impl Indexer for MockLedger {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }

        fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            self.metadata.get(hash).map(Cow::Borrowed)
        }

        fn get_tip(&'_ self) -> Option<Hash> {
            self.tip
        }

        fn get_output(&self, output_id: &OutputId) -> Option<Output> {
            self.utxos.get(output_id).copied()
        }

        fn query_outputs(&self, _query: &Query) -> Vec<OutputEntry> {
            Vec::new()
        }

        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            self.tip
        }

        fn get_last_block_metadata(&'_ self) -> Option<Cow<'_, BlockMetadata>> {
            self.tip
                .as_ref()
                .and_then(|hash| self.metadata.get(hash))
                .map(Cow::Borrowed)
        }
    }

    impl Ledger for MockLedger {
        fn get_block(&'_ self, hash: &Hash) -> Option<Cow<'_, Block>> {
            self.blocks.get(hash).map(Cow::Borrowed)
        }
    }

    fn signed_tx(lead_id: OutputId, sk: &SecretKey, outputs: Vec<Output>) -> Transaction {
        let digest = sighash(&[lead_id], &outputs);
        let input = crate::transaction::Input::builder()
            .with_output_id(lead_id)
            .sign(sk, digest)
            .build()
            .unwrap();
        Transaction::new(vec![input], outputs)
    }

    #[allow(clippy::too_many_arguments)]
    fn mine_candidate(
        parent_hash: Hash,
        parent_mask: Hash,
        lead_id: OutputId,
        lead_sk: &SecretKey,
        next_supply: u64,
        next_mask: Hash,
        payout_outputs: Vec<Output>,
        extra_txs: Vec<Transaction>,
    ) -> Block {
        let mut outputs = vec![Output::new_v0(next_supply, &next_mask, &[0; 32])];
        outputs.extend(payout_outputs);
        let input_ids: Vec<OutputId> = vec![lead_id];
        let digest = sighash(input_ids.iter(), &outputs);
        let input = crate::transaction::Input::builder()
            .with_output_id(lead_id)
            .sign(lead_sk, digest)
            .build()
            .unwrap();
        let draft = Transaction::new(vec![input], outputs);
        let mut txs = vec![draft];
        txs.extend(extra_txs);
        let mut block = Block::new(Version::ONE, parent_hash);
        block.transactions = txs;
        let mining_root = block.mining_root();
        let lead_pk = crate::keypair(lead_sk).verifying_key().to_bytes();
        let nonce = (0u64..1_000_000)
            .find_map(|attempt| {
                let mut nonce = [0u8; 32];
                nonce[..8].copy_from_slice(&attempt.to_be_bytes());
                let solution =
                    crate::miner::mining_solution(&parent_hash, &lead_pk, &mining_root, &nonce);
                crate::matches_mask(&parent_mask, &solution).then_some(nonce)
            })
            .expect("test nonce found");
        block.transactions[0].outputs[0].commitment = nonce;
        let input_ids: Vec<OutputId> = block.transactions[0]
            .inputs
            .iter()
            .map(|input| input.output_id())
            .collect();
        let digest = sighash(input_ids.iter(), &block.transactions[0].outputs);
        block.transactions[0].inputs[0] = crate::transaction::Input::builder()
            .with_output_id(lead_id)
            .sign(lead_sk, digest)
            .build()
            .unwrap();
        block
    }

    fn genesis_metadata(profile: &NetworkProfile, genesis: &Block) -> BlockMetadata {
        BlockMetadata {
            version: Version::ONE,
            hash: profile.genesis_hash(),
            prev_block_hash: [0; 32],
            height: 0,
            cumulative_work: CumulativeWork::ZERO,
            work_credit: CumulativeWork::ZERO,
            solved_difficulty: 0,
            announced_difficulty: 4,
            locked_supply: profile.parameters().initial_supply,
            outside_pool: 0,
            historical_available_supply: 0,
            net_issuance: 0,
            net_replenishment: 0,
            fees: 0,
            ordinary_mining_inputs: 0,
            lead_output: OutputId::new(genesis.transactions[0].hash(), 0),
            merkle_root: genesis.merkle_root(),
            cursor: None,
        }
    }

    #[test]
    fn replay_reconstructs_parent_state_and_missing_history_is_reported() {
        let profile = NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let genesis_meta = genesis_metadata(&profile, &genesis);
        let lead_id = genesis_meta.lead_output;
        let block1 = mine_candidate(
            profile.genesis_hash(),
            profile.parameters().initial_mask,
            lead_id,
            &[7; 32],
            999_000,
            [0; 32],
            vec![Output::new_v1(1_000, &[9; 32], &[0; 32])],
            vec![],
        );
        let block1_meta = verify_candidate_block(
            &block1,
            &profile,
            &{
                // Build a temporary genesis-only view through the public
                // validation path.
                let mut ledger = MockLedger::default();
                ledger.insert_block(genesis.clone(), genesis_meta.clone());
                ReplayView::from_ledger(&ledger, &profile, &profile.genesis_hash()).unwrap()
            },
            false,
        )
        .unwrap()
        .metadata;
        let block1_hash = block1_meta.hash;
        let block1_lead = block1_meta.lead_output;
        let block2 = mine_candidate(
            block1_hash,
            [0; 32],
            block1_lead,
            &[7; 32],
            999_000,
            [0; 32],
            vec![],
            vec![],
        );
        let block2_meta = {
            let mut ledger = MockLedger::default();
            ledger.insert_block(genesis.clone(), genesis_meta.clone());
            ledger.insert_block(block1.clone(), block1_meta.clone());
            let view = ReplayView::from_ledger(&ledger, &profile, &block1_hash).unwrap();
            verify_candidate_block(&block2, &profile, &view, false)
                .unwrap()
                .metadata
        };
        let block2_hash = block2_meta.hash;

        let mut ledger = MockLedger::default();
        ledger.insert_block(genesis, genesis_meta);
        ledger.insert_block(block1.clone(), block1_meta.clone());
        ledger.insert_block(block2, block2_meta);
        let tip_before = ledger.tip;
        let view = ReplayView::from_ledger(&ledger, &profile, &block1_hash).unwrap();
        let snapshot = view.clone();
        assert!(std::ptr::eq(snapshot.metadata(), view.metadata()));
        assert_eq!(view.parent_hash(), block1_hash);
        assert_eq!(view.metadata().height, 1);
        assert_eq!(view.metadata().locked_supply, 999_000);
        assert_eq!(view.metadata().outside_pool, 1_000);
        assert_eq!(view.get_tip(), Some(block1_hash));
        assert_eq!(view.get_block_from_output(&block1_lead), Some(block1_hash));
        assert!(view.get_output(&block1_lead).is_some());
        assert_eq!(ledger.tip, tip_before);

        // Missing ancestor body is a structured missing-history error.
        ledger.blocks.remove(&block1_hash);
        assert_eq!(
            ReplayView::from_ledger(&ledger, &profile, &block2_hash).unwrap_err(),
            BranchViewError::MissingHistory
        );
        assert_eq!(
            ReplayView::from_ledger(&ledger, &profile, &[0xEE; 32]).unwrap_err(),
            BranchViewError::MissingHistory
        );
    }

    #[test]
    fn replay_rejects_unsupported_block_versions() {
        let profile = NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        for version in [Version::ZERO, Version::TWO, Version::THREE, Version(255)] {
            let mut block = profile.genesis_block();
            block.version = version;
            let hash = block.header().hash();
            let mut ledger = MockLedger::default();
            ledger.blocks.insert(hash, block);
            assert_eq!(
                ReplayView::from_ledger(&ledger, &profile, &hash).unwrap_err(),
                BranchViewError::InvalidBlock(BlockError::UnsupportedBlockVersion(version.inner()))
            );

            // A stored descendant with an unsupported version is rejected
            // during replay rather than treated as valid history.
            let descendant = Block::new(version, profile.genesis_hash());
            let descendant_hash = descendant.header().hash();
            let mut ledger = MockLedger::default();
            ledger
                .blocks
                .insert(profile.genesis_hash(), genesis.clone());
            ledger.blocks.insert(descendant_hash, descendant);
            assert_eq!(
                ReplayView::from_ledger(&ledger, &profile, &descendant_hash).unwrap_err(),
                BranchViewError::InvalidBlock(BlockError::UnsupportedBlockVersion(version.inner()))
            );
        }
    }

    #[test]
    fn branches_isolate_spends_of_common_outputs() {
        let profile = NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let genesis_meta = genesis_metadata(&profile, &genesis);
        let genesis_lead = genesis_meta.lead_output;
        let common_owner = [11u8; 32];
        let common_pk = crate::keypair(&common_owner).verifying_key().to_bytes();
        let common_payout = Output::new_v1(1_000, &common_pk, &[0; 32]);
        let block1 = mine_candidate(
            profile.genesis_hash(),
            profile.parameters().initial_mask,
            genesis_lead,
            &[7; 32],
            999_000,
            [0; 32],
            vec![common_payout],
            vec![],
        );
        let mut ledger = MockLedger::default();
        ledger.insert_block(genesis, genesis_meta);
        let genesis_view =
            ReplayView::from_ledger(&ledger, &profile, &profile.genesis_hash()).unwrap();
        let block1_meta = verify_candidate_block(&block1, &profile, &genesis_view, false)
            .unwrap()
            .metadata;
        let block1_hash = block1_meta.hash;
        let block1_lead = block1_meta.lead_output;
        ledger.insert_block(block1.clone(), block1_meta.clone());

        let common_id = OutputId::new(block1.transactions[0].hash(), 1);
        let make_branch = |tag: u8, amount_out: u64, fee: u64| {
            let ordinary = signed_tx(
                common_id,
                &common_owner,
                vec![Output::new_v1(amount_out, &[tag; 32], &[0; 32])],
            );
            let mining = mine_candidate(
                block1_hash,
                [0; 32],
                block1_lead,
                &[7; 32],
                999_000,
                [0; 32],
                vec![Output::new_v1(fee, &[9; 32], &[0; 32])],
                vec![ordinary.clone()],
            );
            // Mine helper signs only the LUTXO input; re-sign the extra tx is
            // unnecessary because it was signed above.
            let tx_mining = mining.transactions[0].clone();
            let mut block = Block::new(Version::ONE, block1_hash);
            block.transactions = vec![tx_mining, ordinary];
            // The mining transaction was mined over the same ordered txs.
            let view = {
                let mut temp = MockLedger::default();
                temp.insert_block(
                    profile.genesis_block(),
                    genesis_metadata(&profile, &profile.genesis_block()),
                );
                temp.insert_block(ledger.blocks[&block1_hash].clone(), block1_meta.clone());
                ReplayView::from_ledger(&temp, &profile, &block1_hash).unwrap()
            };
            let meta = verify_candidate_block(&block, &profile, &view, false)
                .unwrap()
                .metadata;
            (block, meta)
        };

        let (branch_a, meta_a) = make_branch(0xA1, 900, 100);
        let (branch_b, meta_b) = make_branch(0xB2, 800, 200);
        assert_ne!(meta_a.hash, meta_b.hash);
        ledger.insert_block(branch_a, meta_a.clone());
        ledger.insert_block(branch_b.clone(), meta_b.clone());
        let tip_before = ledger.tip;
        let meta_before = ledger.metadata[&meta_b.hash].clone();

        let view_a = ReplayView::from_ledger(&ledger, &profile, &meta_a.hash).unwrap();
        let view_b = ReplayView::from_ledger(&ledger, &profile, &meta_b.hash).unwrap();
        let a_output = OutputId::new(branch_a_transaction_hash(&ledger, &meta_a.hash, 1), 0);
        let b_output = OutputId::new(branch_b_transaction_hash(&ledger, &meta_b.hash, 1), 0);
        assert!(view_a.get_output(&a_output).is_some());
        assert!(view_a.get_output(&b_output).is_none());
        assert!(view_b.get_output(&b_output).is_some());
        assert!(view_b.get_output(&a_output).is_none());
        assert!(view_a.get_output(&common_id).is_none());
        assert!(view_b.get_output(&common_id).is_none());
        // Active Ledger view was neither mutated nor replaced.
        assert_eq!(ledger.tip, tip_before);
        assert_eq!(ledger.metadata[&meta_b.hash], meta_before);
    }

    fn branch_a_transaction_hash(ledger: &MockLedger, hash: &Hash, tx_index: usize) -> Hash {
        ledger.blocks[hash].transactions[tx_index].hash()
    }

    fn branch_b_transaction_hash(ledger: &MockLedger, hash: &Hash, tx_index: usize) -> Hash {
        ledger.blocks[hash].transactions[tx_index].hash()
    }

    #[test]
    fn branch_supply_height_script_resolves_creator_and_context() {
        let profile = NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let genesis_meta = genesis_metadata(&profile, &genesis);
        let lead_id = genesis_meta.lead_output;

        let mut script = Vec::new();
        script.push(OP_PUSH_SUPPLY);
        script.push(OP_PUSH_U32);
        script.extend_from_slice(&1_000u32.to_le_bytes());
        script.extend_from_slice(&[OP_EQUAL, OP_VERIFY]);
        script.push(OP_SELF_SUPPLY);
        script.push(OP_PUSH_U32);
        script.extend_from_slice(&1_000u32.to_le_bytes());
        script.extend_from_slice(&[OP_EQUAL, OP_VERIFY]);
        script.push(OP_PUSH_HEIGHT);
        script.extend_from_slice(&[OP_PUSH_BYTE, 1, OP_EQUAL, OP_VERIFY]);
        script.push(OP_SELF_HEIGHT);
        script.extend_from_slice(&[OP_PUSH_BYTE, 1, OP_EQUAL, OP_VERIFY, OP_RETURN]);
        assert!(script.len() <= 32);
        script.resize(32, OP_FALSE);
        let script_hash: Hash = script.try_into().unwrap();
        let script_output = Output::new_v2_with_commitment(1_000, &script_hash, &[0; 32]);
        let block1 = mine_candidate(
            profile.genesis_hash(),
            profile.parameters().initial_mask,
            lead_id,
            &[7; 32],
            999_000,
            [0; 32],
            vec![script_output],
            vec![],
        );
        let mut ledger = MockLedger::default();
        ledger.insert_block(genesis, genesis_meta);
        let genesis_view =
            ReplayView::from_ledger(&ledger, &profile, &profile.genesis_hash()).unwrap();
        let block1_meta = verify_candidate_block(&block1, &profile, &genesis_view, false)
            .unwrap()
            .metadata;
        let block1_hash = block1_meta.hash;
        let block1_lead = block1_meta.lead_output;
        ledger.insert_block(block1.clone(), block1_meta.clone());

        let script_output_id = OutputId::new(block1.transactions[0].hash(), 1);
        let spend_id = script_output_id;
        let ordinary_outputs = vec![Output::new_v1(900, &[9; 32], &[0; 32])];
        let digest = sighash(&[spend_id], &ordinary_outputs);
        let spend_tx = Transaction::new(
            vec![
                crate::transaction::Input::builder()
                    .with_output_id(spend_id)
                    .with_public_key([1; 32])
                    .sign(&[1; 32], digest)
                    .build()
                    .unwrap(),
            ],
            ordinary_outputs,
        );
        let candidate = mine_candidate(
            block1_hash,
            [0; 32],
            block1_lead,
            &[7; 32],
            999_000,
            [0; 32],
            vec![Output::new_v1(100, &[9; 32], &[0; 32])],
            vec![spend_tx],
        );
        let view = ReplayView::from_ledger(&ledger, &profile, &block1_hash).unwrap();
        let meta = verify_candidate_block(&candidate, &profile, &view, false)
            .unwrap()
            .metadata;
        assert_eq!(meta.height, 2);
        assert_eq!(
            view.get_block_from_output(&script_output_id),
            Some(block1_hash)
        );
        assert_eq!(view.metadata().historical_available_supply, 1_000);
        assert_eq!(view.metadata().outside_pool, 1_000);

        // A different local Tip that still has the same stored branch produces
        // the same candidate verdict and parent view.
        let mut ledger2 = ledger.clone();
        ledger2.tip = Some(block1_hash);
        let view2 = ReplayView::from_ledger(&ledger2, &profile, &block1_hash).unwrap();
        let result2 = verify_candidate_block(&candidate, &profile, &view2, false);
        assert!(result2.is_ok());
        assert_eq!(view2.metadata(), view.metadata());

        // A missing ancestor yields MissingHistory, not a panic or mutation.
        ledger2.blocks.clear();
        assert_eq!(
            ReplayView::from_ledger(&ledger2, &profile, &block1_hash).unwrap_err(),
            BranchViewError::MissingHistory
        );
    }

    #[test]
    fn branch_supply_script_after_replenishment_uses_context_and_creator_values() {
        let profile = NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let genesis_meta = genesis_metadata(&profile, &genesis);
        let genesis_lead = genesis_meta.lead_output;

        // The script distinguishes parent context (outside_pool 900, height 2)
        // from the Block that created the output (outside_pool 1000, height 1).
        let mut script = Vec::new();
        script.push(OP_PUSH_SUPPLY);
        script.push(OP_PUSH_U32);
        script.extend_from_slice(&900u32.to_le_bytes());
        script.extend_from_slice(&[OP_EQUAL, OP_VERIFY]);
        script.push(OP_SELF_SUPPLY);
        script.push(OP_PUSH_U32);
        script.extend_from_slice(&1_000u32.to_le_bytes());
        script.extend_from_slice(&[OP_EQUAL, OP_VERIFY]);
        script.push(OP_PUSH_HEIGHT);
        script.extend_from_slice(&[OP_PUSH_BYTE, 2, OP_EQUAL, OP_VERIFY]);
        script.push(OP_SELF_HEIGHT);
        script.extend_from_slice(&[OP_PUSH_BYTE, 1, OP_EQUAL, OP_VERIFY, OP_RETURN]);
        assert!(script.len() <= 32);
        script.resize(32, OP_FALSE);
        let script_hash: Hash = script.try_into().unwrap();
        let script_output = Output::new_v2_with_commitment(500, &script_hash, &[0; 32]);
        let fund_sk = [21u8; 32];
        let fund_pk = crate::keypair(&fund_sk).verifying_key().to_bytes();
        let fund_output = Output::new_v1(500, &fund_pk, &[0x11; 32]);

        let block1 = mine_candidate(
            profile.genesis_hash(),
            profile.parameters().initial_mask,
            genesis_lead,
            &[7; 32],
            999_000,
            [0; 32],
            vec![script_output, fund_output],
            vec![],
        );
        let mut ledger = MockLedger::default();
        ledger.insert_block(genesis, genesis_meta);
        let genesis_view =
            ReplayView::from_ledger(&ledger, &profile, &profile.genesis_hash()).unwrap();
        let block1_meta = verify_candidate_block(&block1, &profile, &genesis_view, false)
            .unwrap()
            .metadata;
        assert_eq!(block1_meta.height, 1);
        assert_eq!(block1_meta.outside_pool, 1_000);
        let block1_hash = block1_meta.hash;
        let block1_lead = block1_meta.lead_output;
        ledger.insert_block(block1.clone(), block1_meta);

        // Block 2 returns 100 via a Fee, reducing outside_pool to 900 while
        // historical Available Supply stays 1,000.
        let fund_output_id = OutputId::new(block1.transactions[0].hash(), 2);
        let fee_tx = signed_tx(
            fund_output_id,
            &fund_sk,
            vec![Output::new_v1(400, &fund_pk, &[0x12; 32])],
        );
        let block2 = mine_candidate(
            block1_hash,
            [0; 32],
            block1_lead,
            &[7; 32],
            999_100,
            [0; 32],
            vec![],
            vec![fee_tx],
        );
        let block1_view = ReplayView::from_ledger(&ledger, &profile, &block1_hash).unwrap();
        let block2_meta = verify_candidate_block(&block2, &profile, &block1_view, false)
            .unwrap()
            .metadata;
        assert_eq!(block2_meta.height, 2);
        assert_eq!(block2_meta.outside_pool, 900);
        assert_eq!(block2_meta.historical_available_supply, 1_000);
        assert_eq!(block2_meta.net_replenishment, 100);
        let block2_hash = block2_meta.hash;
        let block2_lead = block2_meta.lead_output;
        ledger.insert_block(block2, block2_meta);

        let script_output_id = OutputId::new(block1.transactions[0].hash(), 1);
        let script_outputs = vec![Output::new_v1(400, &fund_pk, &[0x13; 32])];
        let digest = sighash(&[script_output_id], &script_outputs);
        let spend_script = Transaction::new(
            vec![
                crate::transaction::Input::builder()
                    .with_output_id(script_output_id)
                    .with_public_key([1; 32])
                    .sign(&[1; 32], digest)
                    .build()
                    .unwrap(),
            ],
            script_outputs,
        );
        let candidate = mine_candidate(
            block2_hash,
            [0; 32],
            block2_lead,
            &[7; 32],
            999_100,
            [0; 32],
            vec![Output::new_v1(100, &fund_pk, &[0x14; 32])],
            vec![spend_script],
        );
        let block2_view = ReplayView::from_ledger(&ledger, &profile, &block2_hash).unwrap();
        assert_eq!(block2_view.metadata().outside_pool, 900);
        assert_eq!(block2_view.metadata().historical_available_supply, 1_000);
        assert_eq!(
            block2_view.get_block_from_output(&script_output_id),
            Some(block1_hash)
        );
        let candidate_meta = verify_candidate_block(&candidate, &profile, &block2_view, false)
            .unwrap()
            .metadata;
        assert_eq!(candidate_meta.height, 3);
    }
}
