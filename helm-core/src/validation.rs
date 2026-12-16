//! Revised protocol validation: explicit candidate context, LUTXO placement
//! and fixed covenant, ordinary transaction checks before Fee credit.

use crate::{
    Block, BlockError, CumulativeWork, Hash, Input, NetworkProfile, Transaction, TransactionError,
    Version,
    block::roots_with_first,
    ledger::{BlockMetadata, Indexer},
    mask_difficulty,
    transaction::{
        MAX_ALLOWED, MAX_WITNESS_SIZE, Output, OutputId, add_amount, ensure_unique_spends,
        sum_amounts,
    },
    vm::{Vm, lutxo_covenant, p2pkh, p2wsh},
};

/// The validation context for a Transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxValidationMode {
    /// Standalone, Mempool, and non-mining Block Transactions: reject every
    /// Version 0 Input spend and Output creation and require balance.
    Ordinary,
    /// Transaction zero of a non-Genesis Block: input[0] spends the parent
    /// LUTXO under the fixed covenant and output[0] creates the sole Version 0
    /// Output; every other Input/Output is ordinary and balance is replaced by
    /// Block-level conservation.
    MiningCandidate,
}

/// The validated result of a candidate Block.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedBlock {
    pub hash: Hash,
    pub metadata: BlockMetadata,
    pub fees: u128,
    pub ordinary_mining_inputs: u128,
}

/// Verify a Transaction in the requested mode against `view`.
pub fn verify_transaction_for_mode<L: Indexer>(
    tx: &Transaction,
    view: &L,
    _profile: &NetworkProfile,
    mode: TxValidationMode,
) -> Result<(), TransactionError> {
    validate_transaction(tx, view, mode).map(|_| ())
}

/// Verify a candidate Block against its parent branch view under the selected
/// revised Network Profile.
///
/// `parent_view` must be the branch view at `block.prev_block_hash`.
/// `require_pinned_genesis = true` is used for startup/Genesis validation:
/// `block.prev_block_hash == 0` must equal the profile's pinned Genesis hash.
/// Non-Genesis calls pass false and require a matching `parent_view`.
pub fn verify_candidate_block<L: Indexer>(
    block: &Block,
    profile: &NetworkProfile,
    parent_view: &L,
    require_pinned_genesis: bool,
) -> Result<ValidatedBlock, BlockError> {
    if block.version != Version::ONE {
        return Err(BlockError::UnsupportedBlockVersion(block.version.inner()));
    }
    if block.transactions.is_empty() {
        return Err(TransactionError::MissingInputs.into());
    }
    block.check_size()?;

    if block.prev_block_hash == [0; 32] {
        if block != &profile.genesis_block() {
            return Err(BlockError::GenesisMismatch);
        }
        // The pinned Genesis contains exactly one Transaction.
        let tx_hash = block.transactions[0].hash();
        let hash = block.header_with_root(tx_hash).hash();
        if require_pinned_genesis && hash != profile.genesis_hash() {
            return Err(BlockError::GenesisMismatch);
        }
        if parent_view.get_last_block_metadata().is_some() {
            return Err(BlockError::SecondGenesis);
        }
        let announced_difficulty =
            u16::try_from(mask_difficulty(&profile.parameters().initial_mask))
                .map_err(|_| BlockError::WorkOverflow)?;
        return Ok(ValidatedBlock {
            hash,
            metadata: BlockMetadata {
                version: block.version,
                hash,
                prev_block_hash: block.prev_block_hash,
                height: 0,
                cumulative_work: CumulativeWork::ZERO,
                work_credit: CumulativeWork::ZERO,
                solved_difficulty: 0,
                announced_difficulty,
                locked_supply: profile.parameters().initial_supply,
                outside_pool: 0,
                historical_available_supply: 0,
                net_issuance: 0,
                net_replenishment: 0,
                fees: 0,
                ordinary_mining_inputs: 0,
                lead_output: OutputId::new(tx_hash, 0),
                merkle_root: tx_hash,
                cursor: None,
            },
            fees: 0,
            ordinary_mining_inputs: 0,
        });
    }

    let parent = parent_view
        .get_last_block_metadata()
        .ok_or(BlockError::InvalidBlockHash(block.prev_block_hash))?;
    if parent.hash != block.prev_block_hash {
        return Err(BlockError::InvalidBlockHash(block.prev_block_hash));
    }

    ensure_unique_spends(
        block
            .transactions
            .iter()
            .flat_map(|tx| tx.inputs.iter().map(|input| &input.output_id)),
        block.transactions.iter().map(|tx| tx.inputs.len()).sum(),
    )?;

    let tx0 = &block.transactions[0];
    let lead_input = tx0
        .inputs
        .first()
        .ok_or(BlockError::InvalidLutxoPlacement)?;
    let lead_output = tx0
        .outputs
        .first()
        .ok_or(BlockError::InvalidLutxoPlacement)?;
    if lead_input.output_id() != parent.lead_output {
        return Err(BlockError::InvalidLutxoPlacement);
    }
    let prev_lead_utxo = parent_view
        .get_output(&parent.lead_output)
        .ok_or(BlockError::InvalidLutxoPlacement)?;
    if prev_lead_utxo.version() != Version::ZERO {
        return Err(BlockError::InvalidLutxoVersion);
    }
    if lead_output.version() != Version::ZERO {
        return Err(BlockError::InvalidLutxoVersion);
    }

    // Only tx[0].inputs[0] may spend Version 0 and only tx[0].outputs[0] may
    // create Version 0 anywhere in the Block.
    for (tx_index, tx) in block.transactions.iter().enumerate() {
        let first_ordinary = if tx_index == 0 { 1 } else { 0 };
        if tx
            .outputs
            .iter()
            .skip(first_ordinary)
            .any(|output| output.version() == Version::ZERO)
        {
            return Err(BlockError::InvalidLutxoPlacement);
        }
        for input in tx.inputs.iter().skip(first_ordinary) {
            if let Some(utxo) = parent_view.get_output(&input.output_id())
                && utxo.version() == Version::ZERO
            {
                return Err(BlockError::InvalidLutxoPlacement);
            }
        }
    }

    // Validate ordinary Transactions and their Fees before crediting any Mining
    // Transaction payout.
    let mut fees = 0_u128;
    for tx in &block.transactions[1..] {
        let (total_input, total_output) =
            validate_transaction(tx, parent_view, TxValidationMode::Ordinary)
                .map_err(BlockError::TransactionError)?;
        let fee = total_input
            .checked_sub(total_output)
            .ok_or(BlockError::TransactionError(
                TransactionError::InvalidBalance {
                    total_input: u64::try_from(total_input)
                        .map_err(|_| TransactionError::AmountOverflow)?,
                    total_output: u64::try_from(total_output)
                        .map_err(|_| TransactionError::AmountOverflow)?,
                },
            ))?;
        fees = fees
            .checked_add(fee)
            .ok_or(TransactionError::AmountOverflow)?;
    }

    let (ordinary_mining_inputs, ordinary_mining_outputs) =
        validate_transaction(tx0, parent_view, TxValidationMode::MiningCandidate)
            .map_err(map_mining_transaction_error)?;

    let difficulty = mask_difficulty(
        prev_lead_utxo
            .mask()
            .ok_or(BlockError::InvalidLutxoVersion)?,
    );
    let solved_difficulty = u16::try_from(difficulty).map_err(|_| BlockError::WorkOverflow)?;
    let announced_difficulty = u16::try_from(mask_difficulty(
        lead_output.mask().ok_or(BlockError::InvalidLutxoVersion)?,
    ))
    .map_err(|_| BlockError::WorkOverflow)?;

    check_supply_preservation(
        profile,
        solved_difficulty,
        prev_lead_utxo.amount(),
        lead_output.amount(),
        ordinary_mining_inputs,
        ordinary_mining_outputs,
        fees,
    )?;

    if announced_difficulty > profile.parameters().max_difficulty {
        return Err(BlockError::MaskTooDifficult);
    }
    let max_announced = solved_difficulty as u32 + profile.parameters().max_increase as u32;
    if announced_difficulty as u32 > max_announced {
        return Err(BlockError::MaskIncreaseTooLarge);
    }

    // Version 1 body-bound proof: Blake2s256(parent_header_hash || pk ||
    // mining_root || nonce), tested against the parent Mask. The Mining Root
    // blinds only the successor Nonce (output 0 commitment).
    let parent_mask = prev_lead_utxo
        .mask()
        .ok_or(BlockError::InvalidLutxoVersion)?;
    let nonce = lead_output.nonce().ok_or(BlockError::InvalidLutxoVersion)?;
    let tx_hash = tx0.hash();
    let [merkle_root, mining_root] =
        roots_with_first(&block.transactions, [tx_hash, tx0.mining_template_hash()]);
    let solution = crate::miner::mining_solution(
        &block.prev_block_hash,
        &lead_input.public_key,
        &mining_root,
        nonce,
    );
    if !crate::matches_mask(parent_mask, &solution) {
        return Err(BlockError::ChallengeError);
    }

    let mut work_credit = CumulativeWork::ZERO;
    work_credit
        .add_pow2(solved_difficulty)
        .map_err(|_| BlockError::WorkOverflow)?;
    let mut cumulative_work = parent.cumulative_work.clone();
    cumulative_work
        .add_pow2(solved_difficulty)
        .map_err(|_| BlockError::WorkOverflow)?;

    let net_issuance = prev_lead_utxo.amount().saturating_sub(lead_output.amount());
    let net_replenishment = lead_output.amount().saturating_sub(prev_lead_utxo.amount());
    let historical_available_supply = parent
        .historical_available_supply
        .checked_add(net_issuance as u128)
        .ok_or(BlockError::ConservationError)?;
    let outside_pool = profile
        .parameters()
        .initial_supply
        .checked_sub(lead_output.amount())
        .ok_or(BlockError::ConservationError)?;
    let header = block.header_with_root(merkle_root);
    let hash = header.hash();
    Ok(ValidatedBlock {
        hash,
        metadata: BlockMetadata {
            version: header.version,
            hash,
            prev_block_hash: header.prev_block_hash,
            height: parent
                .height
                .checked_add(1)
                .ok_or(BlockError::HeightOverflow)?,
            cumulative_work,
            work_credit,
            solved_difficulty,
            announced_difficulty,
            locked_supply: lead_output.amount(),
            outside_pool,
            historical_available_supply,
            net_issuance,
            net_replenishment,
            fees,
            ordinary_mining_inputs,
            lead_output: OutputId::new(tx_hash, 0),
            merkle_root: header.merkle_root,
            cursor: None,
        },
        fees,
        ordinary_mining_inputs,
    })
}

/// Check exact Mint Pool conservation and the solved-Difficulty issuance ceiling.
pub(crate) fn check_supply_preservation(
    profile: &NetworkProfile,
    solved_difficulty: u16,
    locked_supply_before: u64,
    locked_supply_after: u64,
    ordinary_mining_inputs: u128,
    ordinary_mining_outputs: u128,
    fees: u128,
) -> Result<(), BlockError> {
    let locked_supply_before = locked_supply_before as u128;
    let locked_supply_after = locked_supply_after as u128;
    let conservation_left = locked_supply_after
        .checked_add(ordinary_mining_outputs)
        .ok_or(BlockError::ConservationError)?;
    let conservation_right = locked_supply_before
        .checked_add(ordinary_mining_inputs)
        .and_then(|value| value.checked_add(fees))
        .ok_or(BlockError::ConservationError)?;
    if conservation_left != conservation_right {
        return Err(BlockError::ConservationError);
    }
    let max_draw = profile.reward(solved_difficulty) as u128;
    let min_supply = locked_supply_before.saturating_sub(max_draw);
    if locked_supply_after < min_supply {
        return Err(BlockError::RewardCeilingError);
    }
    Ok(())
}

fn map_mining_transaction_error(err: TransactionError) -> BlockError {
    match err {
        TransactionError::LutxoPlacement | TransactionError::ReservedVersionZero => {
            BlockError::InvalidLutxoPlacement
        }
        TransactionError::UnauthorizedLutxo => BlockError::InvalidLutxoSignature,
        other => BlockError::TransactionError(other),
    }
}

/// Return the checked ordinary Input and Output totals. For the Mining
/// Transaction these exclude the LUTXO on both sides of the transition.
pub(crate) fn validate_transaction<L: Indexer>(
    tx: &Transaction,
    view: &L,
    mode: TxValidationMode,
) -> Result<(u128, u128), TransactionError> {
    if tx.inputs.len() > MAX_ALLOWED {
        return Err(TransactionError::TooManyInputs);
    }
    if tx.outputs.len() > MAX_ALLOWED {
        return Err(TransactionError::TooManyOutputs);
    }
    if tx.inputs.is_empty() && tx.outputs.is_empty() {
        return Err(TransactionError::MissingInputs);
    }
    ensure_unique_spends(
        tx.inputs.iter().map(|input| &input.output_id),
        tx.inputs.len(),
    )?;

    match mode {
        TxValidationMode::Ordinary => validate_ordinary(tx, view),
        TxValidationMode::MiningCandidate => validate_mining_candidate(tx, view),
    }
}

fn validate_ordinary<L: Indexer>(
    tx: &Transaction,
    view: &L,
) -> Result<(u128, u128), TransactionError> {
    if tx
        .outputs
        .iter()
        .any(|output| output.version() == Version::ZERO)
    {
        return Err(TransactionError::ReservedVersionZero);
    }

    let mut vm = Vm::new(view, 0, tx);
    let total_input = validate_ordinary_inputs(
        tx.inputs.iter().enumerate(),
        view,
        &mut vm,
        TransactionError::ReservedVersionZero,
    )?;
    let total_output = sum_amounts(tx.outputs.iter().map(Output::amount))?;
    if total_output > total_input {
        return Err(TransactionError::InvalidBalance {
            total_input: u64::try_from(total_input)
                .map_err(|_| TransactionError::AmountOverflow)?,
            total_output: u64::try_from(total_output)
                .map_err(|_| TransactionError::AmountOverflow)?,
        });
    }
    Ok((total_input, total_output))
}

fn validate_mining_candidate<L: Indexer>(
    tx: &Transaction,
    view: &L,
) -> Result<(u128, u128), TransactionError> {
    let input0 = tx.inputs.first().ok_or(TransactionError::MissingInputs)?;
    let output0 = tx.outputs.first().ok_or(TransactionError::LutxoPlacement)?;
    if output0.version() != Version::ZERO {
        return Err(TransactionError::LutxoPlacement);
    }
    if tx
        .outputs
        .iter()
        .skip(1)
        .any(|output| output.version() == Version::ZERO)
    {
        return Err(TransactionError::LutxoPlacement);
    }
    let parent = view
        .get_last_block_metadata()
        .ok_or(TransactionError::LutxoPlacement)?;
    if input0.output_id() != parent.lead_output {
        return Err(TransactionError::LutxoPlacement);
    }
    let utxo0 = view
        .get_output(&input0.output_id())
        .ok_or(TransactionError::InvalidOutput(input0.output_id()))?;
    if utxo0.version() != Version::ZERO {
        return Err(TransactionError::LutxoPlacement);
    }

    let mut vm = Vm::new(view, 0, tx);
    vm.verify_input(0, &utxo0, lutxo_covenant())
        .map_err(|_| TransactionError::UnauthorizedLutxo)?;

    let ordinary_inputs = validate_ordinary_inputs(
        tx.inputs.iter().enumerate().skip(1),
        view,
        &mut vm,
        TransactionError::LutxoPlacement,
    )?;
    let ordinary_outputs = sum_amounts(tx.outputs[1..].iter().map(Output::amount))?;
    Ok((ordinary_inputs, ordinary_outputs))
}

fn validate_ordinary_inputs<'a, L: Indexer>(
    inputs: impl IntoIterator<Item = (usize, &'a Input)>,
    view: &L,
    vm: &mut Vm<'_, L>,
    version_zero_error: TransactionError,
) -> Result<u128, TransactionError> {
    let mut total = 0;
    for (index, input) in inputs {
        let output_id = input.output_id();
        let utxo = view
            .get_output(&output_id)
            .ok_or(TransactionError::InvalidOutput(output_id))?;
        if utxo.version() == Version::ZERO {
            return Err(version_zero_error);
        }
        total = add_amount(total, utxo.amount())?;
        validate_ordinary_condition(vm, index, input, &utxo)?;
    }
    Ok(total)
}

fn validate_ordinary_condition<L: Indexer>(
    vm: &mut Vm<'_, L>,
    input_index: usize,
    input: &Input,
    utxo: &Output,
) -> Result<(), TransactionError> {
    let result = match utxo.version() {
        Version::ZERO => return Err(TransactionError::ReservedVersionZero),
        Version::ONE => vm.verify_input(input_index, utxo, p2pkh()),
        Version::TWO => vm.verify_input(input_index, utxo, utxo.data()),
        Version::THREE => {
            if input.witness.is_empty() {
                return Err(TransactionError::EmptyWitness);
            }
            if input.witness.len() > MAX_WITNESS_SIZE {
                return Err(TransactionError::InvalidWitnessSize);
            }
            vm.verify_input(input_index, utxo, p2wsh())
                .and_then(|_| vm.verify_input(input_index, utxo, &input.witness))
        }
        version => return Err(TransactionError::InvalidVersion(version.inner())),
    };
    result.map_err(|error| TransactionError::Execution {
        output_id: input.output_id(),
        error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        SecretKey,
        ledger::{BlockMetadata, Indexer, OutputEntry, Query},
        transaction::sighash,
        vm::op::r#const::*,
    };
    use std::{borrow::Cow, collections::HashMap};

    #[derive(Default, Clone)]
    struct MockView {
        metadata: Option<BlockMetadata>,
        utxos: HashMap<OutputId, Output>,
        creators: HashMap<OutputId, Hash>,
    }

    impl Indexer for MockView {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }

        fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            self.metadata
                .as_ref()
                .filter(|metadata| metadata.hash == *hash)
                .map(Cow::Borrowed)
        }

        fn get_tip(&'_ self) -> Option<Hash> {
            self.metadata.as_ref().map(|metadata| metadata.hash)
        }

        fn get_output(&self, output_id: &OutputId) -> Option<Output> {
            self.utxos.get(output_id).copied()
        }

        fn query_outputs(&self, _query: &Query) -> Vec<OutputEntry> {
            unimplemented!()
        }

        fn get_block_from_output(&self, output_id: &OutputId) -> Option<Hash> {
            self.creators
                .get(output_id)
                .copied()
                .or(self.metadata.as_ref().map(|metadata| metadata.hash))
        }

        fn get_last_block_metadata(&'_ self) -> Option<Cow<'_, BlockMetadata>> {
            self.metadata.as_ref().map(Cow::Borrowed)
        }
    }

    struct PanicView;

    impl Indexer for PanicView {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            panic!("indexer must not be touched before version dispatch")
        }

        fn get_block_metadata(&'_ self, _hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            panic!("indexer must not be touched before version dispatch")
        }

        fn get_tip(&'_ self) -> Option<Hash> {
            panic!("indexer must not be touched before version dispatch")
        }

        fn get_output(&self, _output_id: &OutputId) -> Option<Output> {
            panic!("indexer must not be touched before version dispatch")
        }

        fn query_outputs(&self, _query: &Query) -> Vec<OutputEntry> {
            panic!("indexer must not be touched before version dispatch")
        }

        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            panic!("indexer must not be touched before version dispatch")
        }

        fn get_last_block_metadata(&'_ self) -> Option<Cow<'_, BlockMetadata>> {
            panic!("indexer must not be touched before version dispatch")
        }
    }

    struct GenesisFixture {
        profile: NetworkProfile,
        view: MockView,
        genesis_hash: Hash,
        lead_id: OutputId,
        lead_output: Output,
    }

    fn genesis_fixture() -> GenesisFixture {
        genesis_fixture_for(NetworkProfile::pilot())
    }

    fn genesis_fixture_for(profile: NetworkProfile) -> GenesisFixture {
        let genesis = profile.genesis_block();
        let genesis_hash = genesis.header().hash();
        let tx_hash = genesis.transactions[0].hash();
        let lead_id = OutputId::new(tx_hash, 0);
        let lead_output = genesis.transactions[0].outputs[0];
        let metadata = BlockMetadata {
            version: Version::ONE,
            hash: genesis_hash,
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
            lead_output: lead_id,
            merkle_root: genesis.merkle_root(),
            cursor: None,
        };
        let mut view = MockView {
            metadata: Some(metadata),
            utxos: HashMap::new(),
            creators: HashMap::new(),
        };
        view.utxos.insert(lead_id, lead_output);
        view.creators.insert(lead_id, genesis_hash);
        GenesisFixture {
            profile,
            view,
            genesis_hash,
            lead_id,
            lead_output,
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

    fn mining_tx(
        lead_id: OutputId,
        sk: &SecretKey,
        next_supply: u64,
        next_mask: Hash,
        extra_outputs: Vec<Output>,
    ) -> Transaction {
        let mut outputs = vec![Output::new_v0(next_supply, &next_mask, &[0; 32])];
        outputs.extend(extra_outputs);
        signed_tx(lead_id, sk, outputs)
    }

    fn candidate(prev: Hash, transactions: Vec<Transaction>) -> Block {
        let mut block = Block::new(Version::ONE, prev);
        block.transactions = transactions;
        block
    }

    fn fee_tx(view: &mut MockView, sk: &SecretKey, input_amount: u64, fee: u64) -> Transaction {
        let pk = crate::keypair(sk).verifying_key().to_bytes();
        let input_id = OutputId::new([9; 32], 0);
        let utxo = Output::new_v1(input_amount, &pk, &[0; 32]);
        view.utxos.insert(input_id, utxo);
        view.creators.insert(input_id, [7; 32]);
        let outputs = vec![Output::new_v1(input_amount - fee, &pk, &[0; 32])];
        signed_tx(input_id, sk, outputs)
    }

    fn add_v1_utxo(view: &mut MockView, id: OutputId, amount: u64, sk: &SecretKey) {
        let pk = crate::keypair(sk).verifying_key().to_bytes();
        view.utxos.insert(id, Output::new_v1(amount, &pk, &[0; 32]));
        view.creators.insert(id, [7; 32]);
    }

    fn set_parent_lutxo(fixture: &mut GenesisFixture, amount: u64, mask: Hash) {
        fixture
            .view
            .utxos
            .insert(fixture.lead_id, Output::new_v0(amount, &mask, &[0; 32]));
    }

    #[allow(clippy::too_many_arguments)]
    fn mining_tx_with_ordinary(
        lead_id: OutputId,
        lead_sk: &SecretKey,
        next_supply: u64,
        next_mask: Hash,
        payout_outputs: Vec<Output>,
        ordinary_inputs: &[(OutputId, SecretKey)],
    ) -> Transaction {
        let mut outputs = vec![Output::new_v0(next_supply, &next_mask, &[0; 32])];
        outputs.extend(payout_outputs);
        let mut signers = vec![(lead_id, *lead_sk)];
        signers.extend_from_slice(ordinary_inputs);
        let digest = sighash(signers.iter().map(|(id, _)| id), &outputs);
        let inputs = signers
            .into_iter()
            .map(|(id, sk)| {
                crate::transaction::Input::builder()
                    .with_output_id(id)
                    .sign(&sk, digest)
                    .build()
                    .unwrap()
            })
            .collect();
        Transaction::new(inputs, outputs)
    }

    fn resign_mining_tx(tx: &mut Transaction, keys: &[SecretKey]) {
        assert_eq!(tx.inputs.len(), keys.len());
        let input_ids: Vec<OutputId> = tx.inputs.iter().map(|input| input.output_id()).collect();
        let digest = sighash(input_ids.iter(), &tx.outputs);
        for (index, key) in keys.iter().enumerate() {
            let output_id = tx.inputs[index].output_id();
            tx.inputs[index] = crate::transaction::Input::builder()
                .with_output_id(output_id)
                .sign(key, digest)
                .build()
                .unwrap();
        }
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
        ordinary_inputs: &[(OutputId, SecretKey)],
        extra_txs: Vec<Transaction>,
    ) -> Block {
        let draft = mining_tx_with_ordinary(
            lead_id,
            lead_sk,
            next_supply,
            next_mask,
            payout_outputs,
            ordinary_inputs,
        );
        let mut transactions = vec![draft];
        transactions.extend(extra_txs);
        let mut block = candidate(parent_hash, transactions);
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
            .expect("test candidate nonce found");
        block.transactions[0].outputs[0].commitment = nonce;
        let mut keys = vec![*lead_sk];
        keys.extend(ordinary_inputs.iter().map(|(_, sk)| *sk));
        resign_mining_tx(&mut block.transactions[0], &keys);
        block
    }

    #[test]
    fn covenant_bytes_are_the_fixed_four_byte_script() {
        assert_eq!(lutxo_covenant(), &[0x00, 0x29, 0x30, 0x85]);
        assert_eq!(
            lutxo_covenant(),
            &[OP_FALSE, OP_LOCK_VERSION, OP_SIGHASH_ALL, OP_VERIFYSIG]
        );
    }

    #[test]
    fn candidate_version_dispatch_requires_version_one_before_indexer_access() {
        let profile = NetworkProfile::pilot();
        for version in [Version::ZERO, Version::TWO, Version::THREE, Version(255)] {
            let empty = Block::new(version, [1; 32]);
            assert_eq!(
                verify_candidate_block(&empty, &profile, &PanicView, false),
                Err(BlockError::UnsupportedBlockVersion(version.inner()))
            );

            let mut genesis = profile.genesis_block();
            genesis.version = version;
            assert_eq!(
                verify_candidate_block(&genesis, &profile, &PanicView, true),
                Err(BlockError::UnsupportedBlockVersion(version.inner()))
            );
        }
    }

    #[test]
    fn pinned_genesis_accepts_and_mismatch_or_second_rejected() {
        let fixture = genesis_fixture();
        let genesis = fixture.profile.genesis_block();
        let validated =
            verify_candidate_block(&genesis, &fixture.profile, &MockView::default(), true).unwrap();
        assert_eq!(validated.hash, fixture.profile.genesis_hash());
        assert_eq!(validated.metadata.height, 0);
        assert_eq!(validated.metadata.outside_pool, 0);
        assert_eq!(validated.fees, 0);
        assert_eq!(validated.ordinary_mining_inputs, 0);

        let mut wrong = genesis.clone();
        wrong.transactions[0].outputs[0].amount = 999_999;
        assert_eq!(
            verify_candidate_block(&wrong, &fixture.profile, &MockView::default(), true),
            Err(BlockError::GenesisMismatch)
        );
        assert_eq!(
            verify_candidate_block(&genesis, &fixture.profile, &fixture.view, false),
            Err(BlockError::SecondGenesis)
        );
    }

    #[test]
    fn two_keys_accept_the_same_parent_with_valid_authorization() {
        let fixture = genesis_fixture();
        for sk in [[7u8; 32], [8u8; 32]] {
            let block = mine_candidate(
                fixture.genesis_hash,
                fixture.profile.parameters().initial_mask,
                fixture.lead_id,
                &sk,
                999_000,
                [0; 32],
                vec![Output::new_v1(1_000, &[9; 32], &[0; 32])],
                &[],
                vec![],
            );
            let validated =
                verify_candidate_block(&block, &fixture.profile, &fixture.view, false).unwrap();
            assert_eq!(validated.metadata.height, 1);
            assert_eq!(validated.metadata.outside_pool, 1_000);
            assert_eq!(validated.metadata.work_credit, CumulativeWork::from(16u64));
            assert_eq!(
                validated.metadata.cumulative_work,
                CumulativeWork::from(16u64)
            );
            assert_eq!(
                validated.metadata.lead_output.tx_hash,
                block.transactions[0].hash()
            );
        }
    }

    #[test]
    fn wrong_parent_lutxo_is_rejected_even_with_valid_signature() {
        let mut fixture = genesis_fixture();
        let other_id = OutputId::new([5; 32], 0);
        let other_output = Output::new_v0(100, &[0; 32], &[0; 32]);
        fixture.view.utxos.insert(other_id, other_output);
        fixture.view.creators.insert(other_id, [4; 32]);
        let tx = mining_tx(other_id, &[7; 32], 90, [0; 32], vec![]);
        let block = candidate(fixture.genesis_hash, vec![tx]);
        assert_eq!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::InvalidLutxoPlacement)
        );
    }

    #[test]
    fn missing_or_wrong_version_successor_is_rejected() {
        let fixture = genesis_fixture();
        let mut tx = mining_tx(fixture.lead_id, &[7; 32], 999_000, [0; 32], vec![]);
        tx.outputs[0].version = Version::ONE;
        let block = candidate(fixture.genesis_hash, vec![tx]);
        assert_eq!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::InvalidLutxoVersion)
        );

        let mut no_output = mining_tx(fixture.lead_id, &[7; 32], 999_000, [0; 32], vec![]);
        no_output.outputs.clear();
        let block = candidate(fixture.genesis_hash, vec![no_output]);
        assert_eq!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::InvalidLutxoPlacement)
        );
    }

    #[test]
    fn historical_lutxo_spend_and_misplaced_v0_are_rejected() {
        let mut fixture = genesis_fixture();
        let historical_id = OutputId::new([3; 32], 0);
        fixture
            .view
            .utxos
            .insert(historical_id, Output::new_v0(50, &[0; 32], &[0; 32]));

        // Extra Version 0 input in the Mining Transaction.
        let outputs = vec![
            Output::new_v0(999_000, &[0; 32], &[0; 32]),
            Output::new_v1(1_000, &[9; 32], &[0; 32]),
        ];
        let digest = sighash(&[fixture.lead_id, historical_id], &outputs);
        let input0 = crate::transaction::Input::builder()
            .with_output_id(fixture.lead_id)
            .sign(&[7; 32], digest)
            .build()
            .unwrap();
        let input1 = crate::transaction::Input::builder()
            .with_output_id(historical_id)
            .sign(&[6; 32], digest)
            .build()
            .unwrap();
        let tx = Transaction::new(vec![input0, input1], outputs);
        let block = candidate(fixture.genesis_hash, vec![tx]);
        assert_eq!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::InvalidLutxoPlacement)
        );

        // Extra Version 0 output in the Mining Transaction.
        let tx = signed_tx(
            fixture.lead_id,
            &[7; 32],
            vec![
                Output::new_v0(999_000, &[0; 32], &[0; 32]),
                Output::new_v0(1_000, &[0; 32], &[0; 32]),
            ],
        );
        let block = candidate(fixture.genesis_hash, vec![tx]);
        assert_eq!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::InvalidLutxoPlacement)
        );

        // Non-mining Transaction creating Version 0 output.
        let pk = crate::keypair(&[11; 32]).verifying_key().to_bytes();
        let fee_id = OutputId::new([8; 32], 0);
        fixture
            .view
            .utxos
            .insert(fee_id, Output::new_v1(100, &pk, &[0; 32]));
        fixture.view.creators.insert(fee_id, [7; 32]);
        let bad_ordinary = signed_tx(
            fee_id,
            &[11; 32],
            vec![Output::new_v0(90, &[0; 32], &[0; 32])],
        );
        let mining = mining_tx(fixture.lead_id, &[7; 32], 999_000, [0; 32], vec![]);
        let block = candidate(fixture.genesis_hash, vec![mining, bad_ordinary]);
        assert_eq!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::InvalidLutxoPlacement)
        );

        // Non-mining Transaction spending a historical Version 0 output.
        let spend_hist = signed_tx(
            historical_id,
            &[6; 32],
            vec![Output::new_v1(50, &pk, &[0; 32])],
        );
        let mining = mining_tx(fixture.lead_id, &[7; 32], 999_000, [0; 32], vec![]);
        let block = candidate(fixture.genesis_hash, vec![mining, spend_hist]);
        assert_eq!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::InvalidLutxoPlacement)
        );
    }

    #[test]
    fn bad_lutxo_signature_is_rejected() {
        let fixture = genesis_fixture();
        let mut tx = mining_tx(fixture.lead_id, &[7; 32], 999_000, [0; 32], vec![]);
        tx.inputs[0].set_signature([0; 64]);
        let block = candidate(fixture.genesis_hash, vec![tx]);
        assert_eq!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::InvalidLutxoSignature)
        );
    }

    #[test]
    fn ordinary_transactions_and_fees_are_validated_before_mining_claim() {
        let mut fixture = genesis_fixture();
        let fee_payer = [11u8; 32];
        let fee_tx = fee_tx(&mut fixture.view, &fee_payer, 20, 7);
        let block = mine_candidate(
            fixture.genesis_hash,
            fixture.profile.parameters().initial_mask,
            fixture.lead_id,
            &[7; 32],
            999_000,
            [0; 32],
            vec![Output::new_v1(1_007, &[9; 32], &[0; 32])],
            &[],
            vec![fee_tx.clone()],
        );
        let validated =
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false).unwrap();
        assert_eq!(validated.fees, 7);
        assert_eq!(validated.ordinary_mining_inputs, 0);

        // Overspending ordinary transaction rejects the whole Block.
        let mut fixture = genesis_fixture();
        let pk = crate::keypair(&fee_payer).verifying_key().to_bytes();
        let fee_id = OutputId::new([9; 32], 0);
        fixture
            .view
            .utxos
            .insert(fee_id, Output::new_v1(100, &pk, &[0; 32]));
        fixture.view.creators.insert(fee_id, [7; 32]);
        let bad_fee = signed_tx(fee_id, &fee_payer, vec![Output::new_v1(150, &pk, &[0; 32])]);
        let mining = mining_tx(
            fixture.lead_id,
            &[7; 32],
            998_000,
            [0; 32],
            vec![Output::new_v1(2_000, &[9; 32], &[0; 32])],
        );
        let block = candidate(fixture.genesis_hash, vec![mining, bad_fee]);
        assert!(matches!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::TransactionError(
                TransactionError::InvalidBalance { .. }
            ))
        ));

        // Invalid ordinary Spending Condition rejects even with a valid fee.
        let mut fee_tx_bad_sig = fee_tx;
        fee_tx_bad_sig.inputs[0].set_signature([0; 64]);
        let mining = mining_tx(
            fixture.lead_id,
            &[7; 32],
            999_000,
            [0; 32],
            vec![Output::new_v1(1_007, &[9; 32], &[0; 32])],
        );
        let block = candidate(fixture.genesis_hash, vec![mining, fee_tx_bad_sig]);
        assert!(matches!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::TransactionError(
                TransactionError::Execution { .. }
            ))
        ));
    }

    #[test]
    fn duplicate_spend_and_same_block_child_are_rejected() {
        let mut fixture = genesis_fixture();
        let fee_payer = [11u8; 32];
        let first = fee_tx(&mut fixture.view, &fee_payer, 20, 7);
        let second = first.clone();
        let mining = mining_tx(fixture.lead_id, &[7; 32], 999_000, [0; 32], vec![]);
        let block = candidate(fixture.genesis_hash, vec![mining, first, second]);
        assert!(matches!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::TransactionError(TransactionError::DoubleSpend(
                _
            )))
        ));

        // A Transaction spending an Output created earlier in the same Block
        // cannot resolve it against the parent view.
        let mut fixture = genesis_fixture();
        let parent_tx = fee_tx(&mut fixture.view, &fee_payer, 100, 10);
        let created_id = OutputId::new(parent_tx.hash(), 0);
        let child_outputs = vec![Output::new_v1(85, &[9; 32], &[0; 32])];
        let child_digest = sighash(&[created_id], &child_outputs);
        let child = Transaction::new(
            vec![
                crate::transaction::Input::builder()
                    .with_output_id(created_id)
                    .sign(&[9; 32], child_digest)
                    .build()
                    .unwrap(),
            ],
            child_outputs,
        );
        let mining = mining_tx(fixture.lead_id, &[7; 32], 999_000, [0; 32], vec![]);
        let block = candidate(fixture.genesis_hash, vec![mining, parent_tx, child]);
        assert!(matches!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::TransactionError(TransactionError::InvalidOutput(id))) if id == created_id
        ));
    }

    #[test]
    fn conservation_vectors_and_metrics() {
        for (payout, valid) in [(35u64, true), (34, false), (36, false)] {
            let mut fixture = genesis_fixture();
            let mask = fixture.profile.parameters().initial_mask;
            set_parent_lutxo(&mut fixture, 100, mask);
            let ordinary_id = OutputId::new([8; 32], 0);
            add_v1_utxo(&mut fixture.view, ordinary_id, 30, &[11; 32]);
            let block = mine_candidate(
                fixture.genesis_hash,
                mask,
                fixture.lead_id,
                &[7; 32],
                95,
                [0; 32],
                vec![Output::new_v1(payout, &[9; 32], &[0; 32])],
                &[(ordinary_id, [11; 32])],
                vec![],
            );
            let result = verify_candidate_block(&block, &fixture.profile, &fixture.view, false);
            if valid {
                let validated = result.unwrap();
                assert_eq!(validated.metadata.locked_supply, 95);
                assert_eq!(validated.metadata.outside_pool, 1_000_000 - 95);
                assert_eq!(validated.metadata.historical_available_supply, 5);
                assert_eq!(validated.metadata.net_issuance, 5);
                assert_eq!(validated.metadata.net_replenishment, 0);
                assert_eq!(validated.metadata.fees, 0);
                assert_eq!(validated.metadata.ordinary_mining_inputs, 30);
                assert_eq!(validated.metadata.solved_difficulty, 4);
                assert_eq!(validated.metadata.announced_difficulty, 0);
            } else {
                assert_eq!(result, Err(BlockError::ConservationError));
            }
        }
    }

    #[test]
    fn fee_replenishment_and_partial_multiple_payouts_are_accepted() {
        let mut fixture = genesis_fixture();
        let mask = fixture.profile.parameters().initial_mask;
        set_parent_lutxo(&mut fixture, 100, mask);
        let ordinary_id = OutputId::new([8; 32], 0);
        add_v1_utxo(&mut fixture.view, ordinary_id, 30, &[11; 32]);
        let fee = fee_tx(&mut fixture.view, &[12; 32], 20, 2);
        let block = mine_candidate(
            fixture.genesis_hash,
            mask,
            fixture.lead_id,
            &[7; 32],
            125,
            [0; 32],
            vec![Output::new_v1(7, &[9; 32], &[0; 32])],
            &[(ordinary_id, [11; 32])],
            vec![fee],
        );
        let validated =
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false).unwrap();
        assert_eq!(validated.fees, 2);
        assert_eq!(validated.metadata.fees, 2);
        assert_eq!(validated.metadata.ordinary_mining_inputs, 30);
        assert_eq!(validated.metadata.locked_supply, 125);
        assert_eq!(validated.metadata.net_issuance, 0);
        assert_eq!(validated.metadata.net_replenishment, 25);
        assert_eq!(validated.metadata.historical_available_supply, 0);
        assert_eq!(validated.metadata.outside_pool, 1_000_000 - 125);

        let mut fixture = genesis_fixture();
        let mask = fixture.profile.parameters().initial_mask;
        set_parent_lutxo(&mut fixture, 100, mask);
        let block = mine_candidate(
            fixture.genesis_hash,
            mask,
            fixture.lead_id,
            &[7; 32],
            90,
            [0; 32],
            vec![
                Output::new_v1(4, &[9; 32], &[0; 32]),
                Output::new_v1(6, &[9; 32], &[0; 32]),
            ],
            &[],
            vec![],
        );
        let validated =
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false).unwrap();
        assert_eq!(validated.metadata.net_issuance, 10);
        assert_eq!(validated.metadata.historical_available_supply, 10);
        assert_eq!(validated.metadata.locked_supply, 90);

        // Ordinary contribution replenishes the pool with no issuance.
        let mut fixture = genesis_fixture();
        let mask = fixture.profile.parameters().initial_mask;
        set_parent_lutxo(&mut fixture, 100, mask);
        let ordinary_id = OutputId::new([8; 32], 0);
        add_v1_utxo(&mut fixture.view, ordinary_id, 10, &[11; 32]);
        let block = mine_candidate(
            fixture.genesis_hash,
            mask,
            fixture.lead_id,
            &[7; 32],
            110,
            [0; 32],
            vec![],
            &[(ordinary_id, [11; 32])],
            vec![],
        );
        let validated =
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false).unwrap();
        assert_eq!(validated.metadata.net_replenishment, 10);
        assert_eq!(validated.metadata.net_issuance, 0);
        assert_eq!(validated.metadata.historical_available_supply, 0);
        assert_eq!(validated.metadata.ordinary_mining_inputs, 10);
    }

    #[test]
    fn reward_ceiling_boundaries_difficulty_zero_and_empty_pool() {
        let one_bit_mask = {
            let mut mask = [0u8; 32];
            mask[0] = 1;
            mask
        };
        for (next_supply, payout, valid) in [(312u64, 4688u64, true), (311, 4689, false)] {
            let mut fixture = genesis_fixture();
            set_parent_lutxo(&mut fixture, 5_000, one_bit_mask);
            let block = mine_candidate(
                fixture.genesis_hash,
                one_bit_mask,
                fixture.lead_id,
                &[7; 32],
                next_supply,
                [0; 32],
                vec![Output::new_v1(payout, &[9; 32], &[0; 32])],
                &[],
                vec![],
            );
            let result = verify_candidate_block(&block, &fixture.profile, &fixture.view, false);
            if valid {
                let validated = result.unwrap();
                assert_eq!(validated.metadata.solved_difficulty, 1);
                assert_eq!(validated.metadata.net_issuance, 4_688);
            } else {
                assert_eq!(result, Err(BlockError::RewardCeilingError));
            }
        }

        // Difficulty 0: any net draw is rejected even if conservation holds.
        let mut fixture = genesis_fixture();
        set_parent_lutxo(&mut fixture, 100, [0; 32]);
        let block = mine_candidate(
            fixture.genesis_hash,
            [0; 32],
            fixture.lead_id,
            &[7; 32],
            99,
            [0; 32],
            vec![Output::new_v1(1, &[9; 32], &[0; 32])],
            &[],
            vec![],
        );
        assert_eq!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::RewardCeilingError)
        );

        // Difficulty 0 permits a Fee-funded payout at the same pool amount.
        let mut fixture = genesis_fixture();
        set_parent_lutxo(&mut fixture, 100, [0; 32]);
        let fee = fee_tx(&mut fixture.view, &[12; 32], 20, 2);
        let block = mine_candidate(
            fixture.genesis_hash,
            [0; 32],
            fixture.lead_id,
            &[7; 32],
            100,
            [0; 32],
            vec![Output::new_v1(2, &[9; 32], &[0; 32])],
            &[],
            vec![fee],
        );
        let validated =
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false).unwrap();
        assert_eq!(validated.metadata.net_issuance, 0);
        assert_eq!(validated.metadata.fees, 2);
        assert_eq!(validated.metadata.locked_supply, 100);

        // Over-paying at Difficulty 0 still fails conservation.
        let mut fixture = genesis_fixture();
        set_parent_lutxo(&mut fixture, 100, [0; 32]);
        let fee = fee_tx(&mut fixture.view, &[12; 32], 20, 2);
        let block = mine_candidate(
            fixture.genesis_hash,
            [0; 32],
            fixture.lead_id,
            &[7; 32],
            100,
            [0; 32],
            vec![Output::new_v1(3, &[9; 32], &[0; 32])],
            &[],
            vec![fee],
        );
        assert_eq!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::ConservationError)
        );

        // Empty pool with no payouts rolls over.
        let mut fixture = genesis_fixture();
        set_parent_lutxo(&mut fixture, 0, [0; 32]);
        let block = mine_candidate(
            fixture.genesis_hash,
            [0; 32],
            fixture.lead_id,
            &[7; 32],
            0,
            [0; 32],
            vec![],
            &[],
            vec![],
        );
        let validated =
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false).unwrap();
        assert_eq!(validated.metadata.locked_supply, 0);
        assert_eq!(validated.metadata.net_issuance, 0);
    }

    #[test]
    fn conservation_rejects_missing_unauthorized_and_overflowing_inputs() {
        let mut fixture = genesis_fixture();
        let mask = fixture.profile.parameters().initial_mask;
        set_parent_lutxo(&mut fixture, 100, mask);
        let missing_id = OutputId::new([77; 32], 0);
        let tx = mining_tx_with_ordinary(
            fixture.lead_id,
            &[7; 32],
            70,
            [0; 32],
            vec![Output::new_v1(30, &[9; 32], &[0; 32])],
            &[(missing_id, [11; 32])],
        );
        let block = candidate(fixture.genesis_hash, vec![tx]);
        assert!(matches!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::TransactionError(TransactionError::InvalidOutput(id))) if id == missing_id
        ));

        let mut fixture = genesis_fixture();
        let mask = fixture.profile.parameters().initial_mask;
        set_parent_lutxo(&mut fixture, 100, mask);
        let ordinary_id = OutputId::new([8; 32], 0);
        add_v1_utxo(&mut fixture.view, ordinary_id, 30, &[11; 32]);
        let mut tx = mining_tx_with_ordinary(
            fixture.lead_id,
            &[7; 32],
            95,
            [0; 32],
            vec![Output::new_v1(35, &[9; 32], &[0; 32])],
            &[(ordinary_id, [11; 32])],
        );
        tx.inputs[1].set_signature([0; 64]);
        let block = candidate(fixture.genesis_hash, vec![tx]);
        assert!(matches!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::TransactionError(
                TransactionError::Execution { .. }
            ))
        ));

        let mut fixture = genesis_fixture();
        fixture
            .view
            .metadata
            .as_mut()
            .unwrap()
            .historical_available_supply = u128::MAX;
        let mask = fixture.profile.parameters().initial_mask;
        set_parent_lutxo(&mut fixture, 100, mask);
        let block = mine_candidate(
            fixture.genesis_hash,
            mask,
            fixture.lead_id,
            &[7; 32],
            95,
            [0; 32],
            vec![Output::new_v1(5, &[9; 32], &[0; 32])],
            &[],
            vec![],
        );
        assert_eq!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::ConservationError)
        );
    }

    #[test]
    fn successor_mask_bounds_equal_difficulty_and_downward_moves() {
        let fixture = genesis_fixture();
        let initial_mask = fixture.profile.parameters().initial_mask;

        let exact_increase_mask = {
            let mut mask = [0u8; 32];
            mask[0] = 0x3f; // Difficulty 6 = 4 + max_increase(2)
            mask
        };
        let block = mine_candidate(
            fixture.genesis_hash,
            initial_mask,
            fixture.lead_id,
            &[7; 32],
            999_000,
            exact_increase_mask,
            vec![Output::new_v1(1_000, &[9; 32], &[0; 32])],
            &[],
            vec![],
        );
        let validated =
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false).unwrap();
        assert_eq!(validated.metadata.announced_difficulty, 6);

        let over_increase_mask = {
            let mut mask = [0u8; 32];
            mask[0] = 0x7f; // Difficulty 7, one bit above 4 + 2
            mask
        };
        let block = mine_candidate(
            fixture.genesis_hash,
            initial_mask,
            fixture.lead_id,
            &[7; 32],
            999_000,
            over_increase_mask,
            vec![Output::new_v1(1_000, &[9; 32], &[0; 32])],
            &[],
            vec![],
        );
        assert_eq!(
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false),
            Err(BlockError::MaskIncreaseTooLarge)
        );

        let equal_difficulty_distinct_mask = {
            let mut mask = [0u8; 32];
            mask[0] = 0xf0; // Difficulty 4, different bits
            mask
        };
        let block = mine_candidate(
            fixture.genesis_hash,
            initial_mask,
            fixture.lead_id,
            &[7; 32],
            999_000,
            equal_difficulty_distinct_mask,
            vec![Output::new_v1(1_000, &[9; 32], &[0; 32])],
            &[],
            vec![],
        );
        let validated =
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false).unwrap();
        assert_eq!(validated.metadata.announced_difficulty, 4);

        let block = mine_candidate(
            fixture.genesis_hash,
            initial_mask,
            fixture.lead_id,
            &[7; 32],
            999_000,
            [0; 32],
            vec![Output::new_v1(1_000, &[9; 32], &[0; 32])],
            &[],
            vec![],
        );
        let validated =
            verify_candidate_block(&block, &fixture.profile, &fixture.view, false).unwrap();
        assert_eq!(validated.metadata.announced_difficulty, 0);

        // Alternate profile with max_difficulty = 4 isolates the upper bound.
        let alt_profile = NetworkProfile::new(crate::NetworkProfileParams {
            max_difficulty: 4,
            ..*NetworkProfile::pilot().parameters()
        })
        .unwrap();
        let alt = genesis_fixture_for(alt_profile);
        let alt_initial = alt.profile.parameters().initial_mask;

        let block = mine_candidate(
            alt.genesis_hash,
            alt_initial,
            alt.lead_id,
            &[7; 32],
            999_000,
            equal_difficulty_distinct_mask,
            vec![Output::new_v1(1_000, &[9; 32], &[0; 32])],
            &[],
            vec![],
        );
        let validated = verify_candidate_block(&block, &alt.profile, &alt.view, false).unwrap();
        assert_eq!(validated.metadata.announced_difficulty, 4);

        let one_over_max = {
            let mut mask = [0u8; 32];
            mask[0] = 0x1f; // Difficulty 5, one bit above max_difficulty 4
            mask
        };
        let block = mine_candidate(
            alt.genesis_hash,
            alt_initial,
            alt.lead_id,
            &[7; 32],
            999_000,
            one_over_max,
            vec![Output::new_v1(1_000, &[9; 32], &[0; 32])],
            &[],
            vec![],
        );
        assert_eq!(
            verify_candidate_block(&block, &alt.profile, &alt.view, false),
            Err(BlockError::MaskTooDifficult)
        );
    }

    fn old_nonce_invalid(block: &Block, parent_hash: &Hash, parent_mask: &Hash) -> bool {
        let tx0 = &block.transactions[0];
        let pk = tx0.inputs[0].public_key;
        let nonce = tx0.outputs[0].commitment;
        let solution =
            crate::miner::mining_solution(parent_hash, &pk, &block.mining_root(), &nonce);
        !crate::matches_mask(parent_mask, &solution)
    }

    #[test]
    fn fixed_nonzero_mask_mutations_fail_with_old_nonce_after_resigning() {
        let fixture = genesis_fixture();
        let parent_mask = fixture.profile.parameters().initial_mask;
        let payout = Output::new_v1(1_000, &[9; 32], &[0; 32]);
        let block = mine_candidate(
            fixture.genesis_hash,
            parent_mask,
            fixture.lead_id,
            &[7; 32],
            999_000,
            [0; 32],
            vec![payout],
            &[],
            vec![],
        );
        assert!(verify_candidate_block(&block, &fixture.profile, &fixture.view, false).is_ok());
        let old_nonce = block.transactions[0].outputs[0].commitment;

        // Parent Block Header hash change: signature does not commit to it,
        // but the proof of work does.
        let mut parent_found = false;
        for tag in 0x40u8..=0xff {
            let alt_parent = [tag; 32];
            let mut alt_view = fixture.view.clone();
            alt_view.metadata.as_mut().unwrap().hash = alt_parent;
            let mut parent_mutated = block.clone();
            parent_mutated.prev_block_hash = alt_parent;
            if old_nonce_invalid(&parent_mutated, &alt_parent, &parent_mask) {
                assert_eq!(
                    verify_candidate_block(&parent_mutated, &fixture.profile, &alt_view, false),
                    Err(BlockError::ChallengeError)
                );
                parent_found = true;
                break;
            }
        }
        assert!(parent_found);

        // Miner key mutation, re-signed to isolate PoW.
        let mut key_found = false;
        for tag in 8u8..=0xff {
            let mut key_mutated = block.clone();
            resign_mining_tx(&mut key_mutated.transactions[0], &[[tag; 32]]);
            assert_eq!(key_mutated.transactions[0].outputs[0].commitment, old_nonce);
            if old_nonce_invalid(&key_mutated, &fixture.genesis_hash, &parent_mask) {
                assert_eq!(
                    verify_candidate_block(&key_mutated, &fixture.profile, &fixture.view, false),
                    Err(BlockError::ChallengeError)
                );
                key_found = true;
                break;
            }
        }
        assert!(key_found);

        // Payout mutation, re-signed with the same miner key.
        let mut payout_found = false;
        for tag in 8u8..=0xff {
            let mut payout_mutated = block.clone();
            payout_mutated.transactions[0].outputs[1] = Output::new_v1(1_000, &[tag; 32], &[0; 32]);
            resign_mining_tx(&mut payout_mutated.transactions[0], &[[7; 32]]);
            assert_eq!(
                payout_mutated.transactions[0].outputs[0].commitment,
                old_nonce
            );
            if old_nonce_invalid(&payout_mutated, &fixture.genesis_hash, &parent_mask) {
                assert_eq!(
                    verify_candidate_block(&payout_mutated, &fixture.profile, &fixture.view, false),
                    Err(BlockError::ChallengeError)
                );
                payout_found = true;
                break;
            }
        }
        assert!(payout_found);

        // Successor Mask mutation to an equal-Difficulty distinct Mask.
        let mut mask_found = false;
        for byte in [
            0xf0u8, 0xaa, 0x55, 0x33, 0xcc, 0x66, 0x99, 0x3c, 0xc3, 0x5a, 0xa5,
        ] {
            let mut alt_mask = [0u8; 32];
            alt_mask[0] = byte;
            let mut mask_mutated = block.clone();
            mask_mutated.transactions[0].outputs[0].data = alt_mask;
            resign_mining_tx(&mut mask_mutated.transactions[0], &[[7; 32]]);
            assert_eq!(
                mask_mutated.transactions[0].outputs[0].commitment,
                old_nonce
            );
            if old_nonce_invalid(&mask_mutated, &fixture.genesis_hash, &parent_mask) {
                assert_eq!(
                    verify_candidate_block(&mask_mutated, &fixture.profile, &fixture.view, false),
                    Err(BlockError::ChallengeError)
                );
                mask_found = true;
                break;
            }
        }
        assert!(mask_found);

        // A fresh Nonce with the mutated body is accepted, isolating proof of
        // work from authorization.
        let fresh = mine_candidate(
            fixture.genesis_hash,
            parent_mask,
            fixture.lead_id,
            &[7; 32],
            999_000,
            [0; 32],
            vec![Output::new_v1(1_000, &[10; 32], &[0; 32])],
            &[],
            vec![],
        );
        assert!(verify_candidate_block(&fresh, &fixture.profile, &fixture.view, false).is_ok());

        // Transaction order mutation changes the Mining Root and old Nonce
        // fails while the Mining Transaction signatures remain unchanged.
        let mut fixture = genesis_fixture();
        let tx_a_id = OutputId::new([20; 32], 0);
        let tx_b_id = OutputId::new([21; 32], 0);
        add_v1_utxo(&mut fixture.view, tx_a_id, 10, &[21; 32]);
        add_v1_utxo(&mut fixture.view, tx_b_id, 10, &[22; 32]);
        let mut order_found = false;
        for tag in 20u8..=0xff {
            let tx_a = signed_tx(
                tx_a_id,
                &[21; 32],
                vec![Output::new_v1(10, &[tag; 32], &[0; 32])],
            );
            let tx_b = signed_tx(
                tx_b_id,
                &[22; 32],
                vec![Output::new_v1(10, &[tag.wrapping_add(1); 32], &[0; 32])],
            );
            let ordered = mine_candidate(
                fixture.genesis_hash,
                parent_mask,
                fixture.lead_id,
                &[7; 32],
                999_000,
                [0; 32],
                vec![Output::new_v1(1_000, &[9; 32], &[0; 32])],
                &[],
                vec![tx_a, tx_b],
            );
            assert!(
                verify_candidate_block(&ordered, &fixture.profile, &fixture.view, false).is_ok()
            );
            let mut swapped = ordered.clone();
            swapped.transactions[1..].reverse();
            if old_nonce_invalid(&swapped, &fixture.genesis_hash, &parent_mask) {
                assert_eq!(
                    verify_candidate_block(&swapped, &fixture.profile, &fixture.view, false),
                    Err(BlockError::ChallengeError)
                );
                order_found = true;
                break;
            }
        }
        assert!(order_found);
    }

    #[test]
    fn difficulty_zero_accepts_any_nonce_with_valid_authorization() {
        let mut fixture = genesis_fixture();
        set_parent_lutxo(&mut fixture, 100, [0; 32]);
        for nonce in [[0u8; 32], [0xAB; 32], [0xFF; 32]] {
            let outputs = vec![Output::new_v0(100, &[0; 32], &nonce)];
            let digest = sighash(&[fixture.lead_id], &outputs);
            let input = crate::transaction::Input::builder()
                .with_output_id(fixture.lead_id)
                .sign(&[7; 32], digest)
                .build()
                .unwrap();
            let block = candidate(
                fixture.genesis_hash,
                vec![Transaction::new(vec![input], outputs)],
            );
            let validated =
                verify_candidate_block(&block, &fixture.profile, &fixture.view, false).unwrap();
            assert_eq!(validated.metadata.locked_supply, 100);
            assert_eq!(block.transactions[0].outputs[0].commitment, nonce);

            let mut bad_auth = block.clone();
            bad_auth.transactions[0].inputs[0].set_signature([0; 64]);
            assert_eq!(
                verify_candidate_block(&bad_auth, &fixture.profile, &fixture.view, false),
                Err(BlockError::InvalidLutxoSignature)
            );
        }
    }

    #[test]
    fn standalone_ordinary_mode_rejects_v0_spend_and_creation() {
        let fixture = genesis_fixture();
        let creation = Transaction::new(
            vec![
                crate::transaction::Input::builder()
                    .with_output_id(OutputId::new([1; 32], 0))
                    .with_public_key([1; 32])
                    .build()
                    .unwrap(),
            ],
            vec![Output::new_v0(100, &[0; 32], &[0; 32])],
        );
        assert_eq!(
            verify_transaction_for_mode(
                &creation,
                &fixture.view,
                &fixture.profile,
                TxValidationMode::Ordinary
            ),
            Err(TransactionError::ReservedVersionZero)
        );

        let spend = signed_tx(
            fixture.lead_id,
            &[7; 32],
            vec![Output::new_v1(
                fixture.lead_output.amount(),
                &[9; 32],
                &[0; 32],
            )],
        );
        assert_eq!(
            verify_transaction_for_mode(
                &spend,
                &fixture.view,
                &fixture.profile,
                TxValidationMode::Ordinary
            ),
            Err(TransactionError::ReservedVersionZero)
        );

        let mut fixture = genesis_fixture();
        let fee_payer = [11u8; 32];
        let ordinary = fee_tx(&mut fixture.view, &fee_payer, 20, 7);
        assert_eq!(
            verify_transaction_for_mode(
                &ordinary,
                &fixture.view,
                &fixture.profile,
                TxValidationMode::Ordinary
            ),
            Ok(())
        );
    }
}
