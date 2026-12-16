/*! Mining template construction and body-bound proof-of-work search. */

use blake2::{Blake2s256, Digest};
use ed25519_dalek::{Signer, SigningKey};

use crate::{
    Hash, NetworkProfile, PublicKey, ReplayView, SecretKey, Transaction, Version,
    block::Block,
    ledger::Indexer,
    mask_difficulty,
    transaction::{Input, Output, ensure_unique_spends},
    validation::{TxValidationMode, check_supply_preservation, validate_transaction},
};

/// A request to prepare one complete Mining Template before Nonce search.
pub struct MiningTemplateRequest {
    pub parent_hash: Hash,
    pub next_mask: Hash,
    pub next_pool_amount: u64,
    /// Caller-supplied Inputs that must validate both before and after Nonce selection.
    pub ordinary_inputs: Vec<Input>,
    pub payout_outputs: Vec<Output>,
    pub extra_transactions: Vec<Transaction>,
}

/// A validated template whose Mining Root is fixed for Nonce search.
///
/// The miner key is retained for finalization and cleared on drop.
pub struct PreparedMiningTemplate {
    parent_hash: Hash,
    parent_view: ReplayView,
    miner_secret_key: SecretKey,
    miner_pk: PublicKey,
    parent_mask: Hash,
    mining_root: Hash,
    draft_transactions: Vec<Transaction>,
}

impl Drop for PreparedMiningTemplate {
    fn drop(&mut self) {
        self.miner_secret_key.fill(0);
    }
}

/// Errors from template preparation, search, or finalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateError {
    InvalidTransaction(String),
    MaskBounds,
    Conservation,
    NonceNotSolution,
    StaleTemplate,
}

impl std::fmt::Display for TemplateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTransaction(message) => {
                write!(f, "invalid template transaction: {message}")
            }
            Self::MaskBounds => write!(f, "template Mask violates profile bounds"),
            Self::Conservation => write!(f, "template violates Mint Pool conservation or ceiling"),
            Self::NonceNotSolution => write!(f, "Nonce does not solve the template challenge"),
            Self::StaleTemplate => write!(f, "template parent no longer matches the current Tip"),
        }
    }
}

impl std::error::Error for TemplateError {}

/// Build and validate one Mining Template before searching for a Nonce.
pub fn prepare_mining_template(
    view: &ReplayView,
    profile: &NetworkProfile,
    secret_key: &SecretKey,
    request: MiningTemplateRequest,
) -> Result<PreparedMiningTemplate, TemplateError> {
    let parent_meta = view.metadata();
    let parent_hash = request.parent_hash;
    if parent_hash != view.parent_hash() || parent_hash != parent_meta.hash {
        return Err(TemplateError::InvalidTransaction(
            "template parent does not match the parent view".into(),
        ));
    }
    let parent_lutxo = view
        .get_output(&parent_meta.lead_output)
        .ok_or_else(|| TemplateError::InvalidTransaction("parent LUTXO is missing".into()))?;
    let parent_mask = *parent_lutxo
        .mask()
        .ok_or_else(|| TemplateError::InvalidTransaction("parent LUTXO is not Version 0".into()))?;

    let solved_difficulty =
        u16::try_from(mask_difficulty(&parent_mask)).map_err(|_| TemplateError::MaskBounds)?;
    let next_mask = request.next_mask;
    let next_pool_amount = request.next_pool_amount;
    let next_difficulty = mask_difficulty(&next_mask);
    if next_difficulty > profile.parameters().max_difficulty as u32
        || next_difficulty > solved_difficulty as u32 + profile.parameters().max_increase as u32
    {
        return Err(TemplateError::MaskBounds);
    }

    let ordinary_inputs = request.ordinary_inputs;
    let payout_outputs = request.payout_outputs;
    let extra_transactions = request.extra_transactions;

    ensure_unique_spends(
        ordinary_inputs
            .iter()
            .map(|input| &input.output_id)
            .chain(
                extra_transactions
                    .iter()
                    .flat_map(|tx| tx.inputs.iter().map(|input| &input.output_id)),
            )
            .chain(std::iter::once(&parent_meta.lead_output)),
        1 + ordinary_inputs.len()
            + extra_transactions
                .iter()
                .map(|tx| tx.inputs.len())
                .sum::<usize>(),
    )
    .map_err(|err| TemplateError::InvalidTransaction(err.to_string()))?;

    let signing_key = SigningKey::from_bytes(secret_key);
    let miner_pk = signing_key.verifying_key().to_bytes();
    let mut draft_tx = Transaction::new(
        Vec::with_capacity(1 + ordinary_inputs.len()),
        Vec::with_capacity(1 + payout_outputs.len()),
    );
    let lead_input = Input::builder()
        .with_output_id(parent_meta.lead_output)
        .with_public_key(miner_pk)
        .build()
        .ok_or_else(|| TemplateError::InvalidTransaction("miner key is invalid".into()))?;
    draft_tx.inputs.push(lead_input);
    draft_tx.inputs.extend(ordinary_inputs);

    draft_tx
        .outputs
        .push(Output::new_v0(next_pool_amount, &next_mask, &[0; 32]));
    draft_tx.outputs.extend(payout_outputs);

    // Sign the Nonce-zero draft over Sighash All for template validation.
    let draft_digest = draft_tx.sighash_all();
    draft_tx.inputs[0].set_signature(signing_key.sign(&draft_digest).to_bytes());

    let (ordinary_inputs_total, ordinary_outputs) =
        validate_transaction(&draft_tx, view, TxValidationMode::MiningCandidate)
            .map_err(|err| TemplateError::InvalidTransaction(err.to_string()))?;

    let mut fees = 0_u128;
    for transaction in &extra_transactions {
        let (total_input, total_output) =
            validate_transaction(transaction, view, TxValidationMode::Ordinary)
                .map_err(|err| TemplateError::InvalidTransaction(err.to_string()))?;
        let fee = total_input.checked_sub(total_output).ok_or_else(|| {
            TemplateError::InvalidTransaction("extra transaction fee underflow".into())
        })?;
        fees = fees
            .checked_add(fee)
            .ok_or_else(|| TemplateError::InvalidTransaction("fee total overflow".into()))?;
    }

    check_supply_preservation(
        profile,
        solved_difficulty,
        parent_lutxo.amount(),
        next_pool_amount,
        ordinary_inputs_total,
        ordinary_outputs,
        fees,
    )
    .map_err(|_| TemplateError::Conservation)?;

    let mut draft_block = Block::new(Version::ONE, parent_hash);
    draft_block
        .transactions
        .reserve_exact(1 + extra_transactions.len());
    draft_block.transactions.push(draft_tx);
    draft_block.transactions.extend(extra_transactions);
    draft_block
        .check_size()
        .map_err(|err| TemplateError::InvalidTransaction(err.to_string()))?;
    let mining_root = draft_block.mining_root();

    Ok(PreparedMiningTemplate {
        parent_hash,
        parent_view: view.clone(),
        miner_secret_key: *secret_key,
        miner_pk,
        parent_mask,
        mining_root,
        draft_transactions: draft_block.transactions,
    })
}

/// Search a fixed template by varying only the Nonce over the attempt range.
pub fn find_template_nonce(
    prepared: &PreparedMiningTemplate,
    range: impl IntoIterator<Item = u64>,
) -> Option<[u8; 32]> {
    // Adding the Mining Root compresses the fixed first 64-byte block.
    // Only the last block (Mining Root || Nonce) changes between attempts.
    let prefix = mining_prefix(
        &prepared.parent_hash,
        &prepared.miner_pk,
        &prepared.mining_root,
    );
    for attempt in range {
        let mut nonce = [0u8; 32];
        nonce[..8].copy_from_slice(&attempt.to_be_bytes());
        let solution = prefix.clone().chain_update(nonce).finalize().into();
        if crate::matches_mask(&prepared.parent_mask, &solution) {
            return Some(nonce);
        }
    }
    None
}

/// Set the Nonce, re-sign the LUTXO Input, and validate the Mining Transaction.
pub fn finalize_template_block(
    mut prepared: PreparedMiningTemplate,
    nonce: [u8; 32],
    current_parent: &Hash,
) -> Result<Block, TemplateError> {
    if *current_parent != prepared.parent_hash {
        return Err(TemplateError::StaleTemplate);
    }
    let solution = mining_solution(
        &prepared.parent_hash,
        &prepared.miner_pk,
        &prepared.mining_root,
        &nonce,
    );
    if !crate::matches_mask(&prepared.parent_mask, &solution) {
        return Err(TemplateError::NonceNotSolution);
    }

    let mining_tx = &mut prepared.draft_transactions[0];
    mining_tx.outputs[0].commitment = nonce;
    let final_digest = mining_tx.sighash_all();
    let signing_key = SigningKey::from_bytes(&prepared.miner_secret_key);
    mining_tx.inputs[0].set_signature(signing_key.sign(&final_digest).to_bytes());

    validate_transaction(
        mining_tx,
        &prepared.parent_view,
        TxValidationMode::MiningCandidate,
    )
    .map_err(|err| TemplateError::InvalidTransaction(err.to_string()))?;

    // Only the Mining Transaction changed. The private template already
    // validated the remaining Transactions against this same parent snapshot.
    let mut block = Block::new(Version::ONE, prepared.parent_hash);
    block.transactions = std::mem::take(&mut prepared.draft_transactions);
    Ok(block)
}

/// Computes the version 1 mining solution, binding the work to the block body.
pub fn mining_solution(
    prev_block_hash: &Hash,
    pubkey: &PublicKey,
    mining_root: &Hash,
    nonce: &[u8],
) -> Hash {
    mining_prefix(prev_block_hash, pubkey, mining_root)
        .chain_update(nonce)
        .finalize()
        .into()
}

fn mining_prefix(prev_block_hash: &Hash, pubkey: &PublicKey, mining_root: &Hash) -> Blake2s256 {
    let mut h = Blake2s256::new();
    h.update(prev_block_hash);
    h.update(pubkey);
    h.update(mining_root);
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Block, BlockError, NetworkProfile, NetworkProfileParams, Output, OutputId,
        ledger::{BlockMetadata, Indexer, Ledger, OutputEntry, Query},
        sighash,
        validation::verify_candidate_block,
        vm::op::r#const::*,
    };
    use std::{borrow::Cow, collections::HashMap};

    #[derive(Default, Clone)]
    struct MockLedger {
        blocks: HashMap<Hash, Block>,
    }

    impl Indexer for MockLedger {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }
        fn get_block_metadata(&'_ self, _hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            None
        }
        fn get_tip(&'_ self) -> Option<Hash> {
            None
        }
        fn get_output(&self, _output_id: &OutputId) -> Option<Output> {
            None
        }
        fn query_outputs(&self, _query: &Query) -> Vec<OutputEntry> {
            Vec::new()
        }
        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            None
        }
    }

    impl Ledger for MockLedger {
        fn get_block(&'_ self, hash: &Hash) -> Option<Cow<'_, Block>> {
            self.blocks.get(hash).map(Cow::Borrowed)
        }
    }

    fn key_pk(key: &SecretKey) -> PublicKey {
        crate::keypair(key).verifying_key().to_bytes()
    }

    fn pilot_genesis_view() -> (NetworkProfile, ReplayView) {
        let profile = NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let mut ledger = MockLedger::default();
        ledger.blocks.insert(profile.genesis_hash(), genesis);
        let view = ReplayView::from_ledger(&ledger, &profile, &profile.genesis_hash()).unwrap();
        (profile, view)
    }

    fn large_reward_profile() -> NetworkProfile {
        NetworkProfile::new(NetworkProfileParams {
            initial_supply: 950_007,
            reward_cap: 1_000_000,
            ..*NetworkProfile::pilot().parameters()
        })
        .unwrap()
    }

    fn mask_with_difficulty(difficulty: u8) -> Hash {
        let mut mask = [0u8; 32];
        if difficulty > 0 {
            mask[0] = (1u16.checked_shl(difficulty as u32).unwrap_or(0) - 1) as u8;
        }
        mask
    }

    fn parent_view_with_payouts(
        profile: &NetworkProfile,
        payout_outputs: Vec<Output>,
        next_mask: Hash,
    ) -> (ReplayView, Vec<OutputId>) {
        let genesis = profile.genesis_block();
        let mut ledger = MockLedger::default();
        ledger.blocks.insert(profile.genesis_hash(), genesis);
        let genesis_view =
            ReplayView::from_ledger(&ledger, profile, &profile.genesis_hash()).unwrap();
        let total_payout: u64 = payout_outputs.iter().map(Output::amount).sum();
        let next_pool_amount = profile.parameters().initial_supply - total_payout;
        let miner_sk = [7u8; 32];
        let request = MiningTemplateRequest {
            parent_hash: profile.genesis_hash(),
            next_mask,
            next_pool_amount,
            ordinary_inputs: Vec::new(),
            payout_outputs,
            extra_transactions: Vec::new(),
        };
        let prepared = prepare_mining_template(&genesis_view, profile, &miner_sk, request).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).expect("block 1 Nonce found");
        let block = finalize_template_block(prepared, nonce, &profile.genesis_hash()).unwrap();
        let validated = verify_candidate_block(&block, profile, &genesis_view, false).unwrap();
        assert_eq!(validated.fees, 0);
        let block_hash = block.header().hash();
        let tx_hash = block.transactions[0].hash();
        let ids: Vec<OutputId> = (1..block.transactions[0].outputs.len())
            .map(|index| OutputId::new(tx_hash, index as u8))
            .collect();
        ledger.blocks.insert(block_hash, block);
        let view = ReplayView::from_ledger(&ledger, profile, &block_hash).unwrap();
        for id in &ids {
            assert!(view.get_output(id).is_some());
        }
        (view, ids)
    }

    fn parent_view_with_offer(
        profile: &NetworkProfile,
        sponsor_output: Output,
        next_mask: Hash,
    ) -> (ReplayView, OutputId) {
        let offer_amount = sponsor_output.amount();
        let (view, ids) = parent_view_with_payouts(profile, vec![sponsor_output], next_mask);
        assert_eq!(
            view.metadata().locked_supply,
            profile.parameters().initial_supply - offer_amount
        );
        (view, ids[0])
    }

    fn exact_mask_script() -> Hash {
        let mut script = vec![
            OP_FALSE,
            OP_OUT_VERSION,
            OP_FALSE,
            OP_EQUAL,
            OP_VERIFY,
            OP_FALSE,
            OP_OUT_DATA,
            OP_SELF_COMM,
            OP_EQUAL,
            OP_VERIFY,
            OP_RETURN,
        ];
        script.resize(32, OP_FALSE);
        script.try_into().unwrap()
    }

    fn pool_balance_script() -> Hash {
        let mut script = vec![
            OP_FALSE,
            OP_OUT_VERSION,
            OP_FALSE,
            OP_EQUAL,
            OP_VERIFY,
            OP_FALSE,
            OP_OUT_AMT,
            OP_SELF_COMM,
            OP_READ_U64,
            OP_EQUAL,
            OP_VERIFY,
            OP_RETURN,
        ];
        script.resize(32, OP_FALSE);
        script.try_into().unwrap()
    }

    fn pool_commitment(amount: u64) -> Hash {
        let mut commitment = [0u8; 32];
        commitment[..8].copy_from_slice(&amount.to_be_bytes());
        commitment
    }

    fn ordinary_input(id: OutputId, pk: &PublicKey) -> Input {
        Input::builder()
            .with_output_id(id)
            .with_public_key(*pk)
            .build()
            .unwrap()
    }

    #[test]
    fn nonce_search_matches_full_hash_in_iteration_order() {
        let (profile, view) = pilot_genesis_view();
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: [0; 32],
            next_pool_amount: profile.parameters().initial_supply,
            ordinary_inputs: vec![],
            payout_outputs: vec![],
            extra_transactions: vec![],
        };
        let prepared = prepare_mining_template(&view, &profile, &[7; 32], request).unwrap();
        let attempts = (u64::MAX - 1024..=u64::MAX).rev();
        let expected = attempts.clone().find_map(|attempt| {
            let mut nonce = [0; 32];
            nonce[..8].copy_from_slice(&attempt.to_be_bytes());
            let bytes = [
                prepared.parent_hash,
                prepared.miner_pk,
                prepared.mining_root,
                nonce,
            ]
            .concat();
            let hash = Blake2s256::digest(bytes).into();
            crate::matches_mask(&prepared.parent_mask, &hash).then_some(nonce)
        });
        assert!(expected.is_some());
        assert_eq!(find_template_nonce(&prepared, attempts), expected);
        assert_eq!(find_template_nonce(&prepared, []), None);
    }

    #[test]
    fn template_prepare_search_finalize_and_checks() {
        let (profile, view) = pilot_genesis_view();
        let miner_sk = [7u8; 32];
        let miner_pk = key_pk(&miner_sk);
        let request = MiningTemplateRequest {
            parent_hash: profile.genesis_hash(),
            next_mask: [0; 32],
            next_pool_amount: 990_000,
            ordinary_inputs: Vec::new(),
            payout_outputs: vec![Output::new_v1(10_000, &key_pk(&miner_sk), &[0; 32])],
            extra_transactions: Vec::new(),
        };
        let prepared = prepare_mining_template(&view, &profile, &miner_sk, request).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
        let block = finalize_template_block(prepared, nonce, &profile.genesis_hash()).unwrap();
        assert_eq!(block.transactions[0].outputs[0].nonce(), Some(&nonce));
        verify_candidate_block(&block, &profile, &view, false).unwrap();

        // Wrong current parent is a stale template.
        let request = MiningTemplateRequest {
            parent_hash: profile.genesis_hash(),
            next_mask: [0; 32],
            next_pool_amount: 990_000,
            ordinary_inputs: Vec::new(),
            payout_outputs: vec![Output::new_v1(10_000, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        let prepared = prepare_mining_template(&view, &profile, &miner_sk, request).unwrap();
        assert_eq!(
            finalize_template_block(prepared, nonce, &[9; 32])
                .err()
                .unwrap(),
            TemplateError::StaleTemplate
        );

        // An unsolved Nonce is rejected at finalization.
        let request = MiningTemplateRequest {
            parent_hash: profile.genesis_hash(),
            next_mask: [0; 32],
            next_pool_amount: 990_000,
            ordinary_inputs: Vec::new(),
            payout_outputs: vec![Output::new_v1(10_000, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        let prepared = prepare_mining_template(&view, &profile, &miner_sk, request).unwrap();
        let bad_nonce = find_template_nonce(&prepared, 0..2_000_000)
            .map(|nonce| {
                (0u64..1_000_000)
                    .find_map(|attempt| {
                        let mut candidate = [0u8; 32];
                        candidate[..8].copy_from_slice(&attempt.to_be_bytes());
                        let solution = mining_solution(
                            &prepared.parent_hash,
                            &prepared.miner_pk,
                            &prepared.mining_root,
                            &candidate,
                        );
                        (!crate::matches_mask(&prepared.parent_mask, &solution)
                            && candidate != nonce)
                            .then_some(candidate)
                    })
                    .unwrap()
            })
            .unwrap();
        assert_eq!(
            finalize_template_block(prepared, bad_nonce, &profile.genesis_hash())
                .err()
                .unwrap(),
            TemplateError::NonceNotSolution
        );
    }

    #[test]
    fn template_rejects_mask_bounds_and_conservation() {
        let (profile, view) = pilot_genesis_view();
        let miner_sk = [8u8; 32];
        let miner_pk = key_pk(&miner_sk);
        let make = |next_mask: Hash, next_pool_amount: u64, payout: u64| MiningTemplateRequest {
            parent_hash: profile.genesis_hash(),
            next_mask,
            next_pool_amount,
            ordinary_inputs: Vec::new(),
            payout_outputs: vec![Output::new_v1(payout, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        assert_eq!(
            prepare_mining_template(
                &view,
                &profile,
                &miner_sk,
                make(mask_with_difficulty(7), 990_000, 10_000)
            )
            .err()
            .unwrap(),
            TemplateError::MaskBounds
        );
        assert_eq!(
            prepare_mining_template(&view, &profile, &miner_sk, make([0; 32], 990_000, 9_999))
                .err()
                .unwrap(),
            TemplateError::Conservation
        );
        let request = make([0; 32], 999_999, 9_001);
        assert_eq!(
            prepare_mining_template(&view, &profile, &miner_sk, request)
                .err()
                .unwrap(),
            TemplateError::Conservation
        );
    }

    #[test]
    fn ordinary_input_signed_for_the_draft_fails_with_a_new_nonce() {
        let profile = large_reward_profile();
        let owner_sk = [12; 32];
        let miner_sk = [13; 32];
        let offer = Output::new_v1(7, &key_pk(&owner_sk), &[0; 32]);
        let (view, offer_id) = parent_view_with_offer(&profile, offer, [0; 32]);
        let lead_id = view.metadata().lead_output;
        let next_pool_amount = view.metadata().locked_supply;
        let payout = Output::new_v1(7, &key_pk(&miner_sk), &[0; 32]);
        let draft_outputs = [Output::new_v0(next_pool_amount, &[0; 32], &[0; 32]), payout];
        let draft_digest = sighash([&lead_id, &offer_id], &draft_outputs);
        let input = Input::builder()
            .with_output_id(offer_id)
            .sign(&owner_sk, draft_digest)
            .build()
            .unwrap();
        let request = || MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: [0; 32],
            next_pool_amount,
            ordinary_inputs: vec![input.clone()],
            payout_outputs: vec![payout],
            extra_transactions: Vec::new(),
        };

        let prepared = prepare_mining_template(&view, &profile, &miner_sk, request()).unwrap();
        let block = finalize_template_block(prepared, [0; 32], &view.parent_hash()).unwrap();
        assert_eq!(block.transactions[0].inputs[1], input);

        let prepared = prepare_mining_template(&view, &profile, &miner_sk, request()).unwrap();
        assert!(matches!(
            finalize_template_block(prepared, [3; 32], &view.parent_hash()),
            Err(TemplateError::InvalidTransaction(_))
        ));
    }

    #[test]
    fn appendix_b_exact_mask_sponsorship_accepts_and_rejects() {
        let profile = large_reward_profile();
        let requested_mask = mask_with_difficulty(4);
        let script = exact_mask_script();
        let offer = Output::new_v2_with_commitment(7, &script, &requested_mask);
        let (view, offer_id) = parent_view_with_offer(&profile, offer, requested_mask);
        let miner_sk = [14u8; 32];
        let miner_pk = key_pk(&miner_sk);
        let make = |next_mask: Hash| MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask,
            next_pool_amount: 950_000,
            ordinary_inputs: vec![ordinary_input(offer_id, &[1; 32])],
            payout_outputs: vec![Output::new_v1(7, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        let prepared =
            prepare_mining_template(&view, &profile, &miner_sk, make(requested_mask)).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
        let block = finalize_template_block(prepared, nonce, &view.parent_hash()).unwrap();
        verify_candidate_block(&block, &profile, &view, false).unwrap();

        // A different Mask with equal Difficulty fails the Script check.
        let other_equal_mask = {
            let mut mask = [0u8; 32];
            mask[1] = 0x0f;
            assert_eq!(mask_difficulty(&mask), 4);
            assert_ne!(mask, requested_mask);
            mask
        };
        assert!(matches!(
            prepare_mining_template(&view, &profile, &miner_sk, make(other_equal_mask)),
            Err(TemplateError::InvalidTransaction(_))
        ));
        // Mask bounds are still enforced by template preparation.
        assert_eq!(
            prepare_mining_template(&view, &profile, &miner_sk, make(mask_with_difficulty(7)))
                .err()
                .unwrap(),
            TemplateError::MaskBounds
        );
        let _ = miner_pk;
    }

    #[test]
    fn appendix_b_pool_balance_sponsorship_checks_exact_pool_amount() {
        let profile = large_reward_profile();
        let script = pool_balance_script();
        let commitment = pool_commitment(950_000);
        let offer = Output::new_v2_with_commitment(7, &script, &commitment);
        let (view, offer_id) = parent_view_with_offer(&profile, offer, mask_with_difficulty(4));
        let miner_sk = [15u8; 32];
        let miner_pk = key_pk(&miner_sk);
        let make = |next_pool: u64, payout: u64, commitment_override: Option<Hash>| {
            let (view, offer_id) = if let Some(bad_commitment) = commitment_override {
                let bad = Output::new_v2_with_commitment(7, &script, &bad_commitment);
                let (bad_view, bad_id) =
                    parent_view_with_offer(&profile, bad, mask_with_difficulty(4));
                (bad_view, bad_id)
            } else {
                (view.clone(), offer_id)
            };
            let request = MiningTemplateRequest {
                parent_hash: view.parent_hash(),
                next_mask: mask_with_difficulty(4),
                next_pool_amount: next_pool,
                ordinary_inputs: vec![ordinary_input(offer_id, &[1; 32])],
                payout_outputs: vec![Output::new_v1(payout, &miner_pk, &[0; 32])],
                extra_transactions: Vec::new(),
            };
            (view, request)
        };

        let (view_ok, request) = make(950_000, 7, None);
        let prepared = prepare_mining_template(&view_ok, &profile, &miner_sk, request).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
        let block = finalize_template_block(prepared, nonce, &view_ok.parent_hash()).unwrap();
        verify_candidate_block(&block, &profile, &view_ok, false).unwrap();

        let (view_bad, request) = make(949_999, 8, None);
        assert!(matches!(
            prepare_mining_template(&view_bad, &profile, &miner_sk, request),
            Err(TemplateError::InvalidTransaction(_))
        ));
        let (view_bad, request) = make(950_001, 6, None);
        assert!(matches!(
            prepare_mining_template(&view_bad, &profile, &miner_sk, request),
            Err(TemplateError::InvalidTransaction(_))
        ));
        let (view_bad, request) = make(950_000, 7, Some(pool_commitment(949_999)));
        assert!(matches!(
            prepare_mining_template(&view_bad, &profile, &miner_sk, request),
            Err(TemplateError::InvalidTransaction(_))
        ));

        // An unclaimed offer remains unspent when a later template omits it.
        let parent_hash = view.parent_hash();
        let without_offer = MiningTemplateRequest {
            parent_hash,
            next_mask: mask_with_difficulty(4),
            next_pool_amount: 950_000,
            ordinary_inputs: Vec::new(),
            payout_outputs: vec![],
            extra_transactions: Vec::new(),
        };
        let prepared = prepare_mining_template(&view, &profile, &miner_sk, without_offer).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
        let block = finalize_template_block(prepared, nonce, &parent_hash).unwrap();
        verify_candidate_block(&block, &profile, &view, false).unwrap();
        let mut ledger = MockLedger::default();
        let genesis = profile.genesis_block();
        ledger.blocks.insert(profile.genesis_hash(), genesis);
        // Rebuild the parent chain in the mock ledger by verifying the offered
        // Block again from the genesis view.
        let genesis_view =
            ReplayView::from_ledger(&ledger, &profile, &profile.genesis_hash()).unwrap();
        let parent_block = {
            let request = MiningTemplateRequest {
                parent_hash: profile.genesis_hash(),
                next_mask: mask_with_difficulty(4),
                next_pool_amount: 950_000,
                ordinary_inputs: Vec::new(),
                payout_outputs: vec![Output::new_v2_with_commitment(7, &script, &commitment)],
                extra_transactions: Vec::new(),
            };
            let prepared =
                prepare_mining_template(&genesis_view, &profile, &[7u8; 32], request).unwrap();
            let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
            finalize_template_block(prepared, nonce, &profile.genesis_hash()).unwrap()
        };
        let parent_hash = parent_block.header().hash();
        let block_hash = block.header().hash();
        ledger.blocks.insert(parent_hash, parent_block);
        ledger.blocks.insert(block_hash, block);
        let after = ReplayView::from_ledger(&ledger, &profile, &block_hash).unwrap();
        assert!(after.get_output(&offer_id).is_some());
    }

    #[test]
    fn extra_transactions_count_fees_once_and_reject_duplicate_spends() {
        let profile = large_reward_profile();
        let owner_sk = [16u8; 32];
        let owner_pk = key_pk(&owner_sk);
        let funded = Output::new_v1(1_000, &owner_pk, &[0; 32]);
        let (view, ids) = parent_view_with_payouts(&profile, vec![funded], mask_with_difficulty(4));
        let funded_id = ids[0];
        let outputs = vec![Output::new_v1(900, &owner_pk, &[6; 32])];
        let digest = sighash([&funded_id], outputs.iter());
        let input = Input::builder()
            .with_output_id(funded_id)
            .sign(&owner_sk, digest)
            .build()
            .unwrap();
        let fee_tx = Transaction::new(vec![input], outputs.clone());
        let miner_sk = [17u8; 32];
        let miner_pk = key_pk(&miner_sk);
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: mask_with_difficulty(4),
            next_pool_amount: 949_007,
            ordinary_inputs: Vec::new(),
            payout_outputs: vec![Output::new_v1(100, &miner_pk, &[0; 32])],
            extra_transactions: vec![fee_tx.clone()],
        };
        let prepared = prepare_mining_template(&view, &profile, &miner_sk, request).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
        let block = finalize_template_block(prepared, nonce, &view.parent_hash()).unwrap();
        let validated = verify_candidate_block(&block, &profile, &view, false).unwrap();
        assert_eq!(validated.fees, 100);
        assert_eq!(validated.metadata.fees, 100);
        assert_eq!(validated.metadata.locked_supply, 949_007);
        assert_eq!(block.transactions.len(), 2);
        assert_eq!(block.transactions[1], fee_tx);

        // Reusing the same input twice in an extra Transaction is rejected
        // before any search.
        let digest = sighash([&funded_id, &funded_id], outputs.iter());
        let duplicate_input = Input::builder()
            .with_output_id(funded_id)
            .sign(&owner_sk, digest)
            .build()
            .unwrap();
        let duplicate_tx = Transaction::new(
            vec![duplicate_input.clone(), duplicate_input],
            outputs.clone(),
        );
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: mask_with_difficulty(4),
            next_pool_amount: 949_007,
            ordinary_inputs: Vec::new(),
            payout_outputs: vec![Output::new_v1(100, &miner_pk, &[0; 32])],
            extra_transactions: vec![duplicate_tx],
        };
        assert!(matches!(
            prepare_mining_template(&view, &profile, &miner_sk, request),
            Err(TemplateError::InvalidTransaction(_))
        ));

        // An ordinary Input and an extra Transaction spending the same output
        // are rejected before search.
        let digest = sighash([&funded_id], outputs.iter());
        let ordinary_dup = Input::builder()
            .with_output_id(funded_id)
            .sign(&owner_sk, digest)
            .build()
            .unwrap();
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: mask_with_difficulty(4),
            next_pool_amount: 949_007,
            ordinary_inputs: vec![ordinary_dup],
            payout_outputs: vec![Output::new_v1(100, &miner_pk, &[0; 32])],
            extra_transactions: vec![fee_tx],
        };
        assert!(matches!(
            prepare_mining_template(&view, &profile, &miner_sk, request),
            Err(TemplateError::InvalidTransaction(_))
        ));
    }

    #[test]
    fn compatible_sponsors_pass_together_and_conflicting_offer_fails() {
        let profile = large_reward_profile();
        let requested_mask = mask_with_difficulty(4);
        let exact = Output::new_v2_with_commitment(3, &exact_mask_script(), &requested_mask);
        let pool =
            Output::new_v2_with_commitment(4, &pool_balance_script(), &pool_commitment(950_000));
        let (view, ids) = parent_view_with_payouts(&profile, vec![exact, pool], requested_mask);
        let miner_sk = [18u8; 32];
        let miner_pk = key_pk(&miner_sk);
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: requested_mask,
            next_pool_amount: 950_000,
            ordinary_inputs: vec![
                ordinary_input(ids[0], &[1; 32]),
                ordinary_input(ids[1], &[1; 32]),
            ],
            payout_outputs: vec![Output::new_v1(7, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        let prepared = prepare_mining_template(&view, &profile, &miner_sk, request).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
        let block = finalize_template_block(prepared, nonce, &view.parent_hash()).unwrap();
        let validated = verify_candidate_block(&block, &profile, &view, false).unwrap();
        assert_eq!(validated.ordinary_mining_inputs, 7);

        let conflicting_pool =
            Output::new_v2_with_commitment(4, &pool_balance_script(), &pool_commitment(949_999));
        let (view, ids) =
            parent_view_with_payouts(&profile, vec![exact, conflicting_pool], requested_mask);
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: requested_mask,
            next_pool_amount: 950_000,
            ordinary_inputs: vec![
                ordinary_input(ids[0], &[1; 32]),
                ordinary_input(ids[1], &[1; 32]),
            ],
            payout_outputs: vec![Output::new_v1(7, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        assert!(matches!(
            prepare_mining_template(&view, &profile, &miner_sk, request),
            Err(TemplateError::InvalidTransaction(_))
        ));
    }

    #[test]
    fn template_uses_script_execution_to_validate_ordinary_inputs() {
        let profile = large_reward_profile();
        let miner_sk = [20; 32];
        let mut script = vec![OP_SIGHASH_OUT, OP_DROP, OP_RETURN];
        script.resize(32, OP_FALSE);
        let script = script.try_into().unwrap();
        let offer = Output::new_v2_with_commitment(7, &script, &[0; 32]);
        let (view, offer_id) = parent_view_with_offer(&profile, offer, [0; 32]);
        let input = ordinary_input(offer_id, &[1; 32]);
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: [0; 32],
            next_pool_amount: view.metadata().locked_supply,
            ordinary_inputs: vec![input.clone()],
            payout_outputs: vec![Output::new_v1(7, &key_pk(&miner_sk), &[0; 32])],
            extra_transactions: Vec::new(),
        };

        let prepared = prepare_mining_template(&view, &profile, &miner_sk, request).unwrap();
        let block = finalize_template_block(prepared, [3; 32], &view.parent_hash()).unwrap();
        let validated = verify_candidate_block(&block, &profile, &view, false).unwrap();
        assert_eq!(validated.ordinary_mining_inputs, 7);
        assert_eq!(block.transactions[0].inputs[1], input);
    }

    #[test]
    fn template_error_display_is_specific() {
        assert!(TemplateError::MaskBounds.to_string().contains("Mask"));
        assert!(
            TemplateError::Conservation
                .to_string()
                .contains("conservation")
        );
        assert!(
            TemplateError::NonceNotSolution
                .to_string()
                .contains("Nonce")
        );
    }
}
