/*! Mining template construction and body-bound proof-of-work search. */

use std::collections::HashMap;

use blake2::{Blake2s256, Digest};
use ed25519_dalek::{Signer, SigningKey};

use crate::{
    Hash, NetworkProfile, PublicKey, ReplayView, SecretKey, Transaction, Version,
    block::Block,
    ledger::Indexer,
    mask_difficulty,
    transaction::{Input, Output, ensure_unique_spends},
    validation::{TxValidationMode, validate_transaction, verify_transaction_for_mode},
    vm,
    vm::NonceScriptClass,
};

/// A request to prepare one complete Mining Template before Nonce search.
pub struct MiningTemplateRequest {
    pub parent_hash: Hash,
    pub next_mask: Hash,
    pub next_pool_amount: u64,
    pub ordinary_inputs: Vec<Input>,
    pub extra_signing_keys: Vec<SecretKey>,
    pub payout_outputs: Vec<Output>,
    pub extra_transactions: Vec<Transaction>,
}

/// A validated template whose Mining Root is fixed for Nonce search.
///
/// Secret keys are retained only for finalization and are cleared on drop.
pub struct PreparedMiningTemplate {
    profile: NetworkProfile,
    parent_hash: Hash,
    parent_view: ReplayView,
    miner_secret_key: SecretKey,
    miner_pk: PublicKey,
    parent_mask: Hash,
    mining_root: Hash,
    draft_transactions: Vec<Transaction>,
    extra_signers: Vec<ExtraSigner>,
    has_prebuilt_inputs: bool,
}

impl Drop for PreparedMiningTemplate {
    fn drop(&mut self) {
        self.miner_secret_key.fill(0);
    }
}

struct ExtraSigner {
    key: SecretKey,
    indices: smallvec::SmallVec<[usize; 1]>,
}

impl ExtraSigner {
    // All supported miner-signed conditions use the same Sighash All.
    fn sign(&self, tx: &mut Transaction, digest: Hash) {
        let signature = SigningKey::from_bytes(&self.key).sign(&digest).to_bytes();
        for &index in &self.indices {
            tx.inputs[index].set_signature(signature);
        }
    }
}

impl Drop for ExtraSigner {
    fn drop(&mut self) {
        self.key.fill(0);
    }
}

/// Errors from template preparation, search, or finalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateError {
    InvalidTransaction(String),
    MaskBounds,
    Conservation,
    NonceDependentSignature,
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
            Self::NonceDependentSignature => {
                write!(f, "template condition depends on the Nonce or Sighash")
            }
            Self::NonceNotSolution => write!(f, "Nonce does not solve the template challenge"),
            Self::StaleTemplate => write!(f, "template parent no longer matches the current Tip"),
        }
    }
}

impl std::error::Error for TemplateError {}

fn key_pk(key: &SecretKey) -> PublicKey {
    SigningKey::from_bytes(key).verifying_key().to_bytes()
}

fn condition_is_prebuilt_nonce_dependent(
    utxo: &Output,
    input: &Input,
) -> Result<bool, TemplateError> {
    match utxo.version() {
        Version::ZERO => Err(TemplateError::InvalidTransaction(
            "ordinary input cannot spend a Version 0 output".into(),
        )),
        Version::ONE => Ok(true),
        Version::TWO => {
            let code = utxo.data();
            let nonce_dependent = vm::script_contains_nonce_dependent(code)
                .map_err(|err| TemplateError::InvalidTransaction(err.to_string()))?;
            Ok(nonce_dependent)
        }
        Version::THREE => {
            if input.witness.is_empty() {
                return Err(TemplateError::InvalidTransaction(
                    "Version 3 input has no witness script".into(),
                ));
            }
            let nonce_dependent = vm::script_contains_nonce_dependent(&input.witness)
                .map_err(|err| TemplateError::InvalidTransaction(err.to_string()))?;
            Ok(nonce_dependent)
        }
        version => Err(TemplateError::InvalidTransaction(format!(
            "unsupported input output version {}",
            version.inner()
        ))),
    }
}

fn classify_miner_signed_code(code: &[u8]) -> Result<bool, TemplateError> {
    match vm::classify_nonce_script(code)
        .map_err(|err| TemplateError::InvalidTransaction(err.to_string()))?
    {
        NonceScriptClass::Independent => Ok(false),
        NonceScriptClass::SingleSig => Ok(true),
        NonceScriptClass::UnsupportedNonce => Err(TemplateError::NonceDependentSignature),
    }
}

fn miner_signed_condition_supported(utxo: &Output, input: &Input) -> Result<bool, TemplateError> {
    match utxo.version() {
        Version::ONE => Ok(true),
        Version::TWO => classify_miner_signed_code(utxo.data()),
        Version::THREE => classify_miner_signed_code(&input.witness),
        Version::ZERO => Err(TemplateError::InvalidTransaction(
            "ordinary input cannot spend a Version 0 output".into(),
        )),
        version => Err(TemplateError::InvalidTransaction(format!(
            "unsupported input output version {}",
            version.inner()
        ))),
    }
}

fn sign_input(input: &mut Input, signing_key: &SigningKey, digest: Hash) {
    input.public_key = signing_key.verifying_key().to_bytes();
    input.set_signature(signing_key.sign(&digest).to_bytes());
}

struct RequestKeyGuard(Vec<SecretKey>);

impl Drop for RequestKeyGuard {
    fn drop(&mut self) {
        for key in self.0.iter_mut() {
            key.fill(0);
        }
    }
}

/// Build and validate one Mining Template before searching for a Nonce.
pub fn prepare_mining_template(
    view: &ReplayView,
    profile: &NetworkProfile,
    secret_key: &SecretKey,
    mut request: MiningTemplateRequest,
) -> Result<PreparedMiningTemplate, TemplateError> {
    let extra_signing_keys = std::mem::take(&mut request.extra_signing_keys);
    let extra_signing_keys = RequestKeyGuard(extra_signing_keys);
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
    if next_difficulty > profile.max_difficulty as u32
        || next_difficulty > solved_difficulty as u32 + profile.max_increase as u32
    {
        return Err(TemplateError::MaskBounds);
    }

    let mut ordinary_inputs = std::mem::take(&mut request.ordinary_inputs);
    let mut payout_outputs = std::mem::take(&mut request.payout_outputs);
    let extra_transactions = std::mem::take(&mut request.extra_transactions);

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

    // Derive each supplied key at most once, stopping as soon as the
    // requested key is found. Keep only the indices that require signing.
    let mut keys = extra_signing_keys.0.iter();
    let mut signers = HashMap::new();
    let mut has_prebuilt_inputs = false;
    for input in ordinary_inputs.drain(..) {
        let input_index = draft_tx.inputs.len();
        let utxo = view.get_output(&input.output_id()).ok_or_else(|| {
            TemplateError::InvalidTransaction("ordinary input output is missing".into())
        })?;
        if !signers.contains_key(&input.public_key) {
            for key in keys.by_ref() {
                let pk = key_pk(key);
                signers
                    .entry(pk)
                    .or_insert_with(|| (key, smallvec::SmallVec::new()));
                if pk == input.public_key {
                    break;
                }
            }
        }
        if let Some((_, indices)) = signers.get_mut(&input.public_key) {
            if miner_signed_condition_supported(&utxo, &input)? {
                indices.push(input_index);
            } else {
                has_prebuilt_inputs = true;
            }
        } else {
            if condition_is_prebuilt_nonce_dependent(&utxo, &input)? {
                return Err(TemplateError::NonceDependentSignature);
            }
            has_prebuilt_inputs = true;
        }
        draft_tx.inputs.push(input);
    }

    draft_tx
        .outputs
        .push(Output::new_v0(next_pool_amount, &next_mask, &[0; 32]));
    draft_tx.outputs.append(&mut payout_outputs);

    // Sign the Nonce-zero draft over Sighash All for template validation.
    let draft_digest = draft_tx.sighash_all();
    sign_input(&mut draft_tx.inputs[0], &signing_key, draft_digest);
    let extra_signers: Vec<_> = signers
        .into_values()
        .filter(|(_, indices)| !indices.is_empty())
        .map(|(key, indices)| ExtraSigner { key: *key, indices })
        .collect();
    for signer in &extra_signers {
        signer.sign(&mut draft_tx, draft_digest);
    }

    let (ordinary_inputs_total, ordinary_outputs) =
        validate_transaction(&draft_tx, view, profile, TxValidationMode::MiningCandidate)
            .map_err(|err| TemplateError::InvalidTransaction(err.to_string()))?;

    let mut fees = 0_u128;
    for transaction in &extra_transactions {
        let (total_input, total_output) =
            validate_transaction(transaction, view, profile, TxValidationMode::Ordinary)
                .map_err(|err| TemplateError::InvalidTransaction(err.to_string()))?;
        let fee = total_input.checked_sub(total_output).ok_or_else(|| {
            TemplateError::InvalidTransaction("extra transaction fee underflow".into())
        })?;
        fees = fees
            .checked_add(fee)
            .ok_or_else(|| TemplateError::InvalidTransaction("fee total overflow".into()))?;
    }

    let conservation_left = (next_pool_amount as u128)
        .checked_add(ordinary_outputs)
        .ok_or(TemplateError::Conservation)?;
    let conservation_right = (parent_lutxo.amount() as u128)
        .checked_add(ordinary_inputs_total)
        .and_then(|value| value.checked_add(fees))
        .ok_or(TemplateError::Conservation)?;
    if conservation_left != conservation_right {
        return Err(TemplateError::Conservation);
    }
    let max_draw = profile.reward(solved_difficulty) as u128;
    let min_pool = (parent_lutxo.amount() as u128).saturating_sub(max_draw);
    if (next_pool_amount as u128) < min_pool {
        return Err(TemplateError::Conservation);
    }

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
        profile: profile.clone(),
        parent_hash,
        parent_view: view.clone(),
        miner_secret_key: *secret_key,
        miner_pk,
        parent_mask,
        mining_root,
        draft_transactions: draft_block.transactions,
        extra_signers,
        has_prebuilt_inputs,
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

/// Finalize a searched template into a complete, re-signed Block.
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
    sign_input(
        &mut mining_tx.inputs[0],
        &SigningKey::from_bytes(&prepared.miner_secret_key),
        final_digest,
    );
    for signer in &prepared.extra_signers {
        signer.sign(mining_tx, final_digest);
    }

    if let Err(err) = verify_transaction_for_mode(
        &prepared.draft_transactions[0],
        &prepared.parent_view,
        &prepared.profile,
        TxValidationMode::MiningCandidate,
    ) {
        if prepared.has_prebuilt_inputs {
            return Err(TemplateError::NonceDependentSignature);
        }
        return Err(TemplateError::InvalidTransaction(err.to_string()));
    }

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
        Block, BlockError, NetworkProfile, Output, OutputId,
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

    fn pilot_genesis_view() -> (NetworkProfile, ReplayView) {
        let profile = NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let mut ledger = MockLedger::default();
        ledger.blocks.insert(profile.genesis_hash, genesis);
        let view = ReplayView::from_ledger(&ledger, &profile, &profile.genesis_hash).unwrap();
        (profile, view)
    }

    fn large_reward_profile() -> NetworkProfile {
        let json = crate::network::PILOT_PROFILE_JSON
            .replace("\"initial_supply\": 1000000", "\"initial_supply\": 950007")
            .replace("\"reward_cap\": 100000", "\"reward_cap\": 1000000");
        NetworkProfile::from_json(&json).unwrap()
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
        ledger.blocks.insert(profile.genesis_hash, genesis);
        let genesis_view =
            ReplayView::from_ledger(&ledger, profile, &profile.genesis_hash).unwrap();
        let total_payout: u64 = payout_outputs.iter().map(Output::amount).sum();
        let next_pool_amount = profile.initial_supply - total_payout;
        let miner_sk = [7u8; 32];
        let request = MiningTemplateRequest {
            parent_hash: profile.genesis_hash,
            next_mask,
            next_pool_amount,
            ordinary_inputs: Vec::new(),
            extra_signing_keys: Vec::new(),
            payout_outputs,
            extra_transactions: Vec::new(),
        };
        let prepared = prepare_mining_template(&genesis_view, profile, &miner_sk, request).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).expect("block 1 Nonce found");
        let block = finalize_template_block(prepared, nonce, &profile.genesis_hash).unwrap();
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
            profile.initial_supply - offer_amount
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
            next_pool_amount: profile.initial_supply,
            ordinary_inputs: vec![],
            extra_signing_keys: vec![],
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
            parent_hash: profile.genesis_hash,
            next_mask: [0; 32],
            next_pool_amount: 990_000,
            ordinary_inputs: Vec::new(),
            extra_signing_keys: Vec::new(),
            payout_outputs: vec![Output::new_v1(10_000, &key_pk(&miner_sk), &[0; 32])],
            extra_transactions: Vec::new(),
        };
        let prepared = prepare_mining_template(&view, &profile, &miner_sk, request).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
        let block = finalize_template_block(prepared, nonce, &profile.genesis_hash).unwrap();
        assert_eq!(block.transactions[0].outputs[0].nonce(), Some(&nonce));
        verify_candidate_block(&block, &profile, &view, false).unwrap();

        // Wrong current parent is a stale template.
        let request = MiningTemplateRequest {
            parent_hash: profile.genesis_hash,
            next_mask: [0; 32],
            next_pool_amount: 990_000,
            ordinary_inputs: Vec::new(),
            extra_signing_keys: Vec::new(),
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
            parent_hash: profile.genesis_hash,
            next_mask: [0; 32],
            next_pool_amount: 990_000,
            ordinary_inputs: Vec::new(),
            extra_signing_keys: Vec::new(),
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
            finalize_template_block(prepared, bad_nonce, &profile.genesis_hash)
                .err()
                .unwrap(),
            TemplateError::NonceNotSolution
        );
    }

    #[test]
    fn template_rejects_mask_bounds_conservation_and_nonce_dependent_prebuilt() {
        let (profile, view) = pilot_genesis_view();
        let miner_sk = [8u8; 32];
        let miner_pk = key_pk(&miner_sk);
        let make = |next_mask: Hash, next_pool_amount: u64, payout: u64| MiningTemplateRequest {
            parent_hash: profile.genesis_hash,
            next_mask,
            next_pool_amount,
            ordinary_inputs: Vec::new(),
            extra_signing_keys: Vec::new(),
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

        // Version 1 P2PKH prebuilt Input contains OP_SIGHASH_ALL and is rejected.
        let profile = large_reward_profile();
        let owner_sk = [11u8; 32];
        let owner_pk = key_pk(&owner_sk);
        let v1_offer = Output::new_v1(7, &owner_pk, &[0; 32]);
        let (view, offer_id) = parent_view_with_offer(&profile, v1_offer, mask_with_difficulty(4));
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: mask_with_difficulty(4),
            next_pool_amount: 950_000,
            ordinary_inputs: vec![ordinary_input(offer_id, &owner_pk)],
            extra_signing_keys: Vec::new(),
            payout_outputs: vec![Output::new_v1(7, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        assert_eq!(
            prepare_mining_template(&view, &profile, &miner_sk, request)
                .err()
                .unwrap(),
            TemplateError::NonceDependentSignature
        );

        // A Version 2 script using OP_SIGHASH_OUT is also rejected.
        let mut script = vec![OP_SIGHASH_OUT, OP_DROP, OP_RETURN];
        script.resize(32, OP_FALSE);
        let script: Hash = script.try_into().unwrap();
        let v2_offer = Output::new_v2_with_commitment(7, &script, &[0x55; 32]);
        let (view, offer_id) = parent_view_with_offer(&profile, v2_offer, mask_with_difficulty(4));
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: mask_with_difficulty(4),
            next_pool_amount: 950_000,
            ordinary_inputs: vec![ordinary_input(offer_id, &owner_pk)],
            extra_signing_keys: Vec::new(),
            payout_outputs: vec![Output::new_v1(7, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        assert_eq!(
            prepare_mining_template(&view, &profile, &miner_sk, request)
                .err()
                .unwrap(),
            TemplateError::NonceDependentSignature
        );
    }

    #[test]
    fn miner_signed_ordinary_input_is_resigned_after_nonce_selection() {
        let profile = large_reward_profile();
        let owner_sk = [12u8; 32];
        let owner_pk = key_pk(&owner_sk);
        let offer = Output::new_v1(7, &owner_pk, &[0; 32]);
        let (view, offer_id) = parent_view_with_offer(&profile, offer, mask_with_difficulty(4));
        let miner_sk = [13u8; 32];
        let miner_pk = key_pk(&miner_sk);
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: mask_with_difficulty(4),
            next_pool_amount: 950_000,
            ordinary_inputs: vec![ordinary_input(offer_id, &owner_pk)],
            extra_signing_keys: vec![owner_sk],
            payout_outputs: vec![Output::new_v1(7, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        let prepared = prepare_mining_template(&view, &profile, &miner_sk, request).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
        let block = finalize_template_block(prepared, nonce, &view.parent_hash()).unwrap();
        verify_candidate_block(&block, &profile, &view, false).unwrap();
        assert_eq!(block.transactions[0].inputs.len(), 2);
    }

    #[test]
    fn mining_signatures_are_shared_only_by_inputs_with_the_same_key() {
        let profile = large_reward_profile();
        let keys = [[12; 32], [13; 32], [12; 32]];
        let payouts = keys
            .iter()
            .map(|key| Output::new_v1(1, &key_pk(key), &[0; 32]))
            .collect();
        let (view, ids) = parent_view_with_payouts(&profile, payouts, [0; 32]);
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: [0; 32],
            next_pool_amount: view.metadata().locked_supply,
            ordinary_inputs: ids
                .into_iter()
                .zip(keys)
                .map(|(id, key)| ordinary_input(id, &key_pk(&key)))
                .collect(),
            extra_signing_keys: vec![keys[1], keys[0]],
            payout_outputs: vec![Output::new_v1(3, &[7; 32], &[0; 32])],
            extra_transactions: vec![],
        };
        let prepared = prepare_mining_template(&view, &profile, &[7; 32], request).unwrap();
        assert_eq!(prepared.extra_signers.len(), 2);
        let block = finalize_template_block(prepared, [3; 32], &view.parent_hash()).unwrap();
        let inputs = &block.transactions[0].inputs;
        assert_eq!(inputs[1].signature, inputs[3].signature);
        assert_ne!(inputs[1].signature, inputs[2].signature);
        verify_candidate_block(&block, &profile, &view, false).unwrap();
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
            extra_signing_keys: Vec::new(),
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
                extra_signing_keys: Vec::new(),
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
            extra_signing_keys: Vec::new(),
            payout_outputs: vec![],
            extra_transactions: Vec::new(),
        };
        let prepared = prepare_mining_template(&view, &profile, &miner_sk, without_offer).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
        let block = finalize_template_block(prepared, nonce, &parent_hash).unwrap();
        verify_candidate_block(&block, &profile, &view, false).unwrap();
        let mut ledger = MockLedger::default();
        let genesis = profile.genesis_block();
        ledger.blocks.insert(profile.genesis_hash, genesis);
        // Rebuild the parent chain in the mock ledger by verifying the offered
        // Block again from the genesis view.
        let genesis_view =
            ReplayView::from_ledger(&ledger, &profile, &profile.genesis_hash).unwrap();
        let parent_block = {
            let request = MiningTemplateRequest {
                parent_hash: profile.genesis_hash,
                next_mask: mask_with_difficulty(4),
                next_pool_amount: 950_000,
                ordinary_inputs: Vec::new(),
                extra_signing_keys: Vec::new(),
                payout_outputs: vec![Output::new_v2_with_commitment(7, &script, &commitment)],
                extra_transactions: Vec::new(),
            };
            let prepared =
                prepare_mining_template(&genesis_view, &profile, &[7u8; 32], request).unwrap();
            let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
            finalize_template_block(prepared, nonce, &profile.genesis_hash).unwrap()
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
            extra_signing_keys: Vec::new(),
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
            extra_signing_keys: Vec::new(),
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
            extra_signing_keys: vec![owner_sk],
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
            extra_signing_keys: Vec::new(),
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
            extra_signing_keys: Vec::new(),
            payout_outputs: vec![Output::new_v1(7, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        assert!(matches!(
            prepare_mining_template(&view, &profile, &miner_sk, request),
            Err(TemplateError::InvalidTransaction(_))
        ));
    }

    #[test]
    fn structural_nonce_dependence_rejects_v2_v3_and_extra_signature_conditions() {
        let profile = large_reward_profile();
        let owner_sk = [19u8; 32];
        let owner_pk = key_pk(&owner_sk);
        let miner_sk = [20u8; 32];
        let miner_pk = key_pk(&miner_sk);

        let mut sighash_all_script = vec![OP_SIGHASH_ALL, OP_DROP, OP_RETURN];
        sighash_all_script.resize(32, OP_FALSE);
        let sighash_all_script: Hash = sighash_all_script.try_into().unwrap();
        let mut out_comm_script = vec![OP_FALSE, OP_OUT_COMM, OP_DROP, OP_RETURN];
        out_comm_script.resize(32, OP_FALSE);
        let out_comm_script: Hash = out_comm_script.try_into().unwrap();

        for script in [sighash_all_script, out_comm_script] {
            let offer = Output::new_v2_with_commitment(7, &script, &[0; 32]);
            let (view, offer_id) = parent_view_with_offer(&profile, offer, mask_with_difficulty(4));
            let request = MiningTemplateRequest {
                parent_hash: view.parent_hash(),
                next_mask: mask_with_difficulty(4),
                next_pool_amount: 950_000,
                ordinary_inputs: vec![ordinary_input(offer_id, &owner_pk)],
                extra_signing_keys: Vec::new(),
                payout_outputs: vec![Output::new_v1(7, &miner_pk, &[0; 32])],
                extra_transactions: Vec::new(),
            };
            assert_eq!(
                prepare_mining_template(&view, &profile, &miner_sk, request)
                    .err()
                    .unwrap(),
                TemplateError::NonceDependentSignature
            );
        }

        // Version 3 witness script containing OP_SIGHASH_ALL is rejected too.
        let v3_offer = Output::new_v3(7, &owner_pk, &[0; 32], &[OP_RETURN]);
        let (view, offer_id) = parent_view_with_offer(&profile, v3_offer, mask_with_difficulty(4));
        let v3_input = Input::builder()
            .with_output_id(offer_id)
            .with_public_key(owner_pk)
            .with_witness(vec![OP_SIGHASH_ALL, OP_RETURN])
            .build()
            .unwrap();
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: mask_with_difficulty(4),
            next_pool_amount: 950_000,
            ordinary_inputs: vec![v3_input],
            extra_signing_keys: Vec::new(),
            payout_outputs: vec![Output::new_v1(7, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        assert_eq!(
            prepare_mining_template(&view, &profile, &miner_sk, request)
                .err()
                .unwrap(),
            TemplateError::NonceDependentSignature
        );

        // A Version 2 Script ending in the supported single-signature condition
        // is signed with the matching miner key and re-signed after Nonce
        // selection. Pushed bytes are not confused with opcodes.
        let mut single_sig = vec![OP_FALSE; 30];
        single_sig.extend_from_slice(&[OP_SIGHASH_ALL, OP_VERIFYSIG]);
        let single_sig: Hash = single_sig.try_into().unwrap();
        let offer = Output::new_v2_with_commitment(7, &single_sig, &[0; 32]);
        let (view, offer_id) = parent_view_with_offer(&profile, offer, mask_with_difficulty(4));
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: mask_with_difficulty(4),
            next_pool_amount: 950_000,
            ordinary_inputs: vec![ordinary_input(offer_id, &owner_pk)],
            extra_signing_keys: vec![owner_sk],
            payout_outputs: vec![Output::new_v1(7, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        let prepared = prepare_mining_template(&view, &profile, &miner_sk, request).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
        let block = finalize_template_block(prepared, nonce, &view.parent_hash()).unwrap();
        verify_candidate_block(&block, &profile, &view, false).unwrap();

        // Multiple Sighash operations fail structural single-signature
        // classification even though the bytes end in the expected pair.
        let mut two_sigs = vec![OP_SIGHASH_ALL, OP_DROP];
        two_sigs.resize(30, OP_FALSE);
        two_sigs.extend_from_slice(&[OP_SIGHASH_ALL, OP_VERIFYSIG]);
        let two_sigs: Hash = two_sigs.try_into().unwrap();
        let offer = Output::new_v2_with_commitment(7, &two_sigs, &[0; 32]);
        let (view, offer_id) = parent_view_with_offer(&profile, offer, mask_with_difficulty(4));
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: mask_with_difficulty(4),
            next_pool_amount: 950_000,
            ordinary_inputs: vec![ordinary_input(offer_id, &owner_pk)],
            extra_signing_keys: vec![owner_sk],
            payout_outputs: vec![Output::new_v1(7, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        assert_eq!(
            prepare_mining_template(&view, &profile, &miner_sk, request)
                .err()
                .unwrap(),
            TemplateError::NonceDependentSignature
        );

        // Pushed bytes that look like nonce-dependent opcodes are data, not
        // opcodes, and trailing OP_RETURN/OP_FALSE padding after a single-sig
        // marker remains supported.
        let mut pushed = vec![OP_PUSH_BYTES, 4, 0x30, 0x85, 0x31, 0x25, OP_RETURN];
        pushed.resize(32, OP_FALSE);
        assert!(!vm::script_contains_nonce_dependent(&pushed).unwrap());
        assert_eq!(
            vm::classify_nonce_script(&pushed).unwrap(),
            NonceScriptClass::Independent
        );
        let pushed: Hash = pushed.try_into().unwrap();
        let offer = Output::new_v2_with_commitment(7, &pushed, &[0; 32]);
        let (view, offer_id) = parent_view_with_offer(&profile, offer, mask_with_difficulty(4));
        let request = MiningTemplateRequest {
            parent_hash: view.parent_hash(),
            next_mask: mask_with_difficulty(4),
            next_pool_amount: 950_000,
            ordinary_inputs: vec![ordinary_input(offer_id, &owner_pk)],
            extra_signing_keys: Vec::new(),
            payout_outputs: vec![Output::new_v1(7, &miner_pk, &[0; 32])],
            extra_transactions: Vec::new(),
        };
        let prepared = prepare_mining_template(&view, &profile, &miner_sk, request).unwrap();
        let nonce = find_template_nonce(&prepared, 0..2_000_000).unwrap();
        let block = finalize_template_block(prepared, nonce, &view.parent_hash()).unwrap();
        verify_candidate_block(&block, &profile, &view, false).unwrap();

        let mut padded_single = vec![OP_SIGHASH_ALL, OP_VERIFYSIG, OP_RETURN];
        padded_single.resize(32, OP_FALSE);
        assert_eq!(
            vm::classify_nonce_script(&padded_single).unwrap(),
            NonceScriptClass::SingleSig
        );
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
