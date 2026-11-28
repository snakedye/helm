//! Node-side construction of m-of-n multisig transactions.
//!
//! The CLI sends high-level requests and the node owns policy validation, UTXO
//! selection, output construction, signing, and witness assembly.

use std::collections::BTreeMap;

use const_hex as hex;
use helm_core::{
    Hash, Input, MultisigPolicy, Output, OutputId, PublicKey, SecretKey, Signature, Transaction,
    Version, commitment, keypair,
    ledger::{Indexer, OutputEntry, Query},
    sighash,
};

use crate::protocol::{
    MultisigCreateRequest, MultisigPlan, MultisigPlanRequest, MultisigSpendRequest,
};

/// Associated data used by single-key wallet and payment outputs.
const DATA: Hash = [0u8; 32];

/// Maximum inputs accepted by the node; matches the existing `send-to` limit.
const MAX_INPUTS: usize = 255;

/// Error returned while building a multisig transaction.
#[derive(Debug)]
pub enum MultisigError {
    /// The policy or witness is invalid.
    Policy(helm_core::MultisigError),
    /// The funding wallet has no single-key outputs.
    NoFundingOutputs,
    /// The policy has no unspent outputs.
    NoPolicyOutputs,
    /// The selected inputs do not cover the requested amount.
    InsufficientBalance { balance: u64, amount: u64 },
    /// More inputs were pinned than the protocol allows.
    TooManyInputs(usize),
    /// A pinned input is not an unspent output of the policy.
    PinnedInputNotFound(OutputId),
    /// An input could not be constructed.
    InvalidInput,
    /// The supplied signatures were made for a different transaction.
    SighashMismatch { expected: Hash, actual: Hash },
}

impl std::fmt::Display for MultisigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MultisigError::Policy(error) => write!(f, "{error}"),
            MultisigError::NoFundingOutputs => {
                write!(f, "no single-key outputs are available to fund the policy")
            }
            MultisigError::NoPolicyOutputs => {
                write!(f, "no unspent outputs match the multisig policy")
            }
            MultisigError::InsufficientBalance { balance, amount } => write!(
                f,
                "insufficient balance: have {balance} but trying to spend {amount}"
            ),
            MultisigError::TooManyInputs(count) => {
                write!(f, "cannot spend more than {MAX_INPUTS} inputs, got {count}")
            }
            MultisigError::PinnedInputNotFound(input) => {
                write!(
                    f,
                    "pinned input {input} is not an unspent output of the policy"
                )
            }
            MultisigError::InvalidInput => write!(f, "failed to build a transaction input"),
            MultisigError::SighashMismatch { expected, actual } => write!(
                f,
                "sighash mismatch: expected {}, rebuilt {}",
                hex::encode_prefixed(expected),
                hex::encode_prefixed(actual)
            ),
        }
    }
}

impl std::error::Error for MultisigError {}

impl From<helm_core::MultisigError> for MultisigError {
    fn from(error: helm_core::MultisigError) -> Self {
        Self::Policy(error)
    }
}

/// A spend plan ready to be signed and broadcast.
pub struct PreparedSpend {
    /// The validated policy.
    pub policy: MultisigPolicy,
    /// Inputs selected for the transaction.
    pub inputs: Vec<OutputEntry>,
    /// Outputs the transaction will create.
    pub outputs: Vec<Output>,
    /// Sighash the inputs must be signed against.
    pub sighash: Hash,
}

impl PreparedSpend {
    /// Converts the plan into the wire representation.
    pub fn into_plan(self) -> MultisigPlan {
        MultisigPlan {
            threshold: self.policy.threshold(),
            keys: self.policy.keys().to_vec(),
            address: policy_address(&self.policy),
            inputs: self.inputs,
            outputs: self.outputs,
            sighash: self.sighash,
        }
    }
}

/// Builds and signs a transaction that funds an m-of-n policy output.
pub fn create(
    indexer: &impl Indexer,
    request: &MultisigCreateRequest,
) -> Result<(MultisigPlan, Transaction), MultisigError> {
    let policy = MultisigPolicy::new(request.threshold, request.keys.clone())?;
    let signing_key = keypair(&request.secret_key);
    let public_key = signing_key.verifying_key().to_bytes();
    let funder_address = commitment(&public_key, Some(DATA.as_slice()));

    let fetched = indexer.query_outputs(&Query::Addresses(vec![funder_address]));
    let funding: Vec<OutputEntry> = fetched
        .into_iter()
        .filter(|entry| entry.output.version() == Version::ONE)
        .collect();
    let inputs = select_inputs(funding, &[])?;
    if inputs.is_empty() {
        return Err(MultisigError::NoFundingOutputs);
    }

    let balance = total_amount(&inputs);
    let outputs = build_create_outputs(&policy, &public_key, request.amount, balance)?;
    let digest = sighash(inputs.iter().map(|entry| &entry.id), outputs.iter());
    let transaction_inputs = build_create_inputs(&inputs, &request.secret_key, digest)?;
    let transaction = Transaction::new(transaction_inputs, outputs.clone());

    Ok((
        MultisigPlan {
            threshold: policy.threshold(),
            keys: policy.keys().to_vec(),
            address: policy_address(&policy),
            inputs,
            outputs,
            sighash: digest,
        },
        transaction,
    ))
}

/// Builds a multisig spend plan without broadcasting it.
pub fn plan(
    indexer: &impl Indexer,
    request: &MultisigPlanRequest,
) -> Result<PreparedSpend, MultisigError> {
    let policy = MultisigPolicy::new(request.threshold, request.keys.clone())?;
    let address = policy_address(&policy);

    let fetched = indexer.query_outputs(&Query::Addresses(vec![address]));
    let policy_outputs = policy_utxos(fetched, &policy);
    let inputs = select_inputs(policy_outputs, &request.inputs)?;
    if inputs.is_empty() {
        return Err(MultisigError::NoPolicyOutputs);
    }

    let balance = total_amount(&inputs);
    let outputs = build_spend_outputs(&policy, &request.recipient, request.amount, balance)?;
    let digest = sighash(inputs.iter().map(|entry| &entry.id), outputs.iter());

    Ok(PreparedSpend {
        policy,
        inputs,
        outputs,
        sighash: digest,
    })
}

/// Builds and broadcasts a multisig spend using offline signatures.
pub fn spend(
    indexer: &impl Indexer,
    request: &MultisigSpendRequest,
) -> Result<(MultisigPlan, Transaction), MultisigError> {
    let prepared = plan(
        indexer,
        &MultisigPlanRequest {
            threshold: request.threshold,
            keys: request.keys.clone(),
            amount: request.amount,
            recipient: request.recipient,
            inputs: request.inputs.clone(),
        },
    )?;

    if let Some(expected) = request.expected_sighash
        && expected != prepared.sighash
    {
        return Err(MultisigError::SighashMismatch {
            expected,
            actual: prepared.sighash,
        });
    }

    let signatures: Vec<(u8, Signature)> = request
        .signatures
        .iter()
        .map(|entry| (entry.index, entry.signature))
        .collect();
    let witness = prepared.policy.witness(&signatures)?;
    let inputs = build_spend_inputs(&prepared.inputs, &prepared.policy, witness)?;
    let transaction = Transaction::new(inputs, prepared.outputs.clone());

    Ok((prepared.into_plan(), transaction))
}

fn select_inputs(
    entries: Vec<OutputEntry>,
    pinned: &[OutputId],
) -> Result<Vec<OutputEntry>, MultisigError> {
    let mut available: BTreeMap<OutputId, OutputEntry> =
        entries.into_iter().map(|entry| (entry.id, entry)).collect();

    if pinned.is_empty() {
        let mut all: Vec<OutputEntry> = available.into_values().collect();
        all.truncate(MAX_INPUTS);
        return Ok(all);
    }
    if pinned.len() > MAX_INPUTS {
        return Err(MultisigError::TooManyInputs(pinned.len()));
    }

    let mut selected = Vec::with_capacity(pinned.len());
    for id in pinned {
        let entry = available
            .remove(id)
            .ok_or(MultisigError::PinnedInputNotFound(*id))?;
        selected.push(entry);
    }
    selected.sort_by_key(|entry| entry.id);
    Ok(selected)
}

fn total_amount(entries: &[OutputEntry]) -> u64 {
    entries.iter().fold(0u64, |total, entry| {
        total.saturating_add(entry.output.amount())
    })
}

fn policy_address(policy: &MultisigPolicy) -> Hash {
    *policy.script_output(0).address()
}

fn policy_utxos(entries: Vec<OutputEntry>, policy: &MultisigPolicy) -> Vec<OutputEntry> {
    let template = policy.script_output(0);
    entries
        .into_iter()
        .filter(|entry| {
            entry.output.version() == template.version()
                && entry.output.data() == template.data()
                && entry.output.address() == template.address()
        })
        .collect()
}

fn build_create_outputs(
    policy: &MultisigPolicy,
    funder: &PublicKey,
    amount: u64,
    balance: u64,
) -> Result<Vec<Output>, MultisigError> {
    if amount > balance {
        return Err(MultisigError::InsufficientBalance { balance, amount });
    }

    let mut outputs = vec![policy.script_output(amount)];
    let change = balance - amount;
    if change > 0 {
        outputs.push(Output::new_v1(change, funder, &DATA));
    }
    Ok(outputs)
}

fn build_spend_outputs(
    policy: &MultisigPolicy,
    recipient: &Hash,
    amount: u64,
    balance: u64,
) -> Result<Vec<Output>, MultisigError> {
    if amount > balance {
        return Err(MultisigError::InsufficientBalance { balance, amount });
    }

    let mut outputs = vec![Output::to_address(amount, recipient, &DATA)];
    let change = balance - amount;
    if change > 0 {
        outputs.push(policy.script_output(change));
    }
    Ok(outputs)
}

fn build_create_inputs(
    entries: &[OutputEntry],
    secret_key: &SecretKey,
    digest: Hash,
) -> Result<Vec<Input>, MultisigError> {
    entries
        .iter()
        .map(|entry| {
            Input::builder()
                .with_output_id(entry.id)
                .sign(secret_key, digest)
                .build()
                .ok_or(MultisigError::InvalidInput)
        })
        .collect()
}

fn build_spend_inputs(
    entries: &[OutputEntry],
    policy: &MultisigPolicy,
    witness: Vec<u8>,
) -> Result<Vec<Input>, MultisigError> {
    let first_key = *policy.keys().first().ok_or(MultisigError::InvalidInput)?;

    entries
        .iter()
        .map(|entry| {
            Input::builder()
                .with_output_id(entry.id)
                .with_public_key(first_key)
                .with_witness(witness.clone())
                .build()
                .ok_or(MultisigError::InvalidInput)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::MultisigSignature;
    use helm_core::{Block, BlockError, Signer, ledger::BlockMetadata};
    use std::borrow::Cow;
    use std::collections::HashMap;

    #[derive(Default)]
    struct MockIndexer {
        utxos: HashMap<OutputId, Output>,
    }

    impl Indexer for MockIndexer {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }

        fn get_block_metadata(&self, _hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            None
        }

        fn get_tip(&self) -> Option<Hash> {
            None
        }

        fn get_output(&self, output_id: &OutputId) -> Option<Output> {
            self.utxos.get(output_id).copied()
        }

        fn query_outputs(&self, query: &Query) -> Vec<OutputEntry> {
            match query {
                Query::Addresses(addresses) => self
                    .utxos
                    .iter()
                    .filter(|(_, output)| {
                        addresses.iter().any(|address| output.address() == address)
                    })
                    .map(|(id, output)| OutputEntry {
                        id: *id,
                        output: *output,
                    })
                    .collect(),
                Query::TransactionID(tx_hash) => self
                    .utxos
                    .iter()
                    .filter(|(id, _)| &id.tx_hash == tx_hash)
                    .map(|(id, output)| OutputEntry {
                        id: *id,
                        output: *output,
                    })
                    .collect(),
            }
        }

        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            None
        }
    }

    fn public_key(seed: u8) -> PublicKey {
        keypair(&[seed; 32]).verifying_key().to_bytes()
    }

    fn policy_keys(seeds: &[u8]) -> Vec<PublicKey> {
        seeds.iter().map(|seed| public_key(*seed)).collect()
    }

    fn funding_indexer(seed: u8, amount: u64) -> (MockIndexer, OutputId) {
        let id = OutputId::new([seed.wrapping_add(1); 32], 0);
        let output = Output::new_v1(amount, &public_key(seed), &DATA);
        let mut indexer = MockIndexer::default();
        indexer.utxos.insert(id, output);
        (indexer, id)
    }

    fn policy_indexer(
        threshold: u8,
        seeds: &[u8],
        amount: u64,
    ) -> (MockIndexer, MultisigPolicy, OutputId) {
        let policy = MultisigPolicy::new(threshold, policy_keys(seeds)).unwrap();
        let id = OutputId::new([0x42; 32], 0);
        let mut indexer = MockIndexer::default();
        indexer.utxos.insert(id, policy.script_output(amount));
        (indexer, policy, id)
    }

    fn plan_request(
        threshold: u8,
        seeds: &[u8],
        amount: u64,
        inputs: Vec<OutputId>,
    ) -> MultisigPlanRequest {
        MultisigPlanRequest {
            threshold,
            keys: policy_keys(seeds),
            amount,
            recipient: [0xAA; 32],
            inputs,
        }
    }

    #[test]
    fn create_builds_and_verifies_a_funding_transaction() {
        let (indexer, funding_id) = funding_indexer(9, 100);
        let request = MultisigCreateRequest {
            threshold: 2,
            keys: policy_keys(&[3, 1, 2]),
            amount: 40,
            secret_key: [9u8; 32],
        };

        let (plan, transaction) = create(&indexer, &request).unwrap();

        let mut expected_keys = policy_keys(&[1, 2, 3]);
        expected_keys.sort();
        assert_eq!(plan.inputs[0].id, funding_id);
        assert_eq!(plan.threshold, 2);
        assert_eq!(plan.keys, expected_keys);
        assert_eq!(plan.outputs[0].version(), Version::TWO);
        assert_eq!(plan.outputs[0].amount(), 40);
        assert_eq!(plan.outputs[1].amount(), 60);
        assert_eq!(transaction.verify(&indexer), Ok(()));
    }

    #[test]
    fn create_rejects_an_empty_funding_wallet() {
        let request = MultisigCreateRequest {
            threshold: 1,
            keys: policy_keys(&[1]),
            amount: 10,
            secret_key: [9u8; 32],
        };
        assert!(matches!(
            create(&MockIndexer::default(), &request),
            Err(MultisigError::NoFundingOutputs)
        ));
    }

    #[test]
    fn create_rejects_an_amount_above_the_funding_balance() {
        let (indexer, _) = funding_indexer(9, 10);
        let request = MultisigCreateRequest {
            threshold: 1,
            keys: policy_keys(&[1]),
            amount: 40,
            secret_key: [9u8; 32],
        };
        assert!(matches!(
            create(&indexer, &request),
            Err(MultisigError::InsufficientBalance {
                balance: 10,
                amount: 40
            })
        ));
    }

    #[test]
    fn plan_selects_policy_outputs_and_computes_change() {
        let (indexer, _policy, id) = policy_indexer(2, &[1, 2, 3], 100);
        let request = plan_request(2, &[3, 1, 2], 40, vec![]);

        let prepared = plan(&indexer, &request).unwrap();

        assert_eq!(prepared.inputs.len(), 1);
        assert_eq!(prepared.inputs[0].id, id);
        assert_eq!(prepared.outputs[0].amount(), 40);
        assert_eq!(prepared.outputs[0].address(), &[0xAA; 32]);
        assert_eq!(prepared.outputs[1].amount(), 60);
        assert_eq!(
            prepared.outputs[1].address(),
            prepared.policy.script_output(0).address()
        );
    }

    #[test]
    fn plan_honours_pinned_inputs() {
        let (mut indexer, policy, _) = policy_indexer(1, &[1], 50);
        let second = OutputId::new([0x43; 32], 0);
        indexer.utxos.insert(second, policy.script_output(70));
        let request = plan_request(1, &[1], 40, vec![second]);

        let prepared = plan(&indexer, &request).unwrap();

        assert_eq!(prepared.inputs.len(), 1);
        assert_eq!(prepared.inputs[0].id, second);
        assert_eq!(prepared.outputs[1].amount(), 30);
    }

    #[test]
    fn plan_rejects_unknown_pinned_inputs() {
        let (indexer, _, _) = policy_indexer(1, &[1], 50);
        let request = plan_request(1, &[1], 10, vec![OutputId::new([0xFF; 32], 0)]);

        assert!(matches!(
            plan(&indexer, &request),
            Err(MultisigError::PinnedInputNotFound(_))
        ));
    }

    #[test]
    fn plan_ignores_outputs_not_controlled_by_the_policy() {
        let (mut indexer, policy, _) = policy_indexer(1, &[1], 50);
        let address = policy_address(&policy);
        let impostor = OutputId::new([0x44; 32], 0);
        indexer
            .utxos
            .insert(impostor, Output::to_address(500, &address, &DATA));
        let request = plan_request(1, &[1], 40, vec![]);

        let prepared = plan(&indexer, &request).unwrap();

        assert_eq!(prepared.inputs.len(), 1);
        assert_eq!(prepared.inputs[0].output.version(), Version::TWO);
    }

    #[test]
    fn plan_rejects_an_amount_above_the_policy_balance() {
        let (indexer, _, _) = policy_indexer(1, &[1], 20);
        let request = plan_request(1, &[1], 40, vec![]);

        assert!(matches!(
            plan(&indexer, &request),
            Err(MultisigError::InsufficientBalance {
                balance: 20,
                amount: 40
            })
        ));
    }

    #[test]
    fn plan_caps_automatic_inputs_at_the_protocol_limit() {
        let (mut indexer, policy, _) = policy_indexer(1, &[1], 1);
        for seed in 0..=255u8 {
            indexer
                .utxos
                .insert(OutputId::new([seed; 32], 0), policy.script_output(1));
        }
        let request = plan_request(1, &[1], 1, vec![]);

        let prepared = plan(&indexer, &request).unwrap();

        assert_eq!(prepared.inputs.len(), MAX_INPUTS);
    }

    #[test]
    fn plan_rejects_too_many_pinned_inputs() {
        let (indexer, _, _) = policy_indexer(1, &[1], 100);
        let pinned = (0..=255u8)
            .map(|seed| OutputId::new([seed; 32], 0))
            .collect();
        let request = plan_request(1, &[1], 10, pinned);

        assert!(matches!(
            plan(&indexer, &request),
            Err(MultisigError::TooManyInputs(256))
        ));
    }

    #[test]
    fn spend_with_offline_signatures_verifies_against_the_vm() {
        let (indexer, _policy, _) = policy_indexer(2, &[1, 2, 3], 100);
        let prepared = plan(&indexer, &plan_request(2, &[1, 2, 3], 40, vec![])).unwrap();

        let signatures: Vec<MultisigSignature> = [1u8, 3]
            .into_iter()
            .map(|seed| {
                let signing_key = keypair(&[seed; 32]);
                let public_key = signing_key.verifying_key().to_bytes();
                let index = prepared
                    .policy
                    .keys()
                    .iter()
                    .position(|key| key == &public_key)
                    .unwrap() as u8
                    + 1;
                MultisigSignature {
                    index,
                    signature: signing_key.sign(&prepared.sighash).to_bytes(),
                }
            })
            .collect();

        let request = MultisigSpendRequest {
            threshold: 2,
            keys: policy_keys(&[1, 2, 3]),
            amount: 40,
            recipient: [0xAA; 32],
            inputs: vec![],
            signatures,
            expected_sighash: Some(prepared.sighash),
        };

        let (plan, transaction) = spend(&indexer, &request).unwrap();

        assert_eq!(plan.sighash, prepared.sighash);
        assert_eq!(transaction.verify(&indexer), Ok(()));
    }

    #[test]
    fn spend_rejects_a_sighash_mismatch() {
        let (indexer, _, _) = policy_indexer(2, &[1, 2, 3], 100);
        let request = MultisigSpendRequest {
            threshold: 2,
            keys: policy_keys(&[1, 2, 3]),
            amount: 40,
            recipient: [0xAA; 32],
            inputs: vec![],
            signatures: vec![],
            expected_sighash: Some([0xFF; 32]),
        };

        assert!(matches!(
            spend(&indexer, &request),
            Err(MultisigError::SighashMismatch { .. })
        ));
    }
}
