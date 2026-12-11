/*! Native m-of-n multisig spending policies.

A [`MultisigPolicy`] owns a threshold and a sorted, duplicate-free list of
[`PublicKey`]s. It builds a version 2 Script Output whose script carries the
threshold and key count, and whose commitment binds the complete key list. It
also encodes the canonical witness layout that the `OP_CHECKMULTISIG` VM
primitive consumes.

A spend takes key 1 from the Input Public Key and the signature of the
lowest-index signer from the Input Signature. The Witness carries only keys
2..n and signatures 2..m. This saves 96 bytes per policy Input and binds the
otherwise malleable `Input.public_key` field to the output's Address. Outputs
created with the earlier ADR 0006 layout remain spendable: their script and
full witness are recognised as well.

[`create`], [`prepare`], [`sign`], and [`build_spend`] implement the complete
transaction workflow. They operate on an [`Indexer`] and domain values, leaving
wire request and response types to the API layer.

# Consensus activation

`OP_CHECKMULTISIG` is a consensus change. Nodes that predate the opcode treat
its byte as the end of the script and accept the spend without verifying it. Do
not use this policy on a live network until a coordinated activation makes every
validating node enforce the opcode; otherwise an old node can accept a spend
that upgraded nodes reject.

# Caller obligations

The key list is not recoverable from the 32-byte commitment. Callers must keep
the [`MultisigPolicy`] off-chain to identify eligible keys and build witnesses.

The script pushes the Input's Public Key and Signature with `OP_PUSH_PK` and
`OP_PUSH_SIG`, then splits the Witness into the remaining keys and signatures.
[`MultisigPolicy::witness`] produces exactly that layout: it returns the first
signature separately from the Witness bytes. [`MultisigPolicy::script`] splits
the Witness into the individual keys and signatures that `OP_CHECKMULTISIG`
pops. Callers must put key 1 and the returned signature into each Input's own
fields; see [`crate::multisig::build_spend`].

[`Input`]: crate::Input
*/

use std::collections::BTreeMap;

use blake2::{Blake2s256, Digest};
use const_hex as hex;

use crate::{
    Hash, Input, Output, OutputId, PublicKey, SecretKey, Signature, Signer, Transaction, Version,
    commitment, keypair,
    ledger::{Indexer, OutputEntry, Query},
    sighash,
    transaction::MAX_WITNESS_SIZE,
    vm::op::{
        OP_CHECKMULTISIG, OP_CLONE, OP_PUSH_PK, OP_PUSH_SIG, OP_PUSH_WITNESS, OP_SIGHASH_ALL,
        OP_SPLIT, OP_SWAP, OP_VERIFY,
    },
};

/// Associated data used by single-key wallet and payment outputs.
const DATA: Hash = [0u8; 32];

/// Maximum inputs accepted by the node; matches the existing `send-to` limit.
const MAX_INPUTS: usize = 255;

/// Error returned while creating, signing, or building a multisig transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultisigError {
    /// The threshold is zero or exceeds the number of keys.
    InvalidThreshold { threshold: u8, key_count: usize },
    /// The same public key appears more than once in the policy.
    DuplicateKey(PublicKey),
    /// The key list does not fit in the one-byte key-count operand.
    TooManyKeys(usize),
    /// The witness required by the policy exceeds the protocol bound.
    WitnessTooLarge {
        threshold: u8,
        key_count: usize,
        size: usize,
    },
    /// The number of supplied signatures differs from the threshold.
    InvalidSignatureCount { expected: usize, actual: usize },
    /// The same key index was used for more than one signature.
    DuplicateSignatureIndex(u8),
    /// A signature index is outside `1..=n`.
    SignatureIndexOutOfRange { index: u8, key_count: usize },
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
    /// The signing key does not belong to the policy.
    KeyNotInPolicy(PublicKey),
    /// The signatures or plan do not match the transaction digest.
    SighashMismatch { expected: Hash, actual: Hash },
}

impl core::fmt::Display for MultisigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MultisigError::InvalidThreshold {
                threshold,
                key_count,
            } => write!(
                f,
                "invalid multisig threshold {threshold} for {key_count} keys"
            ),
            MultisigError::DuplicateKey(key) => {
                write!(f, "duplicate multisig public key: {key:?}")
            }
            MultisigError::TooManyKeys(key_count) => {
                write!(f, "multisig policy has too many keys: {key_count}")
            }
            MultisigError::WitnessTooLarge {
                threshold,
                key_count,
                size,
            } => write!(
                f,
                "{threshold}-of-{key_count} multisig witness is {size} bytes, exceeding {MAX_WITNESS_SIZE}"
            ),
            MultisigError::InvalidSignatureCount { expected, actual } => write!(
                f,
                "multisig witness needs exactly {expected} signatures, got {actual}"
            ),
            MultisigError::DuplicateSignatureIndex(index) => {
                write!(f, "duplicate multisig signature index: {index}")
            }
            MultisigError::SignatureIndexOutOfRange { index, key_count } => write!(
                f,
                "multisig signature index {index} is outside 1..={key_count}"
            ),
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
            MultisigError::KeyNotInPolicy(key) => write!(
                f,
                "signing key {} does not belong to the multisig policy",
                hex::encode_prefixed(key)
            ),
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

/// A prepared multisig spend that can be signed and assembled into a transaction.
#[derive(Clone, Debug)]
pub struct SpendPlan {
    policy: MultisigPolicy,
    inputs: Vec<OutputEntry>,
    outputs: Vec<Output>,
    sighash: Hash,
}

impl SpendPlan {
    fn assemble(policy: &MultisigPolicy, inputs: Vec<OutputEntry>, outputs: Vec<Output>) -> Self {
        let sighash = sighash(inputs.iter().map(|entry| &entry.id), outputs.iter());
        Self {
            policy: policy.clone(),
            inputs,
            outputs,
            sighash,
        }
    }

    /// The validated policy.
    pub fn policy(&self) -> &MultisigPolicy {
        &self.policy
    }

    /// Inputs selected for the transaction.
    pub fn inputs(&self) -> &[OutputEntry] {
        &self.inputs
    }

    /// Outputs the transaction will create.
    pub fn outputs(&self) -> &[Output] {
        &self.outputs
    }

    /// Sighash the inputs must be signed against.
    pub fn sighash(&self) -> Hash {
        self.sighash
    }

    /// Recomputes the digest from the plan's inputs and outputs and checks it
    /// against the recorded sighash.
    pub fn verify(&self) -> Result<(), MultisigError> {
        verify_sighash(&self.inputs, &self.outputs, self.sighash)
    }

    /// Consumes the plan and returns its policy, inputs, outputs, and sighash.
    pub fn into_parts(self) -> (MultisigPolicy, Vec<OutputEntry>, Vec<Output>, Hash) {
        (self.policy, self.inputs, self.outputs, self.sighash)
    }
}

/// Recomputes the digest for `inputs` and `outputs` and compares it to `expected`.
pub fn verify_sighash(
    inputs: &[OutputEntry],
    outputs: &[Output],
    expected: Hash,
) -> Result<(), MultisigError> {
    let actual = sighash(inputs.iter().map(|entry| &entry.id), outputs.iter());
    if actual != expected {
        return Err(MultisigError::SighashMismatch { expected, actual });
    }
    Ok(())
}

/// An m-of-n spending policy over a sorted, duplicate-free key list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigPolicy {
    threshold: u8,
    keys: Vec<PublicKey>,
}

impl MultisigPolicy {
    /// Creates a policy from a threshold and key list.
    ///
    /// Keys are sorted in strictly ascending bytewise order. The policy is
    /// rejected when the threshold is zero or exceeds the key count, when a
    /// key is duplicated, when there are more than 255 keys, or when the
    /// required witness would exceed the wallet's 1,024-byte bound.
    pub fn new(threshold: u8, mut keys: Vec<PublicKey>) -> Result<Self, MultisigError> {
        if threshold == 0 || threshold as usize > keys.len() {
            return Err(MultisigError::InvalidThreshold {
                threshold,
                key_count: keys.len(),
            });
        }
        if keys.len() > u8::MAX as usize {
            return Err(MultisigError::TooManyKeys(keys.len()));
        }

        keys.sort_unstable();
        for pair in keys.windows(2) {
            if pair[0] == pair[1] {
                return Err(MultisigError::DuplicateKey(pair[0]));
            }
        }

        let size = witness_size(threshold as usize, keys.len());
        if size > MAX_WITNESS_SIZE {
            return Err(MultisigError::WitnessTooLarge {
                threshold,
                key_count: keys.len(),
                size,
            });
        }

        Ok(Self { threshold, keys })
    }

    /// Returns the threshold.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Returns the number of keys in the policy.
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Returns the sorted, duplicate-free key list.
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    /// Builds the version 2 Script Output controlled by this policy.
    pub fn script_output(&self, amount: u64) -> Output {
        Output::new_v2_with_commitment(amount, &self.script(), &self.commitment())
    }

    /// Returns the commitment address shared by every output of this policy.
    pub fn address(&self) -> Hash {
        *self.script_output(0).address()
    }

    /// Encodes a selected signature set into the input-field witness layout.
    ///
    /// `signatures` must contain exactly `m` entries. Each entry is a one-based
    /// key index into [`MultisigPolicy::keys`] and the Ed25519 signature made
    /// by that key. Entries are sorted by index; duplicate and out-of-range
    /// indexes are rejected.
    ///
    /// Returns the signature of the signer with the lowest Key Index and the
    /// witness bytes: keys 2..n followed by signatures 2..m. The first key and
    /// the first signature travel in the Input's own fields instead.
    pub fn witness(
        &self,
        signatures: &[(u8, Signature)],
    ) -> Result<(Signature, Vec<u8>), MultisigError> {
        let entries = self.ordered_signatures(signatures)?;
        let first_signature = entries[0].1;
        let mut witness =
            Vec::with_capacity(witness_size(self.threshold as usize, self.keys.len()));
        for key in self.keys.iter().skip(1) {
            witness.extend_from_slice(key);
        }
        for (_, signature) in entries.iter().skip(1) {
            witness.extend_from_slice(signature);
        }
        Ok((first_signature, witness))
    }

    /// Encodes the ADR 0006 witness layout used by outputs created before this
    /// change: the complete key list followed by every signature.
    fn legacy_witness(&self, signatures: &[(u8, Signature)]) -> Result<Vec<u8>, MultisigError> {
        let entries = self.ordered_signatures(signatures)?;
        let mut witness = Vec::with_capacity(32 * self.keys.len() + 64 * entries.len());
        for key in &self.keys {
            witness.extend_from_slice(key);
        }
        for (_, signature) in entries {
            witness.extend_from_slice(&signature);
        }
        Ok(witness)
    }

    fn ordered_signatures(
        &self,
        signatures: &[(u8, Signature)],
    ) -> Result<Vec<(u8, Signature)>, MultisigError> {
        if signatures.len() != self.threshold as usize {
            return Err(MultisigError::InvalidSignatureCount {
                expected: self.threshold as usize,
                actual: signatures.len(),
            });
        }
        for (index, _) in signatures {
            if *index == 0 || *index as usize > self.keys.len() {
                return Err(MultisigError::SignatureIndexOutOfRange {
                    index: *index,
                    key_count: self.keys.len(),
                });
            }
        }

        let mut entries = signatures.to_vec();
        entries.sort_unstable_by_key(|(index, _)| *index);
        for pair in entries.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(MultisigError::DuplicateSignatureIndex(pair[0].0));
            }
        }
        Ok(entries)
    }

    fn script(&self) -> crate::Hash {
        let mut script = Vec::with_capacity(17);
        script.push(OP_SIGHASH_ALL);
        script.push(OP_PUSH_PK);

        if self.keys.len() == 1 {
            // 1-of-1: the witness is empty, so key 1 and its signature are the
            // whole operand set and OP_PUSH_WITNESS would displace the sighash.
            script.push(OP_PUSH_SIG);
        } else {
            script.push(OP_PUSH_WITNESS);
            if self.threshold >= 2 {
                // Keys 2..n, then the first input signature moved below the
                // remaining signatures with OP_SWAP.
                push_splits(&mut script, self.keys.len() - 1, 32);
                script.push(OP_PUSH_SIG);
                script.push(OP_SWAP);
                push_splits(&mut script, self.threshold as usize - 2, 64);
            } else {
                // 1-of-n: only keys 2..n remain in the witness; the single
                // signature is already on top of the keys.
                push_splits(&mut script, self.keys.len() - 2, 32);
                script.push(OP_PUSH_SIG);
            }
        }

        script.push(OP_CHECKMULTISIG);
        script.push(self.threshold);
        script.push(self.keys.len() as u8);
        script.push(OP_VERIFY);
        debug_assert!(script.len() <= 32, "multisig script exceeds 32 bytes");

        let mut data = [0u8; 32];
        data[..script.len()].copy_from_slice(&script);
        data
    }

    /// The script ADR 0006 defined: every key and signature comes from the
    /// witness. Kept so the wallet can still spend outputs created with it.
    fn legacy_script(&self) -> crate::Hash {
        let mut script = Vec::with_capacity(32);
        script.push(OP_SIGHASH_ALL);
        script.push(OP_PUSH_WITNESS);
        push_splits(&mut script, self.keys.len(), 32);
        push_splits(&mut script, self.threshold as usize - 1, 64);
        script.push(OP_CHECKMULTISIG);
        script.push(self.threshold);
        script.push(self.keys.len() as u8);
        script.push(OP_VERIFY);
        debug_assert!(script.len() <= 32, "legacy multisig script exceeds 32 bytes");

        let mut data = [0u8; 32];
        data[..script.len()].copy_from_slice(&script);
        data
    }

    fn commitment(&self) -> crate::Hash {
        let mut hasher = Blake2s256::new();
        for key in &self.keys {
            hasher.update(key);
        }
        hasher.finalize().into()
    }
}

/// Builds and signs a transaction that funds an m-of-n policy output.
pub fn create(
    indexer: &impl Indexer,
    policy: &MultisigPolicy,
    amount: u64,
    secret_key: &SecretKey,
) -> Result<(SpendPlan, Transaction), MultisigError> {
    let signing_key = keypair(secret_key);
    let public_key = signing_key.verifying_key().to_bytes();
    let funder_address = commitment(&public_key, Some(DATA.as_slice()));
    let fetched = indexer.query_outputs(&Query::Addresses(vec![funder_address]));

    create_from_outputs(fetched, policy, amount, secret_key)
}

/// Builds and signs a funding transaction from previously fetched outputs.
///
/// This lets wallets sign locally after querying a node without exposing their
/// secret key to the node. Only version 1 outputs are selected as funding.
pub fn create_from_outputs(
    fetched: Vec<OutputEntry>,
    policy: &MultisigPolicy,
    amount: u64,
    secret_key: &SecretKey,
) -> Result<(SpendPlan, Transaction), MultisigError> {
    let signing_key = keypair(secret_key);
    let public_key = signing_key.verifying_key().to_bytes();
    let funding: Vec<OutputEntry> = fetched
        .into_iter()
        .filter(|entry| entry.output.version() == Version::ONE)
        .collect();
    let inputs = select_inputs(funding, &[])?;
    if inputs.is_empty() {
        return Err(MultisigError::NoFundingOutputs);
    }

    let balance = total_amount(&inputs);
    let outputs = build_create_outputs(policy, &public_key, amount, balance)?;
    let plan = SpendPlan::assemble(policy, inputs, outputs);
    let transaction_inputs = build_create_inputs(plan.inputs(), secret_key, plan.sighash())?;
    let transaction = Transaction::new(transaction_inputs, plan.outputs().to_vec());

    Ok((plan, transaction))
}

/// Selects policy inputs and builds the exact spend that signers authorize.
pub fn prepare(
    indexer: &impl Indexer,
    policy: &MultisigPolicy,
    amount: u64,
    recipient: &Hash,
    pinned_inputs: &[OutputId],
) -> Result<SpendPlan, MultisigError> {
    let address = policy.address();

    let fetched = indexer.query_outputs(&Query::Addresses(vec![address]));
    let policy_outputs = policy_utxos(fetched, policy);
    let inputs = select_inputs(policy_outputs, pinned_inputs)?;
    if inputs.is_empty() {
        return Err(MultisigError::NoPolicyOutputs);
    }

    let balance = total_amount(&inputs);
    let outputs = build_spend_outputs(policy, recipient, amount, balance)?;

    Ok(SpendPlan::assemble(policy, inputs, outputs))
}

/// Signs a prepared spend digest with one key from its policy.
///
/// `sighash` is the digest the signers agreed on, normally
/// [`SpendPlan::sighash`]. Returns the one-based key index and the Ed25519
/// signature.
pub fn sign(
    policy: &MultisigPolicy,
    sighash: &Hash,
    secret_key: &SecretKey,
) -> Result<(u8, Signature), MultisigError> {
    let signing_key = keypair(secret_key);
    let public_key = signing_key.verifying_key().to_bytes();
    let index = policy
        .keys()
        .iter()
        .position(|key| key == &public_key)
        .ok_or(MultisigError::KeyNotInPolicy(public_key))? as u8
        + 1;
    let signature = signing_key.sign(sighash).to_bytes();

    Ok((index, signature))
}

/// Builds the final multisig transaction by aggregating independent signatures.
///
/// This stops at the signed transaction; broadcasting is a separate step.
pub fn build_spend(
    plan: &SpendPlan,
    signatures: &[(u8, Signature)],
    expected_sighash: Option<Hash>,
) -> Result<Transaction, MultisigError> {
    plan.verify()?;

    if let Some(expected) = expected_sighash
        && expected != plan.sighash()
    {
        return Err(MultisigError::SighashMismatch {
            expected,
            actual: plan.sighash(),
        });
    }

    let inputs = build_spend_inputs(plan.inputs(), plan.policy(), signatures)?;

    Ok(Transaction::new(inputs, plan.outputs().to_vec()))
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

fn policy_utxos(entries: Vec<OutputEntry>, policy: &MultisigPolicy) -> Vec<OutputEntry> {
    // Both layouts share one Address but carry different scripts. Keep the
    // legacy form selectable while outputs created with it remain unspent.
    let address = policy.address();
    let compact_script = policy.script();
    let legacy_script = policy.legacy_script();
    entries
        .into_iter()
        .filter(|entry| {
            entry.output.version() == Version::TWO
                && entry.output.address() == &address
                && (entry.output.data() == &compact_script
                    || entry.output.data() == &legacy_script)
        })
        .collect()
}

fn checked_change(balance: u64, amount: u64) -> Result<u64, MultisigError> {
    if amount > balance {
        return Err(MultisigError::InsufficientBalance { balance, amount });
    }
    Ok(balance - amount)
}

fn build_create_outputs(
    policy: &MultisigPolicy,
    funder: &PublicKey,
    amount: u64,
    balance: u64,
) -> Result<Vec<Output>, MultisigError> {
    let change = checked_change(balance, amount)?;
    let mut outputs = vec![policy.script_output(amount)];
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
    let change = checked_change(balance, amount)?;
    let mut outputs = vec![Output::to_address(amount, recipient, &DATA)];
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
    signatures: &[(u8, Signature)],
) -> Result<Vec<Input>, MultisigError> {
    // Key 1 is no longer a placeholder: the script pushes it with OP_PUSH_PK
    // and OP_CHECKMULTISIG commits to it through the output's Address.
    let first_key = *policy.keys().first().ok_or(MultisigError::InvalidInput)?;
    let (first_signature, compact_witness) = policy.witness(signatures)?;
    let legacy_witness = policy.legacy_witness(signatures)?;
    let compact_script = policy.script();
    let legacy_script = policy.legacy_script();

    entries
        .iter()
        .map(|entry| {
            let (signature, witness) = if entry.output.data() == &compact_script {
                (first_signature, compact_witness.clone())
            } else if entry.output.data() == &legacy_script {
                ([0u8; 64], legacy_witness.clone())
            } else {
                return Err(MultisigError::InvalidInput);
            };

            let mut input = Input::builder()
                .with_output_id(entry.id)
                .with_public_key(first_key)
                .with_witness(witness)
                .build()
                .ok_or(MultisigError::InvalidInput)?;
            input.set_signature(signature);
            Ok(input)
        })
        .collect()
}

/// Appends `count` split operations at `index` to a script.
///
/// A single split is two bytes. Two or more are compressed with `OP_CLONE`,
/// which repeats the following expression, so the encoded cost stays flat.
fn push_splits(script: &mut Vec<u8>, count: usize, index: u8) {
    match count {
        0 => {}
        1 => script.extend_from_slice(&[OP_SPLIT, index]),
        _ => {
            script.push(OP_CLONE);
            script.push(count as u8);
            script.extend_from_slice(&[OP_SPLIT, index]);
        }
    }
}

/// Number of witness bytes occupied by keys 2..n. Key 1 travels in the Input.
pub(crate) fn witness_key_section_size(key_count: usize) -> usize {
    32 * key_count.saturating_sub(1)
}

/// Exact canonical witness length for an m-of-n policy.
pub(crate) fn witness_size(threshold: usize, key_count: usize) -> usize {
    witness_key_section_size(key_count) + 64 * threshold.saturating_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Block, BlockError, ledger::BlockMetadata};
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

    fn key(seed: u8) -> PublicKey {
        [seed; 32]
    }

    fn sig(seed: u8) -> Signature {
        [seed; 64]
    }

    #[test]
    fn rejects_zero_threshold() {
        let err = MultisigPolicy::new(0, vec![key(1)]).unwrap_err();
        assert_eq!(
            err,
            MultisigError::InvalidThreshold {
                threshold: 0,
                key_count: 1
            }
        );
    }

    #[test]
    fn rejects_threshold_above_key_count() {
        let err = MultisigPolicy::new(3, vec![key(1), key(2)]).unwrap_err();
        assert_eq!(
            err,
            MultisigError::InvalidThreshold {
                threshold: 3,
                key_count: 2
            }
        );
    }

    #[test]
    fn rejects_duplicate_keys() {
        let err = MultisigPolicy::new(2, vec![key(1), key(2), key(1)]).unwrap_err();
        assert_eq!(err, MultisigError::DuplicateKey(key(1)));
    }

    #[test]
    fn sorts_keys_deterministically() {
        let policy = MultisigPolicy::new(2, vec![key(3), key(1), key(2)]).unwrap();
        assert_eq!(policy.keys(), &[key(1), key(2), key(3)]);
        assert_eq!(policy.threshold(), 2);
        assert_eq!(policy.key_count(), 3);
    }

    #[test]
    fn rejects_too_many_keys() {
        let keys = (0..=255u8).map(key).collect();
        let err = MultisigPolicy::new(1, keys).unwrap_err();
        assert_eq!(err, MultisigError::TooManyKeys(256));
    }

    #[test]
    fn rejects_oversized_witness() {
        let keys = (1..=34u8).map(key).collect();
        let err = MultisigPolicy::new(1, keys).unwrap_err();
        assert_eq!(
            err,
            MultisigError::WitnessTooLarge {
                threshold: 1,
                key_count: 34,
                size: 1056,
            }
        );
    }

    #[test]
    fn smaller_witness_admits_larger_policies_and_shorter_scripts_still_fit() {
        let thirty_three: Vec<PublicKey> = (1..=33u8).map(key).collect();
        assert!(MultisigPolicy::new(1, thirty_three).is_ok());

        let policy = MultisigPolicy::new(11, (1..=12u8).map(key).collect()).unwrap();
        let output = policy.script_output(0);
        let script = output.data();
        let length = script
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |index| index + 1);
        assert!(length <= 17, "largest policy script is {length} bytes");
    }

    #[test]
    fn witness_requires_exact_signature_count() {
        let policy = MultisigPolicy::new(2, vec![key(1), key(2), key(3)]).unwrap();
        let err = policy.witness(&[(1, sig(1))]).unwrap_err();
        assert_eq!(
            err,
            MultisigError::InvalidSignatureCount {
                expected: 2,
                actual: 1
            }
        );
    }

    #[test]
    fn witness_rejects_out_of_range_index() {
        let policy = MultisigPolicy::new(1, vec![key(1), key(2)]).unwrap();
        let err = policy.witness(&[(3, sig(1))]).unwrap_err();
        assert_eq!(
            err,
            MultisigError::SignatureIndexOutOfRange {
                index: 3,
                key_count: 2
            }
        );
    }

    #[test]
    fn witness_rejects_duplicate_index() {
        let policy = MultisigPolicy::new(2, vec![key(1), key(2), key(3)]).unwrap();
        let err = policy.witness(&[(1, sig(1)), (1, sig(2))]).unwrap_err();
        assert_eq!(err, MultisigError::DuplicateSignatureIndex(1));
    }

    #[test]
    fn witness_excludes_first_key_and_signature_and_sorts_the_rest() {
        let policy = MultisigPolicy::new(2, vec![key(3), key(1), key(2)]).unwrap();
        let (first_signature, witness) = policy
            .witness(&[(3, sig(3)), (1, sig(1))])
            .unwrap();

        assert_eq!(first_signature, sig(1));

        let mut expected = Vec::new();
        // Keys 2..n, sorted ascending; key 1 travels in Input.public_key.
        expected.extend_from_slice(&key(2));
        expected.extend_from_slice(&key(3));
        // Signatures 2..m in ascending key-index order; the first travels in
        // Input.signature.
        expected.extend_from_slice(&sig(3));

        assert_eq!(witness, expected);
    }

    #[test]
    fn output_script_pushes_keys_and_binds_the_key_commitment() {
        let policy = MultisigPolicy::new(2, vec![key(3), key(1), key(2)]).unwrap();
        let output = policy.script_output(42);

        assert_eq!(output.amount(), 42);
        assert_eq!(output.version(), crate::Version::TWO);
        assert_eq!(output.data()[0], OP_SIGHASH_ALL);
        assert_eq!(output.data()[1], OP_PUSH_PK);
        assert_eq!(output.data()[2], OP_PUSH_WITNESS);
        assert!(output.data().contains(&OP_PUSH_SIG));
        assert!(output.data().contains(&OP_CHECKMULTISIG));
        assert!(output.data().contains(&OP_VERIFY));

        let mut hasher = Blake2s256::new();
        hasher.update(key(1));
        hasher.update(key(2));
        hasher.update(key(3));
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(output.address(), &expected);
    }

    #[test]
    fn script_reads_first_key_and_signature_from_the_input() {
        fn script_bytes(policy: &MultisigPolicy) -> [u8; 32] {
            *policy.script_output(0).data()
        }

        let mut two_of_three = [0u8; 32];
        two_of_three[..13].copy_from_slice(&[
            0x30, 0x50, 0x52, 0x84, 0x02, 0x73, 0x20, 0x51, 0x04, 0x89, 0x02, 0x03, 0x80,
        ]);
        assert_eq!(
            script_bytes(&MultisigPolicy::new(2, vec![key(1), key(2), key(3)]).unwrap()),
            two_of_three
        );

        let mut one_of_two = [0u8; 32];
        one_of_two[..8].copy_from_slice(&[0x30, 0x50, 0x52, 0x51, 0x89, 0x01, 0x02, 0x80]);
        assert_eq!(
            script_bytes(&MultisigPolicy::new(1, vec![key(1), key(2)]).unwrap()),
            one_of_two
        );

        let mut one_of_one = [0u8; 32];
        one_of_one[..7].copy_from_slice(&[0x30, 0x50, 0x51, 0x89, 0x01, 0x01, 0x80]);
        assert_eq!(
            script_bytes(&MultisigPolicy::new(1, vec![key(1)]).unwrap()),
            one_of_one
        );
    }

    #[test]
    fn create_builds_and_verifies_a_funding_transaction() {
        let (indexer, funding_id) = funding_indexer(9, 100);
        let policy = MultisigPolicy::new(2, policy_keys(&[3, 1, 2])).unwrap();

        let (plan, transaction) = create(&indexer, &policy, 40, &[9u8; 32]).unwrap();

        let mut expected_keys = policy_keys(&[1, 2, 3]);
        expected_keys.sort();
        assert_eq!(plan.inputs()[0].id, funding_id);
        assert_eq!(plan.policy().threshold(), 2);
        assert_eq!(plan.policy().keys(), expected_keys);
        assert_eq!(plan.outputs()[0].version(), Version::TWO);
        assert_eq!(plan.outputs()[0].amount(), 40);
        assert_eq!(plan.outputs()[1].amount(), 60);
        assert_eq!(transaction.verify(&indexer), Ok(()));
    }

    #[test]
    fn create_rejects_an_empty_funding_wallet() {
        let policy = MultisigPolicy::new(1, policy_keys(&[1])).unwrap();
        assert!(matches!(
            create(&MockIndexer::default(), &policy, 10, &[9u8; 32]),
            Err(MultisigError::NoFundingOutputs)
        ));
    }

    #[test]
    fn create_rejects_an_amount_above_the_funding_balance() {
        let (indexer, _) = funding_indexer(9, 10);
        let policy = MultisigPolicy::new(1, policy_keys(&[1])).unwrap();
        assert!(matches!(
            create(&indexer, &policy, 40, &[9u8; 32]),
            Err(MultisigError::InsufficientBalance {
                balance: 10,
                amount: 40
            })
        ));
    }

    #[test]
    fn prepare_selects_policy_outputs_and_computes_change() {
        let (indexer, policy, id) = policy_indexer(2, &[1, 2, 3], 100);

        let prepared = prepare(&indexer, &policy, 40, &[0xAA; 32], &[]).unwrap();

        assert_eq!(prepared.inputs().len(), 1);
        assert_eq!(prepared.inputs()[0].id, id);
        assert_eq!(prepared.outputs()[0].amount(), 40);
        assert_eq!(prepared.outputs()[0].address(), &[0xAA; 32]);
        assert_eq!(prepared.outputs()[1].amount(), 60);
        assert_eq!(
            prepared.outputs()[1].address(),
            &prepared.policy().address()
        );
    }

    #[test]
    fn prepare_honours_pinned_inputs() {
        let (mut indexer, policy, _) = policy_indexer(1, &[1], 50);
        let second = OutputId::new([0x43; 32], 0);
        indexer.utxos.insert(second, policy.script_output(70));

        let prepared = prepare(&indexer, &policy, 40, &[0xAA; 32], &[second]).unwrap();

        assert_eq!(prepared.inputs().len(), 1);
        assert_eq!(prepared.inputs()[0].id, second);
        assert_eq!(prepared.outputs()[1].amount(), 30);
    }

    #[test]
    fn prepare_rejects_unknown_pinned_inputs() {
        let (indexer, policy, _) = policy_indexer(1, &[1], 50);
        let unknown = [OutputId::new([0xFF; 32], 0)];

        assert!(matches!(
            prepare(&indexer, &policy, 10, &[0xAA; 32], &unknown),
            Err(MultisigError::PinnedInputNotFound(_))
        ));
    }

    #[test]
    fn prepare_ignores_outputs_not_controlled_by_the_policy() {
        let (mut indexer, policy, _) = policy_indexer(1, &[1], 50);
        let address = policy.address();
        let impostor = OutputId::new([0x44; 32], 0);
        indexer
            .utxos
            .insert(impostor, Output::to_address(500, &address, &DATA));

        let prepared = prepare(&indexer, &policy, 40, &[0xAA; 32], &[]).unwrap();

        assert_eq!(prepared.inputs().len(), 1);
        assert_eq!(prepared.inputs()[0].output.version(), Version::TWO);
    }

    #[test]
    fn prepare_rejects_an_amount_above_the_policy_balance() {
        let (indexer, policy, _) = policy_indexer(1, &[1], 20);

        assert!(matches!(
            prepare(&indexer, &policy, 40, &[0xAA; 32], &[]),
            Err(MultisigError::InsufficientBalance {
                balance: 20,
                amount: 40
            })
        ));
    }

    #[test]
    fn prepare_caps_automatic_inputs_at_the_protocol_limit() {
        let (mut indexer, policy, _) = policy_indexer(1, &[1], 1);
        for seed in 0..=255u8 {
            indexer
                .utxos
                .insert(OutputId::new([seed; 32], 0), policy.script_output(1));
        }

        let prepared = prepare(&indexer, &policy, 1, &[0xAA; 32], &[]).unwrap();

        assert_eq!(prepared.inputs().len(), MAX_INPUTS);
    }

    #[test]
    fn prepare_rejects_too_many_pinned_inputs() {
        let (indexer, policy, _) = policy_indexer(1, &[1], 100);
        let pinned: Vec<OutputId> = (0..=255u8)
            .map(|seed| OutputId::new([seed; 32], 0))
            .collect();

        assert!(matches!(
            prepare(&indexer, &policy, 10, &[0xAA; 32], &pinned),
            Err(MultisigError::TooManyInputs(256))
        ));
    }

    #[test]
    fn independently_signed_spends_aggregate_into_a_valid_transaction() {
        let (indexer, policy, _) = policy_indexer(2, &[1, 2, 3], 100);
        let plan = prepare(&indexer, &policy, 40, &[0xAA; 32], &[]).unwrap();
        let signatures: Vec<(u8, Signature)> = [1u8, 3]
            .into_iter()
            .map(|seed| sign(plan.policy(), &plan.sighash(), &[seed; 32]).unwrap())
            .collect();

        assert_ne!(signatures[0].0, signatures[1].0);

        let transaction = build_spend(&plan, &signatures, Some(plan.sighash())).unwrap();

        assert_eq!(transaction.verify(&indexer), Ok(()));
    }

    #[test]
    fn every_signer_subset_verifies_under_the_input_field_layout() {
        fn subsets(key_count: usize, threshold: usize) -> Vec<Vec<usize>> {
            (0..(1usize << key_count))
                .filter(|mask| mask.count_ones() as usize == threshold)
                .map(|mask| (0..key_count).filter(|i| mask & (1 << i) != 0).collect())
                .collect()
        }

        for (threshold, key_count) in [
            (1u8, 1usize),
            (1, 2),
            (2, 2),
            (1, 3),
            (2, 3),
            (3, 3),
            (2, 4),
            (2, 5),
            (3, 5),
            (5, 5),
            (1, 10),
            (7, 10),
        ] {
            let seeds: Vec<u8> = (1..=key_count as u8).collect();
            let (indexer, policy, _) = policy_indexer(threshold, &seeds, 100);
            let plan = prepare(&indexer, &policy, 40, &[0xAA; 32], &[]).unwrap();

            let subsets = subsets(key_count, threshold as usize);
            assert!(!subsets.is_empty());
            for subset in subsets {
                let signatures: Vec<(u8, Signature)> = subset
                    .iter()
                    .map(|&position| {
                        sign(plan.policy(), &plan.sighash(), &[seeds[position]; 32]).unwrap()
                    })
                    .collect();
                let transaction = build_spend(&plan, &signatures, None).unwrap();
                assert_eq!(
                    transaction.verify(&indexer),
                    Ok(()),
                    "{threshold}-of-{key_count} with signers {subset:?}"
                );
            }
        }
    }

    #[test]
    fn input_field_layout_rejects_bad_spends() {
        use ed25519_dalek::Signer;

        fn spend(
            id: OutputId,
            public_key: PublicKey,
            signature: Signature,
            witness: Vec<u8>,
            outputs: &[Output],
        ) -> Transaction {
            let mut input = Input::builder()
                .with_output_id(id)
                .with_public_key(public_key)
                .with_witness(witness)
                .build()
                .unwrap();
            input.set_signature(signature);
            Transaction::new(vec![input], outputs.to_vec())
        }

        let seeds = [1u8, 2, 3];
        let (indexer, policy, id) = policy_indexer(2, &seeds, 100);
        let plan = prepare(&indexer, &policy, 40, &[0xAA; 32], &[]).unwrap();
        let sig1 = sign(&policy, &plan.sighash(), &[1u8; 32]).unwrap().1;
        let sig3 = sign(&policy, &plan.sighash(), &[3u8; 32]).unwrap().1;
        let outside_sig = keypair(&[9u8; 32]).sign(&plan.sighash()).to_bytes();
        let key1 = policy.keys()[0];

        let mut keys23 = Vec::new();
        keys23.extend_from_slice(&policy.keys()[1]);
        keys23.extend_from_slice(&policy.keys()[2]);

        let mut witness = keys23.clone();
        witness.extend_from_slice(&sig3);
        let valid = spend(id, key1, sig1, witness.clone(), plan.outputs());
        assert_eq!(valid.verify(&indexer), Ok(()));

        let wrong_key = spend(id, [0xEE; 32], sig1, witness.clone(), plan.outputs());
        assert!(wrong_key.verify(&indexer).is_err());

        let zero_signature = spend(id, key1, [0u8; 64], witness.clone(), plan.outputs());
        assert!(zero_signature.verify(&indexer).is_err());

        let mut out_of_order = keys23.clone();
        out_of_order.extend_from_slice(&sig1);
        let out_of_order = spend(id, key1, sig3, out_of_order, plan.outputs());
        assert!(out_of_order.verify(&indexer).is_err());

        let mut repeated = keys23.clone();
        repeated.extend_from_slice(&sig1);
        let repeated = spend(id, key1, sig1, repeated, plan.outputs());
        assert!(repeated.verify(&indexer).is_err());

        let truncated = spend(id, key1, sig1, keys23.clone(), plan.outputs());
        assert!(truncated.verify(&indexer).is_err());

        let mut padded = keys23.clone();
        padded.extend_from_slice(&sig3);
        padded.extend_from_slice(&[0u8; 64]);
        let padded = spend(id, key1, sig1, padded, plan.outputs());
        assert!(padded.verify(&indexer).is_err());

        let mut outside = keys23;
        outside.extend_from_slice(&sig3);
        let outside = spend(id, key1, outside_sig, outside, plan.outputs());
        assert!(outside.verify(&indexer).is_err());
    }

    #[test]
    fn mixed_legacy_and_input_field_outputs_are_spent_with_matching_layouts() {
        let seeds = [1u8, 2, 3];
        let policy = MultisigPolicy::new(2, policy_keys(&seeds)).unwrap();

        // The script ADR 0006 defined, before this change. It reads every key
        // and signature from the witness.
        let mut legacy_script = [0u8; 32];
        legacy_script[..12].copy_from_slice(&[
            0x30, 0x52, 0x84, 0x03, 0x73, 0x20, 0x73, 0x40, 0x89, 0x02, 0x03, 0x80,
        ]);

        let legacy_id = OutputId::new([0x42; 32], 0);
        let compact_id = OutputId::new([0x43; 32], 0);
        let mut indexer = MockIndexer::default();
        indexer.utxos.insert(
            legacy_id,
            Output::new_v2_with_commitment(50, &legacy_script, &policy.address()),
        );
        indexer.utxos.insert(compact_id, policy.script_output(50));

        let plan = prepare(&indexer, &policy, 40, &[0xAA; 32], &[]).unwrap();
        assert_eq!(plan.inputs().len(), 2);

        let signatures = [
            sign(&policy, &plan.sighash(), &[1u8; 32]).unwrap(),
            sign(&policy, &plan.sighash(), &[3u8; 32]).unwrap(),
        ];
        let transaction = build_spend(&plan, &signatures, None).unwrap();
        assert_eq!(transaction.verify(&indexer), Ok(()));

        let legacy = transaction
            .inputs
            .iter()
            .find(|input| input.output_id() == legacy_id)
            .expect("legacy output must be selected");
        assert_eq!(legacy.signature, [0u8; 64]);
        assert_eq!(legacy.witness.len(), 32 * 3 + 64 * 2);

        let compact = transaction
            .inputs
            .iter()
            .find(|input| input.output_id() == compact_id)
            .expect("input-field output must be selected");
        assert_eq!(compact.signature, signatures[0].1);
        assert_eq!(compact.witness.len(), 32 * 2 + 64);
        assert_eq!(compact.public_key, policy.keys()[0]);
    }

    #[test]
    fn input_public_key_is_bound_by_the_address_and_changes_the_transaction_hash() {
        use crate::VirtualSize;

        let (indexer, policy, _) = policy_indexer(2, &[1, 2, 3], 100);
        let plan = prepare(&indexer, &policy, 40, &[0xAA; 32], &[]).unwrap();
        let signatures = [
            sign(&policy, &plan.sighash(), &[1u8; 32]).unwrap(),
            sign(&policy, &plan.sighash(), &[3u8; 32]).unwrap(),
        ];
        let transaction = build_spend(&plan, &signatures, None).unwrap();
        assert_eq!(transaction.verify(&indexer), Ok(()));

        // 33 + (32 + 64 + 128)/2 for the input, plus two 73-vsize outputs.
        assert_eq!(transaction.vsize(), 145 + 73 + 73);

        let mut tampered = transaction.clone();
        tampered.inputs[0].public_key = [0xEE; 32];
        assert_ne!(tampered.hash(), transaction.hash());
        assert!(tampered.verify(&indexer).is_err());
    }

    #[test]
    fn sign_rejects_a_key_outside_the_policy() {
        let (indexer, policy, _) = policy_indexer(2, &[1, 2, 3], 100);
        let plan = prepare(&indexer, &policy, 40, &[0xAA; 32], &[]).unwrap();

        assert!(matches!(
            sign(plan.policy(), &plan.sighash(), &[9u8; 32]),
            Err(MultisigError::KeyNotInPolicy(key)) if key == public_key(9)
        ));
    }

    #[test]
    fn build_spend_rejects_a_sighash_mismatch() {
        let (indexer, policy, _) = policy_indexer(2, &[1, 2, 3], 100);
        let plan = prepare(&indexer, &policy, 40, &[0xAA; 32], &[]).unwrap();

        assert!(matches!(
            build_spend(&plan, &[], Some([0xFF; 32])),
            Err(MultisigError::SighashMismatch { .. })
        ));
    }

    #[test]
    fn verify_rejects_a_plan_whose_outputs_changed() {
        let (indexer, policy, _) = policy_indexer(1, &[1], 100);
        let mut plan = prepare(&indexer, &policy, 40, &[0xAA; 32], &[]).unwrap();

        plan.outputs[0] = Output::to_address(41, &[0xAA; 32], &DATA);

        assert!(matches!(
            plan.verify(),
            Err(MultisigError::SighashMismatch { .. })
        ));
    }
}
