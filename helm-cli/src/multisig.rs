//! Transaction-building helpers for the `multisig` CLI commands.
//!
//! These functions contain no network access so the transaction layouts can be
//! tested without a running node. The command handlers in `main.rs` fetch the
//! UTXOs, call these helpers, and broadcast the result.

use std::collections::BTreeMap;

use helm_core::{
    Hash, Input, MultisigPolicy, Output, OutputId, PublicKey, SecretKey, Signature,
    ledger::OutputEntry,
};

/// Associated data used by the CLI's single-key wallet and payment outputs.
const DATA: Hash = [0u8; 32];

/// Maximum inputs accepted by the node; matches the existing `send-to` limit.
const MAX_INPUTS: usize = 255;

fn decode<const N: usize>(value: &str, what: &str) -> Result<[u8; N], String> {
    const_hex::decode_to_array(value).map_err(|_| format!("invalid hex for {what}: {value}"))
}

/// Parses the command-line threshold and key list into a validated policy.
pub fn parse_policy(threshold: u8, keys: &[String]) -> Result<MultisigPolicy, String> {
    let keys = keys
        .iter()
        .map(|key| decode::<32>(key, "public key"))
        .collect::<Result<Vec<_>, _>>()?;
    MultisigPolicy::new(threshold, keys).map_err(|error| error.to_string())
}

/// Parses `INDEX:HEX` signature entries supplied for an offline-signed spend.
pub fn parse_signatures(entries: &[String]) -> Result<Vec<(u8, Signature)>, String> {
    entries
        .iter()
        .map(|entry| {
            let (index, signature) = entry
                .split_once(':')
                .ok_or_else(|| format!("invalid signature entry (expected INDEX:HEX): {entry}"))?;
            let index = index
                .parse::<u8>()
                .map_err(|_| format!("invalid signature index: {index}"))?;
            let signature = decode::<64>(signature, "signature")?;
            Ok((index, signature))
        })
        .collect()
}

/// Parses a `TRANSACTION_HASH:INDEX` pin for an input.
pub fn parse_output_id(value: &str) -> Result<OutputId, String> {
    let (tx_hash, index) = value
        .split_once(':')
        .ok_or_else(|| format!("invalid input (expected TX_HASH:INDEX): {value}"))?;
    let tx_hash = decode::<32>(tx_hash, "input transaction hash")?;
    let index = index
        .parse::<u8>()
        .map_err(|_| format!("invalid input index: {index}"))?;
    Ok(OutputId::new(tx_hash, index))
}

/// Returns the UTXOs to spend, sorted by output ID for a deterministic sighash.
///
/// When `pinned` is empty every supplied UTXO is used. Otherwise the result is
/// exactly the pinned set; a pin that is not an unspent output is an error.
pub fn select_inputs(
    entries: Vec<OutputEntry>,
    pinned: &[String],
) -> Result<Vec<OutputEntry>, String> {
    let mut available: BTreeMap<OutputId, OutputEntry> =
        entries.into_iter().map(|entry| (entry.id, entry)).collect();

    if pinned.is_empty() {
        let mut all: Vec<OutputEntry> = available.into_values().collect();
        all.truncate(MAX_INPUTS);
        return Ok(all);
    }
    if pinned.len() > MAX_INPUTS {
        return Err(format!(
            "cannot pin more than {MAX_INPUTS} inputs, got {}",
            pinned.len()
        ));
    }

    let mut selected = Vec::with_capacity(pinned.len());
    for spec in pinned {
        let id = parse_output_id(spec)?;
        let entry = available.remove(&id).ok_or_else(|| {
            format!("pinned input {spec} is not an unspent output for this spending condition")
        })?;
        selected.push(entry);
    }
    selected.sort_by_key(|entry| entry.id);
    Ok(selected)
}

/// Sums the amounts of the selected UTXOs.
pub fn total_amount(entries: &[OutputEntry]) -> u64 {
    entries.iter().fold(0u64, |total, entry| {
        total.saturating_add(entry.output.amount())
    })
}

/// Returns the commitment (address) that identifies the policy's outputs.
pub fn policy_address(policy: &MultisigPolicy) -> Hash {
    *policy.script_output(0).address()
}

/// Keeps only the outputs controlled by this exact multisig policy.
///
/// The address query also returns outputs of other versions that happen to
/// share the commitment, so filter before building a spend.
pub fn policy_utxos(entries: Vec<OutputEntry>, policy: &MultisigPolicy) -> Vec<OutputEntry> {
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

/// Builds the outputs that fund a multisig policy from a single-key wallet.
pub fn build_create_outputs(
    policy: &MultisigPolicy,
    funder: &PublicKey,
    amount: u64,
    balance: u64,
) -> Result<Vec<Output>, String> {
    if amount > balance {
        return Err(format!(
            "insufficient balance: have {balance} but trying to lock {amount}"
        ));
    }

    let mut outputs = vec![policy.script_output(amount)];
    let change = balance - amount;
    if change > 0 {
        outputs.push(Output::new_v1(change, funder, &DATA));
    }
    Ok(outputs)
}

/// Builds the outputs for a multisig spend, returning change to the policy.
pub fn build_spend_outputs(
    policy: &MultisigPolicy,
    recipient: &Hash,
    amount: u64,
    balance: u64,
) -> Result<Vec<Output>, String> {
    if amount > balance {
        return Err(format!(
            "insufficient balance: have {balance} but trying to send {amount}"
        ));
    }

    let mut outputs = vec![Output::to_address(amount, recipient, &DATA)];
    let change = balance - amount;
    if change > 0 {
        outputs.push(policy.script_output(change));
    }
    Ok(outputs)
}

/// Signs every funding input with the wallet's secret key.
pub fn build_create_inputs(
    entries: &[OutputEntry],
    secret_key: &SecretKey,
    digest: Hash,
) -> Result<Vec<Input>, String> {
    entries
        .iter()
        .map(|entry| {
            Input::builder()
                .with_output_id(entry.id)
                .sign(secret_key, digest)
                .build()
                .ok_or_else(|| "failed to build funding input".to_string())
        })
        .collect()
}

/// Builds multisig inputs carrying the shared witness.
///
/// The policy's first sorted key must go in the Input Public Key field; the
/// witness holds keys `2..=n` and the indexed signatures.
pub fn build_spend_inputs(
    entries: &[OutputEntry],
    policy: &MultisigPolicy,
    witness: Vec<u8>,
) -> Result<Vec<Input>, String> {
    let first_key = *policy
        .keys()
        .first()
        .ok_or_else(|| "multisig policy has no keys".to_string())?;

    entries
        .iter()
        .map(|entry| {
            Input::builder()
                .with_output_id(entry.id)
                .with_public_key(first_key)
                .with_witness(witness.clone())
                .build()
                .ok_or_else(|| {
                    "failed to build multisig input: the first policy key is all zeros".to_string()
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use helm_core::{
        Block, BlockError, Signer, Transaction, Version, keypair,
        ledger::{BlockMetadata, Indexer},
        sighash,
    };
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

        fn query_outputs(&self, _query: &helm_core::ledger::Query) -> Vec<OutputEntry> {
            Vec::new()
        }

        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            None
        }
    }

    fn key(seed: u8) -> PublicKey {
        [seed; 32]
    }

    fn key_hex(seed: u8) -> String {
        const_hex::encode(key(seed))
    }

    fn entry(tx_seed: u8, amount: u64) -> OutputEntry {
        OutputEntry {
            id: OutputId::new([tx_seed; 32], 0),
            output: Output::new_v1(amount, &key(9), &DATA),
        }
    }

    #[test]
    fn parses_and_sorts_policy_keys() {
        let policy = parse_policy(2, &[key_hex(3), key_hex(1), key_hex(2)]).unwrap();
        assert_eq!(policy.keys(), &[key(1), key(2), key(3)]);
        assert_eq!(policy.threshold(), 2);
    }

    #[test]
    fn rejects_invalid_threshold() {
        assert!(parse_policy(0, &[key_hex(1)]).is_err());
    }

    #[test]
    fn parses_indexed_signature_entries() {
        let signature = const_hex::encode([7u8; 64]);
        let entries = parse_signatures(&[format!("3:{signature}")]).unwrap();
        assert_eq!(entries, vec![(3, [7u8; 64])]);
    }

    #[test]
    fn rejects_malformed_signature_entries() {
        assert!(parse_signatures(&["missing-separator".to_string()]).is_err());
        assert!(parse_signatures(&["0:zz".to_string()]).is_err());
    }

    #[test]
    fn selects_all_inputs_in_deterministic_order() {
        let selected = select_inputs(vec![entry(3, 5), entry(1, 7), entry(2, 9)], &[]).unwrap();
        let order: Vec<u8> = selected.iter().map(|entry| entry.id.tx_hash[0]).collect();
        assert_eq!(order, vec![1, 2, 3]);
    }

    #[test]
    fn caps_automatic_inputs_at_the_protocol_limit() {
        let entries = (0..=255u8).map(|seed| entry(seed, 1)).collect();
        let selected = select_inputs(entries, &[]).unwrap();
        assert_eq!(selected.len(), MAX_INPUTS);
    }

    #[test]
    fn selects_only_pinned_inputs() {
        let pin = format!("{}:0", const_hex::encode([2u8; 32]));
        let selected = select_inputs(vec![entry(1, 5), entry(2, 7), entry(3, 9)], &[pin]).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id.tx_hash, [2u8; 32]);
    }

    #[test]
    fn rejects_unknown_pinned_inputs() {
        let pin = format!("{}:0", const_hex::encode([9u8; 32]));
        assert!(select_inputs(vec![entry(1, 5)], &[pin]).is_err());
    }

    #[test]
    fn keeps_only_outputs_controlled_by_the_policy() {
        let policy = MultisigPolicy::new(1, vec![key(1)]).unwrap();
        let policy_output = OutputEntry {
            id: OutputId::new([1u8; 32], 0),
            output: policy.script_output(10),
        };
        let single_key_output = OutputEntry {
            id: OutputId::new([2u8; 32], 0),
            output: Output::to_address(10, &policy_address(&policy), &DATA),
        };

        let kept = policy_utxos(vec![policy_output.clone(), single_key_output], &policy);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].id, policy_output.id);
    }

    #[test]
    fn create_locks_amount_and_returns_change() {
        let policy = MultisigPolicy::new(2, vec![key(1), key(2), key(3)]).unwrap();
        let outputs = build_create_outputs(&policy, &key(9), 40, 100).unwrap();

        assert_eq!(outputs.len(), 2);
        assert_eq!(outputs[0].amount(), 40);
        assert_eq!(outputs[0].version(), Version::TWO);
        assert_eq!(outputs[0].address(), policy.script_output(0).address());
        assert_eq!(outputs[1].amount(), 60);
        assert_eq!(outputs[1].version(), Version::ONE);
    }

    #[test]
    fn create_with_exact_balance_has_no_change() {
        let policy = MultisigPolicy::new(1, vec![key(1)]).unwrap();
        let outputs = build_create_outputs(&policy, &key(9), 40, 40).unwrap();
        assert_eq!(outputs.len(), 1);
    }

    #[test]
    fn spend_pays_recipient_and_returns_change_to_policy() {
        let policy = MultisigPolicy::new(2, vec![key(1), key(2), key(3)]).unwrap();
        let recipient = [0xAA; 32];
        let outputs = build_spend_outputs(&policy, &recipient, 30, 80).unwrap();

        assert_eq!(outputs.len(), 2);
        assert_eq!(outputs[0].amount(), 30);
        assert_eq!(outputs[0].address(), &recipient);
        assert_eq!(outputs[1].amount(), 50);
        assert_eq!(outputs[1].address(), policy.script_output(0).address());
    }

    #[test]
    fn rejects_spend_above_balance() {
        let policy = MultisigPolicy::new(1, vec![key(1)]).unwrap();
        assert!(build_spend_outputs(&policy, &[0xAA; 32], 81, 80).is_err());
    }

    #[test]
    fn spend_inputs_use_first_key_and_shared_witness() {
        let policy = MultisigPolicy::new(2, vec![key(3), key(1), key(2)]).unwrap();
        let witness = vec![1, 2, 3, 4];
        let inputs =
            build_spend_inputs(&[entry(2, 20), entry(1, 10)], &policy, witness.clone()).unwrap();

        assert_eq!(inputs.len(), 2);
        for input in &inputs {
            let value = serde_json::to_value(input).unwrap();
            assert_eq!(value["public_key"], const_hex::encode(key(1)));
            assert_eq!(value["witness"], const_hex::encode(&witness));
            assert_eq!(value["signature"], const_hex::encode([0u8; 64]));
        }
    }

    #[test]
    fn offline_signed_spend_verifies_against_the_vm() {
        let signing_keys: Vec<_> = [1u8, 2, 3]
            .into_iter()
            .map(|seed| keypair(&[seed; 32]))
            .collect();
        let keys: Vec<PublicKey> = signing_keys
            .iter()
            .map(|signing_key| signing_key.verifying_key().to_bytes())
            .collect();
        let policy = MultisigPolicy::new(2, keys).unwrap();

        let id = OutputId::new([0x42; 32], 0);
        let output = policy.script_output(100);
        let mut indexer = MockIndexer::default();
        indexer.utxos.insert(id, output);

        let recipient = [0xAA; 32];
        let outputs = build_spend_outputs(&policy, &recipient, 40, 100).unwrap();
        let digest = sighash([&id], outputs.iter());

        let entries: Vec<(u8, Signature)> = signing_keys
            .iter()
            .take(2)
            .map(|signing_key| {
                let public_key = signing_key.verifying_key().to_bytes();
                let index = policy
                    .keys()
                    .iter()
                    .position(|key| key == &public_key)
                    .unwrap() as u8
                    + 1;
                (index, signing_key.sign(&digest).to_bytes())
            })
            .collect();

        let witness = policy.witness(&entries).unwrap();
        let inputs = build_spend_inputs(&[OutputEntry { id, output }], &policy, witness).unwrap();
        let tx = Transaction::new(inputs, outputs);

        assert_eq!(tx.verify(&indexer), Ok(()));
    }
}
