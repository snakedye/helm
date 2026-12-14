/*! Mining logic for minting new coins and building blocks.

This module provides functions for mining new transactions and assembling blocks
in a proof-of-work style system. It includes:
- Mining solution computation based on a previous block hash, public key, mining root, and nonce.
- Mining transaction construction that spends the previous minting output and rewards the miner.
- Block assembly by including a valid mining transaction.
- Utilities for mask-based mining difficulty and reward calculation.

The mining process blinds the nonce in leaf 0 of the block's Merkle tree, then attempts
to find a nonce such that the hash of the previous block, the miner's public key, that
mining root, and the nonce matches a difficulty mask. Upon success, a new minting output
and a miner reward output are created and included in a new block.
*/

use blake2::{Blake2s256, Digest};

use ed25519_dalek::{Signer, SigningKey};

use crate::{
    PublicKey,
    block::merkle_root,
    transaction::{Input, Output, OutputId, Transaction},
};

use super::{
    Hash, calculate_reward,
    ledger::Indexer,
    matches_mask,
    transaction::{TransactionHash, sighash},
};

/// Computes the version 1 mining solution, binding the work to the block body.
pub fn mining_solution(
    prev_block_hash: &Hash,
    pubkey: &PublicKey,
    mining_root: &Hash,
    nonce: &[u8],
) -> Hash {
    let mut h = Blake2s256::new();
    h.update(prev_block_hash);
    h.update(pubkey);
    h.update(mining_root);
    h.update(nonce);
    h.finalize().into()
}

/// Computes the legacy version 0 mining solution.
#[deprecated(note = "version 0 mining is deprecated and will be removed in a future release")]
pub(crate) fn legacy_mining_solution(
    prev_block_hash: &Hash,
    pubkey: &PublicKey,
    nonce: &[u8],
) -> Hash {
    let mut h = Blake2s256::new();
    h.update(prev_block_hash);
    h.update(pubkey);
    h.update(nonce);
    h.finalize().into()
}

/// Mines a new transaction to a specified public key.
///
/// `fees` is the total fee collected from the non-mining transactions included
/// in the block. It is paid to the miner in the same output as the block reward.
/// `transaction_hashes` contains the hashes of those transactions in block order.
pub fn build_mining_tx<R>(
    secret_key: &[u8; 32],
    prev_block_hash: &Hash,
    prev_tx_hash: &TransactionHash,
    lead_output: &Output,
    fees: u64,
    new_mask: Option<&Hash>,
    transaction_hashes: &[TransactionHash],
    range: R,
) -> Option<Transaction>
where
    R: IntoIterator<Item = u64>,
{
    // Mask is stored in previous minting output's data
    let mask = lead_output.data;

    let signing_key = SigningKey::from_bytes(secret_key);
    let verifying_key = signing_key.verifying_key();
    let pk_bytes = verifying_key.to_bytes();
    let lead_utxo_id = OutputId {
        tx_hash: *prev_tx_hash,
        index: 0,
    };

    // Build the complete template before starting the nonce search.
    let reward = calculate_reward(&mask);
    let new_supply = lead_output.amount.saturating_sub(reward);
    let max_miner_amount = lead_output
        .amount
        .saturating_add(fees)
        .saturating_sub(new_supply);
    let miner_amount = reward.saturating_add(fees).min(max_miner_amount);
    let outputs = vec![
        Output::new_v0(new_supply, new_mask.unwrap_or(&mask), &[0; 32]),
        Output::new_v1(miner_amount, &pk_bytes, &[0; 32]),
    ];
    let input = Input::builder()
        .with_output_id(lead_utxo_id)
        .with_public_key(pk_bytes)
        .build()
        .unwrap();
    let mut transaction = Transaction {
        inputs: vec![input],
        outputs,
    };

    let mut leaf_hashes = Vec::with_capacity(transaction_hashes.len() + 1);
    leaf_hashes.push(transaction.mining_template_hash());
    leaf_hashes.extend_from_slice(transaction_hashes);
    let mining_root = merkle_root(&leaf_hashes, &mut Vec::new()).1;

    for attempt in range {
        let mut nonce = [0u8; 32];
        nonce[..8].copy_from_slice(&attempt.to_be_bytes());
        let solution = mining_solution(prev_block_hash, &pk_bytes, &mining_root, &nonce);

        // Check the solution against the mask (every set mask bit must be zero).
        if matches_mask(&mask, &solution) {
            transaction.outputs[0].commitment = nonce;
            let sighash = sighash(&[lead_utxo_id], &transaction.outputs);
            let signature = signing_key.sign(&sighash).to_bytes();
            transaction.inputs[0].set_signature(signature);
            return Some(transaction);
        }
    }

    None
}

/// Build the next block by mining a valid mining transaction and assembling the block.
pub fn build_next_block<L: Indexer>(
    indexer: &L,
    secret_key: &[u8; 32],
    mask: Option<&Hash>,
    range: impl IntoIterator<Item = u64>,
) -> Option<crate::block::Block> {
    let prev_block = indexer.get_last_block_metadata()?;
    let prev_block_hash = prev_block.hash;
    let lead_output_id = prev_block.lead_output;
    let lead_output = indexer.get_output(&lead_output_id)?;

    // Attempt to create a mining transaction that spends the prev block's minting UTXO
    let mining_tx = build_mining_tx(
        secret_key,
        &prev_block_hash,
        &lead_output_id.tx_hash,
        &lead_output,
        0,
        mask,
        &[],
        range,
    )?;

    // Create a new block.
    let mut block =
        crate::block::Block::new(crate::Version::ONE, indexer.get_last_block_metadata()?.hash);

    // Include the mining transaction as the first transaction in the block
    block.transactions.push(mining_tx);

    Some(block)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::{Output, Transaction};
    use ed25519_dalek::{Signature, VerifyingKey};
    use std::time::{Duration, Instant};

    #[test]
    fn test_build_mining_tx_deterministic_finds_solution_with_permissive_mask() {
        // With the updated matches_mask semantics, a zero mask permits any candidate
        // because (attempted & mask) == 0 for all attempted when mask == 0.
        let mask = [0; 32];
        let prev_mint_output = Output::new_v0(100, &mask, &[0; 32]);
        let funding_tx = Transaction {
            inputs: vec![],
            outputs: vec![prev_mint_output],
        };
        let prev_tx_hash = funding_tx.hash();
        let prev_block_hash = [0u8; 32];

        // We only need a single attempt because the mask accepts any pubkey.
        let result = build_mining_tx(
            &[0u8; 32],
            &prev_block_hash,
            &prev_tx_hash,
            &prev_mint_output,
            0,
            None,
            &[],
            0..1,
        );
        assert!(
            result.is_some(),
            "Expected mining to find a solution with permissive mask"
        );
        let tx = result.unwrap();

        // Basic structural checks
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.outputs.len(), 2);

        let input = &tx.inputs[0];
        let output = &tx.outputs[0];
        let solution = mining_solution(
            &prev_block_hash,
            &input.public_key,
            &tx.mining_template_hash(),
            &output.commitment,
        );
        assert!(matches_mask(&mask, &solution));

        // Verify the signature over the sighash using the revealed public key
        let sighash = sighash(&[input.output_id], &tx.outputs);
        let vk = VerifyingKey::from_bytes(&input.public_key).expect("valid vk");
        let sig = Signature::from_slice(&input.signature).expect("valid signature");
        assert!(vk.verify_strict(&sighash, &sig).is_ok());
    }

    #[test]
    fn test_build_mining_tx_claims_fees_with_reward() {
        let mask = [0; 32];
        let prev_mint_output = Output::new_v0(100, &mask, &[0; 32]);
        let funding_tx = Transaction {
            inputs: vec![],
            outputs: vec![prev_mint_output],
        };
        let prev_tx_hash = funding_tx.hash();
        let prev_block_hash = [0u8; 32];
        let fees = 7;

        let tx = build_mining_tx(
            &[0u8; 32],
            &prev_block_hash,
            &prev_tx_hash,
            &prev_mint_output,
            fees,
            None,
            &[],
            0..1,
        )
        .expect("mining should find a solution for a permissive mask");

        let reward = calculate_reward(&mask);
        assert_eq!(tx.outputs[0].amount(), 100u64.saturating_sub(reward));
        assert_eq!(tx.outputs[1].amount(), reward + fees);
        assert_eq!(
            tx.outputs.iter().map(Output::amount).sum::<u64>(),
            100 + fees
        );
    }

    #[test]
    fn test_build_mining_tx_encodes_nonce_as_fixed_width_be_bytes() {
        // The attempt counter is a u64 regardless of the host's pointer width.
        // The Nonce puts its big-endian bytes in the first eight bytes.
        let mask = [0; 32];
        let prev_mint_output = Output::new_v0(100, &mask, &[0; 32]);
        let funding_tx = Transaction {
            inputs: vec![],
            outputs: vec![prev_mint_output],
        };
        let prev_tx_hash = funding_tx.hash();
        let attempt = u64::MAX - 1;

        let tx = build_mining_tx(
            &[0u8; 32],
            &[0u8; 32],
            &prev_tx_hash,
            &prev_mint_output,
            0,
            None,
            &[],
            attempt..attempt + 1,
        )
        .expect("a permissive mask accepts the first attempt");

        let nonce = tx.outputs[0].commitment;
        assert_eq!(&nonce[..8], &attempt.to_be_bytes());
        assert_eq!(&nonce[8..], &[0u8; 24]);
    }

    #[test]
    fn test_build_mining_tx_deterministic_zero_attempts_returns_none() {
        let mask = [0x00u8; 32];
        let prev_mint_output = Output {
            version: crate::Version::ONE,
            amount: 100,
            data: [0u8; 32],
            commitment: mask,
        };
        let funding_tx = Transaction {
            inputs: vec![],
            outputs: vec![prev_mint_output],
        };
        let prev_tx_hash = funding_tx.hash();
        let prev_block_hash = [0u8; 32];

        let tx_opt = build_mining_tx(
            &[0u8; 32],
            &prev_block_hash,
            &prev_tx_hash,
            &prev_mint_output,
            0,
            None,
            &[],
            0..0,
        );
        assert_eq!(tx_opt, None, "Expected None when max_attempts is zero");
    }

    #[test]
    fn test_build_mining_tx_difficult_mask_under_5s() {
        // This test uses a mask that enforces zeroes on the first 12 bits of the
        // pubkey (i.e. first byte == 0, high 4 bits of second byte == 0).
        // That yields a difficulty of about 1/4096; it should find a solution
        // within a few thousand attempts, well under 5 seconds on typical CI.
        // Construct a mask that requires the first 12 bits of the candidate to be zero.
        // To require the entire first byte be zero, set mask[0] = 0xFF.
        // To require the high 4 bits of byte 1 be zero, set mask[1] = 0xF0.
        let mut mask = [0x00u8; 32];
        mask[0] = 0xFF;
        mask[1] = 0xF0;

        let prev_mint_output = Output::new_v0(100, &mask, &[0; 32]);
        let funding_tx = Transaction {
            inputs: vec![],
            outputs: vec![prev_mint_output],
        };
        let prev_tx_hash = funding_tx.hash();
        let prev_block_hash = [0u8; 32];

        // Allow a generous number of attempts but we expect to find a solution far fewer.
        let max_attempts = 100_000;
        let master_seed = [0u8; 32];

        let start = Instant::now();
        let result = build_mining_tx(
            &master_seed,
            &prev_block_hash,
            &prev_tx_hash,
            &prev_mint_output,
            0,
            None,
            &[],
            0..max_attempts,
        );
        let elapsed = start.elapsed();

        assert!(
            result.is_some(),
            "Expected mining to find a solution for the difficult mask within the allotted attempts"
        );

        // Ensure it completed within 5 seconds
        assert!(
            elapsed < Duration::from_secs(5),
            "Mining took too long: {:?} (expected < 5s)",
            elapsed
        );

        // Sanity check the found transaction
        let tx = result.unwrap();
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.outputs.len(), 2);

        let input = &tx.inputs[0];
        let output = &tx.outputs[0];
        let solution = mining_solution(
            &prev_block_hash,
            &input.public_key,
            &tx.mining_template_hash(),
            &output.commitment,
        );
        assert!(matches_mask(&mask, &solution));

        // Verify the signature over the sighash using the revealed public key
        let sighash = sighash(&[input.output_id], &tx.outputs);
        let vk = VerifyingKey::from_bytes(&input.public_key).expect("valid vk");
        let sig = Signature::from_slice(&input.signature).expect("valid signature");
        assert!(vk.verify_strict(&sighash, &sig).is_ok());
    }
}
