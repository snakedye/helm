//! Height-based payment-channel dispute fixture (design D3) used only by
//! experiment controllers and deterministic tests.

use helm_core::{
    Hash, Input, Output, OutputId, PublicKey, SecretKey, Signer, Transaction, keypair, sighash,
};

/// Relative dispute delay in Blocks used by the fixture.
pub const DELAY_BLOCKS: u32 = 5;
/// Fixed test key `K_AB` (stand-in for a FROST 2-of-2 group key).
pub const CHANNEL_SECRET: SecretKey = [42u8; 32];
/// Channel amount in base units.
pub const CHANNEL_AMOUNT: u64 = 5_000;

/// Fixed `W_d3(D=5)` 62-byte witness script from the payment-channel research.
pub const W_D3: [u8; 62] = [
    0x26, 0x00, 0x63, 0x80, 0x41, 0x42, 0x10, 0x05, 0x00, 0x00, 0x00, 0x71, 0x63, 0x21, 0x74, 0x10,
    0xfe, 0xff, 0xff, 0xff, 0x63, 0x71, 0x00, 0x63, 0x31, 0x73, 0x1c, 0x03, 0x21, 0x73, 0x04, 0x04,
    0x03, 0x62, 0x71, 0x11, 0x01, 0x63, 0x51, 0x31, 0x50, 0x60, 0x11, 0x00, 0x24, 0x74, 0x21, 0x74,
    0x63, 0x71, 0x11, 0x01, 0x63, 0x71, 0x51, 0x30, 0x50, 0x60, 0x71, 0x00, 0x63, 0x80,
];

/// A fee input available to an update or settlement Transaction.
#[derive(Clone, Debug)]
pub struct FeeInput {
    pub output_id: OutputId,
    pub secret_key: SecretKey,
}

pub fn channel_public_key() -> PublicKey {
    keypair(&CHANNEL_SECRET).verifying_key().to_bytes()
}

/// Address `H(K_AB || W_d3)`, identical for every channel state.
pub fn channel_address() -> Hash {
    helm_core::commitment(&channel_public_key(), Some(W_D3.as_slice()))
}

fn party_public_key(tag: u8) -> PublicKey {
    keypair(&[tag; 32]).verifying_key().to_bytes()
}

/// Deterministic settlement outputs for state `state`.
pub fn settlement_outputs(state: u32) -> Vec<Output> {
    let a_amount = 2_000 + u64::from(state % 1_000);
    let b_amount = CHANNEL_AMOUNT - a_amount;
    vec![
        Output::new_v1(a_amount, &party_public_key(0xA1), &[0xAA; 32]),
        Output::new_v1(b_amount, &party_public_key(0xB2), &[0xBB; 32]),
    ]
}

/// `Sighash Out` of the settlement outputs only.
pub fn settlement_sighash_out(state: u32) -> Hash {
    let outputs = settlement_outputs(state);
    sighash(std::iter::empty(), outputs.iter())
}

/// `d_n = n (u32 big-endian) || SighashOut(settlement_n)[0..28]`.
pub fn state_data(state: u32) -> Hash {
    let mut data = [0u8; 32];
    data[..4].copy_from_slice(&state.to_be_bytes());
    data[4..].copy_from_slice(&settlement_sighash_out(state)[..28]);
    data
}

/// A Version 3 channel UTXO at the shared Address carrying `d_state`.
pub fn state_output(state: u32, amount: u64) -> Output {
    Output::new_v3(amount, &channel_public_key(), &state_data(state), &W_D3)
}

fn fee_input(fee: &FeeInput) -> Input {
    Input::builder()
        .with_output_id(fee.output_id)
        .with_public_key(keypair(&fee.secret_key).verifying_key().to_bytes())
        .build()
        .unwrap()
}

fn sign_fee_inputs(tx: &mut Transaction, fees: &[FeeInput]) {
    let input_ids: Vec<OutputId> = tx.inputs.iter().map(Input::output_id).collect();
    let digest = sighash(input_ids.iter(), tx.outputs.iter());
    for (offset, fee) in fees.iter().enumerate() {
        let input_index = 1 + offset;
        tx.inputs[input_index]
            .set_signature(helm_core::keypair(&fee.secret_key).sign(&digest).to_bytes());
    }
}

/// Build a floating update `U_k -> U_to_state` signed by `signer` over
/// `Sighash Out` of the successor state output. Optional fee inputs are spent
/// in full and signed over `Sighash All` (so callers must pre-split them and
/// cannot fund them from another Transaction in the same Block).
pub fn update_tx(
    channel_utxo: OutputId,
    channel_amount: u64,
    to_state: u32,
    signer: &SecretKey,
    fee_inputs: Vec<FeeInput>,
) -> Transaction {
    let outputs = vec![state_output(to_state, channel_amount)];
    let sighash_out = sighash(std::iter::empty(), outputs.iter());
    let signer_pk = keypair(signer).verifying_key().to_bytes();
    let mut inputs = vec![
        Input::builder()
            .with_output_id(channel_utxo)
            .with_public_key(signer_pk)
            .with_witness(W_D3.to_vec())
            .build()
            .unwrap(),
    ];
    let mut fees = Vec::new();
    for fee in fee_inputs {
        fees.push(fee.clone());
        inputs.push(fee_input(&fee));
    }
    let mut tx = Transaction::new(inputs, outputs);
    // Channel input carries the floating Sighash Out signature.
    tx.inputs[0].set_signature(helm_core::keypair(signer).sign(&sighash_out).to_bytes());
    sign_fee_inputs(&mut tx, &fees);
    tx
}

/// Build a settlement Transaction spending `U_state` into its deterministic
/// template outputs. Settlement needs no signature; fee inputs if any are
/// signed over `Sighash All` and the outputs pin the template.
pub fn settlement_tx(channel_utxo: OutputId, state: u32, fee_inputs: Vec<FeeInput>) -> Transaction {
    let outputs = settlement_outputs(state);
    let mut inputs = vec![
        Input::builder()
            .with_output_id(channel_utxo)
            .with_public_key(channel_public_key())
            .with_witness(W_D3.to_vec())
            .build()
            .unwrap(),
    ];
    let mut fees = Vec::new();
    for fee in fee_inputs {
        fees.push(fee.clone());
        inputs.push(fee_input(&fee));
    }
    let mut tx = Transaction::new(inputs, outputs);
    sign_fee_inputs(&mut tx, &fees);
    tx
}

/// Build a cooperative close valid at any Height, signed by `signer` over
/// `Sighash All` (so its input set is fixed by the signature).
pub fn coop_close_tx(
    channel_utxo: OutputId,
    outputs: Vec<Output>,
    signer: &SecretKey,
    fee_inputs: Vec<FeeInput>,
) -> Transaction {
    let signer_pk = keypair(signer).verifying_key().to_bytes();
    let mut inputs = vec![
        Input::builder()
            .with_output_id(channel_utxo)
            .with_public_key(signer_pk)
            .with_witness(W_D3.to_vec())
            .build()
            .unwrap(),
    ];
    let mut fees = Vec::new();
    for fee in fee_inputs {
        fees.push(fee.clone());
        inputs.push(fee_input(&fee));
    }
    let mut tx = Transaction::new(inputs, outputs);
    let input_ids: Vec<OutputId> = tx.inputs.iter().map(Input::output_id).collect();
    let digest = sighash(input_ids.iter(), tx.outputs.iter());
    tx.inputs[0].set_signature(helm_core::keypair(signer).sign(&digest).to_bytes());
    sign_fee_inputs(&mut tx, &fees);
    tx
}

/// Return a public key for deterministic test party `A`/`B`.
pub fn party_key(tag: u8) -> SecretKey {
    [tag; 32]
}

/// Helper for tests and callers that need the public key for a fee owner.
pub fn public_key_for(secret: &SecretKey) -> PublicKey {
    keypair(secret).verifying_key().to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use helm_core::NetworkProfile;
    use helm_core::{
        Block, BlockError, CumulativeWork, Version,
        ledger::{BlockMetadata, Indexer, OutputEntry, Query},
        vm::op::r#const::*,
    };
    use std::borrow::Cow;

    struct MockView {
        utxos: std::collections::HashMap<OutputId, (Output, u32)>,
        tip_height: u32,
    }

    impl MockView {
        fn new() -> Self {
            Self {
                utxos: std::collections::HashMap::new(),
                tip_height: 0,
            }
        }

        fn insert(&mut self, id: OutputId, output: Output, creator_height: u32) {
            self.utxos.insert(id, (output, creator_height));
        }

        fn metadata(height: u32) -> BlockMetadata {
            BlockMetadata {
                version: Version::ONE,
                hash: [height as u8; 32],
                prev_block_hash: [0; 32],
                height,
                cumulative_work: CumulativeWork::ZERO,
                work_credit: CumulativeWork::ZERO,
                solved_difficulty: 0,
                announced_difficulty: 0,
                locked_supply: 0,
                outside_pool: 0,
                historical_available_supply: 0,
                net_issuance: 0,
                net_replenishment: 0,
                fees: 0,
                ordinary_mining_inputs: 0,
                lead_output: OutputId::new([0; 32], 0),
                merkle_root: [0; 32],
                cursor: None,
            }
        }
    }

    impl Indexer for MockView {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }
        fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            let height = hash[0] as u32;
            Some(Cow::Owned(Self::metadata(height)))
        }
        fn get_tip(&'_ self) -> Option<Hash> {
            Some([self.tip_height as u8; 32])
        }
        fn get_output(&self, output_id: &OutputId) -> Option<Output> {
            self.utxos.get(output_id).map(|(output, _)| *output)
        }
        fn query_outputs(&self, _query: &Query) -> Vec<OutputEntry> {
            Vec::new()
        }
        fn get_block_from_output(&self, output_id: &OutputId) -> Option<Hash> {
            self.utxos
                .get(output_id)
                .map(|(_, height)| [*height as u8; 32])
        }
        fn get_last_block_metadata(&'_ self) -> Option<Cow<'_, BlockMetadata>> {
            Some(Cow::Owned(Self::metadata(self.tip_height)))
        }
    }

    fn channel_id(tag: u8) -> OutputId {
        OutputId::new([tag; 32], 0)
    }

    fn view_with_state(state: u32, creator_height: u32, tip_height: u32) -> (MockView, OutputId) {
        let mut view = MockView::new();
        view.tip_height = tip_height;
        let id = channel_id(1);
        view.insert(id, state_output(state, CHANNEL_AMOUNT), creator_height);
        (view, id)
    }

    #[test]
    fn witness_and_state_vectors_are_fixed() {
        assert_eq!(W_D3.len(), 62);
        assert!(W_D3.contains(&OP_PUSH_SIG));
        assert!(W_D3.contains(&OP_SIGHASH_OUT));
        assert!(W_D3.contains(&OP_SIGHASH_ALL));
        assert_eq!(state_data(0)[..4], [0, 0, 0, 0]);
        assert_eq!(state_data(5)[..4], [0, 0, 0, 5]);
        let final_data = state_data(u32::MAX);
        assert_eq!(final_data[..4], [0xff; 4]);
        assert_eq!(final_data[4..], settlement_sighash_out(u32::MAX)[..28]);
        let outputs = settlement_outputs(5);
        assert_eq!(outputs.len(), 2);
        assert_eq!(
            outputs.iter().map(Output::amount).sum::<u64>(),
            CHANNEL_AMOUNT
        );
        assert_eq!(
            channel_address(),
            helm_core::commitment(&channel_public_key(), Some(W_D3.as_slice()))
        );
        assert_eq!(
            state_output(5, CHANNEL_AMOUNT).address(),
            &channel_address()
        );
        assert_eq!(state_output(5, CHANNEL_AMOUNT).data(), &state_data(5));
    }

    #[test]
    fn update_accepts_newer_states_and_rejects_replay_wrong_signer_and_missing_sig() {
        let profile = NetworkProfile::pilot();
        // 0 -> 5 and 3 -> 5 are accepted; the floating signature is independent
        // of the spent outpoint.
        for (from, id) in [(0u32, channel_id(1)), (3u32, channel_id(2))] {
            let (mut view, _) = view_with_state(u32::MAX, 2, 5);
            view.insert(id, state_output(from, CHANNEL_AMOUNT), 2);
            let tx = update_tx(id, CHANNEL_AMOUNT, 5, &CHANNEL_SECRET, Vec::new());
            assert_eq!(tx.verify(&view, &profile), Ok(()), "from {from}");
        }

        // 5 -> 3 and 5 -> 5 are rejected by the state-number check.
        for to in [3u32, 5u32] {
            let (view, id) = view_with_state(5, 2, 5);
            let tx = update_tx(id, CHANNEL_AMOUNT, to, &CHANNEL_SECRET, Vec::new());
            assert!(tx.verify(&view, &profile).is_err(), "5 -> {to}");
        }
        // A final state cannot be updated.
        let (view, id) = view_with_state(u32::MAX, 2, 5);
        let tx = update_tx(id, CHANNEL_AMOUNT, 6, &CHANNEL_SECRET, Vec::new());
        assert!(tx.verify(&view, &profile).is_err());

        // Wrong signer key fails the Address prefix check.
        let (view, id) = view_with_state(0, 2, 5);
        let tx = update_tx(id, CHANNEL_AMOUNT, 5, &[99u8; 32], Vec::new());
        assert!(tx.verify(&view, &profile).is_err());

        // Missing/tampered floating signature fails OP_CHECKSIG in update branch.
        let mut tx = update_tx(id, CHANNEL_AMOUNT, 5, &CHANNEL_SECRET, Vec::new());
        tx.inputs[0].set_signature([0u8; 64]);
        assert!(tx.verify(&view, &profile).is_err());

        // An extra fee input is allowed because update signature pins outputs only.
        let fee_sk = [0x71u8; 32];
        let fee_id = OutputId::new([0x71; 32], 0);
        let mut view_fee = MockView::new();
        view_fee.tip_height = 5;
        view_fee.insert(id, state_output(0, CHANNEL_AMOUNT), 2);
        view_fee.insert(
            fee_id,
            Output::new_v1(100, &public_key_for(&fee_sk), &[0; 32]),
            2,
        );
        let tx = update_tx(
            id,
            CHANNEL_AMOUNT,
            5,
            &CHANNEL_SECRET,
            vec![FeeInput {
                output_id: fee_id,
                secret_key: fee_sk,
            }],
        );
        assert_eq!(tx.verify(&view_fee, &profile), Ok(()));
    }

    #[test]
    fn settlement_uses_height_delay_and_final_state() {
        let profile = NetworkProfile::pilot();
        // State included at creator Height 2; D=5 -> valid once tip > 2+5.
        let (view_before, id) = view_with_state(5, 2, 7);
        let tx = settlement_tx(id, 5, Vec::new());
        assert!(tx.verify(&view_before, &profile).is_err(), "tip 7");
        let (view_at, _) = view_with_state(5, 2, 8);
        assert_eq!(tx.verify(&view_at, &profile), Ok(()), "tip 8");

        // Final state settles immediately at any Height and cannot be updated.
        let (view_final, final_id) = view_with_state(u32::MAX, 2, 2);
        let final_tx = settlement_tx(final_id, u32::MAX, Vec::new());
        assert_eq!(final_tx.verify(&view_final, &profile), Ok(()));

        // Wrong template, extra output, Version 0 output and zero outputs reject.
        let (view, id) = view_with_state(5, 2, 8);
        let wrong_outputs = vec![Output::new_v1(4_999, &party_public_key(0xA1), &[0; 32])];
        let wrong = Transaction::new(
            vec![
                Input::builder()
                    .with_output_id(id)
                    .with_public_key(channel_public_key())
                    .with_witness(W_D3.to_vec())
                    .build()
                    .unwrap(),
            ],
            wrong_outputs,
        );
        assert!(wrong.verify(&view, &profile).is_err());
        let mut extra = settlement_tx(id, 5, Vec::new());
        extra
            .outputs
            .push(Output::new_v1(1, &party_public_key(0xA1), &[0; 32]));
        assert!(extra.verify(&view, &profile).is_err());
        let mut v0 = settlement_tx(id, 5, Vec::new());
        v0.outputs[0] = Output::new_v0(0, &[0; 32], &[0; 32]);
        assert!(v0.verify(&view, &profile).is_err());
        let zero = Transaction::new(
            vec![
                Input::builder()
                    .with_output_id(id)
                    .with_public_key(channel_public_key())
                    .with_witness(W_D3.to_vec())
                    .build()
                    .unwrap(),
            ],
            Vec::new(),
        );
        assert!(zero.verify(&view, &profile).is_err());
    }

    #[test]
    fn cooperative_close_is_valid_any_time_and_signature_error_rejects() {
        let profile = NetworkProfile::pilot();
        let (view, id) = view_with_state(5, 2, 2);
        let outputs = vec![Output::new_v1(4_900, &party_public_key(0xA1), &[0xCC; 32])];
        let close = coop_close_tx(id, outputs.clone(), &CHANNEL_SECRET, Vec::new());
        assert_eq!(close.verify(&view, &profile), Ok(()));
        let wrong_signer = coop_close_tx(id, outputs.clone(), &[99u8; 32], Vec::new());
        assert!(wrong_signer.verify(&view, &profile).is_err());
        let mut bad_sig = close;
        bad_sig.inputs[0].set_signature([1u8; 64]);
        assert!(bad_sig.verify(&view, &profile).is_err());
    }
}
