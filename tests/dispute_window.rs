//! Deterministic D3 dispute fixture and Fee-replacement tests (#98).

use helm_core::{
    Block, BlockError, CumulativeWork, Hash, Input, NetworkProfile, Output, OutputId, Version,
    ledger::{BlockMetadata, Indexer, OutputEntry, Query},
};
use helm_experiment::dispute::{
    CHANNEL_AMOUNT, CHANNEL_SECRET, FeeInput, channel_public_key, coop_close_tx, party_key,
    public_key_for, settlement_tx, state_output, update_tx,
};
use helm_net::mempool::{Mempool, MempoolConfig, SimpleMempool};
use std::borrow::Cow;

struct MockView {
    utxos: std::collections::HashMap<OutputId, (Output, u32)>,
    tip_height: u32,
}

impl MockView {
    fn new(tip_height: u32) -> Self {
        Self {
            utxos: std::collections::HashMap::new(),
            tip_height,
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
        Some(Cow::Owned(Self::metadata(hash[0] as u32)))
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

fn fee_utxo(tag: u8, amount: u64) -> (OutputId, Output, [u8; 32]) {
    let sk = [tag; 32];
    let id = OutputId::new([tag; 32], 0);
    (
        id,
        Output::new_v1(amount, &public_key_for(&sk), &[0; 32]),
        sk,
    )
}

#[test]
fn fee_increase_replaces_conflicting_channel_transaction_by_fee_rate() {
    let profile = NetworkProfile::pilot();
    let channel_id = OutputId::new([0x11; 32], 0);
    let (fee_low_id, fee_low_out, fee_low_sk) = fee_utxo(0x21, 100);
    let (fee_high_id, fee_high_out, fee_high_sk) = fee_utxo(0x22, 500);
    let mut view = MockView::new(5);
    view.insert(channel_id, state_output(0, CHANNEL_AMOUNT), 2);
    view.insert(fee_low_id, fee_low_out, 2);
    view.insert(fee_high_id, fee_high_out, 2);

    let lint_low = update_tx(
        channel_id,
        CHANNEL_AMOUNT,
        4,
        &CHANNEL_SECRET,
        vec![FeeInput {
            output_id: fee_low_id,
            secret_key: fee_low_sk,
        }],
    );
    let lint_high = update_tx(
        channel_id,
        CHANNEL_AMOUNT,
        5,
        &CHANNEL_SECRET,
        vec![FeeInput {
            output_id: fee_high_id,
            secret_key: fee_high_sk,
        }],
    );
    let mut mempool = SimpleMempool::new(MempoolConfig {
        min_relay_fee_rate: 0.0,
    });
    let first = mempool.add(lint_low.clone(), &view, &profile).unwrap();
    assert_eq!(lint_low.verify(&view, &profile), Ok(()));
    assert_eq!(first.fee, 100);
    let replaced = mempool.add(lint_high.clone(), &view, &profile).unwrap();
    assert_eq!(replaced.fee, 500);
    assert_eq!(replaced.replaced, vec![lint_low.hash()]);
    assert!(mempool.get(&lint_low.hash()).is_none());
    assert!(mempool.get(&lint_high.hash()).is_some());

    // Equal/lower fee-rate conflict is rejected by existing Mempool policy.
    let mut lower_view = view;
    let (fee_equal_id, fee_equal_out, fee_equal_sk) = fee_utxo(0x23, 500);
    lower_view.insert(fee_equal_id, fee_equal_out, 2);
    let equal = update_tx(
        channel_id,
        CHANNEL_AMOUNT,
        6,
        &CHANNEL_SECRET,
        vec![FeeInput {
            output_id: fee_equal_id,
            secret_key: fee_equal_sk,
        }],
    );
    // The conflicting input is already in the mempool at the same fee rate.
    assert!(mempool.add(equal, &lower_view, &profile).is_err());

    // A lower fee-rate conflict is also rejected.
    let (fee_lower_id, fee_lower_out, fee_lower_sk) = fee_utxo(0x24, 50);
    lower_view.insert(fee_lower_id, fee_lower_out, 2);
    let lower = update_tx(
        channel_id,
        CHANNEL_AMOUNT,
        6,
        &CHANNEL_SECRET,
        vec![FeeInput {
            output_id: fee_lower_id,
            secret_key: fee_lower_sk,
        }],
    );
    assert!(mempool.add(lower, &lower_view, &profile).is_err());
}

#[test]
fn settlement_waits_for_delay_and_same_block_funding_is_not_spendable() {
    let profile = NetworkProfile::pilot();
    let channel_id = OutputId::new([0x31; 32], 0);
    let (fee_id, fee_out, fee_sk) = fee_utxo(0x41, 100);
    let mut view = MockView::new(7);
    view.insert(channel_id, state_output(5, CHANNEL_AMOUNT), 2);
    view.insert(fee_id, fee_out, 2);
    let early = settlement_tx(channel_id, 5, Vec::new());
    let mut mempool = SimpleMempool::new(MempoolConfig {
        min_relay_fee_rate: 0.0,
    });
    assert!(mempool.add(early.clone(), &view, &profile).is_err());
    assert!(mempool.get(&early.hash()).is_none());

    // Tip Height 8 = creator 2 + D 5 + 1: the same template is now valid.
    view.tip_height = 8;
    let settlement = settlement_tx(
        channel_id,
        5,
        vec![FeeInput {
            output_id: fee_id,
            secret_key: fee_sk,
        }],
    );
    let outcome = mempool.add(settlement.clone(), &view, &profile).unwrap();
    assert_eq!(outcome.fee, 100);

    // A fee UTXO created by another Transaction in the same Block is not in
    // the pre-block UTXO view, so a child settlement cannot spend it.
    let same_block_fee_sk = party_key(0x42);
    let funding_tx = helm_core::Transaction::new(
        vec![
            Input::builder()
                .with_output_id(OutputId::new([0x99; 32], 0))
                .with_public_key(public_key_for(&party_key(0x43)))
                .build()
                .unwrap(),
        ],
        vec![Output::new_v1(
            200,
            &public_key_for(&same_block_fee_sk),
            &[0x42; 32],
        )],
    );
    let same_block_fee_id = OutputId::new(funding_tx.hash(), 0);
    assert_eq!(funding_tx.outputs[0].amount(), 200);
    let missing = settlement_tx(
        channel_id,
        5,
        vec![FeeInput {
            output_id: same_block_fee_id,
            secret_key: same_block_fee_sk,
        }],
    );
    assert_eq!(
        missing.verify(&view, &profile),
        Err(helm_core::TransactionError::InvalidOutput(
            same_block_fee_id
        ))
    );

    // Sighash All co-op close fixes the input set; adding an extra fee input
    // without re-signing invalidates the old signature.
    let outputs = vec![Output::new_v1(
        CHANNEL_AMOUNT - 100,
        &channel_public_key(),
        &[0; 32],
    )];
    let coop = coop_close_tx(channel_id, outputs, &CHANNEL_SECRET, Vec::new());
    assert_eq!(coop.verify(&view, &profile), Ok(()));
    let unsigned_fee = Input::builder()
        .with_output_id(fee_id)
        .with_public_key(public_key_for(&fee_sk))
        .build()
        .unwrap();
    let mut extended = coop;
    extended.inputs.push(unsigned_fee);
    assert!(extended.verify(&view, &profile).is_err());
}

#[test]
fn d3_settlement_verdict_differs_across_fork_tip_heights() {
    let profile = NetworkProfile::pilot();
    let channel_id = OutputId::new([0x31; 32], 0);
    // Same creator Height 2, but competing Tips at Heights 7 and 8.
    let mut shorter_branch = MockView::new(7);
    shorter_branch.insert(channel_id, state_output(5, CHANNEL_AMOUNT), 2);
    let mut longer_branch = MockView::new(8);
    longer_branch.insert(channel_id, state_output(5, CHANNEL_AMOUNT), 2);

    let settlement = settlement_tx(channel_id, 5, Vec::new());
    assert!(settlement.verify(&shorter_branch, &profile).is_err());
    assert_eq!(settlement.verify(&longer_branch, &profile), Ok(()));

    // An update that spends the same channel state is valid on both branches
    // (updates only check state number and outputs), while settlement follows
    // the branch context height.
    let update = update_tx(channel_id, CHANNEL_AMOUNT, 6, &CHANNEL_SECRET, Vec::new());
    assert_eq!(update.verify(&shorter_branch, &profile), Ok(()));
    assert_eq!(update.verify(&longer_branch, &profile), Ok(()));
}
