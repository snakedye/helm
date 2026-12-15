//! Signed node admission and replay matrix for the revised protocol (#94).

use const_hex as hex;
use helm_core::{
    Block, Hash, Input, NetworkProfile, Output, OutputId, SecretKey, Transaction, TransactionHash,
    Version,
    ledger::{BlockMetadata, BranchViewError, Indexer, Ledger, OutputEntry, Query},
    miner, sighash,
    vm::op::r#const::*,
};
use helm_db::{FileStore, RedbIndexer};
use helm_net::{
    Config, HelmNode, RpcClient,
    mempool::{MempoolConfig, SimpleMempool},
    protocol::{BlockSubmissionStatus, NodeInfo, SupplyInfo},
};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fs,
    net::TcpListener,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use tokio::{sync::oneshot, task::JoinHandle};

struct RunningNode {
    client: RpcClient,
    task: JoinHandle<()>,
    port: u16,
}

impl RunningNode {
    async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .map(|addr| addr.port())
        .expect("reserve a local port")
}

fn run_node_expect_failure(command: &mut Command) -> std::process::Output {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn helm");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if child.try_wait().expect("wait for helm").is_some() {
            return child.wait_with_output().expect("collect helm output");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().expect("collect timed out helm");
            panic!(
                "helm did not exit within timeout: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(25));
    }
}

async fn start_node_at(
    profile: NetworkProfile,
    network_name: &str,
    seed: u8,
    dir: &Path,
) -> RunningNode {
    let port = free_port();
    let db_path = dir.join("index.db");
    let block_path = dir.join("blocks.dat");
    let indexer = RedbIndexer::open_experimental(&db_path, &profile).unwrap();
    let mut indexer = indexer
        .with_scanner(|_| true)
        .with_fs(FileStore::new(&block_path).unwrap());
    indexer.reconcile().unwrap();
    if indexer.get_tip().is_none() {
        indexer.add_block(&profile.genesis_block()).unwrap();
    }
    let config = Config {
        p2p_port: Some(port),
        secret_key: [seed; 32],
        network_name: network_name.to_string(),
        network_profile: profile,
        mdns_enabled: false,
        peer_discovery_explicit: true,
        min_relay_fee_rate: 0.0,
        ..Config::default()
    };
    let node = HelmNode::new(
        config,
        indexer,
        SimpleMempool::new(MempoolConfig {
            min_relay_fee_rate: 0.0,
        }),
    );
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _ = node
            .run(move |client| {
                let _ = tx.send(client);
            })
            .await;
    });
    let client = tokio::time::timeout(std::time::Duration::from_secs(10), rx)
        .await
        .expect("node callback timed out")
        .expect("node callback ran");
    client.get_node_info().await.expect("node ready");
    RunningNode { client, task, port }
}

async fn start_node(
    profile: NetworkProfile,
    network_name: &str,
    seed: u8,
) -> (RunningNode, TempDir) {
    let dir = tempfile::tempdir().expect("create node directory");
    let node = start_node_at(profile, network_name, seed, dir.path()).await;
    (node, dir)
}

#[derive(Clone)]
struct BodyStore {
    blocks: HashMap<Hash, Block>,
}

impl BodyStore {
    fn new(profile: &NetworkProfile) -> Self {
        let genesis = profile.genesis_block();
        let mut blocks = HashMap::new();
        blocks.insert(genesis.header().hash(), genesis);
        Self { blocks }
    }

    fn insert(&mut self, block: &Block) -> Hash {
        let hash = block.header().hash();
        self.blocks.insert(hash, block.clone());
        hash
    }
}

impl Ledger for BodyStore {
    fn get_block(&'_ self, hash: &Hash) -> Option<Cow<'_, Block>> {
        self.blocks.get(hash).map(Cow::Borrowed)
    }
}

impl Indexer for BodyStore {
    fn add_block(&mut self, _block: &Block) -> Result<(), helm_core::BlockError> {
        Err(helm_core::BlockError::Other(Box::new(
            std::io::Error::other("test BodyStore is read-only"),
        )))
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

fn bits_mask(difficulty: u8) -> Hash {
    let mut mask = [0u8; 32];
    for bit in 0..difficulty {
        mask[(bit / 8) as usize] |= 1 << (7 - (bit % 8));
    }
    mask
}

fn alternate_equal_mask(mask: &Hash) -> Hash {
    let difficulty = helm_core::mask_difficulty(mask) as u8;
    let mut alt = [0u8; 32];
    for bit in 0..difficulty {
        let bit = bit + 8;
        alt[(bit / 8) as usize] |= 1 << (7 - (bit % 8));
    }
    assert_ne!(&alt, mask);
    alt
}

#[allow(clippy::too_many_arguments)]
fn custom_profile(
    name: &str,
    initial_supply: u64,
    initial_mask: Hash,
    max_difficulty: u16,
    max_increase: u16,
    reward_cap: u64,
    reward_num: u16,
    reward_den: u16,
) -> NetworkProfile {
    let json = serde_json::json!({
        "name": name,
        "initial_supply": initial_supply,
        "initial_mask": hex::encode(initial_mask),
        "max_difficulty": max_difficulty,
        "max_increase": max_increase,
        "reward_cap": reward_cap,
        "reward_num": reward_num,
        "reward_den": reward_den,
        "descendant_block_version": 1,
        "supply_semantics": "outside_mint_pool",
    });
    NetworkProfile::from_json(&json.to_string()).expect("valid custom profile")
}

fn pk(sk: &SecretKey) -> [u8; 32] {
    helm_core::keypair(sk).verifying_key().to_bytes()
}

fn nonce_cap(difficulty: u16) -> u64 {
    2_000_000u64.max(64u64.saturating_mul(1u64 << difficulty.min(16)))
}

#[allow(clippy::too_many_arguments)]
fn template_block(
    profile: &NetworkProfile,
    store: &BodyStore,
    parent_hash: Hash,
    miner_sk: &SecretKey,
    next_mask: Hash,
    next_pool_amount: u64,
    ordinary_inputs: Vec<Input>,
    extra_signing_keys: Vec<SecretKey>,
    payout_outputs: Vec<Output>,
    extra_transactions: Vec<Transaction>,
) -> Block {
    let view = helm_core::ReplayView::from_ledger(store, profile, &parent_hash).unwrap();
    let solved_difficulty = {
        let lead = view.get_output(&view.metadata().lead_output).unwrap();
        helm_core::mask_difficulty(lead.mask().unwrap()) as u16
    };
    let prepared = miner::prepare_mining_template(
        &view,
        profile,
        miner_sk,
        miner::MiningTemplateRequest {
            parent_hash,
            next_mask,
            next_pool_amount,
            ordinary_inputs,
            extra_signing_keys,
            payout_outputs,
            extra_transactions,
        },
    )
    .expect("prepare template");
    let nonce = miner::find_template_nonce(&prepared, 0..nonce_cap(solved_difficulty))
        .expect("deterministic nonce search");
    miner::finalize_template_block(prepared, nonce, &parent_hash).expect("finalize template")
}

fn signed_tx(owner_sk: &SecretKey, spend: OutputId, outputs: Vec<Output>) -> Transaction {
    let digest = sighash([&spend], outputs.iter());
    let input = Input::builder()
        .with_output_id(spend)
        .sign(owner_sk, digest)
        .build()
        .unwrap();
    Transaction::new(vec![input], outputs)
}

/// Build a fully signed and mined candidate Block with arbitrary outputs or
/// extra Transactions. Invalid candidates still carry a valid mining proof and
/// LUTXO signature unless explicitly mutated afterwards, so rejection reasons
/// isolate the consensus rule under test.
#[allow(clippy::too_many_arguments)]
fn raw_signed_block(
    parent_hash: Hash,
    parent_mask: Hash,
    lead_id: OutputId,
    lead_sk: &SecretKey,
    mut outputs: Vec<Output>,
    extra_transactions: Vec<Transaction>,
) -> Block {
    let miner_pk = pk(lead_sk);
    let mut lead_input = Input::builder()
        .with_output_id(lead_id)
        .with_public_key(miner_pk)
        .build()
        .unwrap();
    let mut block = Block::new(Version::ONE, parent_hash);
    let mut transactions = vec![Transaction::new(vec![lead_input.clone()], outputs.clone())];
    transactions.extend(extra_transactions);
    block.transactions = transactions;
    let root = block.mining_root();
    let nonce = (0u64..2_000_000)
        .find_map(|attempt| {
            let mut nonce = [0u8; 32];
            nonce[..8].copy_from_slice(&attempt.to_be_bytes());
            let solution = miner::mining_solution(&parent_hash, &miner_pk, &root, &nonce);
            helm_core::matches_mask(&parent_mask, &solution).then_some(nonce)
        })
        .expect("raw candidate nonce");
    let mask = *outputs[0]
        .mask()
        .expect("raw candidate lead output must be Version 0");
    outputs[0] = Output::new_v0(outputs[0].amount(), &mask, &nonce);
    let digest = sighash([&lead_id], outputs.iter());
    lead_input = Input::builder()
        .with_output_id(lead_id)
        .sign(lead_sk, digest)
        .build()
        .unwrap();
    block.transactions[0] = Transaction::new(vec![lead_input], outputs);
    block
}

fn sponsor_script_input(output_id: OutputId) -> Input {
    Input::builder()
        .with_output_id(output_id)
        .with_public_key([1; 32])
        .build()
        .unwrap()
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

async fn snapshot(client: &RpcClient) -> (NodeInfo, SupplyInfo) {
    (
        client.get_node_info().await.unwrap(),
        client.get_supply().await.unwrap(),
    )
}

fn assert_same_state(before: &(NodeInfo, SupplyInfo), after: &(NodeInfo, SupplyInfo)) {
    assert_eq!(before.0.tip_hash, after.0.tip_hash);
    assert_eq!(before.0.tip_height, after.0.tip_height);
    assert_eq!(before.0.cumulative_work, after.0.cumulative_work);
    assert_eq!(before.0.locked_supply, after.0.locked_supply);
    assert_eq!(before.0.outside_pool, after.0.outside_pool);
    assert_eq!(
        before.0.historical_available_supply,
        after.0.historical_available_supply
    );
    assert_eq!(before.1, after.1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_admission_rejects_invalid_candidates_without_state_change() {
    let profile = NetworkProfile::pilot();
    let network = format!("helm-revised-admission-{}", std::process::id());
    let (node, _dir) = start_node(profile.clone(), &network, 11).await;
    let genesis = profile.genesis_block();
    let genesis_lead = OutputId::new(genesis.transactions[0].hash(), 0);

    let initial = snapshot(&node.client).await;
    assert_eq!(initial.0.tip_hash, profile.genesis_hash);
    assert_eq!(initial.0.network_id, hex::encode(profile.network_id));
    assert_eq!(initial.0.cumulative_work, "0");
    assert_eq!(initial.0.locked_supply, "1000000");
    assert_eq!(initial.0.tip_announced_difficulty, 4);

    // Duplicate pinned Genesis is accepted as duplicate and changes nothing.
    let duplicate = node.client.submit_block(genesis.clone()).await.unwrap();
    assert_eq!(duplicate.status, BlockSubmissionStatus::Duplicate);
    assert_same_state(&initial, &snapshot(&node.client).await);

    // Standalone/Mempool validation rejects spending the Version 0 LUTXO.
    let v0_spend_output = Output::new_v1(1_000, &pk(&[9; 32]), &[0; 32]);
    let v0_spend = signed_tx(&[9; 32], genesis_lead, vec![v0_spend_output]);
    let err = node
        .client
        .broadcast_transaction(v0_spend)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("Version 0") || err.to_string().contains("reserved"),
        "unexpected v0 spend error: {err}"
    );
    let v0_create = Transaction::new(Vec::new(), vec![Output::new_v0(0, &bits_mask(4), &[0; 32])]);
    let err = node
        .client
        .broadcast_transaction(v0_create)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("Version 0") || err.to_string().contains("reserved"),
        "unexpected v0 create error: {err}"
    );
    assert_same_state(&initial, &snapshot(&node.client).await);

    // Unsupported Block Versions are rejected before any state or work effect.
    let mut bad_version = genesis.clone();
    bad_version.version = Version::TWO;
    let err = node
        .client
        .submit_block(bad_version)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.to_ascii_lowercase()
            .contains("unsupported block version"),
        "{err}"
    );
    let mut zero_version = genesis.clone();
    zero_version.version = Version::ZERO;
    let err = node
        .client
        .submit_block(zero_version)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.to_ascii_lowercase()
            .contains("unsupported block version"),
        "{err}"
    );
    assert_same_state(&initial, &snapshot(&node.client).await);

    // Substitute Genesis is rejected.
    let mut substitute = genesis.clone();
    substitute.transactions[0].outputs[0] =
        Output::new_v0(999_999, &profile.initial_mask, &[0; 32]);
    assert!(node.client.submit_block(substitute).await.is_err());
    assert_same_state(&initial, &snapshot(&node.client).await);

    // Build a valid Block 1, then derive invalid signed candidates from it.
    let miner_sk = [21u8; 32];
    let miner_pk = pk(&miner_sk);
    let owner_sk = [22u8; 32];
    let owner_pk = pk(&owner_sk);
    let mut store = BodyStore::new(&profile);
    let mask4 = bits_mask(4);
    let block1 = template_block(
        &profile,
        &store,
        profile.genesis_hash,
        &miner_sk,
        mask4,
        990_000,
        Vec::new(),
        Vec::new(),
        vec![Output::new_v1(10_000, &owner_pk, &[0x11; 32])],
        Vec::new(),
    );

    // Misplaced extra Version 0 Output: valid proof + signature, rejected for placement.
    let misplaced = raw_signed_block(
        profile.genesis_hash,
        profile.initial_mask,
        genesis_lead,
        &miner_sk,
        vec![
            Output::new_v0(990_000, &mask4, &[0; 32]),
            Output::new_v1(10_000, &owner_pk, &[0x11; 32]),
            Output::new_v0(0, &mask4, &[0; 32]),
        ],
        Vec::new(),
    );
    let err = node
        .client
        .submit_block(misplaced)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("Invalid LUTXO placement"), "{err}");
    // Bad LUTXO signature with a valid proof.
    let mut bad_signature = block1.clone();
    bad_signature.transactions[0].inputs[0].set_signature([0u8; 64]);
    let err = node
        .client
        .submit_block(bad_signature)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Invalid LUTXO signature") || err.contains("covenant"),
        "{err}"
    );
    // Wrong Nonce/proof-of-work failure on an otherwise signed candidate.
    let mut wrong_nonce = raw_signed_block(
        profile.genesis_hash,
        profile.initial_mask,
        genesis_lead,
        &miner_sk,
        vec![
            Output::new_v0(990_000, &mask4, &[0; 32]),
            Output::new_v1(10_000, &owner_pk, &[0x11; 32]),
        ],
        Vec::new(),
    );
    let mut bad_nonce = [0xEE; 32];
    while helm_core::matches_mask(
        &profile.initial_mask,
        &miner::mining_solution(
            &profile.genesis_hash,
            &pk(&miner_sk),
            &wrong_nonce.mining_root(),
            &bad_nonce,
        ),
    ) {
        bad_nonce[0] ^= 1;
    }
    wrong_nonce.transactions[0].outputs[0] = Output::new_v0(990_000, &mask4, &bad_nonce);
    let digest = sighash([&genesis_lead], wrong_nonce.transactions[0].outputs.iter());
    wrong_nonce.transactions[0].inputs[0] = Input::builder()
        .with_output_id(genesis_lead)
        .sign(&miner_sk, digest)
        .build()
        .unwrap();
    let err = node
        .client
        .submit_block(wrong_nonce)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("Mining challenge"), "{err}");
    // One unit above the Reward Curve ceiling with equality conserving the pool.
    let ceiling_draw = profile.reward(4) + 1;
    let over_ceiling = raw_signed_block(
        profile.genesis_hash,
        profile.initial_mask,
        genesis_lead,
        &miner_sk,
        vec![
            Output::new_v0(profile.initial_supply - ceiling_draw, &mask4, &[0; 32]),
            Output::new_v1(ceiling_draw, &miner_pk, &[0; 32]),
        ],
        Vec::new(),
    );
    let err = node
        .client
        .submit_block(over_ceiling)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("Mining Reward exceeds Reward Curve"), "{err}");
    // Missing parent.
    let mut missing_parent = block1.clone();
    missing_parent.prev_block_hash = [0xEE; 32];
    assert!(node.client.submit_block(missing_parent).await.is_err());
    assert_same_state(&initial, &snapshot(&node.client).await);

    // Valid signed Block 1 is admitted.
    let accepted = node.client.submit_block(block1.clone()).await.unwrap();
    assert_eq!(accepted.status, BlockSubmissionStatus::Accepted);
    assert!(accepted.canonical);
    assert_eq!(accepted.tip_hash, block1.header().hash());
    store.insert(&block1);
    let after_b1 = snapshot(&node.client).await;
    assert_eq!(after_b1.0.cumulative_work, "16");
    assert_eq!(after_b1.0.tip_solved_difficulty, 4);
    assert_eq!(after_b1.0.locked_supply, "990000");
    assert_eq!(after_b1.0.outside_pool, "10000");
    assert_eq!(after_b1.0.historical_available_supply, "10000");

    // Wrong parent LUTXO: a fully signed and mined candidate on Block 1 that
    // spends the spent Genesis LUTXO is rejected without state change.
    let wrong_parent = raw_signed_block(
        block1.header().hash(),
        mask4,
        genesis_lead,
        &miner_sk,
        vec![
            Output::new_v0(990_000, &mask4, &[0; 32]),
            Output::new_v1(10_000, &miner_pk, &[0x23; 32]),
        ],
        Vec::new(),
    );
    let err = node
        .client
        .submit_block(wrong_parent)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("Invalid LUTXO placement"), "{err}");
    assert_same_state(&after_b1, &snapshot(&node.client).await);

    // Historical LUTXO spend is rejected by standalone admission.
    let historical = signed_tx(
        &[9; 32],
        genesis_lead,
        vec![Output::new_v1(1_000, &owner_pk, &[0x22; 32])],
    );
    assert!(node.client.broadcast_transaction(historical).await.is_err());

    // Same-Block child, duplicate-spend and negative-fee Transactions reject
    // the whole Block with valid proofs/signatures and no canonical mutation.
    let payout_id = OutputId::new(block1.transactions[0].hash(), 1);
    let lead1_id = OutputId::new(block1.transactions[0].hash(), 0);
    let bad_fee_outs = vec![Output::new_v1(10_500, &owner_pk, &[0x33; 32])];
    let bad_fee_tx = signed_tx(&owner_sk, payout_id, bad_fee_outs);
    let bad_fee_block = raw_signed_block(
        block1.header().hash(),
        mask4,
        lead1_id,
        &miner_sk,
        vec![Output::new_v0(990_000, &mask4, &[0; 32])],
        vec![bad_fee_tx],
    );
    let before_invalid_fee = snapshot(&node.client).await;
    let err = node
        .client
        .submit_block(bad_fee_block)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("total input amount")
            || err.contains("InvalidBalance")
            || err.contains("less than total output"),
        "{err}"
    );
    assert_same_state(&before_invalid_fee, &snapshot(&node.client).await);

    // Duplicate spend within one non-mining Transaction.
    let spend_input = Input::builder()
        .with_output_id(payout_id)
        .with_public_key(owner_pk)
        .build()
        .unwrap();
    let duplicate_tx = Transaction::new(
        vec![spend_input.clone(), spend_input],
        vec![Output::new_v1(9_000, &owner_pk, &[0x44; 32])],
    );
    let duplicate_block = raw_signed_block(
        block1.header().hash(),
        mask4,
        lead1_id,
        &miner_sk,
        vec![Output::new_v0(990_000, &mask4, &[0; 32])],
        vec![duplicate_tx],
    );
    let err = node
        .client
        .submit_block(duplicate_block)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("spent more than once"), "{err}");
    assert_same_state(&before_invalid_fee, &snapshot(&node.client).await);

    // Same-Block child: tx1 creates an output and tx2 spends it in the same Block.
    let tx1 = signed_tx(
        &owner_sk,
        payout_id,
        vec![Output::new_v1(9_000, &owner_pk, &[0x55; 32])],
    );
    let tx1_out_id = OutputId::new(tx1.hash(), 0);
    let tx2 = signed_tx(
        &owner_sk,
        tx1_out_id,
        vec![Output::new_v1(8_000, &owner_pk, &[0x66; 32])],
    );
    let child_block = raw_signed_block(
        block1.header().hash(),
        mask4,
        lead1_id,
        &miner_sk,
        vec![Output::new_v0(990_000, &mask4, &[0; 32])],
        vec![tx1, tx2],
    );
    let err = node
        .client
        .submit_block(child_block)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Invalid output") || err.contains("references missing output"),
        "{err}"
    );
    assert_same_state(&before_invalid_fee, &snapshot(&node.client).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_admission_replays_recycling_lifecycle_metrics() {
    let profile = NetworkProfile::pilot();
    let network = format!("helm-revised-recycling-{}", std::process::id());
    let (node, _dir) = start_node(profile.clone(), &network, 12).await;
    let miner_sk = [31u8; 32];
    let owner_sk = [32u8; 32];
    let owner_pk = pk(&owner_sk);
    let mut store = BodyStore::new(&profile);
    let mut parent_hash = profile.genesis_hash;

    // B1: release 10,000 and raise announced Difficulty from 4 to 6.
    let b1 = template_block(
        &profile,
        &store,
        parent_hash,
        &miner_sk,
        bits_mask(6),
        990_000,
        Vec::new(),
        Vec::new(),
        vec![Output::new_v1(10_000, &owner_pk, &[0x01; 32])],
        Vec::new(),
    );
    parent_hash = submit_accepted(&node.client, &mut store, &b1).await;
    let info = node.client.get_node_info().await.unwrap();
    assert_eq!(info.cumulative_work, "16");
    assert_eq!(info.locked_supply, "990000");
    assert_eq!(info.outside_pool, "10000");
    assert_eq!(info.historical_available_supply, "10000");

    // Ramp Difficulty 6 -> 16 with zero draws so the pool stays at 990,000.
    for difficulty in [6u8, 8, 10, 12, 14] {
        let block = template_block(
            &profile,
            &store,
            parent_hash,
            &miner_sk,
            bits_mask(difficulty + 2),
            990_000,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        parent_hash = submit_accepted(&node.client, &mut store, &block).await;
    }
    let mask16 = bits_mask(16);
    // B7: release another 40,000 split across two payouts.
    let b7 = template_block(
        &profile,
        &store,
        parent_hash,
        &miner_sk,
        mask16,
        950_000,
        Vec::new(),
        Vec::new(),
        vec![
            Output::new_v1(25_000, &owner_pk, &[0x02; 32]),
            Output::new_v1(15_000, &owner_pk, &[0x03; 32]),
        ],
        Vec::new(),
    );
    parent_hash = submit_accepted(&node.client, &mut store, &b7).await;
    let b7_info = node.client.get_node_info().await.unwrap();
    assert_eq!(b7_info.locked_supply, "950000");
    assert_eq!(b7_info.outside_pool, "50000");
    assert_eq!(b7_info.historical_available_supply, "50000");

    // B8: return 5,000 Fees; the payout is zero and the pool grows to 955,000.
    let b1_tx_hash = b1.transactions[0].hash();
    let fee_spend_id = OutputId::new(b1_tx_hash, 1);
    let fee_tx = signed_tx(
        &owner_sk,
        fee_spend_id,
        vec![Output::new_v1(5_000, &owner_pk, &[0x04; 32])],
    );
    let fee_tx_hash = fee_tx.hash();
    let b8 = template_block(
        &profile,
        &store,
        parent_hash,
        &miner_sk,
        mask16,
        955_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![fee_tx],
    );
    assert_eq!(b8.transactions.len(), 2);
    parent_hash = submit_accepted(&node.client, &mut store, &b8).await;
    let b8_info = node.client.get_node_info().await.unwrap();
    assert_eq!(b8_info.locked_supply, "955000");
    assert_eq!(b8_info.outside_pool, "45000");
    assert_eq!(b8_info.historical_available_supply, "50000");
    let settlement = node
        .client
        .get_transaction_settlement(fee_tx_hash)
        .await
        .unwrap();
    assert!(settlement.canonical);
    assert_eq!(settlement.confirmations, 1);
    assert_eq!(settlement.credited_work, "65536");

    // B9: contribute 15,000 through a miner-signed ordinary Input; pool 970,000.
    let b7_tx_hash = b7.transactions[0].hash();
    let contribution_id = OutputId::new(b7_tx_hash, 2);
    let contribution_input = Input::builder()
        .with_output_id(contribution_id)
        .with_public_key(owner_pk)
        .build()
        .unwrap();
    let b9 = template_block(
        &profile,
        &store,
        parent_hash,
        &miner_sk,
        mask16,
        970_000,
        vec![contribution_input],
        vec![owner_sk],
        Vec::new(),
        Vec::new(),
    );
    parent_hash = submit_accepted(&node.client, &mut store, &b9).await;
    let b9_info = node.client.get_node_info().await.unwrap();
    assert_eq!(b9_info.locked_supply, "970000");
    assert_eq!(b9_info.outside_pool, "30000");
    assert_eq!(b9_info.historical_available_supply, "50000");
    let latest = node.client.get_latest_block().await.unwrap();
    assert_eq!(latest.ordinary_mining_inputs, "15000");
    assert_eq!(latest.fees, "0");
    assert_eq!(latest.net_replenishment, "15000");

    // B10: release 20,000 again -> Appendix A lifecycle final metrics.
    let b10 = template_block(
        &profile,
        &store,
        parent_hash,
        &miner_sk,
        mask16,
        950_000,
        Vec::new(),
        Vec::new(),
        vec![Output::new_v1(20_000, &owner_pk, &[0x05; 32])],
        Vec::new(),
    );
    let _ = submit_accepted(&node.client, &mut store, &b10).await;
    let final_info = node.client.get_node_info().await.unwrap();
    assert_eq!(final_info.locked_supply, "950000");
    assert_eq!(final_info.outside_pool, "50000");
    assert_eq!(final_info.historical_available_supply, "70000");
    let latest = node.client.get_latest_block().await.unwrap();
    assert_eq!(latest.net_issuance, "20000");
    assert_eq!(latest.net_replenishment, "0");
}

async fn submit_accepted(client: &RpcClient, store: &mut BodyStore, block: &Block) -> Hash {
    let accepted = client.submit_block(block.clone()).await.unwrap();
    assert_eq!(accepted.status, BlockSubmissionStatus::Accepted);
    assert!(accepted.canonical);
    store.insert(block)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_admission_enforces_sponsorship_fixtures() {
    let requested_mask = bits_mask(4);
    let profile = custom_profile(
        "helm-revised-sponsor-v1",
        1_000_000,
        requested_mask,
        16,
        2,
        100_000,
        3,
        4,
    );
    let network = format!("helm-revised-sponsor-{}", std::process::id());
    let (node, _dir) = start_node(profile.clone(), &network, 13).await;
    let miner_sk = [41u8; 32];
    let miner_pk = pk(&miner_sk);
    let mut store = BodyStore::new(&profile);

    let exact_script = exact_mask_script();
    let pool_script = pool_balance_script();
    let pool_target = 950_000u64;
    let b1 = template_block(
        &profile,
        &store,
        profile.genesis_hash,
        &miner_sk,
        requested_mask,
        950_000,
        Vec::new(),
        Vec::new(),
        vec![
            Output::new_v2_with_commitment(7, &exact_script, &requested_mask),
            Output::new_v2_with_commitment(7, &pool_script, &pool_commitment(pool_target)),
            Output::new_v1(49_986, &miner_pk, &[0x66; 32]),
        ],
        Vec::new(),
    );
    let accepted = node.client.submit_block(b1.clone()).await.unwrap();
    assert!(accepted.canonical);
    store.insert(&b1);
    let b1_tx_hash = b1.transactions[0].hash();
    let exact_offer_id = OutputId::new(b1_tx_hash, 1);
    let pool_offer_id = OutputId::new(b1_tx_hash, 2);
    let before = snapshot(&node.client).await;
    assert_eq!(before.0.locked_supply, "950000");
    assert_eq!(before.0.outside_pool, "50000");

    let view = helm_core::ReplayView::from_ledger(&store, &profile, &b1.header().hash()).unwrap();
    let make = |ordinary_inputs: Vec<Input>, next_mask: Hash, next_pool_amount: u64| {
        let input_total = ordinary_inputs.len() as u64 * 7;
        let payout = 950_000u64 + input_total - next_pool_amount;
        miner::prepare_mining_template(
            &view,
            &profile,
            &miner_sk,
            miner::MiningTemplateRequest {
                parent_hash: b1.header().hash(),
                next_mask,
                next_pool_amount,
                ordinary_inputs,
                extra_signing_keys: Vec::new(),
                payout_outputs: vec![Output::new_v1(payout, &miner_pk, &[0; 32])],
                extra_transactions: Vec::new(),
            },
        )
    };

    // Different equal-Difficulty Mask is rejected by the exact-Mask Script.
    let alt_mask = alternate_equal_mask(&requested_mask);
    let err = make(
        vec![sponsor_script_input(exact_offer_id)],
        alt_mask,
        pool_target,
    )
    .err()
    .unwrap();
    assert!(matches!(err, miner::TemplateError::InvalidTransaction(_)));
    // A request outside consensus Mask increase bounds is rejected.
    let err = make(
        vec![sponsor_script_input(exact_offer_id)],
        bits_mask(7),
        pool_target,
    )
    .err()
    .unwrap();
    assert_eq!(err, miner::TemplateError::MaskBounds);
    // Pool-balance offer rejects 949,999 and 950,001.
    for bad_pool in [pool_target - 1, pool_target + 1] {
        let err = make(
            vec![sponsor_script_input(pool_offer_id)],
            requested_mask,
            bad_pool,
        )
        .err()
        .unwrap();
        assert!(matches!(err, miner::TemplateError::InvalidTransaction(_)));
    }
    assert_same_state(&before, &snapshot(&node.client).await);

    // Compatible exact-Mask and pool-balance offers are claimed together and
    // admitted by the node. Split the 14-unit remainder to create a fresh
    // unclaimed offer for the next Block.
    let prepared = make(
        vec![
            sponsor_script_input(exact_offer_id),
            sponsor_script_input(pool_offer_id),
        ],
        requested_mask,
        pool_target,
    )
    .unwrap();
    let nonce = miner::find_template_nonce(&prepared, 0..2_000_000).unwrap();
    let b2 = miner::finalize_template_block(prepared, nonce, &b1.header().hash()).unwrap();
    let b2_output0 = b2.transactions[0].outputs[0];
    assert_eq!(b2_output0.amount(), pool_target);
    assert_eq!(b2.transactions[0].inputs.len(), 3);
    let accepted = node.client.submit_block(b2.clone()).await.unwrap();
    assert!(accepted.canonical);
    store.insert(&b2);
    let after_b2 = snapshot(&node.client).await;
    assert_eq!(after_b2.0.cumulative_work, "32");
    assert_eq!(after_b2.0.locked_supply, "950000");
    assert_eq!(after_b2.0.outside_pool, "50000");
    let b2_summary = node.client.get_latest_block().await.unwrap();
    assert_eq!(b2_summary.ordinary_mining_inputs, "14");
    assert_eq!(b2_summary.fees, "0");
    assert_eq!(b2_summary.net_issuance, "0");

    // Both offers are spent from the canonical UTXO set.
    let outputs = node
        .client
        .get_outputs(Query::TransactionID(b1_tx_hash))
        .await
        .unwrap();
    let ids: HashSet<OutputId> = outputs.iter().map(|entry| entry.id).collect();
    assert!(!ids.contains(&exact_offer_id));
    assert!(!ids.contains(&pool_offer_id));

    // A Version 1 Output 0 candidate is rejected with no state change.
    let mut v1_lead = b2.clone();
    v1_lead.transactions[0].outputs[0] = Output::new_v1(pool_target, &miner_pk, &requested_mask);
    assert!(node.client.submit_block(v1_lead).await.is_err());
    assert_same_state(&after_b2, &snapshot(&node.client).await);

    // An unclaimed offer remains unspent when a later Block omits it.
    let offer = Output::new_v2_with_commitment(7, &exact_script, &requested_mask);
    let b3 = template_block(
        &profile,
        &store,
        b2.header().hash(),
        &miner_sk,
        requested_mask,
        pool_target - 7,
        Vec::new(),
        Vec::new(),
        vec![offer],
        Vec::new(),
    );
    let accepted = node.client.submit_block(b3.clone()).await.unwrap();
    assert!(accepted.canonical);
    store.insert(&b3);
    let b3_tx_hash = b3.transactions[0].hash();
    let unclaimed_id = OutputId::new(b3_tx_hash, 1);
    let outputs = node
        .client
        .get_outputs(Query::TransactionID(b3_tx_hash))
        .await
        .unwrap();
    assert!(outputs.iter().any(|entry| entry.id == unclaimed_id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_fork_choice_paths_tie_opposite_order_extension_and_shorter_winner() {
    let profile = custom_profile(
        "helm-revised-fork-v1",
        100_000,
        bits_mask(1),
        3,
        1,
        10_000,
        3,
        4,
    );
    let network = format!("helm-revised-fork-{}", std::process::id());
    let (a, _a_dir) = start_node(profile.clone(), &network, 14).await;
    let (b, _b_dir) = start_node(profile.clone(), &network, 15).await;
    let (c, _c_dir) = start_node(profile.clone(), &network, 16).await;
    let miner_sk = [51u8; 32];
    let mut store = BodyStore::new(&profile);

    let a1 = template_block(
        &profile,
        &store,
        profile.genesis_hash,
        &miner_sk,
        bits_mask(2),
        100_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store.insert(&a1);
    let a2 = template_block(
        &profile,
        &store,
        a1.header().hash(),
        &miner_sk,
        bits_mask(2),
        100_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store.insert(&a2);

    let b1 = template_block(
        &profile,
        &store,
        profile.genesis_hash,
        &miner_sk,
        bits_mask(1),
        100_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store.insert(&b1);
    let b2 = template_block(
        &profile,
        &store,
        b1.header().hash(),
        &miner_sk,
        bits_mask(1),
        100_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store.insert(&b2);
    let b3 = template_block(
        &profile,
        &store,
        b2.header().hash(),
        &miner_sk,
        bits_mask(1),
        100_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store.insert(&b3);
    let a3 = template_block(
        &profile,
        &store,
        a2.header().hash(),
        &miner_sk,
        bits_mask(1),
        100_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store.insert(&a3);

    // Node A gets [1,2] and retains [1,1,1] at equal work.
    for block in [&a1, &a2] {
        let outcome = a.client.submit_block(block.clone()).await.unwrap();
        assert!(outcome.canonical);
    }
    assert_eq!(a.client.get_node_info().await.unwrap().cumulative_work, "6");
    for block in [&b1, &b2, &b3] {
        let outcome = a.client.submit_block(block.clone()).await.unwrap();
        assert_eq!(outcome.status, BlockSubmissionStatus::Accepted);
        assert!(!outcome.canonical);
    }
    assert_eq!(
        a.client.get_node_info().await.unwrap().tip_hash,
        a2.header().hash()
    );
    assert_eq!(a.client.get_node_info().await.unwrap().cumulative_work, "6");

    // Node B in opposite order keeps [1,1,1].
    for block in [&b1, &b2, &b3] {
        assert!(
            b.client
                .submit_block(block.clone())
                .await
                .unwrap()
                .canonical
        );
    }
    for block in [&a1, &a2] {
        let outcome = b.client.submit_block(block.clone()).await.unwrap();
        assert!(!outcome.canonical);
    }
    assert_eq!(
        b.client.get_node_info().await.unwrap().tip_hash,
        b3.header().hash()
    );
    assert_eq!(b.client.get_node_info().await.unwrap().cumulative_work, "6");

    // Extend [1,2] to strictly greater work; both nodes converge.
    let extended = a.client.submit_block(a3.clone()).await.unwrap();
    assert!(extended.canonical);
    assert_eq!(
        a.client.get_node_info().await.unwrap().cumulative_work,
        "10"
    );
    let switched = b.client.submit_block(a3.clone()).await.unwrap();
    assert!(switched.canonical);
    assert_eq!(switched.tip_hash, a3.header().hash());
    for node in [&a, &b] {
        let info = node.client.get_node_info().await.unwrap();
        assert_eq!(info.tip_hash, a3.header().hash());
        assert_eq!(info.tip_height, 3);
        assert_eq!(info.cumulative_work, "10");
        assert_eq!(info.tip_solved_difficulty, 2);
        assert_eq!(info.locked_supply, "100000");
    }

    // Shorter [1,2] beats longer [1,0,0]: 6 work > 4 work.
    let d1 = template_block(
        &profile,
        &store,
        profile.genesis_hash,
        &miner_sk,
        bits_mask(2),
        100_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store.insert(&d1);
    let d2 = template_block(
        &profile,
        &store,
        d1.header().hash(),
        &miner_sk,
        bits_mask(1),
        100_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store.insert(&d2);
    let e1 = template_block(
        &profile,
        &store,
        profile.genesis_hash,
        &miner_sk,
        [0u8; 32],
        100_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store.insert(&e1);
    let e2 = template_block(
        &profile,
        &store,
        e1.header().hash(),
        &miner_sk,
        [0u8; 32],
        100_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store.insert(&e2);
    let e3 = template_block(
        &profile,
        &store,
        e2.header().hash(),
        &miner_sk,
        [0u8; 32],
        100_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    store.insert(&e3);
    for block in [&e1, &e2, &e3] {
        assert!(
            c.client
                .submit_block(block.clone())
                .await
                .unwrap()
                .canonical
        );
    }
    assert_eq!(c.client.get_node_info().await.unwrap().cumulative_work, "4");
    assert_eq!(c.client.get_node_info().await.unwrap().tip_height, 3);
    assert!(
        c.client.submit_block(d1.clone()).await.unwrap().status == BlockSubmissionStatus::Accepted
    );
    assert!(!c.client.submit_block(d1).await.unwrap().canonical);
    let switched = c.client.submit_block(d2.clone()).await.unwrap();
    assert!(switched.canonical);
    assert_eq!(switched.tip_hash, d2.header().hash());
    let info = c.client.get_node_info().await.unwrap();
    assert_eq!(info.cumulative_work, "6");
    assert_eq!(info.tip_height, 2);

    // Invalid branch cannot win or mutate state.
    let before = snapshot(&c.client).await;
    let e4 = template_block(
        &profile,
        &store,
        e3.header().hash(),
        &miner_sk,
        [0u8; 32],
        100_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let mut invalid = e4;
    invalid.transactions[0].inputs[0].set_signature([7u8; 64]);
    assert!(c.client.submit_block(invalid).await.is_err());
    assert_same_state(&before, &snapshot(&c.client).await);
}

fn branch_script() -> Hash {
    let mut script = Vec::new();
    script.push(OP_PUSH_SUPPLY);
    script.push(OP_PUSH_U32);
    script.extend_from_slice(&3_000u32.to_le_bytes());
    script.extend_from_slice(&[OP_EQUAL, OP_VERIFY]);
    script.push(OP_SELF_SUPPLY);
    script.push(OP_PUSH_U32);
    script.extend_from_slice(&3_000u32.to_le_bytes());
    script.extend_from_slice(&[OP_EQUAL, OP_VERIFY]);
    script.push(OP_PUSH_HEIGHT);
    script.extend_from_slice(&[OP_PUSH_BYTE, 1, OP_EQUAL, OP_VERIFY]);
    script.push(OP_SELF_HEIGHT);
    script.extend_from_slice(&[OP_PUSH_BYTE, 1, OP_EQUAL, OP_VERIFY, OP_RETURN]);
    script.resize(32, OP_FALSE);
    script.try_into().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_branch_switch_scripts_mempool_replay_and_restart() {
    let profile = custom_profile(
        "helm-revised-branch-v1",
        100_000,
        bits_mask(1),
        3,
        1,
        100_000,
        3,
        4,
    );
    let network = format!("helm-revised-branch-{}", std::process::id());
    let dir = tempfile::tempdir().unwrap();
    let node = start_node_at(profile.clone(), &network, 17, dir.path()).await;
    let miner_sk = [61u8; 32];
    let miner_pk = pk(&miner_sk);
    let owner_sk = [62u8; 32];
    let owner_pk = pk(&owner_sk);
    let recipient_pk = pk(&[63u8; 32]);
    let mut store = BodyStore::new(&profile);

    let script = branch_script();
    let b1 = template_block(
        &profile,
        &store,
        profile.genesis_hash,
        &miner_sk,
        bits_mask(1),
        97_000,
        Vec::new(),
        Vec::new(),
        vec![
            Output::new_v2_with_commitment(1_000, &script, &[0x33; 32]),
            Output::new_v1(1_000, &miner_pk, &[0x44; 32]),
            Output::new_v1(1_000, &owner_pk, &[0x55; 32]),
        ],
        Vec::new(),
    );
    assert!(
        node.client
            .submit_block(b1.clone())
            .await
            .unwrap()
            .canonical
    );
    store.insert(&b1);
    let b1_tx = b1.transactions[0].hash();
    let script_id = OutputId::new(b1_tx, 1);
    let miner_id = OutputId::new(b1_tx, 2);
    let owner_id = OutputId::new(b1_tx, 3);

    // Branch X spends the branch-sensitive Script Output under B1 context.
    let spend_script = Transaction::new(
        vec![
            Input::builder()
                .with_output_id(script_id)
                .with_public_key([1; 32])
                .build()
                .unwrap(),
        ],
        vec![Output::new_v1(500, &recipient_pk, &[0x66; 32])],
    );
    let x_recipient_id = OutputId::new(spend_script.hash(), 0);
    let x1 = template_block(
        &profile,
        &store,
        b1.header().hash(),
        &miner_sk,
        bits_mask(1),
        97_000,
        Vec::new(),
        Vec::new(),
        vec![Output::new_v1(500, &miner_pk, &[0x77; 32])],
        vec![spend_script.clone()],
    );
    assert!(
        node.client
            .submit_block(x1.clone())
            .await
            .unwrap()
            .canonical
    );
    store.insert(&x1);
    let x1_tx_hash = spend_script.hash();
    let x1_hash = x1.header().hash();

    // Pending Transactions: one only valid on X, one conflicting with Y1,
    // and one valid on both branches.
    let pending_r = signed_tx(
        &[63u8; 32],
        x_recipient_id,
        vec![Output::new_v1(400, &owner_pk, &[0x81; 32])],
    );
    let pending_m = signed_tx(
        &miner_sk,
        miner_id,
        vec![Output::new_v1(900, &owner_pk, &[0x82; 32])],
    );
    let pending_u = signed_tx(
        &owner_sk,
        owner_id,
        vec![Output::new_v1(900, &owner_pk, &[0x83; 32])],
    );
    for tx in [&pending_r, &pending_m, &pending_u] {
        node.client.broadcast_transaction(tx.clone()).await.unwrap();
    }
    assert_eq!(node.client.get_mempool().await.unwrap().len(), 3);

    // Branch Y1 spends the miner output and announces Difficulty 2.
    let spend_miner = signed_tx(
        &miner_sk,
        miner_id,
        vec![Output::new_v1(900, &recipient_pk, &[0x91; 32])],
    );
    let y1_tx_hash = spend_miner.hash();
    let y1 = template_block(
        &profile,
        &store,
        b1.header().hash(),
        &miner_sk,
        bits_mask(2),
        97_000,
        Vec::new(),
        Vec::new(),
        vec![Output::new_v1(100, &miner_pk, &[0x92; 32])],
        vec![spend_miner],
    );
    let retained = node.client.submit_block(y1.clone()).await.unwrap();
    assert_eq!(retained.status, BlockSubmissionStatus::Accepted);
    assert!(!retained.canonical);
    store.insert(&y1);

    // A signed candidate spending the Script Output on Y1 fails because the
    // branch context is Height 2, even though the node's local Tip is X.
    let view_y1 =
        helm_core::ReplayView::from_ledger(&store, &profile, &y1.header().hash()).unwrap();
    let bad_tx = Transaction::new(
        vec![
            Input::builder()
                .with_output_id(script_id)
                .with_public_key([1; 32])
                .build()
                .unwrap(),
        ],
        vec![Output::new_v1(500, &recipient_pk, &[0x93; 32])],
    );
    let y1_lead = OutputId::new(y1.transactions[0].hash(), 0);
    let bad_candidate = raw_signed_block(
        y1.header().hash(),
        bits_mask(2),
        y1_lead,
        &miner_sk,
        vec![Output::new_v0(97_000, &bits_mask(2), &[0; 32])],
        vec![bad_tx],
    );
    let before_bad = snapshot(&node.client).await;
    let err = node
        .client
        .submit_block(bad_candidate.clone())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("Execution error"), "{err}");
    assert_same_state(&before_bad, &snapshot(&node.client).await);
    assert!(view_y1.metadata().height == 2);

    // A second node whose local Tip is Y1 returns the same verdict for the
    // same candidate while its own Tip is untouched.
    let dir2 = tempfile::tempdir().unwrap();
    let node2 = start_node_at(profile.clone(), &network, 18, dir2.path()).await;
    let gview =
        helm_core::ReplayView::from_ledger(&store, &profile, &profile.genesis_hash).unwrap();
    assert!(gview.metadata().height == 0);
    assert!(
        node2
            .client
            .submit_block(b1.clone())
            .await
            .unwrap()
            .canonical
    );
    assert!(
        node2
            .client
            .submit_block(y1.clone())
            .await
            .unwrap()
            .canonical
    );
    let before2 = snapshot(&node2.client).await;
    let err2 = node2
        .client
        .submit_block(bad_candidate)
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(err2, err);
    assert_same_state(&before2, &snapshot(&node2.client).await);
    assert_eq!(before2.0.tip_hash, y1.header().hash());
    assert_eq!(before2.0.cumulative_work, "4");

    // Extend Y with Difficulty 2 -> 8 cumulative work, strictly heavier than X.
    let y2 = template_block(
        &profile,
        &store,
        y1.header().hash(),
        &miner_sk,
        bits_mask(2),
        97_000,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let y2_hash = y2.header().hash();
    let switched = node.client.submit_block(y2.clone()).await.unwrap();
    assert!(switched.canonical);
    assert_eq!(switched.tip_hash, y2_hash);
    store.insert(&y2);
    let info = node.client.get_node_info().await.unwrap();
    assert_eq!(info.tip_height, 3);
    assert_eq!(info.tip_hash, y2_hash);
    assert_eq!(info.cumulative_work, "8");
    assert_eq!(info.tip_solved_difficulty, 2);
    assert_eq!(info.tip_announced_difficulty, 2);
    assert_eq!(info.locked_supply, "97000");
    assert_eq!(info.outside_pool, "3000");
    assert_eq!(info.historical_available_supply, "3000");

    let x_settlement = node
        .client
        .get_transaction_settlement(x1_tx_hash)
        .await
        .unwrap();
    assert!(!x_settlement.canonical);
    assert_eq!(x_settlement.block_hash, Some(x1_hash));
    assert_eq!(x_settlement.confirmations, 0);
    assert_eq!(x_settlement.credited_work, "0");
    let y_settlement = node
        .client
        .get_transaction_settlement(y1_tx_hash)
        .await
        .unwrap();
    assert!(y_settlement.canonical);
    assert_eq!(y_settlement.confirmations, 2);
    assert_eq!(y_settlement.credited_work, "6");

    // Mempool revalidated: conflict/shared-branch-invalid txs evicted, the
    // common-branch transaction survives.
    let mempool = node.client.get_mempool().await.unwrap();
    let hashes: HashSet<TransactionHash> = mempool
        .iter()
        .map(|entry| entry.transaction.hash())
        .collect();
    assert_eq!(hashes, HashSet::from([pending_u.hash()]));

    // Canonical UTXO set exposes S and U on Y, drops the spent miner output
    // and the orphaned X recipient output.
    let outputs = node
        .client
        .get_outputs(Query::TransactionID(b1_tx))
        .await
        .unwrap();
    let ids: HashSet<OutputId> = outputs.iter().map(|entry| entry.id).collect();
    assert!(ids.contains(&script_id));
    assert!(ids.contains(&owner_id));
    assert!(!ids.contains(&miner_id));
    let r_outputs = node
        .client
        .get_outputs(Query::TransactionID(x_recipient_id.tx_hash))
        .await
        .unwrap();
    assert!(r_outputs.is_empty());

    // Reopen the same storage; canonical views match clean replay and restart.
    node.stop().await;
    let restarted = start_node_at(profile.clone(), &network, 17, dir.path()).await;
    let restarted_info = restarted.client.get_node_info().await.unwrap();
    assert_eq!(restarted_info.tip_hash, info.tip_hash);
    assert_eq!(restarted_info.tip_height, info.tip_height);
    assert_eq!(restarted_info.cumulative_work, info.cumulative_work);
    assert_eq!(restarted_info.locked_supply, info.locked_supply);
    assert_eq!(restarted_info.outside_pool, info.outside_pool);
    assert_eq!(
        restarted_info.historical_available_supply,
        info.historical_available_supply
    );
    let restarted_x = restarted
        .client
        .get_transaction_settlement(x1_tx_hash)
        .await
        .unwrap();
    assert!(!restarted_x.canonical);
    assert_eq!(restarted_x.confirmations, 0);
    assert_eq!(restarted_x.credited_work, "0");
    let body = restarted.client.get_block_body(y2_hash).await.unwrap();
    assert_eq!(body, y2);
    let restarted_outputs = restarted
        .client
        .get_outputs(Query::TransactionID(b1_tx))
        .await
        .unwrap();
    let restarted_ids: HashSet<OutputId> = restarted_outputs.iter().map(|entry| entry.id).collect();
    assert_eq!(restarted_ids, ids);
    assert!(restarted.client.get_mempool().await.unwrap().is_empty());

    restarted.stop().await;
    node2.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_startup_profile_storage_and_cross_profile_peer_data() {
    let temp = tempfile::tempdir().unwrap();

    // Real node process rejects the removed legacy profile selection.
    let mut command = Command::new(env!("CARGO_BIN_EXE_helm"));
    command
        .current_dir(temp.path())
        .env_clear()
        .env("HELM_INDEX_DB_PATH", temp.path().join("legacy.db"))
        .env("HELM_BLOCK_FILE", temp.path().join("legacy.dat"))
        .env("HELM_NETWORK_NAME", "helm-revised-legacy-reject")
        .env("HELM_NETWORK_PROFILE", "legacy")
        .env("HELM_SECRET_KEY", hex::encode([1u8; 32]))
        .env("HELM_API_PORT", free_port().to_string());
    let output = run_node_expect_failure(&mut command);
    assert!(!output.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("legacy profile is not supported"), "{text}");

    // Mismatched revised storage fails with actionable fresh-path guidance.
    let profile = NetworkProfile::pilot();
    let db_path = temp.path().join("mismatch.db");
    let mut db = RedbIndexer::open_experimental(&db_path, &profile).unwrap();
    db.add_block(&profile.genesis_block()).unwrap();
    drop(db);
    let alternate = custom_profile(
        "helm-revised-alternate-storage-v1",
        1_000_000,
        bits_mask(4),
        16,
        1,
        100_000,
        61,
        64,
    );
    let profile_path = temp.path().join("alternate.json");
    fs::write(&profile_path, alternate.to_json_pretty().unwrap()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_helm"));
    command
        .current_dir(temp.path())
        .env_clear()
        .env("HELM_INDEX_DB_PATH", &db_path)
        .env("HELM_BLOCK_FILE", temp.path().join("mismatch.dat"))
        .env("HELM_NETWORK_NAME", "helm-revised-storage-reject")
        .env(
            "HELM_NETWORK_PROFILE",
            format!("file:{}", profile_path.display()),
        )
        .env("HELM_SECRET_KEY", hex::encode([2u8; 32]))
        .env("HELM_API_PORT", free_port().to_string());
    let output = run_node_expect_failure(&mut command);
    assert!(!output.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("storage_profile_mismatch"), "{text}");
    assert!(text.contains("fresh storage"), "{text}");

    // Replay rejects unsupported Block Versions before any effect.
    let mut store = BodyStore::new(&profile);
    let mut unsupported = profile.genesis_block();
    unsupported.version = Version::TWO;
    unsupported.prev_block_hash = profile.genesis_hash;
    let unsupported_hash = unsupported.header().hash();
    store.blocks.insert(unsupported_hash, unsupported);
    let err = helm_core::ReplayView::from_ledger(&store, &profile, &unsupported_hash).unwrap_err();
    assert!(matches!(
        err,
        BranchViewError::InvalidBlock(helm_core::BlockError::UnsupportedBlockVersion(2))
    ));

    // Two real nodes on different profiles ignore each other's peer data even
    // when explicitly dialled under the same network name.
    let network = format!("helm-revised-cross-profile-{}", std::process::id());
    let (node_a, _dir_a) = start_node(profile.clone(), &network, 19).await;
    let other_profile = custom_profile(
        "helm-revised-other-peer-v1",
        1_000_000,
        bits_mask(4),
        16,
        1,
        100_000,
        61,
        64,
    );
    let (node_b, _dir_b) = start_node(other_profile.clone(), &network, 20).await;
    node_b
        .client
        .dial(format!("/ip4/127.0.0.1/tcp/{}", node_a.port))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let a_peers = node_a.client.get_node_info().await.unwrap().peers;
        let b_peers = node_b.client.get_node_info().await.unwrap().peers;
        if !a_peers.is_empty() && !b_peers.is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for cross-profile dial"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let mut store = BodyStore::new(&profile);
    let block1 = template_block(
        &profile,
        &store,
        profile.genesis_hash,
        &[71u8; 32],
        bits_mask(4),
        999_000,
        Vec::new(),
        Vec::new(),
        vec![Output::new_v1(1_000, &pk(&[72u8; 32]), &[0; 32])],
        Vec::new(),
    );
    store.insert(&block1);
    assert!(node_a.client.submit_block(block1).await.unwrap().canonical);
    // Wait beyond the node's 5-second periodic ChainTip exchange so the
    // cross-profile rejection path is actually exercised before asserting.
    tokio::time::sleep(std::time::Duration::from_millis(5_500)).await;
    let b_info = node_b.client.get_node_info().await.unwrap();
    assert_eq!(b_info.tip_hash, other_profile.genesis_hash);
    assert_eq!(b_info.cumulative_work, "0");
    assert_eq!(b_info.network_id, hex::encode(other_profile.network_id));

    node_a.stop().await;
    node_b.stop().await;
}
