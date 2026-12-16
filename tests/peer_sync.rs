//! Real peer-path synchronization tests for the revised protocol.

use const_hex as hex;
use helm_core::{
    Block, Hash, Input, NetworkProfile, Output, OutputId, SecretKey, Transaction, Version,
    ledger::{Indexer, Query},
    matches_mask,
    miner::mining_solution,
    sighash,
};
use helm_db::{FileStore, RedbIndexer};
use helm_net::{
    Config, HelmNode, RpcClient,
    mempool::{MempoolConfig, SimpleMempool},
    protocol::BlockSubmissionStatus,
};
use std::{net::TcpListener, path::PathBuf, time::Duration};
use tempfile::TempDir;
use tokio::{sync::oneshot, task::JoinHandle};

struct RunningNode {
    client: RpcClient,
    task: JoinHandle<()>,
    port: u16,
    dir: TempDir,
}

impl RunningNode {
    async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
        drop(self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .map(|addr| addr.port())
        .expect("reserve a local port")
}

async fn start_node(
    profile: NetworkProfile,
    network_name: &str,
    seed: u8,
    mdns_enabled: bool,
    peer_discovery_explicit: bool,
) -> RunningNode {
    let dir = tempfile::tempdir().expect("create node directory");
    let port = free_port();
    let db_path: PathBuf = dir.path().join("index.db");
    let block_path = dir.path().join("blocks.dat");
    let indexer = RedbIndexer::open_experimental(&db_path, &profile).unwrap();
    let mut indexer = indexer
        .with_scanner(|_| true)
        .with_fs(FileStore::new(&block_path).unwrap());
    indexer.reconcile().unwrap();
    indexer.add_block(&profile.genesis_block()).unwrap();

    let config = Config {
        p2p_port: Some(port),
        secret_key: [seed; 32],
        gossip_namespace: Some(network_name.to_owned()),
        mdns_enabled,
        peer_discovery_explicit,
        ..Config::default()
    };
    let node = HelmNode::new(
        config,
        profile,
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
    let client = rx.await.expect("node callback ran");
    client.get_node_info().await.expect("node ready");
    RunningNode {
        client,
        task,
        port,
        dir,
    }
}

async fn wait_until_tip(client: &RpcClient, expected: Hash, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if client.get_node_info().await.unwrap().tip_hash == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for tip {}",
            hex::encode(expected)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_until_peers(a: &RpcClient, b: &RpcClient, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let a_info = a.get_node_info().await.unwrap();
        let b_info = b.get_node_info().await.unwrap();
        if !a_info.peers.is_empty() && !b_info.peers.is_empty() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for explicit peer connection"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn test_mask(difficulty: u8) -> Hash {
    let mut mask = [0u8; 32];
    if difficulty > 0 {
        mask[0] = (1u16.checked_shl(difficulty as u32).unwrap_or(0) - 1) as u8;
    }
    mask
}

#[allow(clippy::too_many_arguments)]
fn test_block(
    parent_hash: Hash,
    parent_mask: Hash,
    lead_id: OutputId,
    lead_sk: &SecretKey,
    next_supply: u64,
    next_mask: Hash,
    payouts: Vec<Output>,
    extra_txs: Vec<Transaction>,
) -> Block {
    let miner_pk = helm_core::keypair(lead_sk).verifying_key().to_bytes();
    let mut outputs = vec![Output::new_v0(next_supply, &next_mask, &[0; 32])];
    outputs.extend(payouts);
    let digest = sighash([&lead_id], outputs.iter());
    let input = Input::builder()
        .with_output_id(lead_id)
        .sign(lead_sk, digest)
        .build()
        .unwrap();
    let mut transactions = vec![Transaction::new(vec![input], outputs)];
    transactions.extend(extra_txs);
    let mut block = Block::new(Version::ONE, parent_hash);
    block.transactions = transactions;
    let root = block.mining_root();
    let nonce = (0u64..2_000_000)
        .find_map(|attempt| {
            let mut nonce = [0u8; 32];
            nonce[..8].copy_from_slice(&attempt.to_be_bytes());
            let solution = mining_solution(&parent_hash, &miner_pk, &root, &nonce);
            matches_mask(&parent_mask, &solution).then_some(nonce)
        })
        .expect("test nonce");
    block.transactions[0].outputs[0] = Output::new_v0(next_supply, &next_mask, &nonce);
    let digest = sighash([&lead_id], block.transactions[0].outputs.iter());
    block.transactions[0].inputs[0] = Input::builder()
        .with_output_id(lead_id)
        .sign(lead_sk, digest)
        .build()
        .unwrap();
    block
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peers_sync_competing_branches_and_isolate_explicit_runs() {
    let profile = NetworkProfile::pilot();
    let network_name = format!("helm-peer-sync-{}", std::process::id());
    let a = start_node(profile.clone(), &network_name, 41, false, true).await;
    let b = start_node(profile.clone(), &network_name, 42, false, true).await;
    let c = start_node(profile.clone(), &network_name, 43, false, true).await;
    let port_a = a.port;

    let genesis = profile.genesis_block();
    let genesis_lead = OutputId::new(genesis.transactions[0].hash(), 0);
    let mask4 = test_mask(4);
    let mask6 = test_mask(6);
    let x_sk = [51u8; 32];
    let x_pk = helm_core::keypair(&x_sk).verifying_key().to_bytes();
    let y_sk = [52u8; 32];
    let y_pk = helm_core::keypair(&y_sk).verifying_key().to_bytes();

    // Two equal-work branches built independently before the peers connect.
    let x1 = test_block(
        profile.genesis_hash(),
        profile.parameters().initial_mask,
        genesis_lead,
        &x_sk,
        999_000,
        mask6,
        vec![Output::new_v1(1_000, &x_pk, &[0x11; 32])],
        vec![],
    );
    let y1 = test_block(
        profile.genesis_hash(),
        profile.parameters().initial_mask,
        genesis_lead,
        &y_sk,
        998_000,
        mask4,
        vec![Output::new_v1(2_000, &y_pk, &[0x22; 32])],
        vec![],
    );
    let x1_hash = x1.header().hash();
    let y1_hash = y1.header().hash();
    assert_ne!(x1_hash, y1_hash);

    let submitted = a.client.submit_block(x1.clone()).await.unwrap();
    assert_eq!(submitted.status, BlockSubmissionStatus::Accepted);
    assert!(submitted.canonical);
    assert_eq!(submitted.tip_hash, x1_hash);
    let submitted = b.client.submit_block(y1.clone()).await.unwrap();
    assert_eq!(submitted.tip_hash, y1_hash);
    assert_eq!(
        a.client.get_node_info().await.unwrap().cumulative_work,
        "16"
    );
    assert_eq!(
        b.client.get_node_info().await.unwrap().cumulative_work,
        "16"
    );

    // Explicit dial only; mDNS is disabled on every node.
    b.client
        .dial(format!("/ip4/127.0.0.1/tcp/{port_a}"))
        .await
        .unwrap();
    wait_until_peers(&a.client, &b.client, Duration::from_secs(10)).await;

    // Give the periodic ChainTip exchange time to observe equal work. Neither
    // local Tip may be replaced by the competing equal-work branch.
    tokio::time::sleep(Duration::from_millis(5_500)).await;
    assert_eq!(a.client.get_node_info().await.unwrap().tip_hash, x1_hash);
    assert_eq!(b.client.get_node_info().await.unwrap().tip_hash, y1_hash);

    // The unrelated node c shares profile and network name but is not dialled:
    // explicit discovery/mDNS-off isolation keeps it disconnected and at genesis.
    let c_info = c.client.get_node_info().await.unwrap();
    assert!(c_info.peers.is_empty(), "unrelated explicit run connected");
    assert_eq!(c_info.tip_hash, profile.genesis_hash());

    // Extend branch A. B has not seen x1, so it must fetch the missing parent
    // (via out-of-order gossip or the ChainTip sync path) before adopting x2.
    let x1_lead = OutputId::new(x1.transactions[0].hash(), 0);
    let x2 = test_block(
        x1_hash,
        mask6,
        x1_lead,
        &x_sk,
        998_000,
        mask6,
        vec![Output::new_v1(1_000, &x_pk, &[0x33; 32])],
        vec![],
    );
    let x2_hash = x2.header().hash();
    let submitted = a.client.submit_block(x2.clone()).await.unwrap();
    assert_eq!(submitted.tip_hash, x2_hash);
    assert!(submitted.canonical);
    assert_eq!(
        a.client.get_node_info().await.unwrap().cumulative_work,
        "80"
    );

    wait_until_tip(&b.client, x2_hash, Duration::from_secs(15)).await;

    let a_info = a.client.get_node_info().await.unwrap();
    let b_info = b.client.get_node_info().await.unwrap();
    for info in [&a_info, &b_info] {
        assert_eq!(info.tip_hash, x2_hash);
        assert_eq!(info.tip_height, 2);
        assert_eq!(info.cumulative_work, "80");
        assert_eq!(info.tip_solved_difficulty, 6);
        assert_eq!(info.tip_announced_difficulty, 6);
        assert_eq!(info.locked_supply, "998000");
        assert_eq!(info.outside_pool, "2000");
        assert_eq!(info.historical_available_supply, "2000");
    }

    let mut tx_hashes = vec![
        x1.transactions[0].hash(),
        x2.transactions[0].hash(),
        y1.transactions[0].hash(),
    ];
    tx_hashes.sort();
    for tx_hash in tx_hashes {
        let mut a_outputs = a
            .client
            .get_outputs(Query::TransactionID(tx_hash))
            .await
            .unwrap();
        let mut b_outputs = b
            .client
            .get_outputs(Query::TransactionID(tx_hash))
            .await
            .unwrap();
        a_outputs.sort_by_key(|entry| entry.id);
        b_outputs.sort_by_key(|entry| entry.id);
        let a_view: Vec<_> = a_outputs
            .iter()
            .map(|entry| (entry.id, entry.output))
            .collect();
        let b_view: Vec<_> = b_outputs
            .iter()
            .map(|entry| (entry.id, entry.output))
            .collect();
        assert_eq!(a_view, b_view, "UTXO views differ for {tx_hash:?}");
    }

    // Duplicate delivery leaves the synchronized state unchanged.
    let duplicate = b.client.submit_block(x1.clone()).await.unwrap();
    assert_eq!(duplicate.status, BlockSubmissionStatus::Duplicate);
    let duplicate = b.client.submit_block(x2.clone()).await.unwrap();
    assert_eq!(duplicate.status, BlockSubmissionStatus::Duplicate);
    assert_eq!(b.client.get_node_info().await.unwrap().tip_hash, x2_hash);

    a.stop().await;
    b.stop().await;
    c.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equal_work_branches_in_opposite_delivery_orders_keep_local_tips() {
    let profile = NetworkProfile::pilot();
    let network_name = format!("helm-peer-equal-{}", std::process::id());
    let a = start_node(profile.clone(), &network_name, 71, false, true).await;
    let b = start_node(profile.clone(), &network_name, 72, false, true).await;
    let genesis = profile.genesis_block();
    let genesis_lead = OutputId::new(genesis.transactions[0].hash(), 0);
    let x_sk = [81u8; 32];
    let x_pk = helm_core::keypair(&x_sk).verifying_key().to_bytes();
    let y_sk = [82u8; 32];
    let y_pk = helm_core::keypair(&y_sk).verifying_key().to_bytes();
    let x1 = test_block(
        profile.genesis_hash(),
        profile.parameters().initial_mask,
        genesis_lead,
        &x_sk,
        999_000,
        profile.parameters().initial_mask,
        vec![Output::new_v1(1_000, &x_pk, &[0x11; 32])],
        vec![],
    );
    let y1 = test_block(
        profile.genesis_hash(),
        profile.parameters().initial_mask,
        genesis_lead,
        &y_sk,
        998_000,
        profile.parameters().initial_mask,
        vec![Output::new_v1(2_000, &y_pk, &[0x22; 32])],
        vec![],
    );
    let x_hash = x1.header().hash();
    let y_hash = y1.header().hash();

    assert_eq!(
        a.client.submit_block(x1.clone()).await.unwrap().tip_hash,
        x_hash
    );
    assert_eq!(
        b.client.submit_block(y1.clone()).await.unwrap().tip_hash,
        y_hash
    );
    // Deliver the competing equal-work branches in opposite orders.
    let retained = b.client.submit_block(x1).await.unwrap();
    assert_eq!(retained.status, BlockSubmissionStatus::Accepted);
    assert!(!retained.canonical);
    assert_eq!(retained.tip_hash, y_hash);
    let retained = a.client.submit_block(y1).await.unwrap();
    assert_eq!(retained.status, BlockSubmissionStatus::Accepted);
    assert!(!retained.canonical);
    assert_eq!(retained.tip_hash, x_hash);
    assert_eq!(a.client.get_node_info().await.unwrap().tip_hash, x_hash);
    assert_eq!(b.client.get_node_info().await.unwrap().tip_hash, y_hash);
    let duplicate = b
        .client
        .submit_block(test_block(
            profile.genesis_hash(),
            profile.parameters().initial_mask,
            genesis_lead,
            &x_sk,
            999_000,
            profile.parameters().initial_mask,
            vec![Output::new_v1(1_000, &x_pk, &[0x11; 32])],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(duplicate.status, BlockSubmissionStatus::Duplicate);
    assert_eq!(duplicate.tip_hash, y_hash);

    a.stop().await;
    b.stop().await;
}
