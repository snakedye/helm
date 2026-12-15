mod api;
mod indexer;

use helm_core::{
    Block, MAX_BLOCK_SIZE, Output, SecretKey, Transaction, Version, VirtualSize,
    ledger::{Indexer, Query},
    miner,
};
use helm_db::{FileStore, RedbIndexer};
use helm_net::{
    ApiConfig, Config, HelmNode, RpcClient, SyncHandle,
    mempool::{MempoolConfig, SimpleMempool, fee_rate_cmp},
    protocol::NodeStatus,
};
use indexer::NodeStore;
use rand::{TryRngCore, rngs::OsRng};
use std::{net::SocketAddr, time::Duration};
use tracing::{Level, debug, error, info};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(Level::INFO.as_str())),
        )
        .init();

    info!("HELM node starting...");

    // Create a config
    let config = Config::from_env()?;
    let profile = config.network_profile().cloned();
    if profile.is_some() && config.block_file_path().is_none() {
        return Err(
            "experimental_network_requires_block_store: HELM_BLOCK_FILE is required".into(),
        );
    }
    let public_key = config.public_key();

    // Create a ledger
    // Index every output, not just the node's own wallet. Address queries are
    // how wallets find their UTXOs; restricting the index to the node's key
    // makes those outputs invisible to clients.
    let indexer = match (&profile, config.index_db_path()) {
        (Some(profile), Some(path)) => RedbIndexer::open_experimental(path, profile)?,
        (Some(profile), None) => RedbIndexer::in_memory_experimental(profile)?,
        (None, Some(path)) => RedbIndexer::open_legacy(path)?,
        (None, None) => RedbIndexer::default(),
    };
    let mut indexer = indexer.with_scanner(|_| true);

    // Store the public key in the recovery table
    indexer.store("public_key", public_key)?;

    // A persisted marker means a fork was refused before a restart.
    let needs_reindex = indexer.needs_reindex();
    if needs_reindex {
        error!(
            "Node is quarantined (needs reindex): delete HELM_INDEX_DB_PATH and restart to resync from peers"
        );
    }

    if let Some(profile) = &profile {
        let genesis_block = profile.genesis_block();
        let genesis_block_hash = genesis_block.header().hash();
        if indexer.get_tip().is_none() {
            indexer.add_block(&genesis_block).map_err(|err| {
                format!(
                    "failed to add pinned experimental genesis {}: {err}",
                    const_hex::encode(genesis_block_hash)
                )
            })?;
            info!(
                hash = %const_hex::encode(genesis_block_hash),
                network_id = %const_hex::encode(profile.network_id),
                profile = %profile.name,
                "Added pinned experimental genesis block",
            );
        } else {
            if indexer.get_block_metadata(&profile.genesis_hash).is_none() {
                return Err(format!(
                    "storage_profile_mismatch: stored ledger does not contain pinned genesis {} for profile {}",
                    const_hex::encode(profile.genesis_hash),
                    profile.name
                )
                .into());
            }
            info!(
                hash = %const_hex::encode(profile.genesis_hash),
                network_id = %const_hex::encode(profile.network_id),
                profile = %profile.name,
                "Resumed experimental ledger",
            );
        }
    } else if indexer.get_tip().is_none() {
        // Build coinbase (genesis) block
        let mask = [0_u8; 32];

        let coinbase_tx = Transaction {
            inputs: vec![], // coinbase has no inputs
            outputs: vec![Output::new_v0(u64::MAX, &mask, &[0; 32])],
        };
        let mut genesis_block = Block::new(Version::ZERO, [0u8; 32]);
        genesis_block.transactions.push(coinbase_tx);
        let genesis_block_hash = genesis_block.header().hash();

        // Add genesis block to ledger. Genesis bootstrap runs before the node
        // exists; all runtime block paths go through HelmNode::accept_block.
        if indexer.add_block(&genesis_block).is_ok() {
            info!(
                hash = %const_hex::encode(genesis_block_hash),
                "Added genesis block",
            );
        }
    } else {
        info!("Resumed legacy ledger");
    }

    // Select the node store
    let ledger = match config.block_file_path() {
        Some(path) => NodeStore::Full(indexer.with_fs(FileStore::new(path)?)),
        None => NodeStore::Pruned(indexer),
    };

    // Create a mempool
    let mempool = SimpleMempool::new(MempoolConfig {
        min_relay_fee_rate: config.min_relay_fee_rate,
    });

    let api_config = ApiConfig {
        bind: config.api_bind,
        port: config.api_port.unwrap_or(3000),
        cors_origins: config.api_cors_origins.clone(),
        rate_limit_per_min: config.api_rate_limit_per_min,
        max_body_bytes: config.api_max_body_bytes,
        timeout_secs: config.api_timeout_secs,
    };

    // Create the EuppNode (do not block the current task yet)
    let node = HelmNode::new(config.clone(), ledger, mempool).with_reindex_required(needs_reindex);
    let sync_handle = node.sync_handle();

    // Run the node in the current task. If it returns an error, log it.
    if let Err(e) = node
        .run(move |rpc_client| {
            // Build the Axum router using the `api` module (routes wired to RpcClient).
            // Wrap the RpcClient in an Arc and hand it to the router creator.
            let app = api::router(rpc_client.clone(), api_config.clone());

            let addr = SocketAddr::from((api_config.bind, api_config.port));
            info!(address = %addr, "Starting HTTP API");

            let rpc_client_clone = rpc_client.clone();
            let bootstrap_multiaddr = config.bootstrap_multiaddr.clone();

            // Spawn the HTTP server as a background task, and run the node in the main task.
            tokio::spawn(async move {
                if let Some(multiaddr) = bootstrap_multiaddr.as_deref() {
                    rpc_client_clone.dial(multiaddr).await.unwrap();
                }
                let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .unwrap()
            });

            // Launch mining loop if difficulty is set.
            if let Some(difficulty) = config.difficulty {
                let secret_key = config.secret_key();
                tokio::spawn(mining_loop(
                    sync_handle,
                    secret_key,
                    rpc_client,
                    difficulty,
                    config.lazy,
                ));
            }
        })
        .await
    {
        error!(?e, "Node error");
    }

    Ok(())
}

/// Set the first `n` bits of a 32-byte array to 1.
/// Bits are filled starting from byte index 0, LSB-first within each byte.
fn set_n_bits(arr: &mut [u8; 32], n: usize) {
    let full_bytes = n / 8;
    let remaining_bits = n % 8;

    arr[..full_bytes.min(32)].fill(0xFF);

    if remaining_bits > 0 && full_bytes < 32 {
        arr[full_bytes] |= (1u8 << remaining_bits) - 1;
    }
}

/// Conservative upper bound on the virtual size of the mining transaction plus
/// the block header. Used to reserve space before selecting mempool transactions.
const MINING_TX_RESERVE: usize = 260;

/// Mine a block with the given difficulty.
async fn mining_loop(
    sync: SyncHandle,
    secret_key: SecretKey,
    rpc_client: RpcClient,
    difficulty: usize,
    lazy: bool,
) {
    let mut mask = [0_u8; 32];
    set_n_bits(&mut mask, difficulty);

    // Larger batch size for more mining attempts per iteration
    const BATCH_SIZE: u64 = 10_000;

    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if sync.is_syncing() {
            debug!("Node is syncing; skipping mining iteration");
            continue;
        }
        let Ok(info) = rpc_client.get_node_info().await else {
            continue;
        };
        if info.status == NodeStatus::Quarantined {
            debug!("Node requires reindex; skipping mining iteration");
            continue;
        }
        if let Ok(mut entries) = rpc_client.get_mempool().await {
            if lazy && entries.is_empty() {
                debug!("Mempool is empty; skipping mining iteration");
                continue;
            }
            // Highest fee rate first, tie-broken by transaction hash.
            entries.sort_by(|a, b| {
                fee_rate_cmp(
                    a.fee,
                    a.transaction.vsize() as u64,
                    b.fee,
                    b.transaction.vsize() as u64,
                )
                .reverse()
                .then_with(|| a.transaction.hash().cmp(&b.transaction.hash()))
            });
            if let Ok(block_summary) = rpc_client.get_block_by_hash(info.tip_hash).await {
                if let Ok(outputs) = rpc_client
                    .get_outputs(Query::TransactionID(block_summary.lead_tx_hash))
                    .await
                {
                    // Select transactions and total their fees before mining, so
                    // the miner output can claim the reward and the fees together.
                    let mut remaining = MAX_BLOCK_SIZE.saturating_sub(MINING_TX_RESERVE);
                    let mut selected = Vec::new();
                    let mut fees = 0u64;
                    for entry in entries {
                        let tx_vsize = entry.transaction.vsize();
                        if tx_vsize > remaining {
                            break;
                        }
                        remaining -= tx_vsize;
                        fees = fees.saturating_add(entry.fee);
                        selected.push(entry.transaction);
                    }

                    if lazy && selected.is_empty() {
                        debug!("No mempool transactions fit; skipping mining iteration");
                        continue;
                    }

                    let transaction_hashes =
                        selected.iter().map(Transaction::hash).collect::<Vec<_>>();
                    let prev_block_hash = block_summary.hash;
                    let lead_tx_hash = block_summary.lead_tx_hash;
                    let lead_output = outputs[0].output;
                    let start = OsRng.try_next_u64().unwrap();

                    let result = tokio::task::spawn_blocking(move || {
                        miner::build_mining_tx(
                            &secret_key,
                            &prev_block_hash,
                            &lead_tx_hash,
                            &lead_output,
                            fees,
                            Some(&mask),
                            &transaction_hashes,
                            start..start.saturating_add(BATCH_SIZE),
                        )
                    })
                    .await
                    .ok()
                    .flatten();

                    if let Some(mining_tx) = result {
                        let mut block = Block::new(Version::ONE, prev_block_hash);
                        block.transactions.push(mining_tx);
                        block.transactions.extend(selected);

                        if let Err(err) = rpc_client.broadcast_block(block).await {
                            error!(?err, "Failed to send block");
                        }
                    }
                }
            }
        }

        tokio::task::yield_now().await;
    }
}
