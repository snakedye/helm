mod api;
mod indexer;

use helm_core::{
    MAX_BLOCK_SIZE, NetworkProfile, Output, ReplayView, SecretKey, VirtualSize,
    ledger::{Indexer, Ledger},
    mask_difficulty, miner,
};
use helm_db::{FileStore, RedbIndexer};
use helm_net::{
    ApiConfig, Config, HelmNode, RpcClient, SyncHandle,
    mempool::{MempoolConfig, SimpleMempool, fee_rate_cmp},
};
use indexer::NodeStore;
use rand::{TryRngCore, rngs::OsRng};
use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};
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

    // Create a config. Every node runs a revised network profile and requires
    // the full block store; there is no legacy startup path.
    let config = Config::from_env()?;
    let profile = config.network_profile().clone();
    let block_file_path = config
        .block_file_path()
        .ok_or("experimental_network_requires_block_store: HELM_BLOCK_FILE is required")?
        .to_owned();
    // Create a ledger
    // Index every output, not just the node's own wallet. Address queries are
    // how wallets find their UTXOs; restricting the index to the node's key
    // makes those outputs invisible to clients.
    let indexer = match config.index_db_path() {
        Some(path) => RedbIndexer::open_experimental(path, &profile)?,
        None => RedbIndexer::in_memory_experimental(&profile)?,
    };
    let indexer = indexer.with_scanner(|_| true);
    // Every node uses the full block store; attach it before admission so
    // every stored Metadata cursor references a persisted Block body.
    let mut indexer = indexer.with_fs(FileStore::new(block_file_path)?);

    // Rebuild canonical tables and the undo journal from stored retained
    // Blocks before serving requests, repairing any interrupted switch.
    indexer.reconcile()?;

    let genesis_block = profile.genesis_block();
    let genesis_block_hash = genesis_block.header().hash();
    if indexer.get_tip().is_none() {
        indexer.add_block(&genesis_block).map_err(|err| {
            format!(
                "failed to add pinned revised genesis {}: {err}",
                const_hex::encode(genesis_block_hash)
            )
        })?;
        info!(
            hash = %const_hex::encode(genesis_block_hash),
            network_id = %const_hex::encode(profile.network_id),
            network_name = %config.network_name(),
            "Added pinned revised genesis block",
        );
    } else {
        if indexer.get_block_metadata(&profile.genesis_hash).is_none() {
            return Err(format!(
                "storage_profile_mismatch: stored ledger does not contain pinned genesis {} for network {}; use fresh storage paths",
                const_hex::encode(profile.genesis_hash),
                const_hex::encode(profile.network_id)
            )
            .into());
        }
        info!(
            hash = %const_hex::encode(profile.genesis_hash),
            network_id = %const_hex::encode(profile.network_id),
            network_name = %config.network_name(),
            "Resumed revised ledger",
        );
    }

    // Every node uses the full block store.
    let ledger = NodeStore::new(indexer);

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
    let api_addr = SocketAddr::from((api_config.bind, api_config.port));
    let api_listener = tokio::net::TcpListener::bind(api_addr).await?;
    info!(address = %api_addr, "Starting HTTP API");

    // Create the EuppNode (do not block the current task yet)
    let node = HelmNode::new(config.clone(), ledger, mempool);
    let sync_handle = node.sync_handle();
    let indexer_handle = node.indexer_handle();
    let mining_enabled = config.difficulty.is_some();
    let mining_lazy = config.lazy;

    // Run the node in the current task. If it returns an error, log it.
    if let Err(e) = node
        .run(move |rpc_client| {
            // Build the Axum router using the `api` module (routes wired to RpcClient).
            let app = api::router(rpc_client.clone(), api_config.clone());

            let rpc_client_clone = rpc_client.clone();
            let bootstrap_multiaddr = config.bootstrap_multiaddr.clone();

            // Spawn the HTTP server as a background task, and run the node in the main task.
            tokio::spawn(async move {
                if let Some(multiaddr) = bootstrap_multiaddr.as_deref()
                    && let Err(err) = rpc_client_clone.dial(multiaddr).await
                {
                    error!(?err, multiaddr, "bootstrap dial failed");
                }
                if let Err(err) = axum::serve(
                    api_listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                {
                    error!(?err, "HTTP API server error");
                }
            });

            if mining_enabled {
                let secret_key = config.secret_key();
                let profile = config.network_profile().clone();
                tokio::spawn(mining_loop(
                    sync_handle,
                    secret_key,
                    rpc_client,
                    indexer_handle,
                    profile,
                    mining_lazy,
                ));
            }
        })
        .await
    {
        error!(?e, "Node error");
    }

    Ok(())
}

/// Conservative upper bound on the virtual size of the mining transaction plus
/// the block header. Used to reserve space before selecting mempool transactions.
const MINING_TX_RESERVE: usize = 260;

/// Mine revised template Blocks, refreshing the template every iteration.
async fn mining_loop<I>(
    sync: SyncHandle,
    secret_key: SecretKey,
    rpc_client: RpcClient,
    indexer: Arc<RwLock<I>>,
    profile: NetworkProfile,
    lazy: bool,
) where
    I: Indexer + Ledger + Send + Sync + 'static,
{
    let node_pk = helm_core::keypair(&secret_key).verifying_key().to_bytes();
    // Larger batch size for more mining attempts per iteration
    const BATCH_SIZE: u64 = 10_000;

    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if sync.is_syncing() {
            debug!("Node is syncing; skipping mining iteration");
            continue;
        }
        let Ok(mut entries) = rpc_client.get_mempool().await else {
            continue;
        };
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
        let mut remaining = MAX_BLOCK_SIZE.saturating_sub(MINING_TX_RESERVE);
        let mut selected = Vec::new();
        let mut fees = 0_u128;
        for entry in entries {
            let tx_vsize = entry.transaction.vsize();
            if tx_vsize > remaining {
                break;
            }
            remaining -= tx_vsize;
            let Some(next_fees) = fees.checked_add(entry.fee as u128) else {
                continue;
            };
            fees = next_fees;
            selected.push(entry.transaction);
        }
        if lazy && selected.is_empty() {
            debug!("No mempool transactions fit; skipping mining iteration");
            continue;
        }

        let (parent_hash, view, parent_amount, parent_mask) = {
            let Ok(guard) = indexer.read() else {
                continue;
            };
            let Some(parent_hash) = guard.get_tip() else {
                continue;
            };
            let view = match ReplayView::from_ledger(&*guard, &profile, &parent_hash) {
                Ok(view) => view,
                Err(err) => {
                    debug!(?err, "cannot build mining parent view");
                    continue;
                }
            };
            let Some(parent_lutxo) = view.get_output(&view.metadata().lead_output) else {
                debug!("parent LUTXO missing");
                continue;
            };
            let Some(parent_mask) = parent_lutxo.mask().copied() else {
                debug!("parent LUTXO is not Version 0");
                continue;
            };
            (parent_hash, view, parent_lutxo.amount(), parent_mask)
        };

        let next_mask = parent_mask;
        let solved_difficulty = mask_difficulty(&parent_mask);
        let Ok(solved_difficulty) = u16::try_from(solved_difficulty) else {
            continue;
        };
        let permitted = profile.reward(solved_difficulty).min(parent_amount);
        let Some(next_pool_amount) = parent_amount.checked_sub(permitted) else {
            continue;
        };
        let Some(total_value) = (parent_amount as u128).checked_add(fees) else {
            continue;
        };
        let Some(remainder) = total_value.checked_sub(next_pool_amount as u128) else {
            continue;
        };
        let payout_outputs = if remainder == 0 {
            Vec::new()
        } else {
            let Ok(amount) = u64::try_from(remainder) else {
                continue;
            };
            vec![Output::new_v1(amount, &node_pk, &[0; 32])]
        };
        let prepared = match miner::prepare_mining_template(
            &view,
            &profile,
            &secret_key,
            miner::MiningTemplateRequest {
                parent_hash,
                next_mask,
                next_pool_amount,
                ordinary_inputs: Vec::new(),
                payout_outputs,
                extra_transactions: selected,
            },
        ) {
            Ok(prepared) => prepared,
            Err(err) => {
                debug!(?err, "template rejected");
                continue;
            }
        };

        let start = OsRng.try_next_u64().unwrap_or(0);
        let Ok((prepared, nonce)) = tokio::task::spawn_blocking(move || {
            let nonce =
                miner::find_template_nonce(&prepared, start..start.saturating_add(BATCH_SIZE));
            (prepared, nonce)
        })
        .await
        else {
            continue;
        };
        let Some(nonce) = nonce else {
            debug!("no Nonce found in search range; refreshing template");
            continue;
        };
        let current_tip = indexer.read().ok().and_then(|guard| guard.get_tip());
        if current_tip != Some(parent_hash) {
            debug!("template became stale after Tip change");
            continue;
        }
        match miner::finalize_template_block(prepared, nonce, &parent_hash) {
            Ok(block) => {
                if let Err(err) = rpc_client.broadcast_block(block).await {
                    error!(?err, "Failed to send block");
                }
            }
            Err(err) => debug!(?err, "template finalization failed"),
        }

        tokio::task::yield_now().await;
    }
}
