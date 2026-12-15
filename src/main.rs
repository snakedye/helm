mod api;
mod indexer;

use helm_core::{
    Hash, Input, MAX_BLOCK_SIZE, NetworkProfile, Output, OutputId, ReplayView, SecretKey, Version,
    VirtualSize,
    ledger::{Indexer, Ledger},
    mask_difficulty, miner,
};
use helm_db::{FileStore, RedbIndexer};
use helm_net::{
    ApiConfig, Config, HelmNode, PoolDrawPolicy, RpcClient, SyncHandle,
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
    let public_key = config.public_key();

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

    // Store the public key in the recovery table
    indexer.store("public_key", public_key)?;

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
            profile = %profile.name,
            "Added pinned revised genesis block",
        );
    } else {
        if indexer.get_block_metadata(&profile.genesis_hash).is_none() {
            return Err(format!(
                "storage_profile_mismatch: stored ledger does not contain pinned genesis {} for profile {}; use fresh storage paths",
                const_hex::encode(profile.genesis_hash),
                profile.name
            )
            .into());
        }
        info!(
            hash = %const_hex::encode(profile.genesis_hash),
            network_id = %const_hex::encode(profile.network_id),
            profile = %profile.name,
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

    // Create the EuppNode (do not block the current task yet)
    let node = HelmNode::new(config.clone(), ledger, mempool);
    let sync_handle = node.sync_handle();
    let indexer_handle = node.indexer_handle();
    let mining_settings = MiningSettings {
        next_mask: config.mining_next_mask,
        pool_draw: config.mining_pool_draw,
        sponsor_outputs: config.mining_sponsor_outputs.clone(),
        payouts: config.mining_payouts.clone(),
        lazy: config.lazy,
    };
    let mining_enabled = config.difficulty.is_some()
        || config.mining_next_mask.is_some()
        || !config.mining_sponsor_outputs.is_empty()
        || config.mining_payouts.is_some()
        || config.mining_pool_draw != PoolDrawPolicy::Max;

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

            if mining_enabled {
                let secret_key = config.secret_key();
                let profile = config.network_profile().clone();
                tokio::spawn(mining_loop(
                    sync_handle,
                    secret_key,
                    rpc_client,
                    indexer_handle,
                    profile,
                    mining_settings,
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

struct MiningSettings {
    next_mask: Option<Hash>,
    pool_draw: PoolDrawPolicy,
    sponsor_outputs: Vec<OutputId>,
    payouts: Option<Vec<Output>>,
    lazy: bool,
}

fn compute_next_pool_amount(
    policy: PoolDrawPolicy,
    parent_amount: u64,
    permitted: u64,
    fees: u128,
    ordinary_inputs: u128,
) -> Option<u64> {
    match policy {
        PoolDrawPolicy::None => {
            let total = (parent_amount as u128)
                .checked_add(fees)?
                .checked_add(ordinary_inputs)?;
            u64::try_from(total).ok()
        }
        PoolDrawPolicy::Max => parent_amount.checked_sub(permitted),
        PoolDrawPolicy::Percent(percent) => {
            let draw = ((permitted as u128) * (percent.min(100) as u128) / 100) as u64;
            parent_amount.checked_sub(draw)
        }
        PoolDrawPolicy::Literal(amount) => parent_amount.checked_sub(amount.min(permitted)),
    }
}

fn select_sponsor_template<T, E>(
    candidates: Vec<(Input, u128)>,
    mut try_prepare: impl FnMut(Vec<Input>, u128) -> Result<T, E>,
    mut on_omit: impl FnMut(&E),
) -> Result<T, E> {
    let mut accepted_inputs = Vec::new();
    let mut accepted_total = 0_u128;
    let mut prepared = None;
    for (input, amount) in candidates {
        let Some(trial_total) = accepted_total.checked_add(amount) else {
            continue;
        };
        let mut trial_inputs = accepted_inputs.clone();
        trial_inputs.push(input);
        match try_prepare(trial_inputs.clone(), trial_total) {
            Ok(candidate) => {
                accepted_inputs = trial_inputs;
                accepted_total = trial_total;
                prepared = Some(candidate);
            }
            Err(err) => on_omit(&err),
        }
    }
    match prepared {
        Some(prepared) => Ok(prepared),
        None => try_prepare(Vec::new(), 0),
    }
}

/// Mine revised template Blocks, refreshing the template every iteration.
async fn mining_loop<I>(
    sync: SyncHandle,
    secret_key: SecretKey,
    rpc_client: RpcClient,
    indexer: Arc<RwLock<I>>,
    profile: NetworkProfile,
    settings: MiningSettings,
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
        if settings.lazy && entries.is_empty() {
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
        if settings.lazy && selected.is_empty() {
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

        let next_mask = settings.next_mask.unwrap_or(parent_mask);
        let solved_difficulty = mask_difficulty(&parent_mask);
        let Ok(solved_difficulty) = u16::try_from(solved_difficulty) else {
            continue;
        };
        let permitted = profile.reward(solved_difficulty).min(parent_amount);

        let mut sponsor_candidates = Vec::new();
        for output_id in &settings.sponsor_outputs {
            let Some(output) = view.get_output(output_id) else {
                continue;
            };
            if output.version() != Version::TWO {
                continue;
            }
            let Some(input) = Input::builder()
                .with_output_id(*output_id)
                .with_public_key([1; 32])
                .build()
            else {
                continue;
            };
            sponsor_candidates.push((input, output.amount() as u128));
        }

        let payout_for = |input_total: u128, next_pool_amount: u64| -> Option<Vec<Output>> {
            if let Some(explicit) = &settings.payouts {
                return Some(explicit.clone());
            }
            let total_value = (parent_amount as u128)
                .checked_add(input_total)?
                .checked_add(fees)?;
            let remainder = total_value.checked_sub(next_pool_amount as u128)?;
            if remainder == 0 {
                return Some(Vec::new());
            }
            let amount = u64::try_from(remainder).ok()?;
            Some(vec![Output::new_v1(amount, &node_pk, &[0; 32])])
        };
        let mut try_prepare = |inputs: Vec<Input>, input_total: u128| {
            let Some(next_pool_amount) = compute_next_pool_amount(
                settings.pool_draw,
                parent_amount,
                permitted,
                fees,
                input_total,
            ) else {
                return Err(miner::TemplateError::Conservation);
            };
            let Some(payout_outputs) = payout_for(input_total, next_pool_amount) else {
                return Err(miner::TemplateError::Conservation);
            };
            miner::prepare_mining_template(
                &view,
                &profile,
                &secret_key,
                miner::MiningTemplateRequest {
                    parent_hash,
                    next_mask,
                    next_pool_amount,
                    ordinary_inputs: inputs,
                    extra_signing_keys: Vec::new(),
                    payout_outputs,
                    extra_transactions: selected.clone(),
                },
            )
        };
        let prepared = match select_sponsor_template(sponsor_candidates, &mut try_prepare, |err| {
            debug!(?err, "omitting incompatible sponsor Input")
        }) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(tag: u8, amount: u128) -> (Input, u128) {
        let output_id = OutputId::new([tag; 32], 0);
        let input = Input::builder()
            .with_output_id(output_id)
            .with_public_key([1; 32])
            .build()
            .unwrap();
        (input, amount)
    }

    #[test]
    fn pool_draw_policy_computes_next_pool_amount() {
        assert_eq!(
            compute_next_pool_amount(PoolDrawPolicy::Max, 950_000, 500, 0, 0),
            Some(949_500)
        );
        assert_eq!(
            compute_next_pool_amount(PoolDrawPolicy::Percent(50), 950_000, 100, 0, 0),
            Some(949_950)
        );
        assert_eq!(
            compute_next_pool_amount(PoolDrawPolicy::Literal(200), 950_000, 500, 0, 0),
            Some(949_800)
        );
        assert_eq!(
            compute_next_pool_amount(PoolDrawPolicy::None, 950_000, 500, 70, 30),
            Some(950_100)
        );
        assert_eq!(
            compute_next_pool_amount(PoolDrawPolicy::None, u64::MAX, 0, 1, 0),
            None
        );
    }

    #[test]
    fn sponsor_selection_omits_only_incompatible_offers() {
        let candidates = vec![candidate(1, 3), candidate(2, 4), candidate(3, 5)];
        let mut omitted = 0;
        let (count, total) = select_sponsor_template(
            candidates,
            |inputs, total| {
                if inputs
                    .iter()
                    .any(|input| input.output_id().tx_hash == [2; 32])
                {
                    Err("conflicting offer")
                } else {
                    Ok((inputs.len(), total))
                }
            },
            |_| omitted += 1,
        )
        .unwrap();
        assert_eq!((count, total), (2, 8));
        assert_eq!(omitted, 1);

        // With no compatible candidates the helper still attempts the
        // no-offer template.
        let result = select_sponsor_template(
            vec![candidate(2, 4)],
            |inputs, total| {
                if inputs.is_empty() {
                    Ok(total)
                } else {
                    Err("conflicting offer")
                }
            },
            |_| {},
        )
        .unwrap();
        assert_eq!(result, 0);
    }
}
