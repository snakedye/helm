use axum::{
    Json, Router,
    extract::{Path, State},
    http::{StatusCode, header::LOCATION},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use helm_core::{
    Transaction,
    ledger::{OutputEntry, Query},
};
use helm_net::protocol::{self as protocol, RpcError};
use helm_net::{RpcClient, protocol::BlockSummary};
use serde::Serialize;

/// Newtype wrapper around [`RpcError`] so we can implement [`IntoResponse`]
/// in this crate (orphan-rule workaround).
struct ApiError(RpcError);

impl From<RpcError> for ApiError {
    fn from(err: RpcError) -> Self {
        ApiError(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            RpcError::ChannelClosed => StatusCode::INTERNAL_SERVER_ERROR,
            RpcError::LockError => StatusCode::INTERNAL_SERVER_ERROR,
            RpcError::UnexpectedResponse(_) => StatusCode::INTERNAL_SERVER_ERROR,
            RpcError::BadRequest(_) => StatusCode::BAD_REQUEST,
        };
        (status, self.0.to_string()).into_response()
    }
}

#[derive(Serialize)]
struct Confirmations {
    confirmations: u64,
}

/// Build and return an Axum `Router` wired to the provided `RpcClient`.
pub fn router(state: RpcClient) -> Router {
    Router::new()
        .route("/", get(root_handler))
        .route("/info", get(get_node_info))
        .route(
            "/transactions/{tx_hash}/confirmations",
            get(get_confirmations),
        )
        .route("/transactions/{tx_hash}/block", get(get_block_from_tx_id))
        .route("/outputs/search", post(search_outputs))
        .route("/blocks/{hash}", get(get_block))
        .route("/mempool", get(get_mempool))
        .route("/transactions", post(send_raw_tx))
        .route("/multisig/plan", post(plan_multisig))
        .route("/multisig/spend", post(spend_multisig))
        .with_state(state)
}

async fn root_handler() -> &'static str {
    "Welcome to the Helm API!"
}

async fn get_node_info(
    State(client): State<RpcClient>,
) -> Result<Json<protocol::NodeInfo>, ApiError> {
    Ok(Json(client.get_node_info().await?))
}

/// Helper to parse hex strings from path parameters.
/// Accepts optional leading "0x".
fn parse_hex_hash<const N: usize>(s: &str) -> Result<[u8; N], RpcError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    const_hex::decode_to_array(s).map_err(|e| RpcError::BadRequest(e.to_string()))
}

/// Number of confirmations for a transaction.
///
/// The block that contains the transaction counts as the first confirmation,
/// so a transaction in the tip block reports `1`. The endpoint reports `0` only
/// when the transaction is not in a known block; use
/// `/transactions/{tx_hash}/block` to fetch the containing block.
async fn get_confirmations(
    State(client): State<RpcClient>,
    Path(tx_hash_hex): Path<String>,
) -> Result<Json<Confirmations>, ApiError> {
    let hash = parse_hex_hash(&tx_hash_hex)?;
    let n = client.get_confirmations(hash).await?;
    Ok(Json(Confirmations { confirmations: n }))
}

async fn get_block_from_tx_id(
    State(client): State<RpcClient>,
    Path(tx_hash_hex): Path<String>,
) -> Result<Json<BlockSummary>, ApiError> {
    let tx_hash = parse_hex_hash(&tx_hash_hex)?;
    Ok(Json(client.get_block_by_tx_hash(tx_hash).await?))
}

async fn search_outputs(
    State(client): State<RpcClient>,
    Json(query): Json<Query>,
) -> Result<Json<Vec<OutputEntry>>, ApiError> {
    Ok(Json(client.get_outputs(query).await?))
}

async fn get_block(
    State(client): State<RpcClient>,
    Path(block_hash_hex): Path<String>,
) -> Result<Json<BlockSummary>, ApiError> {
    let hash = parse_hex_hash(&block_hash_hex)?;
    Ok(Json(client.get_block_by_hash(hash).await?))
}

/// Transactions waiting in the mempool, each with the fee it pays.
///
/// Ordering is not meaningful: the mempool is a map, so callers must not depend
/// on the order of the returned entries.
async fn get_mempool(
    State(client): State<RpcClient>,
) -> Result<Json<Vec<protocol::MempoolEntry>>, ApiError> {
    Ok(Json(client.get_mempool().await?))
}

/// Broadcast a transaction (create a new transaction resource).
/// Returns 201 Created with a Location header pointing to `/transactions/{tx_hash}`.
async fn send_raw_tx(
    State(client): State<RpcClient>,
    Json(tx): Json<Transaction>,
) -> Result<Response, ApiError> {
    let h = client.broadcast_transaction(tx).await?;
    let hex = const_hex::encode(h);
    let location = format!("/transactions/0x{hex}");
    let body = Json(h);
    let resp = (StatusCode::CREATED, [(LOCATION, location.as_str())], body).into_response();
    Ok(resp)
}

async fn plan_multisig(
    State(client): State<RpcClient>,
    Json(request): Json<protocol::MultisigSpend>,
) -> Result<Json<protocol::MultisigPlan>, ApiError> {
    Ok(Json(client.plan_multisig(request).await?))
}

async fn spend_multisig(
    State(client): State<RpcClient>,
    Json(request): Json<protocol::MultisigSpendRequest>,
) -> Result<Json<Transaction>, ApiError> {
    Ok(Json(client.spend_multisig(request).await?))
}
