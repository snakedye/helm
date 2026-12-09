//! Wallet-facing HTTP API.

mod dto;
mod limits;
mod openapi;
mod pagination;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Path, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{ACCEPT, CONTENT_TYPE, LOCATION},
        request::Parts,
    },
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use dto::*;
use helm_core::{
    Hash, OutputId, Transaction, commitment,
    ledger::{OutputEntry, Query as LedgerQuery},
    sighash,
};
use helm_net::{
    ApiConfig, RpcClient,
    protocol::{self, RpcError},
};
use limits::RateLimiter;
use pagination::{FeesQuery, OutputsQuery, UtxoQuery};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tower_http::{
    cors::{AllowOrigin, Any, CorsLayer},
    limit::RequestBodyLimitLayer,
    timeout::TimeoutLayer,
};

/// Errors surfaced by the API layer. `Rpc` delegates to the mapping table in
/// the design spec; the rest are constructed by middleware and extractors.
#[derive(Debug)]
#[allow(dead_code)]
pub enum ApiError {
    Rpc(RpcError),
    InvalidPath(String),
    InvalidRequest(String),
    PayloadTooLarge,
    RequestTimeout,
    RateLimited { retry_after_secs: u64 },
    Internal(String),
}

impl From<RpcError> for ApiError {
    fn from(err: RpcError) -> Self {
        ApiError::Rpc(err)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::Rpc(err) => err.fmt(f),
            ApiError::InvalidPath(msg) => write!(f, "invalid path: {msg}"),
            ApiError::InvalidRequest(msg) => write!(f, "invalid request: {msg}"),
            ApiError::PayloadTooLarge => write!(f, "payload too large"),
            ApiError::RequestTimeout => write!(f, "request timed out"),
            ApiError::RateLimited { .. } => write!(f, "rate limit exceeded"),
            ApiError::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

struct ErrorMapping {
    status: StatusCode,
    code: String,
    details: Option<serde_json::Value>,
    retry_after: Option<u64>,
}

fn map_rpc_error(err: &RpcError) -> ErrorMapping {
    let (status, code, details) = match err {
        RpcError::InvalidPath(_) => (StatusCode::BAD_REQUEST, "invalid_path".to_string(), None),
        RpcError::NotFound { resource, id } => (
            StatusCode::NOT_FOUND,
            format!("{resource}_not_found"),
            Some(json!({ "id": id })),
        ),
        RpcError::DuplicateTransaction(hash) => (
            StatusCode::CONFLICT,
            "duplicate_transaction".into(),
            Some(json!({ "tx_hash": const_hex::encode(hash) })),
        ),
        RpcError::Conflict { spent_by } => (
            StatusCode::CONFLICT,
            "conflict".into(),
            Some(json!({ "spent_by": const_hex::encode(spent_by) })),
        ),
        RpcError::OutputSpent(id) => (
            StatusCode::CONFLICT,
            "output_spent".into(),
            Some(json!({ "output_id": id.to_string() })),
        ),
        RpcError::OutputIndeterminate(id) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "output_indeterminate".into(),
            Some(json!({ "output_id": id.to_string() })),
        ),
        RpcError::InvalidTransaction(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_transaction".into(),
            None,
        ),
        RpcError::InsufficientFunds {
            available,
            required,
        } => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "insufficient_funds".into(),
            Some(json!({ "available": available, "required": required })),
        ),
        RpcError::TooManyInputs { count } => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "too_many_inputs".into(),
            Some(json!({ "count": count })),
        ),
        RpcError::TooManyOutputs { count } => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "too_many_outputs".into(),
            Some(json!({ "count": count })),
        ),
        RpcError::UnsupportedInputVersion(id) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_input_version".into(),
            Some(json!({ "output_id": id.to_string() })),
        ),
        RpcError::FullStoreRequired => (
            StatusCode::NOT_IMPLEMENTED,
            "full_block_store_required".into(),
            None,
        ),
        RpcError::BlockBodyUnavailable => (
            StatusCode::NOT_IMPLEMENTED,
            "block_body_unavailable".into(),
            None,
        ),
        RpcError::NodeRequiresReindex => (
            StatusCode::SERVICE_UNAVAILABLE,
            "node_requires_reindex".into(),
            None,
        ),
        RpcError::StatusWalkTooLong => (
            StatusCode::SERVICE_UNAVAILABLE,
            "status_walk_too_long".into(),
            None,
        ),
        RpcError::BadRequest(_) => (StatusCode::BAD_REQUEST, "invalid_request".into(), None),
        RpcError::ChannelClosed => (
            StatusCode::SERVICE_UNAVAILABLE,
            "node_unavailable".into(),
            None,
        ),
        RpcError::LockError => (StatusCode::SERVICE_UNAVAILABLE, "node_busy".into(), None),
        RpcError::UnexpectedResponse(_) => (StatusCode::BAD_GATEWAY, "bad_gateway".into(), None),
    };

    ErrorMapping {
        status,
        code,
        details,
        retry_after: None,
    }
}

fn error_mapping(error: &ApiError) -> (ErrorMapping, String) {
    match error {
        ApiError::Rpc(err) => (map_rpc_error(err), err.to_string()),
        ApiError::InvalidPath(msg) => (
            ErrorMapping {
                status: StatusCode::BAD_REQUEST,
                code: "invalid_path".into(),
                details: None,
                retry_after: None,
            },
            msg.clone(),
        ),
        ApiError::InvalidRequest(msg) => (
            ErrorMapping {
                status: StatusCode::BAD_REQUEST,
                code: "invalid_request".into(),
                details: None,
                retry_after: None,
            },
            msg.clone(),
        ),
        ApiError::PayloadTooLarge => (
            ErrorMapping {
                status: StatusCode::PAYLOAD_TOO_LARGE,
                code: "payload_too_large".into(),
                details: None,
                retry_after: None,
            },
            "payload too large".into(),
        ),
        ApiError::RequestTimeout => (
            ErrorMapping {
                status: StatusCode::REQUEST_TIMEOUT,
                code: "request_timeout".into(),
                details: None,
                retry_after: None,
            },
            "request timed out".into(),
        ),
        ApiError::RateLimited { retry_after_secs } => (
            ErrorMapping {
                status: StatusCode::TOO_MANY_REQUESTS,
                code: "rate_limited".into(),
                details: None,
                retry_after: Some(*retry_after_secs),
            },
            "rate limit exceeded".into(),
        ),
        ApiError::Internal(msg) => (
            ErrorMapping {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "internal".into(),
                details: None,
                retry_after: None,
            },
            msg.clone(),
        ),
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (mapping, message) = error_mapping(&self);
        let body = ApiErrorBody {
            code: mapping.code,
            message,
            details: mapping.details,
            request_id: String::new(),
        };
        let stored = body.clone();
        let mut response = (mapping.status, Json(body)).into_response();
        response.extensions_mut().insert(stored);
        if let Some(seconds) = mapping.retry_after {
            response
                .headers_mut()
                .insert("retry-after", HeaderValue::from(seconds));
        }
        response
    }
}

/// JSON body extractor that returns [`ApiError::InvalidRequest`] instead of
/// Axum's default rejection.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        axum::Json::<T>::from_request(req, state)
            .await
            .map(|axum::Json(value)| ApiJson(value))
            .map_err(|rejection| ApiError::InvalidRequest(rejection.to_string()))
    }
}

/// Query extractor that returns [`ApiError::InvalidRequest`].
pub struct ApiQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        axum::extract::Query::<T>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Query(value)| ApiQuery(value))
            .map_err(|rejection| ApiError::InvalidRequest(rejection.to_string()))
    }
}

/// Path extractor that returns [`ApiError::InvalidRequest`].
pub struct ApiPath<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(value)| ApiPath(value))
            .map_err(|rejection| ApiError::InvalidRequest(rejection.to_string()))
    }
}

fn parse_hash(value: &str) -> Result<Hash, ApiError> {
    const_hex::decode_to_array(value.trim_start_matches("0x"))
        .map_err(|err| ApiError::InvalidPath(err.to_string()))
}

fn cors_layer(config: &ApiConfig) -> CorsLayer {
    let layer = CorsLayer::new()
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([
            CONTENT_TYPE,
            ACCEPT,
            "x-request-id".parse().expect("valid header name"),
        ]);

    if config.cors_origins.is_empty() {
        layer
    } else if config.cors_origins.iter().any(|origin| origin == "*") {
        layer.allow_origin(Any)
    } else {
        let origins: Vec<HeaderValue> = config
            .cors_origins
            .iter()
            .filter_map(|origin| origin.parse().ok())
            .collect();
        layer.allow_origin(AllowOrigin::list(origins))
    }
}

/// Build and return an Axum `Router` wired to the provided `RpcClient`.
pub fn router(state: RpcClient, config: ApiConfig) -> Router {
    let limiter = Arc::new(Mutex::new(RateLimiter::new(config.rate_limit_per_min)));

    #[allow(unused_mut)]
    let mut router = Router::new()
        .route("/", get(root_handler))
        .route("/info", get(get_node_info))
        .route(
            "/transactions/{tx_hash}/confirmations",
            get(get_confirmations),
        )
        .route("/transactions/{tx_hash}/block", get(get_block_from_tx_id))
        .route(
            "/transactions/{tx_hash}/status",
            get(get_transaction_status),
        )
        .route(
            "/transactions/{tx_hash}/outputs",
            get(get_transaction_outputs),
        )
        .route("/transactions/{tx_hash}", get(get_transaction))
        .route("/transactions/plan", post(plan_transaction))
        .route("/transactions/validate", post(validate_transaction))
        .route("/transactions/sighash", post(transaction_sighash))
        .route("/transactions", post(send_raw_tx))
        .route("/outputs/search", post(search_outputs))
        .route("/mempool", get(get_mempool))
        .route("/mempool/stats", get(get_mempool_stats))
        .route("/mempool/{hash}", get(get_mempool_entry))
        .route("/fees", get(get_fees))
        .route("/addresses", post(derive_address))
        .route("/addresses/{address}", get(get_address_summary))
        .route("/addresses/{address}/utxos", get(get_address_utxos))
        .route("/blocks/latest", get(get_latest_block))
        .route("/blocks/{hash}", get(get_block))
        .route("/peers", get(get_peers))
        .route("/peers/dial", post(dial_peer))
        .route("/health", get(get_health))
        .route("/version", get(get_version))
        .route("/openapi.json", get(get_openapi))
        .route("/multisig/plan", post(plan_multisig))
        .route("/multisig/spend", post(spend_multisig));

    // Deterministic slow handler for the timeout test. Debug builds only, and
    // only when explicitly enabled.
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("HELM_TEST_SLOW_HANDLER_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
    {
        router = router.route(
            "/__test/slow",
            get(move || async move {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                "slow"
            }),
        );
    }

    router
        .with_state(state)
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(config.timeout_secs),
        ))
        .layer(RequestBodyLimitLayer::new(config.max_body_bytes))
        .layer(DefaultBodyLimit::max(config.max_body_bytes))
        .layer(middleware::from_fn_with_state(limiter, limits::rate_limit))
        .layer(cors_layer(&config))
        .layer(middleware::from_fn(limits::error_body))
        .layer(middleware::from_fn(limits::request_id))
}

async fn root_handler() -> &'static str {
    "Welcome to the Helm API!"
}

async fn get_node_info(
    State(client): State<RpcClient>,
) -> Result<Json<protocol::NodeInfo>, ApiError> {
    Ok(Json(client.get_node_info().await?))
}

#[derive(Serialize)]
struct Confirmations {
    confirmations: u64,
}

async fn get_confirmations(
    State(client): State<RpcClient>,
    ApiPath(tx_hash_hex): ApiPath<String>,
) -> Result<Json<Confirmations>, ApiError> {
    let hash = parse_hash(&tx_hash_hex)?;
    let confirmations = client.get_confirmations(hash).await?;
    Ok(Json(Confirmations { confirmations }))
}

async fn get_block_from_tx_id(
    State(client): State<RpcClient>,
    ApiPath(tx_hash_hex): ApiPath<String>,
) -> Result<Json<protocol::BlockSummary>, ApiError> {
    let tx_hash = parse_hash(&tx_hash_hex)?;
    Ok(Json(client.get_block_by_tx_hash(tx_hash).await?))
}

async fn get_transaction(
    State(client): State<RpcClient>,
    ApiPath(tx_hash_hex): ApiPath<String>,
) -> Result<Json<TransactionDetails>, ApiError> {
    let tx_hash = parse_hash(&tx_hash_hex)?;
    Ok(Json(client.get_transaction(tx_hash).await?))
}

async fn get_transaction_status(
    State(client): State<RpcClient>,
    ApiPath(tx_hash_hex): ApiPath<String>,
) -> Result<Json<TransactionStatus>, ApiError> {
    let tx_hash = parse_hash(&tx_hash_hex)?;
    Ok(Json(client.get_transaction_status(tx_hash).await?))
}

async fn get_transaction_outputs(
    State(client): State<RpcClient>,
    ApiPath(tx_hash_hex): ApiPath<String>,
    ApiQuery(query): ApiQuery<OutputsQuery>,
) -> Result<Json<TxOutputPage>, ApiError> {
    let tx_hash = parse_hash(&tx_hash_hex)?;
    let outputs = client.get_transaction_outputs(tx_hash).await?;
    Ok(Json(pagination::paginate_outputs(outputs, &query)?))
}

async fn search_outputs(
    State(client): State<RpcClient>,
    ApiJson(query): ApiJson<LedgerQuery>,
) -> Result<Json<Vec<OutputEntry>>, ApiError> {
    Ok(Json(client.get_outputs(query).await?))
}

async fn get_block(
    State(client): State<RpcClient>,
    ApiPath(block_hash_hex): ApiPath<String>,
) -> Result<Json<protocol::BlockSummary>, ApiError> {
    let hash = parse_hash(&block_hash_hex)?;
    Ok(Json(client.get_block_by_hash(hash).await?))
}

async fn get_latest_block(
    State(client): State<RpcClient>,
) -> Result<Json<protocol::BlockSummary>, ApiError> {
    Ok(Json(client.get_latest_block().await?))
}

async fn get_mempool(
    State(client): State<RpcClient>,
) -> Result<Json<Vec<protocol::MempoolEntry>>, ApiError> {
    Ok(Json(client.get_mempool().await?))
}

async fn get_mempool_entry(
    State(client): State<RpcClient>,
    ApiPath(tx_hash_hex): ApiPath<String>,
) -> Result<Json<protocol::MempoolEntry>, ApiError> {
    let tx_hash = parse_hash(&tx_hash_hex)?;
    Ok(Json(client.get_mempool_entry(tx_hash).await?))
}

async fn get_mempool_stats(
    State(client): State<RpcClient>,
) -> Result<Json<MempoolStats>, ApiError> {
    Ok(Json(client.get_mempool_stats().await?))
}

async fn get_fees(
    State(client): State<RpcClient>,
    ApiQuery(query): ApiQuery<FeesQuery>,
) -> Result<Json<FeeEstimate>, ApiError> {
    Ok(Json(client.get_fee_estimate(query.tx_vsize).await?))
}

async fn plan_transaction(
    State(client): State<RpcClient>,
    ApiJson(request): ApiJson<TransactionPlanRequest>,
) -> Result<Json<TransactionPlan>, ApiError> {
    Ok(Json(client.plan_transaction(request).await?))
}

async fn validate_transaction(
    State(client): State<RpcClient>,
    ApiJson(tx): ApiJson<Transaction>,
) -> Result<Json<ValidationResult>, ApiError> {
    Ok(Json(client.validate_transaction(tx).await?))
}

async fn transaction_sighash(
    ApiJson(request): ApiJson<SighashRequest>,
) -> Result<Json<SighashResponse>, ApiError> {
    let inputs: Vec<OutputId> = request
        .inputs
        .iter()
        .map(|input| OutputId::new(input.tx_hash, input.index))
        .collect();
    let digest = sighash(inputs.iter(), request.outputs.iter());
    Ok(Json(SighashResponse { sighash: digest }))
}

async fn derive_address(
    ApiJson(request): ApiJson<DeriveAddressRequest>,
) -> Result<Json<DeriveAddressResponse>, ApiError> {
    let address = commitment(&request.public_key, Some(request.data.as_slice()));
    Ok(Json(DeriveAddressResponse {
        address,
        version: 1,
    }))
}

async fn get_address_summary(
    State(client): State<RpcClient>,
    ApiPath(address_hex): ApiPath<String>,
) -> Result<Json<AddressSummary>, ApiError> {
    let address = parse_hash(&address_hex)?;
    Ok(Json(client.get_address_summary(address).await?))
}

async fn get_address_utxos(
    State(client): State<RpcClient>,
    ApiPath(address_hex): ApiPath<String>,
    ApiQuery(query): ApiQuery<UtxoQuery>,
) -> Result<Json<UtxoPage>, ApiError> {
    let address = parse_hash(&address_hex)?;
    let utxos = client
        .get_address_utxos(address, query.min_amount.unwrap_or(0))
        .await?;
    Ok(Json(pagination::paginate_utxos(utxos, &query)?))
}

/// Broadcast a transaction (create a new transaction resource).
async fn send_raw_tx(
    State(client): State<RpcClient>,
    ApiJson(tx): ApiJson<Transaction>,
) -> Result<Response, ApiError> {
    let outcome = client.broadcast_transaction(tx).await?;
    let hex = const_hex::encode(outcome.hash);
    let location = format!("/transactions/0x{hex}");

    let mut headers = HeaderMap::new();
    headers.insert(
        LOCATION,
        HeaderValue::from_str(&location).expect("location is a valid header"),
    );
    headers.insert(
        "x-transaction-hash",
        HeaderValue::from_str(&hex).expect("hash is a valid header"),
    );
    headers.insert(
        "x-transaction-fee",
        HeaderValue::from_str(&outcome.fee.to_string()).expect("fee is valid"),
    );
    headers.insert(
        "x-transaction-vsize",
        HeaderValue::from_str(&outcome.vsize.to_string()).expect("vsize is valid"),
    );
    if !outcome.replaced.is_empty() {
        let replaced = outcome
            .replaced
            .iter()
            .map(const_hex::encode)
            .collect::<Vec<_>>()
            .join(",");
        headers.insert(
            "x-replaced-transactions",
            HeaderValue::from_str(&replaced).expect("hash list is valid"),
        );
    }

    Ok((StatusCode::CREATED, headers, Json(outcome.hash)).into_response())
}

async fn plan_multisig(
    State(client): State<RpcClient>,
    ApiJson(request): ApiJson<protocol::MultisigSpend>,
) -> Result<Json<protocol::MultisigPlan>, ApiError> {
    Ok(Json(client.plan_multisig(request).await?))
}

async fn spend_multisig(
    State(client): State<RpcClient>,
    ApiJson(request): ApiJson<protocol::MultisigSpendRequest>,
) -> Result<Json<Transaction>, ApiError> {
    Ok(Json(client.spend_multisig(request).await?))
}

async fn get_peers(State(client): State<RpcClient>) -> Result<Json<PeerList>, ApiError> {
    let info = client.get_node_info().await?;
    Ok(Json(PeerList { peers: info.peers }))
}

async fn dial_peer(
    State(client): State<RpcClient>,
    ApiJson(request): ApiJson<DialPeerRequest>,
) -> Result<StatusCode, ApiError> {
    client.dial(request.multiaddr).await?;
    Ok(StatusCode::ACCEPTED)
}

async fn get_health(State(client): State<RpcClient>) -> Result<Response, ApiError> {
    let health = client.get_health().await?;
    if health.needs_reindex {
        let mut response = (StatusCode::SERVICE_UNAVAILABLE, Json(health)).into_response();
        response.extensions_mut().insert(StructuredBody);
        Ok(response)
    } else {
        Ok(Json(health).into_response())
    }
}

async fn get_version() -> Json<VersionInfo> {
    Json(VersionInfo {
        name: "helm".into(),
        version: env!("CARGO_PKG_VERSION").into(),
    })
}

async fn get_openapi() -> Json<utoipa::openapi::OpenApi> {
    Json(openapi::document())
}
