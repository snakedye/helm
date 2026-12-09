//! API-only envelopes. Wallet DTOs live in [`helm_net::protocol`] and are
//! re-exported here so handlers and the OpenAPI document share one definition.

pub use helm_net::protocol::*;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// A page of address UTXOs.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UtxoPage {
    pub items: Vec<WalletOutputEntry>,
    pub next_cursor: Option<String>,
}

/// A page of transaction outputs.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TxOutputPage {
    pub items: Vec<WalletOutputEntry>,
    pub next_cursor: Option<String>,
}

/// Connected peers.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PeerList {
    pub peers: Vec<String>,
}

/// Static version information.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct VersionInfo {
    pub name: String,
    pub version: String,
}

/// The flat JSON error body returned by every failed request.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
    #[schema(value_type = Object)]
    pub details: Option<serde_json::Value>,
    pub request_id: String,
}

/// Marker inserted by handlers whose error status intentionally carries a
/// structured success body (for example `GET /health` when quarantined).
#[derive(Clone, Copy, Debug, Default)]
pub struct StructuredBody;
