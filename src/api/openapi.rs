//! OpenAPI document for the Stage 1 wallet API.
//!
//! The document is assembled here so route registration and the published
//! contract stay in one place. DTO shapes are generated from the `ToSchema`
//! derives on [`helm_net::protocol`] and [`super::dto`]; core types that are
//! opaque to OpenAPI are described as objects.

use super::dto::*;
use serde_json::json;
use utoipa::openapi::{Components, ComponentsBuilder, OpenApi};

fn components() -> Components {
    ComponentsBuilder::new()
        .schema_from::<TxStatus>()
        .schema_from::<SelectionStrategy>()
        .schema_from::<TransactionStatus>()
        .schema_from::<TransactionDetails>()
        .schema_from::<WalletOutputEntry>()
        .schema_from::<Payment>()
        .schema_from::<DeriveAddressRequest>()
        .schema_from::<DeriveAddressResponse>()
        .schema_from::<SighashInput>()
        .schema_from::<SighashRequest>()
        .schema_from::<SighashResponse>()
        .schema_from::<TransactionPlanRequest>()
        .schema_from::<TransactionPlan>()
        .schema_from::<ValidationResult>()
        .schema_from::<FeeEstimate>()
        .schema_from::<MempoolStats>()
        .schema_from::<NodeStatus>()
        .schema_from::<NodeInfo>()
        .schema_from::<BlockSummary>()
        .schema_from::<TransactionSettlement>()
        .schema_from::<SupplyInfo>()
        .schema_from::<BlockSubmissionStatus>()
        .schema_from::<BlockSubmission>()
        .schema_from::<AddressSummary>()
        .schema_from::<DialPeerRequest>()
        .schema_from::<AddOutcome>()
        .schema_from::<UtxoPage>()
        .schema_from::<TxOutputPage>()
        .schema_from::<PeerList>()
        .schema_from::<VersionInfo>()
        .schema_from::<ApiErrorBody>()
        .build()
}

/// Every Stage 1 route. Token authentication is deferred (ADR 0007), so no
/// `securitySchemes` entry is published.
pub fn document() -> OpenApi {
    let mut document: OpenApi = serde_json::from_value(json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Helm Wallet API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Wallet-facing HTTP API for the Helm node."
        },
        "paths": {
            "/": { "get": { "summary": "Welcome message", "responses": {} } },
            "/info": { "get": { "summary": "Node info and health", "responses": {} } },
            "/supply": { "get": { "summary": "Canonical supply and Mint Pool snapshot", "responses": {} } },
            "/transactions/{hash}/confirmations": { "get": { "summary": "Transaction confirmations", "responses": {} } },
            "/transactions/{hash}/block": { "get": { "summary": "Containing block", "responses": {} } },
            "/transactions/{hash}/settlement": { "get": { "summary": "Canonical transaction settlement", "responses": {} } },
            "/transactions/{hash}/status": { "get": { "summary": "Transaction status", "responses": {} } },
            "/transactions/{hash}/outputs": { "get": { "summary": "Unspent transaction outputs", "responses": {} } },
            "/transactions/{hash}": { "get": { "summary": "Transaction details", "responses": {} } },
            "/transactions/plan": { "post": { "summary": "Plan a transaction", "responses": {} } },
            "/transactions/validate": { "post": { "summary": "Validate a transaction", "responses": {} } },
            "/transactions/sighash": { "post": { "summary": "Compute a sighash", "responses": {} } },
            "/transactions": { "post": { "summary": "Broadcast a transaction", "responses": {} } },
            "/outputs/search": { "post": { "summary": "Search UTXOs", "responses": {} } },
            "/mempool": { "get": { "summary": "List mempool entries", "responses": {} } },
            "/mempool/stats": { "get": { "summary": "Mempool statistics", "responses": {} } },
            "/mempool/{hash}": { "get": { "summary": "Mempool entry", "responses": {} } },
            "/fees": { "get": { "summary": "Fee estimates", "responses": {} } },
            "/addresses": { "post": { "summary": "Derive an address", "responses": {} } },
            "/addresses/{address}": { "get": { "summary": "Address balance summary", "responses": {} } },
            "/addresses/{address}/utxos": { "get": { "summary": "Address UTXOs", "responses": {} } },
            "/blocks": { "post": { "summary": "Submit a candidate block", "responses": {} } },
            "/blocks/latest": { "get": { "summary": "Latest block", "responses": {} } },
            "/blocks/{hash}/body": { "get": { "summary": "Full block body", "responses": {} } },
            "/blocks/{hash}": { "get": { "summary": "Block by hash", "responses": {} } },
            "/peers": { "get": { "summary": "Connected peers", "responses": {} } },
            "/peers/dial": { "post": { "summary": "Dial a peer", "responses": {} } },
            "/version": { "get": { "summary": "Node version", "responses": {} } },
            "/openapi.json": { "get": { "summary": "This document", "responses": {} } }
        }
    }))
    .expect("static OpenAPI paths are valid");

    document.components = Some(components());
    document
}
