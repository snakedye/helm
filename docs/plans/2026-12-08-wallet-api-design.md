# Wallet API Design Spec — Stage 1

> Update 2026-12-11: the core multisig module, its CLI commands, and the
> `/multisig/plan` and `/multisig/spend` endpoints were removed. References to
> those endpoints below are historical; the `OP_CHECKMULTISIG` primitive is
> still available for wallet-defined schemes.

## Summary

Extend the Helm node's HTTP API into a wallet-facing Tier 1 without changing consensus except for one approved validation safety fix. Stage 1 adds transaction status/lookup/outputs, validation, planning, sighash, address balance/UTXOs/derivation, fee estimation, mempool statistics, block latest/by-hash, peers, request hardening, JSON errors, OpenAPI, a mempool spend index with fee-rate conflict priority, and a shared block-acceptance path that quarantines the node on a fork instead of writing it.

Token authentication is deferred. The API binds loopback by default; the token design is recorded in `docs/adr/0007-helm-api-token.md`.

## Context

`src/api.rs` is a thin Axum adapter over `RpcClient`. `RpcClient` sends typed messages to `HelmNode` (`helm-net/src/node/mod.rs`), which owns the indexer and mempool. The current API exposes node info, confirmation counts, UTXO search, block summaries, mempool contents, transaction broadcast, and multisig plan/spend. It has no request hardening, no JSON error envelope, no OpenAPI, and no wallet read surface.

Four constraints shape this design:

- **`helm-core` is frozen except for one safety fix.** That fix makes empty transactions and empty non-genesis blocks fail `verify` instead of being accepted or panicking. It is a consensus tightening, shipped separately with an ADR and a minor version bump. No other core change is in scope.
- **The Redb store has no reorg rollback.** `add_block` writes the UTXO set before the tip check and never rolls back a losing chain (`helm-db/src/indexer.rs:380-399`). A fork block can delete canonical UTXOs and leave spendable phantom outputs. Stage 1 therefore refuses to write a block whose parent is a known non-tip block and quarantines the node instead.
- **There is no height index.** `BlockMetadata` is keyed by hash; height N requires a `prev_block_hash` walk from the tip. Stage 1 keeps `/blocks/latest` and `/blocks/{hash}` and drops block-by-height and height-range queries.
- **There is no history index.** `ADDRESS_TABLE` is an append-only address→`OutputId` map, `UTXO_TABLE` deletes spent outputs without recording the spender, and `TRANSACTION_TABLE` is last-writer-wins `tx_hash → block_hash`. Address history is deferred until a spent-by/height index exists.

Existing success wire formats stay compatible with `helm-cli` and `tests/cli.rs`. New endpoints use hex strings; the existing `POST /transactions` success body stays a JSON number array.

## Scope

**Stage 1 (this spec):**

- Transaction status, lookup, unspent/pending outputs, validation, planning, sighash.
- Address balance and UTXOs for V1/V2/V3 wallet outputs; address derivation.
- Fee estimation and mempool statistics.
- Block latest and block by hash.
- CORS, per-IP rate limit, body limit, timeout, request IDs, JSON errors, OpenAPI.
- Peer listing and dialing, health, version.
- Mempool spend index, minimum relay fee, fee-rate conflict priority, mining selection by fee rate.
- Shared block acceptance with pre-write fork quarantine and a persisted reindex marker.
- Consensus safety fix for empty transactions and empty non-genesis blocks.

**Explicitly deferred:**

- Bearer-token authentication (`HELM_API_TOKEN`); see ADR 0007. Until it lands, bind loopback and put a reverse proxy in front for remote access.
- Address history and the spent-by/height index it needs.
- UTXO reservations and reservation-aware planning.
- SSE notifications.
- Full transaction/block bodies, `/blocks/{hash}/full`, `/blocks/{hash}/transactions`, and archival spent-output reads (`include_spent=true`).
- Block-by-height and height-range queries; any height index.
- Store rollback/reorg support. Quarantine is the Stage 1 safety valve.
- V2/V3 transaction planning. V2/V3 reads are supported; multisig spends keep their existing endpoints.
- Multi-token auth, token rotation, WebSocket transport, and persistence of any node-level cache.

**Out of scope:**

- Any consensus change other than the approved validation safety fix.
- Merkle proofs (`Leaf` has private fields and no serialization).
- Block timestamps (neither `BlockHeader` nor `BlockMetadata` carries one).
- Native indexed history/spent-output/height lookups on the core trait.
- Compact block filters or light-client proofs.

## Design

### Architecture

```
client (loopback by default)
  │
  ▼
src/api.rs  ── limits / CORS / OpenAPI / error JSON
  │  RpcClient (mpsc)
  ▼
helm-net/src/node/mod.rs
  ├── indexer: Arc<RwLock<I>>              (Indexer + TryAsRef<dyn Ledger>)
  ├── mempool: Arc<RwLock<SimpleMempool>>  (transactions + spend index)
  ├── quarantine: needs-reindex flag
  └── shared accept_block (RPC, gossip, sync)
        │
        ├── helm-net/src/protocol.rs      (RpcRequest / RpcResponse / wallet DTOs)
        └── helm-net/src/node/mempool.rs
```

No history, reservations, or event hub. The node loop stays serial: every RPC handler runs to completion before the next (`helm-net/src/node/mod.rs:1037-1042`), so plans and broadcasts cannot interleave. Long work is bounded (see “Caps”).

### Components

| Component | Responsibility | File Path |
|---|---|---|
| API router & handlers | Route table, state, handlers | `src/api.rs` |
| API DTOs / OpenAPI | API-only envelopes (pagination wrappers, `ApiErrorBody`); re-exports protocol DTOs; OpenAPI assembly | `src/api/dto.rs`, `src/api/openapi.rs` |
| API limits | Fixed-window per-IP rate limiter, body limit, timeout, request IDs | `src/api/limits.rs` |
| Pagination | Cursor encode/decode for UTXOs and transaction outputs | `src/api/pagination.rs` |
| RPC protocol | New `RpcRequest` / `RpcResponse` variants, `RpcError`, wallet DTOs with `ToSchema` | `helm-net/src/protocol.rs` |
| Node RPC handlers | Status, lookup, plan, fee, validation, address reads, latest block, quarantine responses | `helm-net/src/node/mod.rs` |
| Mempool | `SimpleMempool`, spend index, fee-rate priority, lookup | `helm-net/src/node/mempool.rs` |
| Block acceptance | Shared `accept_block`, pre-write fork check, reindex marker | `helm-net/src/node/mod.rs` |
| Config | CORS, bind, limits, relay fee | `helm-net/src/config.rs` |
| Node bootstrap | Pass config into router, serve with `into_make_service_with_connect_info::<SocketAddr>()` | `src/main.rs` |
| Mining | Select mempool transactions by fee rate | `src/main.rs` |
| CLI compatibility | No token changes yet; existing flags and envs stay | `helm-cli/src/main.rs` |
| Integration tests | Wallet API end-to-end suite | `tests/api.rs` |
| Existing e2e | Keep `tests/cli.rs` green | `tests/cli.rs` |

### Configuration

All values are read by `Config::from_env()` in `helm-net/src/config.rs`; startup fails if a required value is invalid.

| Env var | Type | Default | Required | Validation |
|---|---|---|---|---|
| `HELM_API_BIND` | `IpAddr` | `127.0.0.1` | no | Loopback by default. Set `0.0.0.0` only behind a reverse proxy until token auth lands (ADR 0007). |
| `HELM_API_PORT` | `u16` | `3000` | no | Existing variable. |
| `HELM_API_CORS_ORIGINS` | `Vec<String>` | empty | no | Comma-separated origins (`https://host[:port]`). Empty disables CORS. Credentials are not enabled, so `*` allows any origin. |
| `HELM_API_RATE_LIMIT_PER_MIN` | `u32` | `120` | no | `0` disables. Applies per client IP (`ConnectInfo<SocketAddr>.ip()`), not per `SocketAddr`, so ephemeral source ports do not create fresh buckets. `OPTIONS`, `/health`, `/version`, and `/openapi.json` are exempt. |
| `HELM_API_MAX_BODY_BYTES` | `usize` | `1048576` | no | `1024..=16777216`. |
| `HELM_API_TIMEOUT_SECS` | `u64` | `30` | no | `1..=300`. |
| `HELM_MIN_RELAY_FEE_RATE` | `f64` | `1.0` | no | Finite, `>= 0.0`. Relay floor for mempool admission; also the empty-mempool fee fallback. |
| `HELM_BLOCK_FILE` | path | — | no | Required for body reads. Without it, body-dependent endpoints return `501 full_block_store_required`. |

The rate limiter uses a 60-second fixed window keyed by `addr.ip()`. A `429` returns `Retry-After: 60`. Idle keys older than two windows are swept every 256 checks, bounding map cardinality to active client IPs. Because the port is not part of the key, reconnecting cannot bypass the limit or leak a map entry per connection.

`HELM_API_TOKEN` is intentionally absent in Stage 1; ADR 0007 records the deferred design.

`ApiConfig` passed to `src/api.rs`:

```rust
pub struct ApiConfig {
    pub bind: std::net::IpAddr,
    pub port: u16,
    pub cors_origins: Vec<String>,
    pub rate_limit_per_min: u32,
    pub max_body_bytes: usize,
    pub timeout_secs: u64,
}
```

`Config` additions in `helm-net/src/config.rs`:

```rust
pub struct Config {
    // existing fields, including api_port and secret_key ...
    pub api_bind: std::net::IpAddr,
    pub api_cors_origins: Vec<String>,
    pub api_rate_limit_per_min: u32,
    pub api_max_body_bytes: usize,
    pub api_timeout_secs: u64,
    pub min_relay_fee_rate: f64,
}
```

`Config` currently derives `Debug` and contains `secret_key` (`helm-net/src/config.rs:54-70`). Replace the derive with a manual `Debug` implementation that prints `secret_key` as `<redacted>`. The token redaction rule is part of ADR 0007 and lands with authentication.

### Dependencies

Extend the existing top-level `Cargo.toml` dependencies (merge features; do not add duplicate keys):

```toml
tokio = { version = "1.0", features = ["rt-multi-thread", "macros", "net", "time", "sync"] }
tower-http = { version = "0.6", features = [
    "cors", "limit", "timeout", "trace", "request-id",
] }
utoipa = { version = "5", features = ["axum_extras"] }
serde_json = "1.0"
```

`tower` may be a dev-dependency (`util`) for middleware tests. There is no `subtle`, `tokio-stream`, or SSE dependency in Stage 1. `tower-http`'s `auth` feature is not needed while token auth is deferred.

Add to `helm-net/Cargo.toml`:

```toml
utoipa = { version = "5", optional = true }

[features]
# existing protocol/config/full lists stay as they are; add:
schema = ["dep:utoipa"]
# full already includes `protocol`; add "schema":
# full = ["libp2p", "tokio", "postcard", "tracing", "config", "protocol", "schema"]
```

`helm-net/src/protocol.rs` owns every wallet DTO. `utoipa` must stay optional: making it a required `helm-net` dependency forces the OpenAPI stack onto builds that only enable `protocol`. Put `dep:utoipa` behind the `schema` feature that `full` enables, and gate the derives with `#[cfg_attr(feature = "schema", derive(ToSchema))]` (and the `use utoipa::ToSchema;` import similarly). `src/api/dto.rs` owns only API envelopes (pagination wrappers and `ApiErrorBody`) and re-exports protocol DTOs.

No new dependencies for `helm-core`, `helm-db`, or `helm-cli`.

### Data Model

The DTO snippets below show `ToSchema` directly for readability. In the implementation, every `ToSchema` derive is written as `#[cfg_attr(feature = "schema", derive(ToSchema))]`, and the import is `#[cfg(feature = "schema")] use utoipa::ToSchema;`.

```rust
// helm-net/src/protocol.rs
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

fn zero_hash() -> Hash { [0u8; 32] }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TxStatus {
    Pending,
    Confirmed,
    Orphaned,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SelectionStrategy {
    LargestFirst,
    SmallestFirst,
    All,
}

impl Default for SelectionStrategy {
    fn default() -> Self { Self::LargestFirst }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TransactionStatus {
    #[serde(serialize_with = "serialize_to_hex", deserialize_with = "deserialize_hash_hex")]
    #[schema(value_type = String)]
    pub tx_hash: TransactionHash,
    pub status: TxStatus,
    pub confirmations: u64,
    #[serde(default, serialize_with = "serialize_opt_hex", deserialize_with = "deserialize_opt_hex")]
    #[schema(value_type = Option<String>)]
    pub block_hash: Option<Hash>,
    pub height: Option<u32>,
    pub fee: Option<u64>,
    pub vsize: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TransactionDetails {
    #[schema(value_type = Object)]
    pub transaction: Transaction,
    pub status: TransactionStatus,
}

/// One output shape shared by UTXO listings, transaction outputs, and plan inputs.
/// V0 outputs are never returned by wallet listings; V1/V2/V3 are.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WalletOutputEntry {
    #[schema(value_type = Object)]
    pub id: OutputId,
    #[schema(value_type = Object)]
    pub output: Output,
    pub spent_in_mempool: bool,
    pub pending: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Payment {
    #[serde(serialize_with = "serialize_to_hex", deserialize_with = "deserialize_hash_hex")]
    #[schema(value_type = String)]
    pub address: Hash,
    pub amount: u64,
    #[serde(default = "zero_hash", serialize_with = "serialize_to_hex", deserialize_with = "deserialize_hash_hex")]
    #[schema(value_type = String)]
    pub data: Hash,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeriveAddressRequest {
    #[serde(serialize_with = "serialize_to_hex", deserialize_with = "deserialize_hash_hex")]
    #[schema(value_type = String)]
    pub public_key: PublicKey,
    #[serde(default = "zero_hash", serialize_with = "serialize_to_hex", deserialize_with = "deserialize_hash_hex")]
    #[schema(value_type = String)]
    pub data: Hash,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeriveAddressResponse {
    #[serde(serialize_with = "serialize_to_hex", deserialize_with = "deserialize_hash_hex")]
    #[schema(value_type = String)]
    pub address: Hash,
    pub version: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SighashInput {
    #[serde(serialize_with = "serialize_to_hex", deserialize_with = "deserialize_hash_hex")]
    #[schema(value_type = String)]
    pub tx_hash: TransactionHash,
    pub index: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SighashRequest {
    pub inputs: Vec<SighashInput>,
    #[schema(value_type = Vec<Object>)]
    pub outputs: Vec<Output>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SighashResponse {
    #[serde(serialize_with = "serialize_to_hex", deserialize_with = "deserialize_hash_hex")]
    #[schema(value_type = String)]
    pub sighash: Hash,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TransactionPlanRequest {
    #[serde(default, serialize_with = "serialize_hashes_to_hex", deserialize_with = "deserialize_hashes_from_hex_prefixed")]
    #[schema(value_type = Vec<String>)]
    pub from_addresses: Vec<Hash>,
    pub recipients: Vec<Payment>,
    #[serde(default, serialize_with = "serialize_opt_hex", deserialize_with = "deserialize_opt_hex")]
    #[schema(value_type = Option<String>)]
    pub change_address: Option<Hash>,
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub inputs: Vec<OutputId>,
    /// Omitted means "use the node's current suggested fee rate".
    #[serde(default)]
    pub fee_rate: Option<f64>,
    #[serde(default)]
    pub strategy: SelectionStrategy,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TransactionPlan {
    #[schema(value_type = Vec<Object>)]
    pub inputs: Vec<WalletOutputEntry>,
    #[schema(value_type = Vec<Object>)]
    pub outputs: Vec<Output>,
    #[serde(serialize_with = "serialize_to_hex", deserialize_with = "deserialize_hash_hex")]
    #[schema(value_type = String)]
    pub sighash: Hash,
    pub fee: u64,
    pub vsize: u64,
    pub total_input: u64,
    pub change: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ValidationResult {
    /// Always `true` for a `200`; invalid transactions return `422`.
    pub valid: bool,
    pub fee: u64,
    pub vsize: u64,
    #[serde(default, serialize_with = "serialize_hashes_to_hex", deserialize_with = "deserialize_hashes_from_hex_prefixed")]
    #[schema(value_type = Vec<String>)]
    pub conflicts: Vec<TransactionHash>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FeeEstimate {
    pub mempool_size: usize,
    pub mempool_vsize: u64,
    pub min_fee_rate: f64,
    pub median_fee_rate: f64,
    pub max_fee_rate: f64,
    pub suggested_fee_rate: f64,
    pub suggested_fee: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MempoolStats {
    pub count: usize,
    pub total_vsize: u64,
    pub total_fees: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HealthStatus {
    pub status: String,
    pub syncing: bool,
    pub needs_reindex: bool,
    pub tip_height: u32,
    #[serde(default, serialize_with = "serialize_opt_hex", deserialize_with = "deserialize_opt_hex")]
    #[schema(value_type = Option<String>)]
    pub tip_hash: Option<Hash>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AddressSummary {
    #[serde(serialize_with = "serialize_to_hex", deserialize_with = "deserialize_hash_hex")]
    #[schema(value_type = String)]
    pub address: Hash,
    pub balance: u64,
    pub spendable_balance: u64,
    pub utxo_count: usize,
    pub pending_spend_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DialPeerRequest {
    pub multiaddr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AddOutcome {
    #[serde(serialize_with = "serialize_to_hex", deserialize_with = "deserialize_hash_hex")]
    #[schema(value_type = String)]
    pub hash: TransactionHash,
    pub fee: u64,
    pub vsize: u64,
    #[serde(serialize_with = "serialize_hashes_to_hex", deserialize_with = "deserialize_hashes_from_hex_prefixed")]
    #[schema(value_type = Vec<String>)]
    pub replaced: Vec<TransactionHash>,
}
```

New hex helpers live in `helm-net/src/protocol.rs` (not `helm-core`):

```rust
pub fn deserialize_hash_hex<'de, D>(deserializer: D) -> Result<Hash, D::Error>
where D: serde::Deserializer<'de> {
    let value = String::deserialize(deserializer)?;
    const_hex::decode_to_array(value.trim_start_matches("0x")).map_err(serde::de::Error::custom)
}

pub fn deserialize_hashes_from_hex_prefixed<'de, D>(deserializer: D) -> Result<Vec<Hash>, D::Error>
where D: serde::Deserializer<'de> {
    Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .map(|value| const_hex::decode_to_array(value.trim_start_matches("0x")).map_err(serde::de::Error::custom))
        .collect()
}
```

Responses serialize hashes without `0x`; requests accept optional `0x` for fields using these helpers. Compound `OutputId` fields (`TransactionPlanRequest.inputs`, `WalletOutputEntry.id`) keep the core `{ tx_hash, index }` shape; core `OutputId` decoding requires unprefixed hex. `SighashInput` is the `0x`-tolerant pair form. Existing wire types (`Output`, `OutputId`, `BlockSummary`, `Transaction`, `MempoolEntry`) remain unchanged.

Removed from the data model: `ActivityDirection`, `HistoryState`, `HistoryIndex`, `AddressActivity`, `AddressHistoryPage`, `Reservation`, `ReserveOutputsRequest`, `NodeEvent`, `BlockTransactions`.

### Mempool

`SimpleMempool` is a struct with a spend index:

```rust
pub trait Mempool: Send + Sync {
    fn add<L: Indexer>(&mut self, tx: Transaction, indexer: &L) -> Result<AddOutcome, MempoolError>;
    fn get(&self, tx_hash: &TransactionHash) -> Option<Cow<'_, Transaction>>;
    fn spender(&self, output_id: &OutputId) -> Option<TransactionHash>;
    fn get_transactions(&self) -> impl Iterator<Item = Cow<'_, Transaction>>;
    fn remove_transactions(&mut self, tx_hashes: impl IntoIterator<Item = TransactionHash>);
    /// Remove every transaction that spends any of `inputs`. Returns the hashes removed.
    fn remove_spending(&mut self, inputs: impl IntoIterator<Item = OutputId>) -> Vec<TransactionHash>;
    /// Re-run `verify` against the chain indexer and evict every transaction that now fails.
    fn prune_invalid<L: Indexer>(&mut self, indexer: &L) -> Vec<TransactionHash>;
    fn clear(&mut self);
}

pub struct MempoolConfig {
    pub min_relay_fee_rate: f64,
}

pub struct SimpleMempool {
    transactions: HashMap<TransactionHash, Transaction>,
    spends: HashMap<OutputId, TransactionHash>,
    config: MempoolConfig,
}

#[derive(Debug)]
pub enum MempoolError {
    Duplicate { tx_hash: TransactionHash },
    FailedVerification(String),
    FeeTooLow { rate: f64, min_rate: f64 },
    Conflict { spent_by: TransactionHash },
}
```

`SimpleMempool::new(config)` stores the policy. The mempool does not accept a transaction that spends another mempool transaction's output; `verify` only reads the chain indexer, so there are no descendants to evict.

`add` algorithm:

1. Reject duplicate hashes with `Duplicate`.
2. Run `tx.verify(indexer)`; map failures to `FailedVerification`.
3. Compute `fee = tx.fee(indexer)` and `vsize = tx.vsize()` once.
4. If `vsize > 0` and `fee / vsize < config.min_relay_fee_rate`, return `FeeTooLow { rate, min_rate }`.
5. Collect `conflicts` from `spends` for every input ID. A transaction spending an unconfirmed output fails step 2, so conflicts are only direct double-spends.
6. If `conflicts` is non-empty, compute each conflict's fee and vsize. Require the new transaction's fee rate to be **strictly greater than every** conflict's fee rate. Compare with integer cross-multiplication to avoid floating-point rounding:
   `new_fee * conflict_vsize > conflict_fee * new_vsize`.
   If any conflict is equal or higher, return `Conflict { spent_by }` with a deterministic conflict (the highest-rate conflict, tie-broken by hash).
7. Remove every conflict from `transactions` and `spends`.
8. Insert the new transaction and map every input to its hash.
9. Return `AddOutcome { hash, fee, vsize, replaced }` with `replaced = sorted(conflicts)`.

There is no incremental-fee rule and no RBF config toggle; fee-rate priority is always on. Fee-rate priority applies to local broadcasts and gossip identically. A replacement never re-gossips the evicted transactions.

`remove_transactions`, `remove_spending`, `prune_invalid`, and `clear` remove both the transaction and its spend-index entries. `main.rs` constructs `SimpleMempool::new(MempoolConfig { min_relay_fee_rate: config.min_relay_fee_rate })`.

`MempoolError::FeeTooLow` is surfaced by the RPC layer as `422 invalid_transaction` with the actual rate and floor in the message; it is a policy rejection, not a signature/consensus failure. `Conflict` maps to `409 conflict`.

Mining selection (`src/main.rs:159-183`) sorts mempool entries by fee rate descending, tie-broken by transaction hash, and includes transactions until `MAX_BLOCK_SIZE` is exhausted. The miner claims the sum of selected fees.

### Block Acceptance and Fork Quarantine

All three block paths — RPC `BroadcastBlock`, gossip `NewBlock`, and sync `SyncResponse::Blocks` — call one shared `HelmNode::accept_block(block)`. No path may call `indexer.add_block` directly. The helper performs the pre-write check, then the write, then mempool cleanup.

**Pre-write check (before any indexer write):**

1. If `needs_reindex` is already set, return `NodeRequiresReindex` without writing.
2. If `indexer.get_block_metadata(&block.header().hash()).is_some()`, return `Duplicate` and do nothing.
3. If `block.prev_block_hash == [0u8; 32]`:
   - If the indexer has no tip, accept the genesis block.
   - Otherwise return `InvalidBlockHash`; a second genesis is invalid.
4. If `block.prev_block_hash == tip.hash`, it is a normal extension; accept.
5. If `indexer.get_block_metadata(&block.prev_block_hash).is_some()`, the parent is a known non-tip block: this is a fork. Persist the reindex marker and return `Quarantined` **without writing the block**.
6. If the parent is unknown, return `InvalidBlockHash` and drop the block. This is ordinary out-of-order gossip or a gap; it must not quarantine the node.

**On accept:**

1. Take the indexer write lock, call `add_block`, record the new tip, and release the lock. `add_block` is a single Redb write transaction: a verification or write error aborts without changing the UTXO set.
2. Take the mempool write lock and call `remove_spending` for every input in the block. This removes the included transactions and any conflicting mempool transaction spending the same inputs, so `spender()` never points at an output the block consumed.
3. Return `Accepted { tip_hash, height }`.
4. If `add_block` fails on the RPC path, call `mempool.prune_invalid(indexer)` defensively; the block is not applied, so unrelated mempool transactions remain.

**Quarantine behavior:**

- Persist a `NEEDS_REINDEX_KEY` marker in the Redb `RECOVERY_TABLE` (or an equivalent marker that survives restart).
- Set the node's `needs_reindex` flag, log the fork block hash and parent, and stop mining, block acceptance, gossip processing, and sync. The miner loop and the gossip/sync handlers check the flag before doing work. Do not write the fork block or any later block.
- The API continues to serve `GET /health`, `GET /version`, and `GET /openapi.json`. Every wallet route returns `503 node_requires_reindex`. `/health` returns `503` with `status: "reindex_required"` and `needs_reindex: true`.
- On startup, if the marker is set, the node starts degraded: API up, consensus tasks stopped, log a reindex instruction.
- Recovery is deleting `HELM_INDEX_DB_PATH` and restarting to resync from peers. Deleting the DB clears the marker. There is no in-place rollback.
- A node that stored forks before this version may already have a corrupted UTXO set and no marker. Operators should reindex once after upgrading if their node ever accepted a fork block; the release notes say so.

**Why quarantine instead of fork handling.** `write_block_to_utxo_set` removes every input before the tip check and never rolls back (`helm-db/src/indexer.rs:256-301,380-399`). A losing fork deletes canonical UTXOs and leaves phantom outputs that `Transaction::verify` and `Block::verify` accept. Quarantine prevents new damage; it does not repair old damage. A rollback-capable store is future work.

### RPC Additions

The blocks below list new variants plus the explicit response change. All other existing variants remain unchanged. `BroadcastTransaction` changes its success response from `TransactionHash` to `TransactionAccepted(AddOutcome)`.

```rust
pub enum RpcRequest {
    GetHealth,
    GetTransaction { tx_hash: TransactionHash },
    GetTransactionStatus { tx_hash: TransactionHash },
    GetTransactionOutputs { tx_hash: TransactionHash },
    GetMempoolEntry { tx_hash: TransactionHash },
    GetLatestBlock,
    GetBlockByHash { hash: Hash }, // existing
    ValidateTransaction { tx: Transaction },
    PlanTransaction { request: TransactionPlanRequest },
    GetFeeEstimate { tx_vsize: Option<u64> },
    GetMempoolStats,
    GetAddressSummary { address: Hash },
    GetAddressUtxos { address: Hash, min_amount: u64 },
    // existing: GetNetworkInfo, GetConfirmations, GetBlockByTxHash, GetOutputs,
    // GetMempool, BroadcastTransaction, PlanMultisig, SpendMultisig, Dial, ...
}
```

```rust
pub enum RpcResponse {
    Health(HealthStatus),
    TransactionDetails(TransactionDetails),
    TransactionStatus(TransactionStatus),
    TxOutputs(Vec<WalletOutputEntry>),
    MempoolEntry(MempoolEntry),
    LatestBlock(BlockSummary),
    Validation(ValidationResult),
    TransactionPlan(TransactionPlan),
    FeeEstimate(FeeEstimate),
    MempoolStats(MempoolStats),
    AddressSummary(AddressSummary),
    Utxos(Vec<WalletOutputEntry>),
    TransactionAccepted(AddOutcome),
    // existing: Ok, NetworkInfo, Confirmations, Outputs, Transaction,
    // Transactions, BlockSummary, MultisigPlan
}
```

Removed: `RpcResponse::TransactionHash`, `Blocks`, `Block`, `BlockTransactions`, `Reservation`, `Reservations`, `AddressHistory`.

`RpcClient::broadcast_transaction` returns `AddOutcome`; one typed client method is added per new request, each returning `Result<T, RpcError>`.

`RpcError` gains explicit variants so the API can map statuses:

```rust
#[derive(Debug)]
pub enum RpcError {
    ChannelClosed,
    LockError,
    UnexpectedResponse(RpcResponse),
    BadRequest(String),
    InvalidPath(String),
    NotFound { resource: &'static str, id: String },
    DuplicateTransaction(TransactionHash),
    Conflict { spent_by: TransactionHash },
    OutputSpent(OutputId),
    OutputIndeterminate(OutputId),
    InvalidTransaction(String),
    InsufficientFunds { available: u64, required: u64 },
    TooManyInputs { count: usize },
    TooManyOutputs { count: usize },
    UnsupportedInputVersion(OutputId),
    FullStoreRequired,
    BlockBodyUnavailable,
    NodeRequiresReindex,
    StatusWalkTooLong,
}
```

`NotFound { resource: "block", id }` replaces `BadRequest` for an unknown block hash. `GetMempoolEntry` returns `NotFound { resource: "transaction", id }` when absent. `FullStoreRequired` is for pruned nodes; `BlockBodyUnavailable` is for a full node whose block file does not contain the genesis or an older body (`cursor: None`, `helm-db/src/indexer.rs:478-489`). `OutputIndeterminate` is for a spent-vs-invalid-index ambiguity when no block body is available. `StatusWalkTooLong` is for a canonicality walk beyond the cap.

Implement `Display` for every new variant; the display string becomes `message`.

### Interfaces / API Surface

Token authentication is deferred (ADR 0007); Stage 1 has no `Authorization` requirement. The API binds `127.0.0.1` by default. Remote exposure requires `HELM_API_BIND` plus a reverse proxy that provides authentication and TLS.

Middleware order, outermost first: request ID → error-body finalizer → CORS/preflight → rate limit → body limit → timeout → handler. `GET /health`, `GET /version`, `GET /openapi.json`, and `OPTIONS` skip rate limiting. Request parsing uses custom extractors that return `ApiError::InvalidRequest` directly, so Axum's default JSON/query/path rejection responses (including its `422` for a body that parses as JSON but fails the target type) never reach the client. `ApiError::into_response` stores the structured body in response extensions; the error-body finalizer sits outside rate-limit, body-limit, and timeout, reads that extension, injects the request ID, and converts tower-http's plain-text 408/413 responses (plus any other unstructured `>= 400` status) without parsing response bodies. The body limit is applied twice on purpose: `DefaultBodyLimit::max(api_max_body_bytes)` on the Axum router **and** tower-http's limit. Axum otherwise enforces its own 2 MB JSON limit and would reject bodies between 2 MB and `HELM_API_MAX_BODY_BYTES` with a plain-text 413 before tower-http sees them. Setting `DefaultBodyLimit::max(cfg)` (or `disable()`) makes the configured limit authoritative.

| Method | Path | Full store | Success |
|---|---|---|---|
| GET | `/transactions/{hash}/status` | no | `200 TransactionStatus` |
| GET | `/transactions/{hash}` | confirmed/orphaned only | `200 TransactionDetails` |
| GET | `/transactions/{hash}/outputs` | no | `200 { items, next_cursor }` |
| POST | `/transactions/plan` | no | `200 TransactionPlan` |
| POST | `/transactions/validate` | no | `200 ValidationResult` |
| POST | `/transactions/sighash` | no | `200 SighashResponse` |
| POST | `/transactions` | no | `201` legacy hash body + headers |
| GET | `/mempool` | no | `200 [MempoolEntry]` |
| GET | `/mempool/stats` | no | `200 MempoolStats` |
| GET | `/mempool/{hash}` | no | `200 MempoolEntry` |
| GET | `/fees?tx_vsize=` | no | `200 FeeEstimate` |
| GET | `/addresses/{address}` | no | `200 AddressSummary` |
| GET | `/addresses/{address}/utxos` | no | `200 { items, next_cursor }` |
| POST | `/addresses` | no | `200 DeriveAddressResponse` |
| GET | `/blocks/latest` | no | `200 BlockSummary` |
| GET | `/blocks/{hash}` | no | `200 BlockSummary` |
| GET | `/peers` | no | `200 { peers }` |
| POST | `/peers/dial` | no | `202` |
| GET | `/health` | no | `200` / `503` |
| GET | `/version` | no | `200` |
| GET | `/openapi.json` | no | `200` |

Existing routes retained with path and success-body compatibility: `/`, `/info`, `/transactions/{hash}/confirmations`, `/transactions/{hash}/block`, `/outputs/search`. Two response contracts change: `/confirmations` gains the canonicality check (unknown/orphaned still returns `{ "confirmations": 0 }`), and `GET /blocks/{hash}` returns `404 block_not_found` instead of `400` for an unknown hash. `GET /mempool` is listed for OpenAPI registration only; `POST /transactions` adds the headers below.

Not registered in Stage 1: `/addresses/{address}/history`, `/blocks?height=`, `/blocks?from_height=`, `/blocks/{hash}/full`, `/blocks/{hash}/transactions`, `/utxos/reservations`, `/utxos/reservations/{id}`, and `/events`. `GET /transactions/{hash}/outputs` has no `include_spent` parameter.

#### Caps

- Status canonicality walks at most 100,000 confirmations. Beyond that, return `503 status_walk_too_long` rather than scanning to genesis on the serial node loop.
- Block endpoints do not walk by height; `/blocks/latest` reads the tip in O(1), and `/blocks/{hash}` reads metadata in O(1).
- UTXO and transaction-output pages default to 100 and cap at 1,000.
- The plan caps inputs and outputs at 255 each.

#### Pagination ownership

- **Address UTXOs:** `GetAddressUtxos` returns all matching V1/V2/V3 entries. The API sorts by `OutputId` and paginates in memory with cursor `{tx_hash}:{index}`. `min_amount` is inclusive; `limit` defaults to 100 and caps at 1,000.
- **Transaction outputs:** `GetTransactionOutputs` returns all unspent outputs (max 256). The API paginates by output index; cursor is the index; `limit` defaults to 100 and caps at 1,000. Index 255 is checked explicitly because `Query::TransactionID` ranges over `0..255` and excludes it.
- `limit=0` is `400 invalid_request`. Cursors are opaque to clients; malformed cursors are `400 invalid_request`.

#### Route to RPC mapping

| Route | RPC |
|---|---|
| `GET /transactions/{hash}/status` | `GetTransactionStatus` |
| `GET /transactions/{hash}` | `GetTransaction` |
| `GET /transactions/{hash}/outputs` | `GetTransactionOutputs` |
| `POST /transactions/plan` | `PlanTransaction` |
| `POST /transactions/validate` | `ValidateTransaction` |
| `POST /transactions/sighash` | none (API, `helm_core::sighash`) |
| `POST /transactions` | `BroadcastTransaction` |
| `GET /mempool` | `GetMempool` |
| `GET /mempool/stats` | `GetMempoolStats` |
| `GET /mempool/{hash}` | `GetMempoolEntry` |
| `GET /fees` | `GetFeeEstimate` |
| `GET /addresses/{address}` | `GetAddressSummary` |
| `GET /addresses/{address}/utxos` | `GetAddressUtxos` |
| `POST /addresses` | none (API, `helm_core::commitment`) |
| `GET /blocks/latest` | `GetLatestBlock` |
| `GET /blocks/{hash}` | `GetBlockByHash` (existing) |
| `GET /peers` | `GetNetworkInfo` (existing; read `peers`) |
| `POST /peers/dial` | `Dial` (existing) |
| `GET /health` | `GetHealth` |
| `GET /version` | none |
| `GET /openapi.json` | none |

Failure contracts: `GET /mempool/{hash}` returns `404 transaction_not_found` when absent. `GET /blocks/latest` returns `404 block_not_found` when the node has no tip. `GET /blocks/{hash}` returns `404 block_not_found` for an unknown hash.

#### Transaction status

`GET /transactions/{hash}/status` → `200 TransactionStatus`.

Status precedence: `confirmed > pending > orphaned > unknown`.

- `confirmed`: the containing block is an ancestor of the tip; `confirmations = tip.height - block.height + 1`. Canonicality walks up to `tip.height - block.height` metadata links, capped at 100,000; beyond the cap, `503 status_walk_too_long`. A block whose height exceeds the tip is never canonical.
- `pending`: present in the mempool.
- `orphaned`: a known block contains the transaction, but that block is not on the tip lineage. This can only come from a pre-upgrade database; new forks are quarantined.
- `unknown`: not in the mempool or any known block.

`block_hash` and `height` identify the containing block for `confirmed` and `orphaned` transactions and are `None` for `pending`/`unknown`. `fee` is present only for pending transactions. For confirmed/orphaned transactions it is `None`: their inputs are already spent, so `Transaction::fee(indexer)` would return 0, and blocks do not retain spent outputs. `vsize` is present whenever the body is available (pending, or confirmed/orphaned with a full block store); otherwise it is `None`.

`get_block_from_transaction` is backed by a last-writer-wins `TRANSACTION_TABLE`, so it can point at a fork block when the same transaction appears on both chains. The handler verifies the mapped block is on the tip lineage. If not, a full node fetches the canonical block at that height and looks for the transaction hash there; a match is `confirmed`, otherwise `orphaned`. A pruned node cannot fetch the canonical body: return `501 block_body_unavailable` for that ambiguous case rather than a false `orphaned`.

The existing `/confirmations` handler uses the same canonical check. Unknown/orphaned returns `{ "confirmations": 0 }`.

#### Transaction lookup

`GET /transactions/{hash}` → `200 TransactionDetails`; `404 transaction_not_found`; `501 full_block_store_required` when the transaction is confirmed/orphaned and no `Ledger` exists; `501 block_body_unavailable` when a `Ledger` exists but the block body was never stored (for example, genesis indexed before `with_fs`).

Lookup order: mempool first, then `get_block_from_transaction` + `Ledger::get_block`, then find the transaction by hash inside the block. Transactions with zero outputs are not discoverable through `get_block_from_transaction`; documented. The legacy `/transactions/{hash}/block` endpoint keeps returning the containing block without a canonicality check; use `/status` to distinguish `orphaned`.

#### Transaction outputs

`GET /transactions/{hash}/outputs?limit=100&cursor=`

- Returns unspent outputs from `Query::TransactionID`, plus outputs of a pending mempool transaction (`pending: true`).
- V0 outputs are excluded from the listing. The Redb store re-inserts the previous block's lead output, so a spent V0 output would otherwise appear unspent. V1/V2/V3 outputs are returned.
- `spent_in_mempool` comes from `mempool.spender`.
- `pending` is `true` only for outputs of a pending mempool transaction.
- A transaction has at most 256 outputs (indices `0..=255`). `Query::TransactionID` ranges over `0..255` and excludes index 255, so the handler also checks `indexer.get_output(OutputId::new(hash, 255))` explicitly.
- Cursor is the output index; limit defaults to 100, max 1,000.
- Archival spent-output reads (`include_spent=true`) are deferred; the parameter is not accepted.

#### Transaction planning

`POST /transactions/plan` → `200 TransactionPlan`; `400 invalid_request`; `404 output_not_found`; `409 output_spent`; `422 insufficient_funds`/`too_many_inputs`/`too_many_outputs`/`unsupported_input_version`/`output_indeterminate`.

Request rules:

- If `inputs` is non-empty, only those pinned outputs are candidates. Otherwise candidates are `Query::Addresses(from_addresses)`.
- `from_addresses` may be empty only when `inputs` is non-empty; otherwise `400`.
- `change_address` defaults to `from_addresses[0]`; required when `from_addresses` is empty.
- `recipients` must be non-empty and every amount must be `> 0`; otherwise `400`.
- `fee_rate` is optional. If omitted, the node uses the current suggested fee rate (the same value `GET /fees` returns, including `HELM_MIN_RELAY_FEE_RATE` when the mempool is empty). If supplied, it must be finite and `0.0..=1_000_000.0`; otherwise `400`. Never default to `0.0` silently.
- Plan supports V1/P2PKH inputs only. Candidates from `from_addresses` are filtered to V1 outputs; V2/V3 candidates are ignored. Pinned V2/V3 outputs return `422 unsupported_input_version`. Multisig spends are built by wallets; the node exposes no multisig plan/spend endpoints.
- Candidates spent in the mempool are excluded.
- Pinned inputs are validated for existence, mempool-spend, and V1 output version:
  - `get_output` returns `Some` → unspent.
  - `get_output` is `None` and `get_block_from_output` is `None` → `404 output_not_found`.
  - `get_output` is `None` and `get_block_from_output` is `Some`:
    - A full node fetches the block and checks the output index. An index outside the transaction's output range is `404 output_not_found`; an in-range index is `409 output_spent`.
    - A pruned node cannot distinguish spent from invalid index; return `422 output_indeterminate`.
  - `mempool.spender(id)` is `Some` → `409 output_spent`.
- Plan cap is 255 inputs and 255 outputs (core hard cap is 256 for each; the margin matches the existing multisig limit).
- `TransactionPlan.inputs` is `[WalletOutputEntry]`; `spent_in_mempool` is always `false` because mempool-spent candidates are excluded; `pending` is `false`.

Selection and fee pseudocode:

```
fee_rate = request.fee_rate.unwrap_or_else(|| suggested_fee_rate())
candidates = pins or query_outputs(Addresses(from_addresses))
filter spent_in_mempool
filter V1 outputs only
if recipients.len() > 255: return too_many_outputs { count: recipients.len() }
sort by amount (largest/smallest) with OutputId tie-break; "all" uses every candidate
selected = []
total = 0
vsize_no_change = sum(recipient_vsize)
fee_no_change = ceil(fee_rate * vsize_no_change)
loop:
  if no candidates left: return insufficient_funds { available: total, required: recipient_total + fee_no_change }
  selected.push(next candidate)
  if selected.len() > 255: return too_many_inputs { count: selected.len() }
  total = sum(selected.amount)
  recipient_total = sum(recipients.amount)
  vsize_no_change = sum(input_vsize) + sum(recipient_vsize)
  fee_no_change = ceil(fee_rate * vsize_no_change)
  vsize_with_change = vsize_no_change + 73
  fee_with_change = ceil(fee_rate * vsize_with_change)
  if total >= recipient_total + fee_with_change:
      if recipients.len() == 255:
          outputs = recipients
          fee = total - recipient_total
          vsize = vsize_no_change
          return plan
      change = total - recipient_total - fee_with_change
      if change > ceil(fee_rate * 73):
          outputs = recipients + change_output
          fee = fee_with_change
          vsize = vsize_with_change
      else:
          outputs = recipients
          fee = total - recipient_total
          vsize = vsize_no_change
      return plan
  else if total >= recipient_total + fee_no_change:
      outputs = recipients
      fee = total - recipient_total
      vsize = vsize_no_change
      return plan
```

`input_vsize = 81` for V1 inputs (`OutputId` 33 + `(32 + 64) / 2`). `recipient_vsize = 73` for non-zero V1 outputs. `change_output = Output::to_address(Version::ONE, change, change_address, &[0; 32])`. `sighash = helm_core::sighash(selected_ids.iter(), outputs.iter())`.

`insufficient_funds.required` is `recipient_total + fee_no_change` computed with all eligible candidates selected. For the UTXO-1000/recipient-1000/rate-1.0 case, one input plus one recipient is 154 vbytes, so `required = 1000 + 154 = 1154`. `available` is the sum of all eligible candidates after filtering.

Plans are advisory: candidate reads under separate indexer/mempool locks may race with a block, and broadcast re-validates every input.

#### Validation

`POST /transactions/validate` accepts a raw `Transaction` body and runs `tx.verify(&indexer)` without changing the mempool. It also reports mempool conflicts informationally: `conflicts` lists transactions currently spending any of the same inputs. Validation returns `200` for a transaction that conflicts (the caller decides whether to broadcast); invalid transactions return `422 invalid_transaction`.

```json
{ "valid": true, "fee": 123, "vsize": 200, "conflicts": ["ab..."] }
```

`valid` is always `true` on a `200`. Empty transactions are rejected by the core `MissingInputs` fix and return `422 invalid_transaction` with the `TransactionError` display string in `message`.

#### Sighash and address derivation

`POST /transactions/sighash` accepts `SighashRequest`:

```json
{
  "inputs": [{ "tx_hash": "aa...", "index": 0 }],
  "outputs": [/* core Output JSON */]
}
→ { "sighash": "cc..." }
```

Input hashes accept optional `0x`; outputs use the existing core `Output` JSON shape. Empty `inputs` or `outputs` are hashed as empty collections. Malformed hex is `400 invalid_request`. The handler calls `helm_core::sighash`.

`POST /addresses` accepts `DeriveAddressRequest`:

```json
{ "public_key": "aa...", "data": "0000...0000" }
→ { "address": "bb...", "version": 1 }
```

`public_key` and `data` accept optional `0x`; `data` defaults to 32 zero bytes. The handler calls `helm_core::commitment`. Malformed hex is `400 invalid_request`.

#### Address balance and UTXOs

`GET /addresses/{address}`:

```json
{
  "address": "aa...",
  "balance": 3000,
  "spendable_balance": 2000,
  "utxo_count": 2,
  "pending_spend_count": 1
}
```

With UTXOs 1000 (mempool-spent) and 2000, `balance` is 3000 and `spendable_balance` is 2000.

- `balance` sums V1/V2/V3 UTXOs. V0 mining/lead outputs are excluded because the Redb store re-inserts a spent lead output (`helm-db/src/indexer.rs:273-278`), so `get_output`/`Query::Addresses` would otherwise report it as unspent.
- `pending_spend_count` counts V1/V2/V3 UTXOs spent by mempool transactions.
- `spendable_balance` sums V1/V2/V3 UTXOs with no mempool spender. It is a wallet-wide balance; `POST /transactions/plan` can only spend V1, so V2/V3 funds are spendable through the multisig endpoints, not the plan endpoint.
- `utxo_count` counts V1/V2/V3 UTXOs.

`GET /addresses/{address}/utxos?limit=100&cursor=&min_amount=0` returns `{ items: [WalletOutputEntry], next_cursor }`, sorted by `OutputId` ascending. `min_amount` is inclusive (`amount >= min_amount`). Only V1/V2/V3 outputs are returned; V0 lead outputs are omitted. Mempool-spent UTXOs are included: `spent_in_mempool` is `true` when `mempool.spender` returns a hash. Every item has `pending=false`. Cursor is `{tx_hash}:{index}`. `limit` defaults to 100, max 1,000.

#### Blocks

`GET /blocks/latest` → `200 BlockSummary`; `404 block_not_found` when the node has no tip.

`GET /blocks/{hash}` keeps its existing success body and returns `404 block_not_found` for an unknown hash. This requires `GetBlockByHash` to return `RpcError::NotFound { resource: "block", id }` instead of `BadRequest`.

Block-by-height, height ranges, `/blocks/{hash}/full`, and `/blocks/{hash}/transactions` are not registered in Stage 1.

#### Fees and mempool stats

`GET /fees?tx_vsize=250`:

```json
{
  "mempool_size": 3,
  "mempool_vsize": 600,
  "min_fee_rate": 0.5,
  "median_fee_rate": 2.0,
  "max_fee_rate": 5.0,
  "suggested_fee_rate": 2.0,
  "suggested_fee": 500
}
```

Rates are `fee / vsize`. Transactions with `vsize == 0` are excluded from percentile rates; if no positive-vsize samples remain, the empty-mempool fallback applies. Empty mempool returns `min_fee_rate = median_fee_rate = max_fee_rate = HELM_MIN_RELAY_FEE_RATE`; `suggested_fee_rate` is the same, and `suggested_fee = ceil(rate * tx_vsize)` when `tx_vsize` is supplied. `GET /mempool/stats` returns `{ count, total_vsize, total_fees }`.

#### Peers

`GET /peers` → `{ "peers": ["12D3..."] }`. `POST /peers/dial` accepts `DialPeerRequest` (`{ "multiaddr": "/ip4/1.2.3.4/tcp/9000" }`) and returns `202`; malformed multiaddrs return `400 invalid_request`.

#### Broadcast and fee-rate conflict priority

`POST /transactions` keeps its existing success body (JSON number array) and `201 Created`. `send_raw_tx` uses `outcome.hash` for the body and `Location`, and `outcome.fee`, `outcome.vsize`, and `outcome.replaced` for the headers. The existing handler already emits `Location: /transactions/0x{hex}`; Stage 1 adds the target route. On a pruned node, following `Location` for a confirmed transaction returns `501`; use `/status` for status-only reads.

New response headers:

- `Location: /transactions/0x{hex}`
- `X-Transaction-Hash: {hex}`
- `X-Transaction-Fee: {u64}`
- `X-Transaction-Vsize: {u64}`
- `X-Replaced-Transactions: {hex},{hex}` (omitted when empty)

Fee-rate conflict priority:

- Conflicts are detected via the mempool spend index. Mempool transactions cannot spend unconfirmed outputs, so there are no descendants.
- A new transaction evicts all direct conflicts only when its fee rate is strictly greater than every conflict's fee rate, compared by integer cross-multiplication.
- On success, remove conflicts and insert the replacement; `replaced` is sorted lexicographically by `TransactionHash` so responses are deterministic.
- Equal or lower fee rate returns `409 conflict` with `details.spent_by`.
- There is no incremental-fee rule and no config toggle. This is local mempool policy; operators on the same network should run the same policy.
- Duplicate broadcast returns `409 duplicate_transaction` with `details.tx_hash`. Wallet clients may treat this as success.

#### Health, version, OpenAPI

`GET /health` → `200 { "status": "ok", "syncing": false, "needs_reindex": false, "tip_height": 42, "tip_hash": "ab..." }` from `RpcRequest::GetHealth`; `503 node_unavailable` when the RPC channel is closed; `503` with `status: "reindex_required"` and `needs_reindex: true` when quarantined. `tip_hash` is `None` only when the node has no tip. `tip_height` is `u32`, matching `BlockMetadata`/`BlockSummary`; the legacy `NodeInfo.tip_height` remains `u64` and is cast at the API boundary.

`GET /version` → `200 { "name": "helm", "version": env!("CARGO_PKG_VERSION") }`.

`GET /openapi.json` serves a `utoipa` document. There is no `securitySchemes` entry in Stage 1; ADR 0007 adds `bearerAuth` when authentication lands. New DTOs derive `ToSchema`; fields holding `helm-core` types use `#[schema(value_type = Object)]`, collections of those types use `#[schema(value_type = Vec<Object>)]`, hash fields use `#[schema(value_type = String)]`, and hash lists use `#[schema(value_type = Vec<String>)]`. Optional hash fields must use `#[schema(value_type = Option<String>)]`; otherwise OpenAPI marks them non-nullable even though the JSON value can be `null`. Legacy response types (`NodeInfo`, `BlockSummary`, `MempoolEntry`, core `OutputEntry`) remain unchanged and are registered as opaque `Object` schemas because `helm-core` is frozen.

### Data Flow

Lock order is fixed: **indexer → mempool**. Handlers never hold both while awaiting. All RPC handlers run serially on the node event loop (`helm-net/src/node/mod.rs:1037-1042`); two plans, or a plan and a broadcast, cannot interleave. The HTTP timeout is client-side and does **not** cancel node-side work, so handlers must stay bounded: status canonicality is capped, address UTXO reads are wallet-sized, and block reads are O(1).

1. **Plan**
   1. Handler parses `TransactionPlanRequest`, calls `RpcClient::plan_transaction`.
   2. Node locks `indexer` read, then `mempool` read to snapshot candidates and spenders; it releases both before computing.
   3. Node resolves the effective `fee_rate` (`request.fee_rate` or the current suggested rate), selects V1 inputs, and computes `fee`, `vsize`, outputs, and `sighash`.
   4. Node returns `TransactionPlan`.

2. **Broadcast / fee-rate conflict**
   1. API parses `Transaction`, calls `broadcast_transaction`.
   2. Node locks `indexer` read, then `mempool` write.
   3. `SimpleMempool::add` checks the relay floor, verifies, finds conflicts, applies the strict fee-rate rule, removes conflicts, inserts, and returns `AddOutcome`.
   4. Node gossips the transaction.
   5. API returns `201`, `Location`, and `X-*` headers.

3. **Status**
   1. Node resolves the containing block via `get_block_from_transaction` and remaps a non-canonical result to the canonical block at the same height when a `Ledger` is available.
   2. Node checks canonicality by walking metadata links, capped at 100,000 confirmations.
   3. If no canonical block is found, node checks the mempool; a hit yields `pending`.
   4. A non-canonical containing block yields `orphaned`; otherwise `unknown`.
   5. Node returns `TransactionStatus`.

4. **Block acceptance** (shared by RPC, gossip, and sync)
   1. Node runs the pre-write check: duplicate, genesis, normal extension, known non-tip parent (quarantine), or unknown parent (reject).
   2. For an accepted block, node writes it under the indexer write lock.
   3. Node removes every mempool transaction spending any block input via `remove_spending`.
   4. Node returns `Accepted`; the caller resumes normal operation.
   5. On a known non-tip parent, node persists `NEEDS_REINDEX_KEY`, sets `needs_reindex`, and stops consensus work.

## Error Handling

All errors return a flat `ApiErrorBody`:

```json
{
  "code": "insufficient_funds",
  "message": "available 1000, required 1154",
  "details": { "available": 1000, "required": 1154 },
  "request_id": "3f2a..."
}
```

`src/api.rs` uses:

```rust
pub enum ApiError {
    Rpc(RpcError),
    InvalidPath(String),
    InvalidRequest(String),
    PayloadTooLarge,
    RequestTimeout,
    RateLimited { retry_after_secs: u64 },
    Internal(String),
}
```

`ApiError::Rpc` delegates to the mapping table below. `InvalidPath`, `PayloadTooLarge`, `RequestTimeout`, and `RateLimited` are constructed by the path parser, middleware, and extractor layers. `InvalidRequest` is constructed by the custom request extractors; `Internal` wraps unexpected handler failures.

`ApiError::into_response` builds the `ApiErrorBody` with an empty `request_id`, serializes it, and stores a clone of the body in the response extensions. It never needs access to the request.

All body, query, and path parsing goes through a custom `FromRequest`/`FromRequestParts` wrapper that maps `JsonRejection`, `QueryRejection`, and `PathRejection` to `ApiError::InvalidRequest`. This is the layer that turns Axum's `422` for a structurally valid JSON body that fails the target type into `400 invalid_request` (for example, a bad hex string inside a body).

A `request_id` middleware runs first: it reads a well-formed inbound `X-Request-Id` or generates 16 random bytes, stores the value in request extensions, and sets `X-Request-Id` on the response. An outer `error_body` finalizer then:

- If the response carries an `ApiErrorBody` extension, clones it, fills `request_id` from extensions, and replaces the body with the re-serialized JSON. It never reads or parses the original response bytes.
- For tower-http timeout and body-limit responses, constructs `408 request_timeout` / `413 payload_too_large` from the status.
- For any other `>= 400` response with no extension, constructs a generic body from the status code, including Axum's own 2 MB `DefaultBodyLimit` 413 if it ever escapes.

This is the single place that knows the request ID; handlers and `IntoResponse` stay request-agnostic. Success responses pass through untouched.

```rust
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
    #[schema(value_type = Object)]
    pub details: Option<serde_json::Value>,
    pub request_id: String,
}
```

`ApiError::into_response` always returns `Json(ApiErrorBody)` and inserts the same body value into `Response::extensions_mut()`. `ApiErrorBody` is registered as an OpenAPI schema.

| Code | HTTP | Trigger |
|---|---|---|
| `invalid_path` | 400 | Bad hex hash in path |
| `invalid_request` | 400 | Malformed query/body, empty recipients, invalid fee rate |
| `not_found` | 404 | Generic missing resource |
| `transaction_not_found` | 404 | Unknown transaction |
| `block_not_found` | 404 | Unknown block |
| `output_not_found` | 404 | Pinned output does not exist |
| `conflict` | 409 | Conflicting mempool spend at equal or lower fee rate |
| `duplicate_transaction` | 409 | Transaction already in mempool |
| `output_spent` | 409 | Pinned output is already spent on-chain or in the mempool |
| `output_indeterminate` | 422 | Spent-vs-invalid-index ambiguity with no block body |
| `invalid_transaction` | 422 | `TransactionError` from `verify`, or a mempool relay-fee rejection |
| `insufficient_funds` | 422 | Plan cannot reach target |
| `too_many_inputs` | 422 | Plan exceeds 255 inputs |
| `too_many_outputs` | 422 | Plan exceeds 255 outputs |
| `unsupported_input_version` | 422 | Pinned output is not V1 |
| `payload_too_large` | 413 | Body exceeds `HELM_API_MAX_BODY_BYTES` |
| `request_timeout` | 408 | Request exceeds `HELM_API_TIMEOUT_SECS` |
| `rate_limited` | 429 | Per-IP limit exceeded; includes `Retry-After` |
| `internal` | 500 | Unexpected handler error |
| `full_block_store_required` | 501 | Body-dependent endpoint on a pruned node |
| `block_body_unavailable` | 501 | Full node whose block file lacks the body |
| `bad_gateway` | 502 | Unexpected RPC response |
| `node_unavailable` | 503 | RPC channel closed |
| `node_busy` | 503 | Indexer/mempool lock unavailable |
| `node_requires_reindex` | 503 | Fork quarantine; reindex required |
| `status_walk_too_long` | 503 | Canonicality walk exceeds 100,000 confirmations |

`ApiError` maps `RpcError`:

| `RpcError` | HTTP | Code |
|---|---|---|
| `InvalidPath(msg)` | 400 | `invalid_path` |
| `NotFound { resource, id }` | 404 | `{resource}_not_found` |
| `DuplicateTransaction(hash)` | 409 | `duplicate_transaction` |
| `Conflict { spent_by }` | 409 | `conflict` |
| `OutputSpent(id)` | 409 | `output_spent` |
| `OutputIndeterminate(id)` | 422 | `output_indeterminate` |
| `InvalidTransaction(msg)` | 422 | `invalid_transaction` |
| `InsufficientFunds { available, required }` | 422 | `insufficient_funds` |
| `TooManyInputs { count }` | 422 | `too_many_inputs` |
| `TooManyOutputs { count }` | 422 | `too_many_outputs` |
| `UnsupportedInputVersion(id)` | 422 | `unsupported_input_version` |
| `FullStoreRequired` | 501 | `full_block_store_required` |
| `BlockBodyUnavailable` | 501 | `block_body_unavailable` |
| `NodeRequiresReindex` | 503 | `node_requires_reindex` |
| `StatusWalkTooLong` | 503 | `status_walk_too_long` |
| `BadRequest(msg)` | 400 | `invalid_request` |
| `ChannelClosed` | 503 | `node_unavailable` |
| `LockError` | 503 | `node_busy` |
| `UnexpectedResponse(_)` | 502 | `bad_gateway` |

Implement `Display` for every new `RpcError` variant; the display string becomes `message`. Path parsing in `src/api.rs` constructs `ApiError::InvalidPath` directly for bad hex.

Existing error messages are preserved inside `message` so `helm-cli` stderr assertions continue to pass. Success bodies are unchanged; only error bodies become JSON.

## Testing Strategy

Test seams: the rate limiter takes an explicit `Instant` per check; the API router is constructed directly in tests. The 408 test needs a deterministic slow handler: add a test-only route/middleware gated behind `cfg(debug_assertions)` or a `test-hooks` feature that sleeps for `HELM_TEST_SLOW_HANDLER_MS`; set it above `HELM_API_TIMEOUT_SECS` in that test. Never expose the hook in release builds.

| Level | Case | Input | Expected |
|---|---|---|---|
| Unit (serde) | Hex round-trip | `TransactionPlan { sighash: [0xab; 32] }` | JSON contains `"abab..."`; deserializes back |
| Unit (serde) | Enum casing | `TxStatus::Confirmed`, `SelectionStrategy::LargestFirst` | `"confirmed"`, `"largest_first"` |
| Unit (plan) | One input | UTXO 2000, recipient 1500, `fee_rate=1.0` | 1 input, 2 outputs, vsize 227, fee 227, change 273 |
| Unit (plan) | Two inputs | UTXOs 1000+1000, recipient 1600, `fee_rate=1.0` | 2 inputs, vsize 308, fee 308, change 92 |
| Unit (plan) | Dust change | UTXO 1200, recipient 1000, `fee_rate=1.0` | 1 output, fee 200, change 0 |
| Unit (plan) | Insufficient | UTXO 1000, recipient 1000, `fee_rate=1.0` | `422 insufficient_funds { available: 1000, required: 1154 }` |
| Unit (plan) | Mempool-spent excluded | UTXO 2000 spent in mempool | `422 insufficient_funds { available: 0 }` |
| Unit (plan) | Empty request | no `from_addresses`, no `inputs` | `400 invalid_request` |
| Unit (plan) | Pinned only | `inputs=[id]`, `from_addresses=[]`, change address set | `200` plan using that input |
| Unit (plan) | Default change | `from_addresses=[A]`, no `change_address` | change output pays A |
| Unit (plan) | Omitted fee rate | empty mempool, no `fee_rate`, UTXO 2000, recipient 1000 | fee 227 at default 1.0 sat/vB |
| Unit (plan) | Default fee rate | `fee_rate` omitted, suggested rate 2.0 | plan fee uses 2.0, never 0 |
| Unit (plan) | All strategy | 3 eligible UTXOs, `strategy=all` | all 3 selected |
| Unit (plan) | Bad fee rate | `fee_rate=NaN` or `-1` | `400 invalid_request` |
| Unit (plan) | Too many outputs | 256 recipients | `422 too_many_outputs { count: 256 }` |
| Unit (plan) | Too many inputs | 256 candidates needed | `422 too_many_inputs { count: 256 }` |
| Unit (plan) | Non-V1 pin | pinned V2 output | `422 unsupported_input_version` |
| Unit (plan) | V2/V3 candidate ignored | `from_addresses` with only V2 funds | `422 insufficient_funds` |
| Unit (plan) | Output indeterminate | known tx, invalid index, pruned node | `422 output_indeterminate` |
| Unit (RBF-lite) | Higher rate | old 100/200 (0.5), new 301/200 (1.505) | accepted, `replaced=[old]` |
| Unit (RBF-lite) | Equal rate | old 100/200, new 100/200 | `409 conflict` |
| Unit (RBF-lite) | Lower rate | old 1000/200 (5.0), new 1001/300 (3.337) | `409 conflict` |
| Unit (RBF-lite) | Multi-conflict | old 100/200 and 50/200, new 351/200 | accepted; `replaced` sorted by hash |
| Unit (RBF-lite) | Integer comparison | rates that differ only below f64 precision | strict comparison is exact |
| Unit (mempool) | Min relay fee | tx rate 0.4, `HELM_MIN_RELAY_FEE_RATE=0.5` | rejected with `FeeTooLow`; broadcast maps to `422 invalid_transaction` |
| Unit (mempool) | Policy wiring | `SimpleMempool::new(MempoolConfig { min_relay_fee_rate })` | `add` uses the stored value |
| Unit (status) | Tip tx | tx in tip block | `confirmed`, confirmations 1 |
| Unit (status) | Fork tx | tx in non-canonical pre-upgrade block | `orphaned`, confirmations 0 |
| Unit (status) | Fork/canonical duplicate | tx in fork and canonical block at same height, full node | `confirmed` using canonical block |
| Unit (status) | Ambiguous pruned | tx mapped to fork, canonical body unavailable | `501 block_body_unavailable`, not `orphaned` |
| Unit (status) | Pending | tx in mempool | `pending`, fee/vsize set |
| Unit (status) | Confirmed fee | confirmed tx, full store | `fee: null`; `vsize` set |
| Unit (status) | Unknown | random hash | `unknown` |
| Unit (status) | Walk cap | tx older than 100,000 blocks | `503 status_walk_too_long` |
| Unit (cursor) | UTXO pagination | 2 UTXOs, `limit=1` | first item + cursor; second page returns second |
| Unit (pagination) | Malformed cursor | `cursor=not-a-cursor` | `400 invalid_request` |
| Unit (pagination) | Zero limit | `limit=0` | `400 invalid_request` |
| Unit (pagination) | Outputs page | 3 outputs, `limit=2` | 2 outputs + cursor; next page 1 item |
| Unit (outputs) | Index 255 | tx with 256 outputs, index 255 unspent | index 255 returned |
| Unit (outputs) | V0 excluded | mining tx with V0 lead output | V0 omitted; V1 reward returned |
| Unit (outputs) | V2/V3 included | tx with V2 and V3 outputs | both returned |
| Unit (balance) | Pending | UTXOs 1000+2000, 1000 mempool-spent | balance 3000, spendable 2000, pending 1 |
| Unit (balance) | V2/V3 balance | V1 1000 + V2 2000 + V3 3000 | balance 6000, utxo_count 3 |
| Unit (balance) | V0 lead output | spent V0 lead output still returned by `get_output` | excluded from balance and UTXOs |
| Unit (address) | Min amount | UTXOs 10, 100, `min_amount=50` | only 100 returned |
| Unit (address) | Mempool-spent listing | UTXO spent in mempool | item included; `spent_in_mempool=true` |
| Unit (address) | V2/V3 listing | V2 and V3 UTXOs | both returned |
| Unit (fees) | Empty mempool | no entries, `tx_vsize=250` | min/median/max 1.0, suggested rate 1.0, suggested fee 250 |
| Unit (fees) | Median | rates 0.5, 2.0, 5.0, `tx_vsize=250` | median 2.0, suggested fee 500 |
| Unit (fees) | Zero vsize | one zero-vsize tx, `tx_vsize=250` | excluded; fallback rate and fee |
| Unit (sighash) | Known vector | one `OutputId`, one `Output` | matches `helm_core::sighash` output |
| Unit (address) | Derivation | public key `[1;32]`, zero data | `address == commitment(pk, data)`, version 1 |
| Unit (rate) | Fixed window | 120 requests at `t`, 121st at `t+1s`; next at `t+61s` | 121st `429`; `t+61s` request `200` |
| Unit (rate) | Idle eviction | key idle > 2 windows, 256 checks | key removed from limiter map |
| Unit (accept) | Normal extension | block whose parent is the tip | written; mempool spends removed |
| Unit (accept) | Duplicate | known block hash | ignored; no write |
| Unit (accept) | Known non-tip parent | fork block | `Quarantined`; no write; marker persisted |
| Unit (accept) | Unknown parent | out-of-order gossip | `InvalidBlockHash`; no quarantine |
| Unit (accept) | Genesis | first block, no tip | accepted |
| Unit (accept) | Persisted marker | restart after quarantine | node starts degraded; wallet routes `503` |
| Unit (core) | Empty transaction | tx with no inputs | `MissingInputs` |
| Unit (core) | Empty non-genesis block | block with no transactions | `BlockError`, no panic |
| Unit (core) | Empty prev-zero block | genesis-shaped block after genesis | `BlockError`, no panic |
| Integration (errors) | Flat shape | `GET /transactions/{unknown}` | JSON has top-level `code`, `message`, `details`, `request_id`; no `error` wrapper |
| Integration (errors) | Bad hex in body | `POST /transactions/sighash` with `inputs[0].tx_hash="zz"` | `400 invalid_request`, not Axum's `422` |
| Integration (errors) | Request ID echoed | send `X-Request-Id: abc` on any error | response header and `request_id` are `abc` |
| Integration (limits) | Body too large | `HELM_API_MAX_BODY_BYTES=1048576`, body of 2 MiB | `413 payload_too_large` JSON |
| Integration (limits) | Large body allowed | `HELM_API_MAX_BODY_BYTES=16777216`, body of 3 MiB | no `413`; reaches the handler |
| Integration (limits) | Timeout | `HELM_TEST_SLOW_HANDLER_MS > HELM_API_TIMEOUT_SECS` | `408 request_timeout` |
| Integration (health) | RPC closed | drop RPC channel, `GET /health` | `503 node_unavailable` |
| Integration (health) | Quarantined | fork block received | `/health` 503 `needs_reindex=true`; wallet routes `503 node_requires_reindex` |
| Integration (validation) | Bad signature | validate tx with corrupt signature | `422 invalid_transaction` |
| Integration (validation) | Empty tx | validate tx with no inputs | `422 invalid_transaction` |
| Integration (validation) | Conflicts reported | validate tx whose input is spent in mempool | `200 valid=true` with non-empty `conflicts` |
| Integration (rate) | Limit | 121 requests/min | 121st `429`, `Retry-After: 60`; `/health` exempt |
| Integration (broadcast) | Pending → confirmed | broadcast tx; mine block | status pending then confirmed, confirmations 1 |
| Integration (broadcast) | Location | broadcast tx | `Location` resolves to `/transactions/0x...`; full node returns `200` |
| Integration (broadcast) | Duplicate | rebroadcast same tx | `409 duplicate_transaction` with `tx_hash` |
| Integration (broadcast) | Conflict | broadcast lower-fee conflicting tx | `409 conflict` with `spent_by` |
| Integration (broadcast) | Replacement | broadcast higher-fee conflicting tx | `201`; `X-Replaced-Transactions` lists old hash |
| Integration (outputs) | Pending | pending tx | outputs `pending=true`, no V0 |
| Integration (mempool) | Missing entry | `GET /mempool/{unknown}` | `404 transaction_not_found` |
| Integration (blocks) | Latest | `GET /blocks/latest` | `200 BlockSummary` matching tip |
| Integration (blocks) | Unknown hash | `GET /blocks/{random}` | `404 block_not_found` |
| Integration (pruned) | Confirmed lookup | pruned node, confirmed tx | `501 full_block_store_required` |
| Integration (pruned) | Pending lookup | pruned node, pending tx | `200` |
| Integration (pruned) | Genesis body | full node, genesis indexed before `with_fs` | `501 block_body_unavailable` |
| Integration (openapi) | Schema | `GET /openapi.json` | JSON contains `/transactions/plan`; no `bearerAuth` |
| Integration (peers) | List/dial | `GET /peers`; `POST /peers/dial` bad multiaddr | peers array; `400 invalid_request` |
| Integration (version) | Version | `GET /version` | `200` with `name: "helm"` |
| Compatibility | CLI | existing `tests/cli.rs`, `HELM_API_RATE_LIMIT_PER_MIN=0` | all commands pass; 500 ms polling cannot trip the limiter; error substrings unchanged |
| Compatibility | Legacy body | `POST /transactions` | body remains JSON number array; headers added |
| Config | Bind default | start node without `HELM_API_BIND` | binds `127.0.0.1` |
| Config | Bind override | `HELM_API_BIND=0.0.0.0` | binds all interfaces |
| Serialized | Plan then broadcast | plan selects UTXO, then a broadcast spends it | broadcast succeeds; subsequent plan excludes it |

## Migration Path

Implement in the order below, one PR per step. Step 0 is a consensus change and must land first with its own ADR and minor version bump.

0. **Consensus safety fix.** Make `Transaction::verify` return `MissingInputs` for an empty input list (`helm-core/src/transaction.rs:54-55,560-567`), and make `Block::verify` reject an empty non-genesis block before `add_block` can index `transactions[0]` (`helm-core/src/block.rs:201-225`, `helm-db/src/indexer.rs:372`). Add an ADR, tests, and a minor version bump (for example `0.2.2` → `0.3.0`). This is a coordinated upgrade; there is no activation height.
1. **Hardening.** Add JSON errors, request IDs, body limit (with `DefaultBodyLimit::max`), timeout, per-IP rate limit, CORS config, `HELM_API_BIND` with loopback default, and the `Location` route. Keep existing success bodies. No token.
2. **Tier 1 reads/writes.** Add status, transaction lookup, outputs, mempool entry, address balance/UTXOs, fee/mempool stats, block latest/by-hash, peers/dial, address derivation, sighash, plan, and validate.
3. **Mempool and block acceptance.** Add the spend index, minimum relay fee, fee-rate conflict priority, mining selection by fee rate, shared `accept_block`, the pre-write fork check, and the persisted reindex marker.
4. **Tests and docs.** Add `tests/api.rs`, update `.env.template`, `README.md`, Docker examples, and release notes. `tests/cli.rs` needs no token, but set `HELM_API_RATE_LIMIT_PER_MIN=0` so its 500 ms polling cannot trip the limiter.

**Contract changes to call out in release notes:** `/transactions/{hash}/confirmations` now applies the canonicality check (orphaned/unknown still returns `0`); `GET /blocks/{hash}` changes an unknown-hash response from `400` to `404 block_not_found`; `POST /transactions/plan` treats an omitted `fee_rate` as the suggested rate instead of `0.0`; `POST /transactions/validate` adds a `conflicts` field; `POST /transactions` keeps its success body but adds `X-*` headers; `GET /mempool` keeps its path and schema; the API binds loopback by default; RBF-lite replaces conflicting mempool transactions by fee rate; a fork now quarantines the node instead of writing the fork block.

No database migration is required. The quarantine marker is written into the existing `RECOVERY_TABLE`. Nodes without `HELM_BLOCK_FILE` keep working for UTXO/status reads and return `501 full_block_store_required` for body reads. A node that stored forks before this version may already have a corrupted UTXO set; reindex once after upgrading. Deleting `HELM_INDEX_DB_PATH` clears the marker and forces a resync.

Rollback: endpoints are additive; RBF-lite has no config switch, so rolling it back requires restoring the previous binary. Token auth is not in Stage 1, so there is no auth rollback. History, reservations, and SSE do not exist to roll back.

## Open Questions

No blocking design questions remain for Stage 1. Deferred work:

- **Token authentication.** ADR 0007 records the design; implementation is a later spec. Until then, bind loopback and use a reverse proxy for remote access.
- **History.** Needs a `helm-db` spent-by/height index or an on-demand block scan; the current in-memory replay idea is dropped.
- **Reservations.** Deferred; when they land, read listings should default to showing reserved outputs with flags, while plan selection excludes them.
- **SSE.** Deferred; revisit address-level filtering and `EventSource` auth with ADR 0007.
- **Full-body/archival reads.** `/blocks/{hash}/full`, `/blocks/{hash}/transactions`, `include_spent=true`, and genesis/older bodies with `cursor: None`.
- **Height index.** A canonical height→hash table would restore block-by-height and range queries.
- **Store rollback.** Reorg-safe UTXO handling is the real fix behind quarantine.
- **V2/V3 planning.** Reads cover V2/V3; planning and fee selection remain V1-only.
- **Multi-token auth, WebSocket, persistence.** Deferred by scope.

## Decision Log

| Decision | Options Considered | Chosen | Rationale |
|---|---|---|---|
| Stage scope | Tier 1, Tier 1+2 | Tier 1 | Stage 1 ships a usable wallet surface; history, reservations, SSE, full-body reads, and height queries are deferred. |
| Auth | Required token, optional token, deferred | Deferred; ADR 0007 | Token implementation is a hard cutover; record the design, bind loopback, and land it separately. |
| Read versions | V1 only, V1/V2/V3 | V1/V2/V3 | V2 multisig and V3 witness outputs are spendable; only V0 is the lead/mint output. Planning stays V1-only. |
| V0 filtering | Include, filter V0, filter V1 | Exclude V0 | The Redb store re-inserts a spent lead output; treating it as a UTXO corrupts balances. Mining rewards are V1 and remain visible. |
| History | In-memory replay, DB index, drop | Drop for now | The existing Indexer cannot answer spend history; an in-memory global index is large and was not justified. |
| Reservations | In-memory store, drop | Drop for now | Deferred with the rest of Tier 2; plan is advisory without them. |
| SSE | SSE, WebSocket, drop | Drop for now | Deferred; no event hub in Stage 1. |
| Height lookup | Metadata walk, height index, drop | Drop | No height index; a walk is O(tip-N). Height queries return with a future index. |
| Fork handling | Write forks, rollback store, quarantine | Pre-write quarantine | The store cannot roll back and a fork corrupts the UTXO set; refusing known non-tip parents is the safe Stage 1 behavior. |
| Quarantine recovery | In-place rollback, delete-and-resync | Delete-and-resync | No store repair API; a persisted marker and resync are honest and simple. |
| Mempool conflicts | Accept both, reject, fee-rate priority | Fee-rate priority | A single highest-fee-rate transaction wins; no incremental rule or config toggle. |
| Mining selection | HashMap order, fee-rate order | Fee-rate order | Block space is finite; highest fee rate first with a hash tie-break. |
| Core changes | Frozen, validation safety fix | Safety fix | Empty transactions and empty non-genesis blocks are a remote panic/acceptance gap; fix at the source with an ADR and minor bump. |
| Existing wire format | Preserve, break cleanup | Preserve success bodies | Keeps `helm-cli` and `tests/cli.rs` working; new endpoints carry normalized hex. |
| Error bodies | Plain text, JSON | JSON with legacy message | Structured codes for wallets; preserves CLI assertion substrings. |
| Request ID source | Handler-only, middleware | Custom extractors + response extension + outer finalizer | Extractors return `ApiError::InvalidRequest` before Axum renders its own 422; `into_response` stores the body in extensions; the finalizer only injects `X-Request-Id` and handles 408/413 without parsing bytes. |
| Body limit | Axum default, tower-http, both | Both, configured via `DefaultBodyLimit::max` | Axum's 2 MB default would otherwise reject configured bodies before tower-http sees them. |
| OpenAPI | Static file, `utoipa` | `utoipa` | Generated from handlers/DTOs; avoids drift. No security scheme until auth lands. |
| Rate limiting | None, tower middleware, custom | Custom fixed window | Small dependency footprint; per-IP with `ConnectInfo`. |
| Bind address | `0.0.0.0`, loopback | Loopback default | No auth yet; remote exposure must be explicit and proxied. |
| Plan input cap | 256 (core hard cap), 255 | 255 | Matches the existing multisig limit and leaves headroom. |
| Reorg rollback | Add store rollback, document divergence | Quarantine + document | Store rollback is future work; quarantine prevents new corruption. |
| Duplicate broadcast | Idempotent 200, 400, 409 | `409 duplicate_transaction` | Explicit and safe; wallets can treat it as success. |
| Plan fee default | `0.0`, suggested rate, require explicit | Suggested rate when omitted | Zero-fee plans are almost never intended. |
