# Helm 0.3.0 — Wallet API Stage 1

This release extends the node's HTTP API into a wallet-facing Tier 1 and ships
one coordinated consensus safety fix. There is no database migration.

## Consensus

- `Transaction::verify` now rejects a transaction with neither inputs nor
  outputs (`MissingInputs`). Zero-input funding transactions that create an
  output remain valid for genesis and bootstrap.
- `Block::verify` rejects a block with no transactions before it can reach
  `add_block` and index `transactions[0]`.
- This is a coordinated upgrade; there is no activation height. See
  [ADR 0008](./adr/0008-reject-empty-transactions-and-blocks.md).

## Wallet API

- New transaction routes: status, full lookup, unspent outputs, validation,
  planning, and sighash.
- New address routes: balance summary, UTXOs, and derivation.
- New fee, mempool, block (latest/by-hash), peer, health, version, and OpenAPI
  routes.
- Request hardening: JSON error envelopes, request IDs, CORS, per-IP fixed-window
  rate limiting, configurable body limit and timeout.
- The API binds `127.0.0.1` by default. Token authentication is deferred; see
  [ADR 0007](./adr/0007-helm-api-token.md).

## Mempool and block acceptance

- The mempool now keeps a spend index and a minimum relay fee rate.
- Direct conflicts are replaced only when the new transaction's fee rate is
  strictly higher, compared exactly with integer cross-multiplication.
- Mining selects transactions by fee rate, tie-broken by transaction hash.
- RPC, gossip, and sync share one block-acceptance path. A block whose parent is
  a known non-tip block quarantines the node instead of writing a fork. The
  marker is persisted in the Redb recovery table. Recovery is deleting
  `HELM_INDEX_DB_PATH` and resyncing.

## Contract changes

- `/transactions/{hash}/confirmations` now applies a canonicality check;
  orphaned and unknown transactions still report `0`.
- `GET /blocks/{hash}` returns `404 block_not_found` instead of `400` for an
  unknown hash.
- `POST /transactions/plan` treats an omitted `fee_rate` as the node's suggested
  rate instead of `0.0`.
- `POST /transactions/validate` adds a `conflicts` field.
- `POST /transactions` keeps its legacy success body (a JSON number array) and
  adds `Location`, `X-Transaction-Hash`, `X-Transaction-Fee`,
  `X-Transaction-Vsize`, and `X-Replaced-Transactions` headers.
- `GET /mempool` keeps its path and schema.
- Duplicate broadcast returns `409 duplicate_transaction`; a rejected replacement
  returns `409 conflict` with `details.spent_by`.
- A node that accepted forks before this version may already have a corrupted
  UTXO set even without a marker. Reindex once after upgrading if that is
  possible.

## Tests

- `cargo test --workspace` covers the core fix, mempool policy, planning, status,
  pagination, and block quarantine.
- `cargo test -p helm --test api -- --ignored` runs the wallet API end to end.
- `tests/cli.rs` now disables the API rate limit and relay floor for its polling
  and zero-fee bootstrap transactions.
