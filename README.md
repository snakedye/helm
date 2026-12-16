# HELM — The Next Generation UTXO Ledger

## Introduction
HELM is a compact UTXO ledger that ties transaction semantics to consensus via the Lead UTXO model. It includes a stack-based VM for programmable spending conditions and a Chained Mask Proof-of-Work for block production.

See [WHITEPAPER.md](./WHITEPAPER.md) for the full protocol rationale and design details.

> [!NOTE]
> AI is used in the development and coding of this project.

## Components
- [helm](./) — Node binary. Boots and runs a local node, orchestrates networking, mempool, block assembly, consensus validation, and persistence.
- [helm-core](./helm-core) — Core library. Defines blocks, transactions, the UTXO model, validation rules, and the VM used to enforce spending conditions.
- [helm-net](./helm-net) — Networking layer. Implements libp2p-based peer discovery, gossip, mempool sync, and RPC endpoints consumed by the node.
- [helm-db](./helm-db) — Storage backend. Durable store for blocks, indices, and UTXO state; intended to be the node's pluggable persistence layer.
- [helm-cli](./helm-cli) — Command-line tools. Small utilities to inspect peers/state, construct and sign transactions, and broadcast them to a running node.


## Requirements
- Rust (stable) + Cargo
- `gcc` (for some deps)

## Quick start

Clone:
```sh
git clone https://github.com/snakedye/helm.git
cd helm
```

## Build
```sh
cargo build --workspace --release
```

Build one crate:
```sh
cargo build -p helm --release
```

## Run (single node)
1. Create a 32-byte secret (hex, 64 chars), e.g.:
```sh
openssl rand -hex 32
```
2. Configure and run a full node:
```sh
export HELM_SECRET_KEY=<your-64-hex>
export HELM_BLOCK_FILE=./var/node/blocks.dat
export HELM_INDEX_DB_PATH=./var/node/index.db
cargo run -p helm --release
```

For a pruned node, omit `HELM_BLOCK_FILE` from the environment and `.env`,
or set it to an empty value. Keep `HELM_INDEX_DB_PATH` set to persist the
UTXO Set and Block Metadata across restarts. Pruned nodes validate extensions
of the current Tip. Serving Block bodies and switching forks require a full
store. Use fresh storage and resync to build a full store from a pruned node.

The default Network Profile in `src/main.rs` starts with `u64::MAX` supply,
sets the Reward Curve cap to 10,000,000, and allows the full 256-bit Mask
Difficulty range. Use fresh storage paths to start this network. To run the
published pilot, build the node with `NetworkProfile::pilot()`.
[Published pilot profile](./docs/networks/helm-revised-pilot-v1.md)

Set `HELM_GOSSIP_NAMESPACE` if you need a separate gossip topic on the same
profile. Set `HELM_MINING_ENABLED=true` to start the node miner.

## Docker

Build the image:
```
docker build -t helm .
```

Run a node:
```
docker run -d --name helm-node \
  -e HELM_SECRET_KEY=$(openssl rand -hex 32) \
  -e HELM_MINING_ENABLED=true \
  -e HELM_MINING_LAZY=false \
  -e HELM_API_BIND=0.0.0.0 \
  -p 3333:3333 \
  helm
```

The image sets `HELM_API_BIND=127.0.0.1` by default. Override it (as above) only
when a reverse proxy provides authentication and TLS, since token auth is not
implemented yet.

Override any configuration via environment variables or an env file:
```
docker run -d --name helm-node --env-file .env -p 3333:3333 helm
```

Pass `-e HELM_BLOCK_FILE=` to run the image in pruned mode.

Persist chain data across restarts with a volume:
```
docker run -d --name helm-node \
  -e HELM_SECRET_KEY=<your-64-hex> \
  -p 3333:3333 \
  -v helm-data:/home/helm \
  helm
```

## Wallet HTTP API

The node serves a wallet-facing HTTP API on `HELM_API_PORT` (default `3000`).
It binds loopback by default. Token authentication is not implemented yet
(see [ADR 0007](./docs/adr/0007-helm-api-token.md)); to expose it remotely, set
`HELM_API_BIND` explicitly and put an authenticating, TLS-terminating reverse
proxy in front of it.

Stage 1 adds:

- Transaction status, lookup, unspent outputs, validation, planning, and sighash.
- Address balance, UTXOs, and V1/V2/V3 reads, plus address derivation.
- Fee estimation and mempool statistics.
- Latest block and block-by-hash reads, full block bodies, candidate block
  submission, canonical settlement, and exact Mint Pool supply snapshots.
- JSON error envelopes, request IDs, CORS, per-IP rate limiting, body limits,
  and timeouts.
- A mempool spend index with fee-rate conflict priority and mining selection by
  fee rate.
- Branch-aware block acceptance: valid competing branches are retained, a tie
  keeps the current Tip, and a strictly heavier branch is adopted atomically.
  Rejected candidates leave canonical state and Mempool unchanged. Canonical
  tables and the undo journal are rebuilt from stored Blocks on startup.
- `GET /openapi.json` describes the HTTP surface.

Request hardening is configured with `HELM_API_BIND`, `HELM_API_CORS_ORIGINS`,
`HELM_API_RATE_LIMIT_PER_MIN`, `HELM_API_MAX_BODY_BYTES`, `HELM_API_TIMEOUT_SECS`,
and `HELM_MIN_RELAY_FEE_RATE`. See [.env.template](./.env.template).

The end-to-end wallet API tests are ignored by default:

```sh
cargo build -p helm-cli
cargo test -p helm --test api -- --ignored
```

## Notes
- The node reads configuration from [.env](./.env.template) or environment variables.
- Use `helm-cli` to inspect exact node, supply, settlement, and block values, or to construct and broadcast transactions:
```sh
cargo run -p helm-cli -- --help
cargo run -p helm-cli -- http://127.0.0.1:3000 supply
cargo run -p helm-cli -- http://127.0.0.1:3000 settlement <tx_hash>
cargo run -p helm-cli -- http://127.0.0.1:3000 block latest
```

## Resources
- [Bitcoin Whitepaper](https://bitcoin.org/bitcoin.pdf)
- [HELM Whitepaper](./WHITEPAPER.md)
