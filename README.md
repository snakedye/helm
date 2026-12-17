# HELM

HELM is a programmable UTXO ledger. Each Block spends and recreates a single
Lead UTXO that holds the Mint Pool and sets the next Proof of Work challenge.
Nodes select the chain with the greatest Cumulative Work.

[Protocol](WHITEPAPER.md) · [Network Profile](helm-core/network.json) ·
[Operations](docs/operations.md) · [Glossary](GLOSSARY.md) · [Decisions](docs/adr/)

**Upgrading from 0.2.x?** Start with fresh storage. This network has a different
Genesis Block and consensus rules. Keep the previous data and keys separate.
See [deployment and recovery](docs/operations.md) before running a public node.

## Run a local node

The Docker image is the recommended way to run a node locally. It needs no Rust
toolchain and stores the ledger under `/home/helm`. [Build from
source](#build-from-source) when you need `helm-cli` or want to change the code.

### Docker image (recommended)

[`compose.yaml`](compose.yaml) runs the node from the local `.env`. Create
`.env` from [`.env.template`](.env.template) if it does not exist, then set
`HELM_SECRET_KEY` to the output of `openssl rand -hex 32`.

```sh
docker compose up -d --build
docker compose logs -f helm-node
```

Compose reads `.env` and passes every `HELM_*` setting to the container. It
maps `HELM_API_PORT` (3000 in the template) and `HELM_P2P_PORT` (9000) from the
same file. The container needs `HELM_API_BIND=0.0.0.0` to accept traffic from
the published port, so compose overrides the template's loopback value; the
host mapping still binds the API to `127.0.0.1`. Other containers on the same
network reach the API too, so treat them as trusted.

The `helm-data` volume is mounted at `/home/helm`, so the relative
`HELM_INDEX_DB_PATH` and `HELM_BLOCK_FILE` paths in `.env` stay inside the
volume and survive `docker compose up -d` and `docker compose down`. The image
carries the `helm` binary alone, so query the HTTP API from the host, or build
the CLI and point it at the API port.

```sh
curl -s http://127.0.0.1:3000/info
curl -s http://127.0.0.1:3000/supply
curl -s http://127.0.0.1:3000/blocks/latest
```

Set `HELM_API_PORT` in `.env` to change the API port, and run
`docker compose up -d` after editing `.env` to apply the change.

### Build from source

Install stable Rust, Cargo and a C toolchain. The CLI also needs the native
TLS development libraries (on Debian, `pkg-config` and `libssl-dev`).
Run these commands in a fresh checkout. The example keeps the node key in a
private directory and disables automatic peer discovery.

```sh
cargo build --locked --workspace --release
umask 077
mkdir -p var/node
test -s var/node/key || openssl rand -hex 32 > var/node/key
export HELM_SECRET_KEY="$(cat var/node/key)"
export HELM_INDEX_DB_PATH=./var/node/index.db
export HELM_BLOCK_FILE=./var/node/blocks.dat
export HELM_PEER_DISCOVERY=explicit
./target/release/helm
```

In a second terminal, check the Network Identity and Tip.

```sh
./target/release/helm-cli http://127.0.0.1:3000 info
./target/release/helm-cli http://127.0.0.1:3000 supply
./target/release/helm-cli http://127.0.0.1:3000 block latest
```

An isolated node stays at Height zero until it receives or mines a Block. To
mine locally, restart the source node with `HELM_MINING_ENABLED=true` and
`HELM_MINING_LAZY=false`, or set those values in `.env` and run
`docker compose up -d`. The default lazy miner waits for Transactions.

The source node reads [`.env`](.env.template) in its working directory, and
process variables override file values. Compose passes the repository `.env`
to the container directly. **The HTTP API has no built-in authentication or
TLS.** Keep it on loopback. `GET /openapi.json` lists the routes and schemas.

## Develop

| Crate | Responsibility |
| --- | --- |
| [helm](src) | Node startup, mining loop and wallet HTTP API |
| [helm-core](helm-core) | Consensus, Transactions, VM and mining templates |
| [helm-db](helm-db) | Block storage, canonical indexes and rollback |
| [helm-net](helm-net) | Peer discovery, gossip, synchronization and Mempool |
| [helm-cli](helm-cli) | Node queries, local signing and broadcast |

Build both binaries before running the end-to-end tests. They use temporary
storage, open local sockets and mine real Blocks.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
cargo build --locked --workspace
cargo test --locked --workspace --all-features -- --include-ignored
```

[CI](.github/workflows/test.yml) also checks feature combinations, audits the
lockfile and builds the [Docker image](Dockerfile).

HELM is [MIT licensed](LICENSE). AI tools contribute to development.
