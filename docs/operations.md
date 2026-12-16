# Operating a HELM node

## Deployment and recovery

Use the node and CLI from the same build. HELM 0.3 uses a new Genesis Block,
Network Identity and storage schema. There is no migration of 0.2.x balances.
Before changing versions, stop the node and back up the key, configuration,
index and Block file together. Use new paths or a new volume. To roll back,
restore the previous binary with its original data.

1. Generate a private 32-byte Ed25519 key once. Keep the hex value in a secret
   store or a mode-0600 file outside the repository. Supply it as
   `HELM_SECRET_KEY`. Protect backups of the key that receives mining payouts.
2. Choose persistent paths in an existing directory writable by the node.
   `HELM_INDEX_DB_PATH` stores the Tip, UTXO Set, Block Metadata and indexes.
   Without it the index is in memory. A Block file alone cannot restore a node.
3. Start the node. Compare `network_id` and `genesis_hash` from `GET /info`
   with the [protocol vectors](../WHITEPAPER.md#network-identity). A mismatch
   requires the correct build and matching storage. Never edit identity fields.
4. Check the expected peers, sync status, Tip and Cumulative Work. Restart with
   mining off and verify the persisted Tip before enabling mining.

| Mode | Configuration and recovery |
| --- | --- |
| Full | Set `HELM_BLOCK_FILE` and `HELM_INDEX_DB_PATH`. Startup replays retained Blocks and rebuilds canonical indexes. Restore the files as a pair after a failure. |
| Pruned | Leave `HELM_BLOCK_FILE` empty and persist the index. The node can validate Tip extensions. It cannot serve Block bodies or switch to a competing branch. Resync into fresh storage to recover missing history. |

Monitor free disk space, memory, restart time, Tip age, announced Difficulty,
peer count, API errors and Mempool size. Full nodes retain competing branches.
Allow time and memory for replay. Stop the node with Ctrl-C or SIGTERM before copying storage. Test recovery from backups.

## Network and wallet access

The node listens for P2P connections on all IPv4 interfaces. Configure a
firewall for the intended peers. Set `HELM_P2P_PORT` for a stable port and
`HELM_BOOTSTRAP_MULTIADDR` to dial a known peer. Discovery uses mDNS by
default. `HELM_PEER_DISCOVERY=explicit` disables mDNS, but inbound connections
remain possible. `HELM_GOSSIP_NAMESPACE` prefixes the gossip topic and does
not provide access control.

Keep HTTP on loopback. The API can submit Blocks and Transactions and dial
peers. For remote access, restrict direct access to the backend and use an
authenticating TLS reverse proxy. Apply client limits there because the node
uses its direct peer's IP. CORS controls browser access only.
[ADR 0007](adr/0007-helm-api-token.md) describes a deferred token design.

Use a trusted node for wallet queries. The CLI signs locally. Supply the
signing key through `HELM_WALLET_SECRET_KEY` to keep it out of command history
and process arguments. Use a separate wallet key from the node key.
`send-to` spends up to 256 matching Single-Key Outputs and returns change.
Its `--fee` is an absolute amount and defaults to zero. Check the relay floor
and `GET /fees?tx_vsize=…` before sending. The default node requires one unit
per virtual byte. Check settlement after broadcast.

```sh
./target/release/helm-cli http://127.0.0.1:3000 settlement "$TX_HASH"
```

## Docker

The image runs as UID and GID 10001, with data under `/home/helm`, P2P on
9000 and HTTP on 3333. Use a fresh named volume or a writable bind mount.
Supply the node key through the environment. The following example publishes
only P2P and keeps HTTP inside the container.

```sh
docker build -t helm .
docker run -d --name helm-node \
  -e HELM_SECRET_KEY \
  -v helm-data:/home/helm \
  -p 9000:9000 helm
docker logs helm-node
```

Set `-e HELM_BLOCK_FILE=` for pruned mode. To reach HTTP from the host,
use a private container network, set `-e HELM_API_BIND=0.0.0.0` and publish
`-p 127.0.0.1:3333:3333`. Other containers on the same network can reach the
unauthenticated API. Restrict membership accordingly.

## Launch criteria

The signed [protocol tests](../tests/protocol.rs), [peer tests](../tests/peer_sync.rs)
and [wallet tests](../tests/api.rs) cover deterministic correctness. Public
deployment still needs measurements on the intended hardware and network.

- **Recovery after a hash-rate drop.** A miner can raise Difficulty by two
  bits per Block. Lowering it requires solving the inherited Mask first.
  With a 90% drop in the December 2026 two-node trials, neither seed recovered
  within 90 simulated seconds at ceilings 12 or 16. The current ceiling is 256.
  Measure recovery times for the expected range of remaining hash rates.
- **Settlement under changing cadence.** A low-Difficulty burst compressed
  a five-Block dispute window about eightfold. Measure propagation and
  verification tails across hosts before relying on Height for response time.
- **Capacity and incentives.** Exercise sustained relay traffic, competing
  branches, deep replay, resource exhaustion and restore procedures. Measure
  payout concentration and Fee recycling under realistic demand. The small
  trials used different consensus parameters.

The [original measurements and limitations](https://github.com/snakedye/helm/blob/c597ed773d59e948f69c4e8f6ffb9f39ec0aa605/docs/reports/revised-network-findings.md)
remain in Git history.
