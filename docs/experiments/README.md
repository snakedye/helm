# HELM Experiment Harness

`helm-experiment` runs isolated local multi-node experiments on revised network
profiles, submits real signed Blocks through node admission, and retains raw
manifests, JSONL observations comprising timestamps, candidate/canonical Blocks,
Tip changes, errors and summaries for comparison.

## Run with Docker

Build the experiment image from the repository root. The `experiment` target
packages `helm-experiment` and `helm` from the same source tree.

```bash
revision=$(git rev-parse HEAD)
if [ -n "$(git status --porcelain)" ]; then
  revision="$revision-dirty"
fi
docker build --target experiment --build-arg "HELM_BUILD_REVISION=$revision" \
  --tag helm-experiment:local .
```

Run the smoke scenario. Each invocation runs the harness and all its nodes in
one container over loopback. The mounted directory keeps the artifacts on the
host and `--user` lets your account own the resulting files.

```bash
mkdir -p target/experiments
image=$(docker image inspect --format '{{.Id}}' helm-experiment:local)
docker run --rm --init --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$PWD/target/experiments,dst=/runs" \
  --env "HELM_EXPERIMENT_IMAGE=$image" \
  "$image" run --scenario smoke --duration-secs 2 --seed 7 --out /runs/smoke
```

Read `target/experiments/smoke/comparison.md` for the three default repetitions.
Choose a fresh `--out` for each invocation. The same command accepts any scenario
and its flags below. For a custom Network Profile, add
`--mount "type=bind,src=$PWD/profile.json,dst=/profile.json,readonly"` before the
image argument and pass `--profile file:/profile.json` to the harness.

For a published image, use its `repository@sha256:...` reference as `image` to
pin the image and record that reference in each manifest. Wall-clock latency
still depends on the host and runtime. Use the same setup when comparing timings.

## Run natively

```bash
cargo build --workspace
```

The harness binary is `./target/debug/helm-experiment`; `--node-bin` points to
the `helm` binary built from the same revision.

```bash
./target/debug/helm-experiment run \
  --scenario smoke \
  --profile helm-revised-pilot-v1 \
  --node-bin ./target/debug/helm \
  --nodes 2 \
  --duration-secs 2 \
  --seed 7 \
  --repetitions 3 \
  --attempts-per-sec 4096 \
  --out target/experiments/native-smoke
```

## Scenario options

- `--scenario smoke|miner-monetary|fork-recovery|dispute-window|sponsorship`.
  All five scenarios are implemented. `miner-monetary` uses the utility
  strategy `R(d') - cost_rate * 2^d'`, seeded logical pacing, real signed
  Blocks, mempool Fee inclusion, optional `--fee-demand` workload
  Transactions, and optional `--contribution` ordinary Mint Pool inputs.
  `fork-recovery` records the 90% rate drop, inherited Difficulty, first
  post-drop Block and lower-Difficulty recovery (or explicit `no_recovery`),
  branch switches, validation latency, and winning-branch convergence.
  `dispute-window` uses the D3 fixture to publish update/settlement
  transactions through node Mempool/admission and records expiry, watchtower
  response/miss, and Fee conditions. `sponsorship` funds Version 2
  exact-Mask/pool-balance offers, records claimed/rejected/unclaimed outcomes,
  and compares unsponsored, independent, equal-Difficulty, coordinated,
  conflicting, and bounds-invalid plans.
- `--profile helm-revised-pilot-v1|file:<profile.json>` selects a distinct
  revised experimental profile; the resolved canonical profile JSON and derived
  `network_id`/`genesis_hash` are recorded in every manifest. `legacy` and
  unknown profiles are rejected.
- `--node-bin <path>` is the `helm` node binary. The Docker image defaults to
  its bundled binary.
- `--nodes 2..8` (default `2`), `--duration-secs <u64>` (default `60`),
  `--seed <u64>` (default `1`), `--repetitions <u64>` (default `3`), and
  `--attempts-per-sec <u64>` (default `4096`).
- `--miner id:weight_bps:cost_rate:start_mask_hex:draw_policy[:fee_threshold]`
  may be repeated; explicit weights must sum to 10,000 basis points. Omitted
  miners split 10,000 basis points across nodes with `start_mask_hex` set to the
  profile initial Mask, `draw_policy=max`, and zero cost. Supported draw
  policies are `max`, `none`, `75pct`, `50pct`, or a literal `u64`.
- `--delay-ms <node-index>=<ms>` sets each node's
  `HELM_BLOCK_PROPAGATION_DELAY_MS` (for example `--delay-ms 1=250`);
  `node<index>=<ms>` and `node=<index>=<ms>` forms are also accepted.
  Omitted nodes use `0`.
- `--drop-at-ms <logical-ms>` records the fork-recovery 90% hash-rate drop time.
- `--fee-demand <u64>` (default 0) broadcasts a fee-paying workload Transaction
  after each canonical miner payout; miners with `fee_threshold` include only
  Transactions at or above that fee. `0` disables workload Fee demand.
- `--contribution <u64>` (default 0) reserves that amount from each payout and
  spends it as an ordinary Mining Transaction Input in the next canonical
  Block, replenishing the Mint Pool. `0` disables contributions.
- `--dispute-miss` (default false) omits the newer channel state in
  `dispute-window`, so the old state expires and settles (watchtower miss).
- `--sponsor-mode all|baseline|exact|pool|alternative|coordinated|bounds`
  selects the `sponsorship` offer plan (default `all`).
- `--out <run-dir>` must be fresh or empty.

Per-repetition commands for the remaining comparisons use the same structure:

```bash
# miner-monetary (#96) -- published run and full command matrix:
# docs/experiments/miner-monetary-2026-12-15/README.md
./target/debug/helm-experiment run --scenario miner-monetary \
  --profile helm-revised-pilot-v1 --node-bin ./target/debug/helm \
  --nodes 2 --duration-secs 60 --seed 21 --repetitions 3 \
  --miner miner-0:7000:0.0:0f00000000000000000000000000000000000000000000000000000000000000:max \
  --miner miner-1:3000:0.0:0f00000000000000000000000000000000000000000000000000000000000000:50pct \
  --out docs/experiments/miner-monetary-<run-id>

# fork-recovery (#97)
./target/debug/helm-experiment run --scenario fork-recovery \
  --profile helm-revised-pilot-v1 --node-bin ./target/debug/helm \
  --nodes 2 --duration-secs 60 --seed 31 --repetitions 3 \
  --attempts-per-sec 4096 --drop-at-ms 30000 \
  --out docs/experiments/fork-recovery-<run-id>

# dispute-window (#98)
./target/debug/helm-experiment run --scenario dispute-window \
  --profile helm-revised-pilot-v1 --node-bin ./target/debug/helm \
  --nodes 2 --duration-secs 60 --seed 41 --repetitions 3 \
  --out docs/experiments/dispute-window-<run-id>

# sponsorship (#99)
./target/debug/helm-experiment run --scenario sponsorship \
  --profile helm-revised-pilot-v1 --node-bin ./target/debug/helm \
  --nodes 2 --duration-secs 60 --seed 51 --repetitions 3 \
  --out docs/experiments/sponsorship-<run-id>
```

## Isolation and lifecycle

For each run the harness:

- Creates fresh `<out>/nodes/node-<i>/index.db` and `blocks.dat` paths and
  allocates distinct free loopback API and P2P ports.
- Spawns `helm` with an explicit environment that masks inherited/ancestor
  `.env` values (for example mining enablement and bootstrap peers), the
  selected profile, a run-unique `HELM_NETWORK_NAME=helm-exp-<run_id>`,
  `HELM_MDNS=false`, `HELM_PEER_DISCOVERY=explicit`, mining disabled, the
  configured outbound propagation delay, deterministic per-node keys, and logs
  under `<out>/logs/node-<i>.log`.
- Waits until each node's `GET /info` responds with the selected profile name
  and `network_id`; connects non-bootstrap nodes only via explicit
  `HELM_BOOTSTRAP_MULTIADDR` / `POST /peers/dial` to node-0 within the run.
- On normal exit, errors, and SIGINT/SIGTERM, kills and reaps all children,
  waits for stored ports to be bindable again, and records `status` as
  `completed`, `failed`, or `aborted` in the manifest.

Concurrent runs on the same profile therefore have distinct storage, ports, and
gossip/sync namespaces and do not discover or gossip with one another.

## Output layout

For one repetition (`--repetitions 1`), the run directory contains:

```text
<out>/
  manifest.json          # schema_version 1 run metadata
  observations.jsonl     # one timestamped observed event per line
  summary.json           # metrics derived from manifest + raw JSONL
  summary.md             # human-readable summary and comparison notes
  blocks/<hash>.json     # full Block JSON for every submitted candidate/Tip
  nodes/node-<i>/index.db
  nodes/node-<i>/blocks.dat
  logs/node-<i>.log
  profile.json           # present when a file:<path> profile was selected
```

With `--repetitions N > 1`, each repetition lives in `<out>/repetition-0` …
`<out>/repetition-N-1` with a distinct recorded seed, and `<out>/comparison.json`
plus `<out>/comparison.md` summarize all repetitions.

### Manifest schema (`manifest.json`, schema version 1)

Required fields: `run_id`, `scenario`, `started_at`, `finished_at`,
`git_revision`, `node_binary`, `node_binary_revision`, `profile_selection`,
`profile` (canonical profile JSON), `network_id`, `genesis_hash`,
`network_namespace`, `duration_secs`, `seed`, `repetition_index`,
`repetition_count`, `attempts_per_sec`, `drop_at_ms`, `nodes`, `miners`,
`workload`, `block_dir`, `status`, `error`.

- Node entries: `index`, `api_url`, `api_port`, `p2p_port`, `multiaddr`,
  `delay_ms`, `storage_path`, `block_path`, `log_path`, `pid`.
- Miner entries: `id`, `weight_bps`, `cost_rate`, `start_mask`, `draw_policy`,
  `fee_threshold`, `strategy_version`.
- Workload: `kind`, `duration_secs`, `attempts_per_sec`, `tx_count`,
  `block_target`, `drop_at_ms`, `details`.
- The Docker image uses its embedded `HELM_BUILD_REVISION` build argument for
  `git_revision` and `node_binary_revision` with the bundled node. Optional
  `container_image` records the image identifier supplied through
  `HELM_EXPERIMENT_IMAGE`. Native runs record the harness worktree revision as
  `node_binary_revision` and assume `--node-bin` was built from that same
  revision; rebuild the node from the same tree or use the Docker image to
  guarantee the match.

### Observation schema (`observations.jsonl`)

Every line is a JSON object with required fields:

```json
{"ts_utc":"2026-12-15T...Z","elapsed_ms":12,"node":"node-0","event":"block_accepted","payload":{}}
```

`elapsed_ms` is a monotonic integer millisecond timestamp; the smoke controller
records elapsed milliseconds since run start, while paced comparison
controllers use the logical simulation clock. `ts_utc` is the wall timestamp.
Block events (`block_submitted`, `block_accepted`, `block_rejected`,
`tip_changed`) include `block_hash`, `parent_hash`, `block_file` (relative to
the run directory), `canonical`, and when known `height`, `cumulative_work`,
`solved_difficulty`, `announced_difficulty`; rejections include `reason`.
Other events include `node_ready`, `node_connected`, `miner_funded`,
`tx_submitted`, `tx_confirmed`, `supply_snapshot` (height, Tip hash, exact
cumulative work, solved/announced Difficulty, monetary values as strings),
scenario-specific offer/fork/dispute/settlement events, `final_snapshot`,
`winning_branch_agreement`, `block_propagated`, and `error`. HTTP `duration_ms`
fields are recorded where applicable for latency statistics.

## Pacing model and environmental assumptions

- Pacing uses a logical simulation clock. Aggregate attempt rate defaults to
  4096 attempts/sec; a miner's logical rate is
  `attempts_per_sec * weight_bps / 10000`. A branch at inherited Mask Difficulty
  `d` schedules an exponential interval with mean `2^d / rate_i` seconds using
  per-miner seeded RNGs (`seed ^ miner_index`). The smoke workload runs an
  immediate fixed sequence and timestamps observations with monotonic elapsed
  milliseconds instead of pacing events.
- A real bounded Nonce search runs (`find_template_nonce`, cap
  `64 * 2^d` capped at 1,000,000) and submits real signed Blocks through
  `POST /blocks`; no Block admission is bypassed.
- The fork-recovery drop multiplies logical rates by `0.10` (90% drop; baseline
  4096 → ~410 attempts/sec). At the pilot ceiling `d=16`, expected logical block
  time is about 16 s baseline and 160 s after the drop.
- Runs use local loopback, CPU mining, short logical durations, and real HTTP
  validation/propagation; wall-clock `ts_utc` and HTTP latencies vary between
  runs and hosts. Deterministic protocol assertions use fixed seeded keys and
  Nonces, while the smoke workload is an immediate sequential script.

## Comparing repetitions

1. Open `<out>/comparison.json`/`comparison.md` for the cross-repetition table,
   or compare each `<out>/repetition-<i>/summary.json`.
2. Check deterministic fields first: `network_id`, `genesis_hash`,
   `status`, block accepted/rejected counts, `tx_confirmed`, and final supply
   strings for the same scenario/seed contract. Each repetition records its
   distinct seed (`seed + repetition_index`).
3. Compare wall-clock variation separately using `latency_ms` (`count`, `min`,
   `median`, `mean`, `p95`, `max`) and `started_at`/`finished_at`; these are
   expected to vary across local runs.
4. Inspect raw evidence: `observations.jsonl` events plus the referenced
   `blocks/<hash>.json` bodies. `summary.json` is derived from the raw JSONL.

## Published comparisons

The cross-comparison synthesis, adverse outcomes, launch constraints, and
epic #81 checklist mapping are in
[`docs/reports/revised-network-findings.md`](../reports/revised-network-findings.md).

Each published directory commits its README and profile inputs; raw manifests,
observations, summaries, Block bodies, logs, and node storage are regenerated
locally and excluded from git by `.gitignore`. Run the published commands to
reproduce those artifacts.

- [`miner-monetary-2026-12-15/`](miner-monetary-2026-12-15/README.md): #96
  comparison 1 (miner size/weight, cost, starting Mask, delay, Fee demand) and
  comparison 2 (Reward Curve cap/slope, 50% draws, Fee demand, ordinary
  contributions, mixed Fee recycling), with two seeded repetitions per case,
  raw manifests/observations/summaries/blocks, commands, uncertainty, and the
  fixed-hash-share model failure discussion.
- [`fork-recovery-2026-12-15/`](fork-recovery-2026-12-15/README.md): #97
  baseline vs 90% hash-rate drop at Difficulty ceilings 8, 12, and 16, with
  recovery/no-recovery outcomes, branch-switch and propagation/validation
  observations, uncertainty, and raw evidence.
- [`dispute-window-2026-12-15/`](dispute-window-2026-12-15/README.md): #98
  D3 fixture baseline, low-Difficulty burst, higher Fee demand, and
  watchtower miss, with expiry/response measurements, Fee-replacement and
  same-block constraints, and raw evidence.
- [`sponsorship-2026-12-15/`](sponsorship-2026-12-15/README.md): #99
  unsponsored baseline, exact-Mask, equal-Difficulty alternative,
  pool-balance, coordinated compatible/conflicting, bounds-invalid, and
  combined all-offer plans with raw offer/decision/claim observations.

## Published smoke run

[`smoke-pilot-2026-12-15/README.md`](smoke-pilot-2026-12-15/README.md)
documents a published two-node, three-repetition smoke run produced with:

```bash
cargo build --workspace
./target/debug/helm-experiment run \
  --scenario smoke --profile helm-revised-pilot-v1 \
  --node-bin ./target/debug/helm --nodes 2 --duration-secs 2 \
  --seed 7 --repetitions 3 --attempts-per-sec 4096 \
  --out target/experiments/smoke-pilot-2026-12-15
```

The run verifies repeated isolated startup/readiness/connection, three Blocks
per repetition, one funded payout and one confirmed transaction per repetition,
matching `network_id`/`genesis_hash`, retained raw Block bodies, released
ports, and no stale processes. Deterministic outcomes matched across all three
repetitions: `status=completed`, 3 blocks submitted/accepted, 0 rejected, 1
confirmed transaction, final cumulative work `48`, and final locked supply
`947578`. Final Tip hashes differ because each repetition uses its own recorded
seed (7, 8, 9). Wall-clock timestamps and HTTP latencies varied (observed
median HTTP latency 2.46–2.69 ms and maximum 104.96–107.32 ms across
repetitions on the local loopback host); see the smoke README and regenerated
`comparison.md`/`summary.json` for the recorded values. Raw artifacts are
excluded from git and regenerated by the command above; the published manifests
recorded the worktree revision with a `-dirty` suffix from the uncommitted Wave
6 worktree.
