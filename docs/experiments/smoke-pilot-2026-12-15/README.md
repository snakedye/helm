# Smoke run: `helm-revised-pilot-v1` (2026-12-15)

This page records runs from the former experiment harness.

Published two-node, three-repetition smoke run for the revised network
harness. Raw manifests, JSONL observations, summaries, Block bodies, logs, and
node storage are regenerated locally and excluded from git by `.gitignore`.

## Procedure

From the repository root:

```bash
cargo build --workspace
./target/debug/helm-revised-experiments run \
  --scenario smoke --profile helm-revised-pilot-v1 \
  --node-bin ./target/debug/helm --nodes 2 --duration-secs 2 \
  --seed 7 --repetitions 3 --attempts-per-sec 4096 \
  --out target/experiments/smoke-pilot-2026-12-15
```

Use a fresh `--out` path; the harness rejects non-empty output directories
(including this committed README directory).

Each repetition uses a distinct recorded seed (7, 8, 9), fresh storage paths,
fresh loopback ports, explicit peer wiring, mDNS disabled, and a run-unique
network namespace.

## Observed results

- All three repetitions finished with `status=completed` and matching
  `network_id`/`genesis_hash` for `helm-revised-pilot-v1`.
- Each repetition submitted and accepted 3 Blocks, rejected 0 Blocks, had 1
  confirmed transaction and 1 funded miner payout, and released its ports with
  no stale processes.
- Deterministic final state matched: cumulative work `48` and locked supply
  `947578`. Final Tip hashes differ because the recorded seeds differ.
- Wall-clock timestamps and HTTP latencies varied. Observed median HTTP
  latency was 2.46–2.69 ms and maximum 104.96–107.32 ms across repetitions on
  the local loopback host.

## Raw evidence

Re-running the command above writes under
`target/experiments/smoke-pilot-2026-12-15/`:

- `comparison.json` / `comparison.md` — cross-repetition summary
- `repetition-0/` … `repetition-2/` — `manifest.json`, `observations.jsonl`,
  `summary.json`, `summary.md`, `blocks/<hash>.json`, `logs/`, and `nodes/`

The originally published manifests recorded the uncommitted Wave 6 worktree
revision with a `-dirty` suffix.
