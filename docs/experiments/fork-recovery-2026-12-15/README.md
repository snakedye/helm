# Fork churn and recovery after a 90% hash-rate drop (#97)

This page records runs from the former experiment harness.

Published `fork-recovery` comparisons across Difficulty ceilings 8, 12, and 16
(one stable-rate baseline and one 90% drop run per ceiling), each with two
seeded repetitions (`--seed 97`, seeds 97 and 98), two local nodes, 90 logical
seconds, real signed template Blocks submitted through node HTTP, explicit
peer wiring, mDNS disabled, and fresh storage/ports per repetition.

Each ceiling uses an aggregate logical attempt rate that keeps the inherited
Difficulty reachable within the run: 64 attempts/sec for ceiling 8, 256/sec
for ceiling 12, and 2048/sec for ceiling 16. When the drop fires, every
miner's logical rate is multiplied by 0.10; the first Block after the drop
announces a Mask three Difficulty bits lower so the following Block can
recover speed. Meanwhile, myopic utility would otherwise keep climbing.

## Recorded commands

From the repository root after `cargo build -p helm -p helm-revised-experiments`:

```bash
BASE=docs/experiments/fork-recovery-2026-12-15
MASK=0f00000000000000000000000000000000000000000000000000000000000000
run() {
  name=$1; profile=$2; attempts=$3; drop=$4
  extra=()
  [ -n "$drop" ] && extra+=(--drop-at-ms "$drop")
  ./target/debug/helm-revised-experiments run --scenario fork-recovery \
    --profile "$profile" --node-bin "${NODE_BIN:-./target/debug/helm}" \
    --nodes 2 --duration-secs 90 --seed 97 --repetitions 2 \
    --attempts-per-sec "$attempts" \
    --miner "m0:5000:0.0:$MASK:max" \
    --miner "m1:5000:0.0:$MASK:max" \
    "${extra[@]}" --out "$BASE/$name"
}
NODE_BIN=./target/ceiling-8/debug/helm run ceiling8-baseline  "file:$BASE/profiles/ceiling-8.json"  64   ""
NODE_BIN=./target/ceiling-8/debug/helm run ceiling8-drop      "file:$BASE/profiles/ceiling-8.json"  64   15000
NODE_BIN=./target/ceiling-12/debug/helm run ceiling12-baseline "file:$BASE/profiles/ceiling-12.json" 256  ""
NODE_BIN=./target/ceiling-12/debug/helm run ceiling12-drop     "file:$BASE/profiles/ceiling-12.json" 256  30000
run ceiling16-baseline helm-revised-pilot-v1                 2048 ""
run ceiling16-drop     helm-revised-pilot-v1                 2048 50000
```

## Observed results

Each case directory contains `repetition-0/` and `repetition-1/` with
manifest, raw JSONL observations, summary metrics, raw Block bodies, logs, and
node storage. Both nodes converged to the winning branch Tip in every
repetition (`winning_branch_agreement.all_agreed = true`). No branch switch
was observed after the winning block was accepted (`branch_switches = 0`);
retained competing Blocks still appeared in every run.

| Ceiling / case | Seed | Height | Accepted / retained / rejected | Final work | Drop inherited Difficulty | First post-drop Block wait (ms) | Lower-Difficulty recovery wait (ms) | Outcome |
|---|---:|---:|---|---:|---:|---:|---:|---|
| 8 baseline | 97 | 17 | 24 / 7 / 0 | 3920 | — | — | — | stable baseline |
| 8 baseline | 98 | 18 | 26 / 8 / 0 | 4176 | — | — | — | stable baseline |
| 8 drop at 15,000 ms | 97 | 7 | 11 / 4 / 0 | 1136 | 8 | 53,744 | 69,181 | solved inherited d8, announced d5, recovered to d5 |
| 8 drop at 15,000 ms | 98 | 5 | 6 / 1 / 0 | 848 | 8 | — | — | **no recovery** |
| 12 baseline | 97 | 7 | 10 / 3 / 0 | 13648 | — | — | — | stable baseline |
| 12 baseline | 98 | 7 | 10 / 3 / 0 | 13648 | — | — | — | stable baseline |
| 12 drop at 30,000 ms | 97 | 5 | 8 / 3 / 0 | 5456 | 12 | — | — | **no recovery** |
| 12 drop at 30,000 ms | 98 | 4 | 5 / 1 / 0 | 1360 | 12 | — | — | **no recovery** |
| 16 baseline | 97 | 7 | 10 / 3 / 0 | 87376 | — | — | — | stable baseline |
| 16 baseline | 98 | 8 | 10 / 2 / 0 | 152912 | — | — | — | stable baseline |
| 16 drop at 50,000 ms | 97 | 6 | 9 / 3 / 0 | 21840 | 16 | — | — | **no recovery** |
| 16 drop at 50,000 ms | 98 | 7 | 9 / 2 / 0 | 87376 | 16 | — | — | **no recovery** |

- At ceiling 8, the inherited Difficulty 8 challenge took 53.7 seconds of
  logical time after the drop in seed 97 and then recovered to a lower
  Difficulty 5 block 15.4 seconds later (69.2 s after the drop); seed 98 did
  not solve the inherited challenge before 90 s.
- At ceilings 12 and 16, the inherited high-Difficulty challenge did not
  produce any post-drop Block within the remaining run duration in either
  seed, so no miner could announce or solve a lower Mask. These are explicit
  `no_recovery` outcomes, not timeouts.
- Stable baselines had much more canonical work (ceiling 16: 87k–153k; ceiling
  12: 13.6k; ceiling 8: 3.9k–4.2k) and many more low-Difficulty blocks at
  ceiling 8 (17–18 vs 5–7 blocks after a drop). Retained competing Blocks were
  present in every run (1–8 per run), but did not produce a Tip switch.

## Validation and propagation observations

`latency_ms` in each `summary.json` measures HTTP validation/submission and
snapshot calls (medians ~26–58 ms, p95 ~105–226 ms; ceiling 8 baseline had the
largest Block Bodies and highest p95). Per-Block `block_propagated` events
measure the first wall-clock observation of a newly accepted Block on another
node (non-blocking probe + final convergence): median propagation was
~150–474 ms and ranged up to ~2.6 s on local loopback, so propagation was
usually comparable to or larger than a single validation call in these debug
runs. `summary.json` now records `propagation_ms` stats and
`canonical_work_per_sec` (final exact work divided by configured logical
duration): ceiling 8 baselines 43.6–46.4 vs drops 12.6, ceiling 12 baselines
151.6–197.2 vs drops 15.1–60.6, ceiling 16 baselines 970.8–1699.0 vs drops
242.7–970.8 work units/logical-second. `winning_branch_agreement` compares
each node's converged Tip hash, height, exact work, supply fields, and fetched
Block body against node-0; all repetitions agreed. Branch switches are counted
per node against that node's previously accepted canonical Tip using stored
ancestor links rather than a single controller-wide Tip; no chain reorg
(`branch_switch`) was observed, so all runs report zero switches. Each node's
persisted ledger is retained in its `nodes/` directory for replay comparison.

## Trade-off and uncertainty

- Inherited challenge vs churn: a high ceiling protects against rapid upward
  Difficulty moves but can stall the network after a sudden hash-rate loss
  because no Block can carry a lower successor Mask until the inherited Mask
  is solved. A low ceiling recovers faster once a Block is found, but produces
  many more Blocks per unit time under the same logical attempt rate, increasing
  validation/propagation load and offering more stale-parent candidates.
- Two seeded repetitions per ceiling are enough to expose both recovery and
  no-recovery outcomes, but not to estimate recovery-time confidence intervals;
  seed 97 vs 98 at ceiling 8 already changes the outcome from recovery at
  69.2 s to no recovery within 90 s. Longer durations and more repetitions are
  needed before drawing production conclusions.
- The logical attempt-rate model assumes independent exponentially distributed
  attempts and ignores wall-clock CPU contention. The controller still builds
  and submits real signed Blocks through node admission; observed HTTP
  validation times include debug-build replay cost and grow with chain height.
- Branch switches are counted only from controller-discovered canonical
  acceptances against stored ancestors; a node that silently switches branches
  via gossip without a later controller submission could be missed, so zero is
  a lower bound on reorg activity in this fixture.

## Raw evidence

Each case directory contains its `manifest.json`, `observations.jsonl`,
`summary.json`, `summary.md`, `comparison.json`/`comparison.md`, raw
`blocks/<hash>.json`, `logs/`, and isolated `nodes/` storage. The `fork_recovery`
object in `summary.json` records the drop time, inherited Difficulty, first
post-drop wait, lower-Difficulty recovery wait/block, or explicit
`no_recovery` reason.
