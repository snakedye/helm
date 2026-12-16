# Miner incentives, payouts, and Mint Pool recycling (#96)

This page records runs from the former experiment harness.

Published comparison for the `miner-monetary` harness scenario on
`helm-revised-pilot-v1` (plus two explicit file profiles for the Reward Curve
variants). Every run used two local nodes, two seeded repetitions (`--seed 96`,
seeds 96 and 97), 10 logical seconds, 4096 aggregate logical attempts/second,
real signed template Blocks submitted over node HTTP, explicit peer wiring,
mDNS disabled, and fresh storage/ports per repetition.

## Strategies

- Each miner's logical attempt rate is `attempts_per_sec * weight_bps / 10000`.
- For inherited Difficulty `d`, each miner chooses `d'` in
  `0..=min(d + max_increase, max_difficulty)` maximizing
  `R(d') - cost_rate * 2^d'`; ties choose the lower `d'`.
- `start_mask_hex` supplies the bit positions for generated Masks, so distinct
  starting Masks produce distinct equal-Difficulty Patterns (trajectory
  Difficulties are unchanged when only the pattern changes).
- `draw_policy=max|none|75pct|50pct|<u64>` sets the Reward Curve draw.
  `none` draws zero issuance and returns validated non-mining Fees to the
  Mint Pool; `max` pays the remainder plus Fees to the miner.
- `fee_threshold` includes only mempool Transactions paying at least that Fee
  (omitted includes all eligible Transactions).
- `--fee-demand 1000` broadcasts one fee-paying Transaction after each
  canonical miner payout; `--contribution 500` reserves 500 units of payout
  and spends it as an ordinary Mining Transaction Input in the next canonical
  Block, returning it to the Mint Pool.

## Recorded commands

Run from the repository root after `cargo build -p helm -p helm-revised-experiments`:

```bash
BASE=docs/experiments/miner-monetary-2026-12-15
MASK=0f00000000000000000000000000000000000000000000000000000000000000
ALT=000f000000000000000000000000000000000000000000000000000000000000
run() {
  name=$1; profile=$2; m0=$3; m1=$4; shift 4
  ./target/debug/helm-revised-experiments run --scenario miner-monetary \
    --profile "$profile" --node-bin "${NODE_BIN:-./target/debug/helm}" \
    --nodes 2 --duration-secs 10 --seed 96 --repetitions 2 \
    --attempts-per-sec 4096 --miner "$m0" --miner "$m1" \
    --out "$BASE/$name" "$@"
}
run c1-baseline helm-revised-pilot-v1 "m0:5000:0.0:$MASK:max" "m1:5000:0.0:$MASK:max"
run c1-weights helm-revised-pilot-v1 "m0:7500:0.0:$MASK:max" "m1:2500:0.0:$MASK:max"
run c1-costs helm-revised-pilot-v1 "m0:5000:0.0:$MASK:max" "m1:5000:200.0:$MASK:max"
run c1-start-mask helm-revised-pilot-v1 "m0:5000:0.0:$MASK:max" "m1:5000:0.0:$ALT:max"
run c1-delay helm-revised-pilot-v1 "m0:5000:0.0:$MASK:max" "m1:5000:0.0:$MASK:max" --delay-ms 1=250
run c1-fee-demand helm-revised-pilot-v1 "m0:5000:0.0:$MASK:max" "m1:5000:0.0:$MASK:max" --fee-demand 1000
run c1-mixed helm-revised-pilot-v1 "m0:7500:0.0:$MASK:max" "m1:2500:200.0:$ALT:max" --delay-ms 1=250
run c2-baseline helm-revised-pilot-v1 "m0:5000:0.0:$MASK:max" "m1:5000:0.0:$MASK:max"
NODE_BIN=./target/cap-50k/debug/helm run c2-cap50k "file:$BASE/profiles/cap-50k.json" "m0:5000:0.0:$MASK:max" "m1:5000:0.0:$MASK:max"
NODE_BIN=./target/slope-fast/debug/helm run c2-slope-fast "file:$BASE/profiles/slope-fast.json" "m0:5000:0.0:$MASK:max" "m1:5000:0.0:$MASK:max"
run c2-draw50 helm-revised-pilot-v1 "m0:5000:0.0:$MASK:50pct" "m1:5000:0.0:$MASK:50pct"
run c2-contribution helm-revised-pilot-v1 "m0:5000:0.0:$MASK:max" "m1:5000:0.0:$MASK:max" --contribution 500
run c2-fee-demand helm-revised-pilot-v1 "m0:5000:0.0:$MASK:max" "m1:5000:0.0:$MASK:max" --fee-demand 1000
run c2-fee-recycle-mixed helm-revised-pilot-v1 "m0:7000:0.0:$MASK:max" "m1:3000:0.0:$MASK:none" --fee-demand 1000
```

`c1-*` varies one comparison-1 variable from `c1-baseline` at a time;
`c1-mixed` changes weight, cost, start Mask, and delay together and is kept
separate. `c2-*` varies one comparison-2 variable from `c2-baseline` at a
time; `c2-fee-recycle-mixed` mixes a max-draw miner with a none-draw miner and
is recorded separately.

## Observed results

Each case directory contains `repetition-0/` and `repetition-1/` with
`manifest.json`, `observations.jsonl`, `summary.json`, `summary.md`, raw
`blocks/<hash>.json`, node storage, and logs. Deterministic fields below are
reported per repetition (rep0 / rep1); wall timestamps and HTTP latency vary.

### Comparison 1: miner sizes, costs, Masks, delays, Fee demand

| Case | Canonical Blocks (h) | Blocks accepted/retained | Final work | m0 payouts total/count | m1 payouts total/count |
|---|---|---:|---:|---|---|
| `c1-baseline` | 6 / 6 | 9/3 / 9/3 | 21840 / 21840 | 74401/3 / 173379/5 | 130874/3 / 31896/1 |
| `c1-weights` | 6 / 6 | 8/2 / 8/2 | 21840 / 21840 | 112533/4 / 205275/6 | 92742/2 / 0/0 |
| `c1-costs` | 18 / 8 | 25/7 / 12/4 | 12560 / 11248 | 246845/8 / 214949/7 | 230219/10 / 31896/1 |
| `c1-start-mask` | 6 / 6 | 9/3 / 9/3 | 21840 / 21840 | same Difficulties/payouts as baseline; distinct Mask patterns | same as baseline |
| `c1-delay (node1 250ms)` | 6 / 6 | 9/3 / 9/3 | 21840 / 21840 | same counts/totals as baseline | same as baseline |
| `c1-fee-demand` | 6 / 6 | 8/2 / 6/0 | 21840 / 21840 | 126345/4 / 138247/4 | 83930/2 / 72028/2 |
| `c1-mixed` (separate) | 10 / 6 | 14/4 / 8/2 | 8208 / 21840 | 238544/8 / 205275/6 | 65141/2 / 0/0 |

Direction of Mask choices: with zero cost both miners climb from solved
Difficulty 4 through 6, 8, 10, 12, 14 to announced ceiling 16. With miner 1
at `cost_rate=200`, its utility choice falls to Difficulty 5 or lower when it
is on the Tip: rep0 reached 10 and then dropped to 5 for 10 Blocks before
miner 0 pushed upward again; rep1 dropped to 5 after solving 8 and climbed
with mixed winners. This produced sustained low-Difficulty periods and
oscillation between 5 and 15, and many more short Blocks (18 vs 6) with lower
canonical work per logical second. Starting Mask pattern and 250ms outbound
delay did not change the Difficulty direction in this short local run; the
delay run still had 3 retained Blocks per repetition, matching baseline.

Payout variance was large for both equal miners; in rep1 miner 1 received one
payout while miner 0 received five despite equal weights and equal cumulative
canonical issuance. Fee demand added fees to miner payouts (e.g. +1000 on
fee-bearing Blocks) without changing Difficulty trajectory or Mint Pool
trajectory.

### Comparison 2: Reward Curve, draw policy, Fees, and contributions

| Case | Canonical Blocks (h) | Final locked / outside / historical supply (rep0) | Miner payouts total |
|---|---:|---|---|
| `c2-baseline` | 6 / 6 | 794725 / 205275 / 205275 | rep0 205275; rep1 205275 |
| `c2-cap50k` | 6 / 6 | 897350 / 102650 / 102650 | rep0 102650; rep1 102650 |
| `c2-slope-fast` | 6 / 6 | 470023 / 529977 / 529977 | rep0 529977; rep1 529977 |
| `c2-draw50` | 6 / 6 | 897363 / 102637 / 102637 | rep0 102637; rep1 102637 |
| `c2-fee-demand` | 6 / 7 | 794725 / 205275 / 205275 (rep0); 741105 / 258895 / 258895 (rep1) | rep0 210275; rep1 264895 |
| `c2-contribution` | 6 / 6 | 797225 / 202775 / 202775 | rep0 202275; rep1 202275 |
| `c2-fee-recycle-mixed` | 5 / 6 | 888467 / 111533 / 112533 (rep0); 883801 / 116199 / 118199 (rep1) | rep0 115533; rep1 120199 |

- Lowering `reward_cap` to 50,000 halved payout totals and slowed Mint Pool
  release (102,650 outside vs 205,275 baseline) while Difficulty choice stayed
  on the same upward path because zero-cost utility still increases with
  `R(d')`.
- Fast slope (`3/4` recurrence) released ~2.58x more supply in the same
  canonical Blocks (529,977 outside) with much larger per-Block payouts and
  lower relative payout count for the losing miner.
- 50% partial draws halved issuance/payouts (outside 102,637) and kept the
  same Difficulty trajectory.
- Ordinary contributions of 500 per Block were observed in
  `contribution_reserved` and `miner_payout.ordinary_mining_inputs` events.
  Six blocks reserved 500 units (3,000 total, so miner payouts fell by 3,000 to
  202,275); the first Block had no prior contribution input, so five Blocks
  replenished 2,500 units. Final locked supply was therefore 2,500 higher than
  baseline (202,775 outside pool), reducing net issuance.
- Fee demand increased miner payout totals by 1,000 per accepted fee
  Transaction, while the mixed none-draw run shows Fee recycling directly:
  final historical Available Supply exceeded value outside the pool by 1,000
  in rep0 and 2,000 in rep1 because the none-draw miner returned Fees to the
  Mint Pool without issuing them.

## Uncertainty and model limitations

- All runs are short (10 logical seconds, 2 seeded repetitions); two
  repetitions give no meaningful confidence interval. The high variance
  between seeds (e.g. `c1-baseline` m1 payout total 130,874 vs 31,896) is a
  direct observation of small-sample payout variance, not a stable miner
  advantage.
- Logical exponential pacing is deterministic per seed, but wall-clock HTTP
  and gossip timing vary; the 3 retained competing Blocks in baseline/rep0 and
  similar retained counts in other cases show that stale-parent candidates
  occur even on local loopback and reduce canonical work per logical second.
- The fixed-hash-share ideal model predicts a long-run credited work rate
  approaching aggregate `attempts_per_sec` (4096) with proportional payouts.
  Observed canonical work was 21,840/10s = 2,184/s in pilot baseline, 1,256/s
  in `c1-costs` rep0, and 8,208/10s = 821/s in mixed rep0; discarded/retained
  branches, exponential scheduling variance, discrete low Block counts, and
  stale-parent work explain the gap. Equal-weight miners also did not receive
  equal payout totals in a repetition. Therefore fixed-hash-share is not a
  good predictor at these horizons; longer runs, multiple repetitions across
  more seeds, and explicit bond/network-latency sweeps are required for a
  launch decision.

## Raw evidence

Each case directory is the authoritative evidence; `comparison.json` and
`comparison.md` summarize repetitions, while `summary.json` includes payout
counts/totals/variance, Difficulty trajectory, supply trajectory, and event
counts. Every submitted Block has a retained body under `blocks/`.
