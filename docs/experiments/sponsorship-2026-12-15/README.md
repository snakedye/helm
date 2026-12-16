# Conditional mining payments and Mask choice (#99)

This page records runs from the former experiment harness.

Published `sponsorship` runs using the #92 Version 2 Script Outputs
(`exact_mask_script` and `pool_balance_script`) with funded canonical offers,
real signed Blocks admitted through node HTTP, two local nodes, two seeded
repetitions (`--seed 55`, seeds 55 and 56), 16 aggregate logical attempts/sec,
fresh storage/ports, explicit peers/mDNS disabled, and 10 logical-second
metadata duration.

## Plans and fixture semantics

- `baseline`: no offers; Block 1 funds the miner and announces the profile
  initial Mask (Difficulty 4). Block 2 (first miner-choice Block) solves
  Difficulty 4 and uses the zero-cost utility choice
  (`choose_next_difficulty`) to announce Difficulty 6; Block 3 solves 6 and
  announces 8.
- `exact`: one exact-Mask offer requesting Mask A (`0f00…`, Difficulty 4).
- `alternative`: one exact-Mask offer requesting equal-Difficulty Mask B
  (`000f…`, also Difficulty 4, different bit pattern).
- `pool`: one pool-balance offer requesting successor Mint Pool `998000`; it
  constrains only Output 0 amount, so the miner chooses default Difficulty 6.
- `coordinated`: exact-Mask A plus compatible pool-balance `998000`, plus a
  conflicting pool-balance offer requesting `997999`.
- `bounds`: exact-Mask offer requesting Difficulty 7 (exceeds pilot
  `max_increase = 2` from solved Difficulty 4) and an unclaimed offer.
- `all`: baseline offers plus exact A, pool `998000`, conflicting pool
  `997999`, equal-Difficulty alternative B, bounds-invalid Difficulty 7, and
  an unclaimed offer.

Each offer is a Version 2 Script Output of 7 units funded in Block 1;
compatible offers are consumed as ordinary Mining Transaction Inputs and
their value is paid to the choosing miner through the conservation payout.
The script then requires Output 0 (the successor LUTXO) to carry the exact
committed Mask or pool amount. The chosen Block and its successor are
recorded separately (`chosen_block_solved_difficulty` vs
`successor_announced_difficulty`/`successor_mask`) in `offer_decision` and
`offer_claimed` events. Invalid attempts are evaluated with the same
`prepare_mining_template` validation path (bounds/equal-Mask/conflicting
Script) or a real rejected `POST /blocks` candidate for a Version 1 successor.

## Recorded commands

From the repository root after `cargo build -p helm -p helm-revised-experiments`:

```bash
BASE=docs/experiments/sponsorship-2026-12-15
MASK=0f00000000000000000000000000000000000000000000000000000000000000
run() {
  name=$1; mode=$2
  ./target/debug/helm-revised-experiments run --scenario sponsorship \
    --profile helm-revised-pilot-v1 --node-bin ./target/debug/helm \
    --nodes 2 --duration-secs 10 --seed 55 --repetitions 2 \
    --attempts-per-sec 16 --sponsor-mode "$mode" \
    --miner "m0:5000:0.0:$MASK:max" \
    --miner "m1:5000:0.0:$MASK:max" \
    --out "$BASE/$name"
}
run baseline baseline
run exact exact
run pool pool
run alternative alternative
run coordinated coordinated
run bounds bounds
run all all
```

## Observed results

All cases completed identically across seeds 55 and 56, with both nodes
agreeing on the winning Tip. Sponsor cost per offer is 7 units.

| Case | Funded / claimed / rejected / unclaimed offers | Choosing Block solved d | Successor Mask (announced d) | Miner payout (h2) | Notes |
|---|---:|---:|---|---:|---|
| `baseline` | 0 / 0 / 0 / 0 | 4 | `cf00…` (d6), then h3 solves d6 and announces `ff00…` (d8) | 1000 | no sponsor revenue |
| `exact` | 2 / 1 / 1 / 1 | 4 | `0f00…` (d4), then h3 solves d4 and announces `cf00…` (d6) | 1007 | exact Mask A lowers successor Difficulty vs baseline |
| `alternative` | 2 / 1 / 1 / 1 | 4 | `000f…` (d4), equal Difficulty, different bits; h3 solves d4 | 1007 | proves exact-Mask offer distinguishes equal-Difficulty Mask B |
| `pool` | 2 / 1 / 1 / 1 | 4 | `cf00…` (d6) | 1007 | pool offer does not pin Mask; pool is exactly `998000` |
| `coordinated` | 4 / 2 / 2 / 2 | 4 | `0f00…` (d4); h3 solves d4, announces `cf00…` (d6) | 1014 | exact A + pool `998000` accepted together; pool `997999` rejected; sponsor cost 14 |
| `bounds` | 2 / 0 / 2 / 2 | 4 | `cf00…` (d6) | 1000 | Difficulty 7 request rejected with `MaskBounds`; offer stays unspent |
| `all` | 6 / 3 / 4 / 3 | 4 | h2 `0f00…` (d4), h3 `000f…` (d4) | 1014 then 1007 | claims A+pool, then B; leaves conflicting/bounds/unclaimed offers unspent; sponsor cost 21 |

- The choosing Block in every case solved Difficulty 4 (inherited from
  Block 1's announced Mask). The offer changed the **successor** Mask:
  baseline announces Difficulty 6 while exact A and equal-Difficulty B
  announce Difficulty 4, so the next Block in offer cases is easier and
  faster in the logical cadence model. Pool-only offer leaves the successor
  Difficulty at 6.
- `all` rejected attempts: equal-Difficulty B attempted under chosen Mask A
  (`equal_difficulty`), conflicting pool `997999` alongside `998000`
  (`conflicting`), bounds-invalid Difficulty 7 (`MaskBounds`), and a Version 1
  successor candidate (`invalid_request`, rejected by node admission). After
  the valid Blocks, the conflicting, bounds-invalid and never-requested offers
  remained in canonical UTXOs (`offer_unclaimed`, 3 offers, 21 units).
- Mining concentration in these 3-Block fixtures is fixed by the deterministic
  block-miner schedule (`m0` 2 payouts, `m1` 1 payout) and adds 7 or 14 units
  of sponsor cost to miner payout; in-size differences are too small to infer
  concentration effects.

## Uncertainty and limits

- Deterministic scripted plans, two seeds, and three Blocks per case are a
  fixture verification and smoke comparison, not a statistical mining-market
  experiment. Seed variation is zero for these deterministic fields; only
  timestamps/latency vary. Longer runs with strategic miners deciding from a
  pool of competing offers, multiple sponsors, and real wall-clock contention
  are required to estimate offer acceptance rates, sustained cadence changes,
  and concentration.
- Sponsor funding is modeled as carving the 7-unit offers out of the initial
  Block's payout; the value transfers to the choosing miner as part of the
  conservation payout. A production sponsor would fund offers from external
  wallet UTXOs and need discovery/refund tooling, which is out of scope.
- The `pool` plan shows that pool-balance requests do not constrain Mask;
  compatible exact-Mask + pool offers can be coordinated, while conflicting
  pool amounts cannot both be satisfied in one Mining Transaction. Bounds
  invalid requests cannot override consensus Mask limits.

## Raw evidence

Each case directory contains two repetition directories with `manifest.json`,
raw `observations.jsonl` (`offer_funded`, `offer_claimed`, `offer_rejected`,
`offer_unclaimed`, `offer_decision`, `sponsor_summary`), `summary.json`,
`summary.md`, raw `blocks/<hash>.json`, logs, and node storage.
