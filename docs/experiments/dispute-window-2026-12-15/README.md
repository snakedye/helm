# Height-based dispute windows under different mining cadences (#98)

This page records runs from the former experiment harness.

Published `dispute-window` runs for the D3 payment-channel fixture on
`helm-revised-pilot-v1` (baseline, higher Fee demand, watchtower miss) and a
low-Difficulty burst profile. Each case ran two local nodes, two seeded
repetitions (`--seed 98`, seeds 98 and 99), 16 aggregate logical attempts/sec,
fresh storage/ports, explicit peers/mDNS disabled, and real signed template
Blocks submitted through node HTTP.

## Fixture and procedure

The fixture lives in `experiments/revised-network/src/dispute.rs` and root test
`tests/dispute_window.rs` (experiment/test code only; no consensus changes).
It uses the published D3 vector from `docs/research/payment-channels.md`:

- Fixed test key `K_AB = [42; 32]` (stand-in for FROST 2-of-2), shared Address
  `H(K_AB || W_d3)`, channel amount 5,000, delay `D = 5`.
- 62-byte witness `W_d3` hex:
  `26006380414210050000007163217410feffffff6371006331731c0321730404036271110163513150601100247421746371110163715130506071006380`.
- State data `d_n = n_be32 || SighashOut(settlement_n)[0..28]`; settlement
  outputs are two deterministic Version 1 payouts summing to 5,000.
- State numbers: old disputed state `U_3`, newer state `U_5`, final state
  `0xFFFFFFFF`. Updates carry `Input.signature = sig_KAB(SighashOut)` and can
  spend any older `U_k`; settlements use no signature and require
  `tip > self_height + D` (first valid at tip Height `self_height + D + 1`);
  final state settles immediately; co-op close is any-time `Sighash All`.

Each run funds `U_0` plus three pre-split Fee UTXOs in Block 1, publishes the
old state `U_3` over `U_0` in Block 2 (including a `Sighash Out` update signed
in `Input.signature` and one fee input), rejects an early `U_3` settlement,
publishes `U_5` over `U_3` in Block 3 when the watchtower responds, mines
filler Blocks to the expiry thresholds, then settles. All Blocks are real
signed Version 1 Blocks admitted by the node; update and settlement
Transactions are also submitted through `POST /transactions` and validated
against the node's pre-Block UTXO set and Mempool.

## Recorded commands

From the repository root after `cargo build -p helm -p helm-revised-experiments`:

```bash
BASE=docs/experiments/dispute-window-2026-12-15
MASK=0f00000000000000000000000000000000000000000000000000000000000000
run() {
  name=$1; profile=$2; shift 2
  ./target/debug/helm-revised-experiments run --scenario dispute-window \
    --profile "$profile" --node-bin "${NODE_BIN:-./target/debug/helm}" \
    --nodes 2 --duration-secs 20 --seed 98 --repetitions 2 \
    --attempts-per-sec 16 \
    --miner "m0:5000:0.0:$MASK:max" --miner "m1:5000:0.0:$MASK:max" \
    "$@" --out "$BASE/$name"
}
run baseline           helm-revised-pilot-v1
NODE_BIN=./target/low-difficulty-burst/debug/helm run low-difficulty-burst "file:$BASE/profiles/low-difficulty-burst.json"
run higher-fee         helm-revised-pilot-v1 --fee-demand 1500
run watchtower-miss    helm-revised-pilot-v1 --dispute-miss
```

The low-Difficulty profile starts at Difficulty 1 with a fast Reward Curve
(`3/4`, cap 100,000, ceiling 8) so the same Height delay expires in a burst.

## Observed results

All runs completed with both nodes agreeing on the winning Tip
(`winning_branch_agreement.all_agreed = true`). Early old-state settlements
were rejected with HTTP 422 (`settlement_rejected_early`) at tip Height 2.

| Case | Seed | Fee amount | Old state included | Newer state `U_5` included (delay ms / blocks) | Old-state expiry elapsed (ms) | Watchtower margin (ms) | Settlement of `U_5` (height, since dispute ms, since `U_5` ms) | Outcome |
|---|---:|---:|---:|---|---:|---:|---|---|
| baseline | 98 | 500 | h2 | 2,961 ms / +1 | 8,453 | 5,492 | h10, 12,546, 9,585 | watchtower wins |
| baseline | 99 | 500 | h2 | 1,487 ms / +1 | 6,535 | 5,048 | h10, 11,353, 9,866 | watchtower wins |
| low-difficulty-burst | 98 | 500 | h2 | 370 ms / +1 | 1,056 | 686 | h10, 1,567, 1,197 | watchtower wins, ~8x shorter window |
| low-difficulty-burst | 99 | 500 | h2 | 186 ms / +1 | 818 | 632 | h10, 1,420, 1,234 | watchtower wins, ~8x shorter window |
| higher-fee | 98 | 1,500 | h2 | 2,961 ms / +1 | 8,453 | 5,492 | h10, 12,546, 9,585 | same cadence, higher miner/Fee value |
| higher-fee | 99 | 1,500 | h2 | 1,487 ms / +1 | 6,535 | 5,048 | h10, 11,353, 9,866 | same cadence, higher miner/Fee value |
| watchtower-miss | 98 | 500 | h2 | — | 8,453 | — | h9 settles old `U_3`, 10,758 ms since dispute | **miss**, old state settles |
| watchtower-miss | 99 | 500 | h2 | — | 6,535 | — | h9 settles old `U_3`, 6,967 ms since dispute | **miss**, old state settles |

- In the baseline, the old state became settlement-valid at tip Height 8
  (`2 + 5 + 1`); the watchtower published `U_5` in the next Block (Height 3)
  and had 5,048–5,492 logical ms of margin before the old state could settle.
- The low-Difficulty burst compressed the same 5-Block delay from 6.5–8.5 s to
  0.8–1.1 s (about 8x shorter), cutting watchtower margin to 632–686 ms. This
  is the observed Height-vs-wall-clock failure mode: an operator with a fixed
  reaction timeout cannot treat five Blocks as a stable wall-clock window.
- With higher Fee demand (1,500 vs 500 per update/settlement), Difficulty and
  timing were unchanged in the deterministic fixture; the fee amount is paid
  in full from pre-split fee inputs and the miner payout increases by the same
  amount. Settlement of `U_5` first becomes valid at tip Height 9
  (`3 + 5 + 1`) and is included in Block 10 after both expiry thresholds.
- With no watchtower response, `U_3` expiry was reached and its settlement
  was accepted at tip Height 8 and included in Block 9; the fixture reports
  explicit `watchtower_miss` and `watchtower_missed` events. No fork/reorg
  occurred in these local runs; deterministic branch-context tests in
  `tests/revised_protocol.rs` cover the same candidate verdict from different
  local Tips and canonical branch switching.

## Fee replacement and same-block constraints

Deterministic tests in `tests/dispute_window.rs` exercise the existing
Mempool and pre-Block UTXO rules with this fixture:

- Conflicting updates spending one channel UTXO with 100-unit and 500-unit
  Fee inputs have the same virtual size; the higher Fee Rate replaces the
  lower one (`SimpleMempool::add` returns the old hash in `replaced`), while
  an equal/lower-rate conflict is rejected.
- A fee UTXO created in the same Block is absent from the pre-block view and
  cannot fund an update/settlement Transaction; a settlement before
  `self_height + D + 1` is rejected in Mempool validation and accepted once
  the tip reaches the threshold.
- Co-operative close is signed over `Sighash All` (one input set); adding an
  extra unsigned fee input invalidates the old signature. Updates use
  `Sighash Out` over outputs only, so pre-split fee inputs can be added
  without changing the floating signature; their V1 conditions still bind
  their own input signatures.

## Uncertainty and limits

Two seeds are enough to show the cadence and miss/recovery outcomes but not to
estimate wall-clock distributions; the logical spacing varies with the seeded
exponential draw (e.g baseline seed 98 vs 99 differ by ~2x). The controller
uses the model's expected attempt rates, not wall-clock mining time; real
validation latency is recorded separately in HTTP `duration_ms` fields and
adds to the practical response window. The low-Difficulty burst is the
observed change condition in the published runs; no live reorg/fork was
produced by this fixed single-chain controller. `tests/dispute_window.rs`
adds a deterministic D3 branch-context test showing the same settlement is
rejected on a shorter fork Tip (Height 7) and accepted on a longer Tip
(Height 8), while an update is valid on both. Longer runs with real CPU
contention, network delay, and live competing branches are needed before
using these windows as production guarantees.

## Raw evidence

Each case directory contains `repetition-0/`, `repetition-1/` manifests, raw
`observations.jsonl`, `summary.json`/`.md`, `comparison.json`/`.md`, raw Block
bodies, logs, and node storage. `summary.json` contains the structured
`scenario_metrics.dispute_window` object used for the tables above.
