# Revised HELM Network: Findings and Launch Constraints

Published: 2026-12-15
Scope: revised-only protocol on `helm-revision` (epic #81)
Status: deterministic verification and bounded pilot comparisons complete;
production launch evidence is not sufficient.

This report summarizes the revised HELM network definition, deterministic
admission/replay evidence, all five experiment comparisons, and the remaining
work needed before a production launch decision. The revised network is a
fresh experimental network. Legacy compatibility requirements from the original
design were superseded by the scope revision: every node on `helm-revision` runs
a revised Network Profile, rejects legacy and unknown profiles, and requires
matching revised storage. There is no migration path from legacy balances.

## Summary

- The revised rules are implemented and verified through signed node admission,
  persisted storage, branch switching, peer synchronization, and wallet API/CLI
  observations. Deterministic tests cover the pinned Genesis, Reward Curve,
  LUTXO covenant, exact Mint Pool conservation and ceiling, body-bound
  Proof of Work, Mask bounds, exact Cumulative Work, branch context, recovery,
  sponsorship fixtures, and unsupported-profile/storage/peer rejection.
- All five bounded pilot comparisons ran with two seeded repetitions per case
  and real signed Blocks submitted over node HTTP. Each published comparison
  directory contains its procedure, command matrix, results, uncertainty, and
  raw-evidence layout.
- The mechanism is observable and reproducible, but the experiments are short
  local-loopback runs with two seeds. They show adverse and no-recovery
  outcomes, not production-safe parameters. In particular, a 90% hash-rate
  drop stalled the inherited high-Difficulty challenge at ceilings 12 and 16
  for the full 90-second run, and a low-Difficulty burst compressed a
  5-Block dispute window by about 8x, leaving only 632–686 logical ms of
  watchtower margin.
- **Launch verdict:** do not treat the pilot parameters as production-ready.
  Calibrate the Difficulty ceiling and post-drop response against measured
  cross-host propagation and verification times; determine whether height-based
  dispute windows are acceptable under burst cadence; and run longer,
  multi-seed, multi-host experiments before deciding a launch.

## Deterministic evidence

### Published network definition

The normative profile, Genesis vectors, Reward Curve table, accounting
definitions, storage identity, startup commands, and target workload are in
[`docs/networks/helm-revised-pilot-v1.md`](../networks/helm-revised-pilot-v1.md).
The implementation lives primarily in
[`helm-core/src/network.rs`](../../helm-core/src/network.rs).

| Item | Published or enforced value | Evidence |
|---|---|---|
| Network name / profile | `helm-revised-pilot-v1`; unset selection defaults to pilot, `file:<path>` supported, `legacy`/unknown rejected | `helm-core/src/network.rs`, `helm-net/src/config.rs`, `docs/networks/helm-revised-pilot-v1.md` |
| Initial supply / Mask | `1,000,000`; initial Mask Difficulty 4 (`0f00…`) | `docs/networks/helm-revised-pilot-v1.md` |
| Difficulty limits | `max_difficulty = 16`, `max_increase = 2`; decreases to 0 allowed | `helm-core/src/network.rs`, `helm-core/src/validation.rs` |
| Reward Curve | `gap_{d+1} = floor(gap_d * 61 / 64)`, cap `100,000`, `R(0) = 0`; reaches cap at Difficulty 188 | `helm-core/src/network.rs` tests, published table |
| Genesis hash | `a8d58ddd62444c14a036b3a1d33d97b4f7e82f6abb808835905ccbf51aa36afc` | `pilot_profile_matches_published_json_and_vectors` |
| Network identity | `1dc7e959721e15baab59554736bcb39341512a958c1256af31647210ee0c0296` | `pilot_profile_matches_published_json_and_vectors` |
| Supply semantics | `OP_PUSH_SUPPLY`/`OP_SELF_SUPPLY` expose branch-relative value outside the Mint Pool; historical Available Supply is a separate metric | `helm-core/src/vm/mod.rs`, `tests/revised_protocol.rs` recycling test |
| Cumulative Work | Arbitrary-precision exact arithmetic and decimal-string wire encoding; Genesis work 0; descendant credit `2^d` | `helm-core/src/work.rs`, `docs/networks/helm-revised-pilot-v1.md` |
| Storage | Revised v2 tables with schema version 3 and profile identity; legacy/mismatched storage refused without modification | `helm-db/src/indexer.rs`, `docs/networks/helm-revised-pilot-v1.md` |

### Admission, branch, wallet, and harness verification

At report time, `cargo test --workspace` passed **342 tests with 0 failures**
(15 ignored end-to-end tests are run separately), and the ignored end-to-end
API/CLI tests passed **15 tests (8 API + 7 CLI)** against real spawned nodes.
Key test evidence:

| Area | Key evidence | Verified behavior |
|---|---|---|
| Core validation | `helm-core/src/validation.rs`; 18 validation tests plus related VM/work tests | LUTXO placement and fixed covenant, ordinary-input conditions, conservation/ceiling vectors, Difficulty-0 rules, Mask bounds, exact-work mutation vectors, branch-relative supply/height, unsupported version dispatch |
| Signed node admission/replay | [`tests/revised_protocol.rs`](../../tests/revised_protocol.rs): 6 tests | Invalid/substitute Genesis, unsupported versions, misplaced Version 0, bad signatures, negative Fees, recycling lifecycle metrics `950000/50000/70000`, sponsorship fixtures, fork paths and tie/extension cases, branch-sensitive Scripts, Mempool/replay/restart, legacy/storage/peer rejection |
| Branch state and restart | `helm-core/src/ledger/branch.rs`, `helm-db/src/indexer.rs`; `signed_branch_switch_scripts_mempool_replay_and_restart` | Read-only parent replay, branch-specific UTXO/creator context, atomic canonical switch, stale spend/confirmation removal, restart equality with replay, canonical-first duplicate-Transaction lookup |
| Peer sync | [`tests/peer_sync.rs`](../../tests/peer_sync.rs): 2 tests; `helm-net` node tests | Exact-work target selection, missing-parent fetch/buffering, equal-work opposite delivery keeps Tips, extension converges Tip/UTXO/supply, explicit-peer isolation, cross-profile rejection |
| Mining and sponsorship | `helm-core/src/miner.rs` tests; `signed_admission_enforces_sponsorship_fixtures` | Prepare/finalize/stale/unsolved Nonce checks, prebuilt nonce-dependent rejection, miner re-signing, Appendix B exact-Mask and pool-balance vectors, compatible/conflicting/unclaimed offers |
| Wallet API/CLI | [`tests/api.rs`](../../tests/api.rs), [`tests/cli.rs`](../../tests/cli.rs), `helm-net/src/node/mod.rs` tests | Consistent canonical `/info`, `/supply`, settlement confirmations/work, orphan/pending/unknown cases, block body/submission routes, branch switch, exact decimal strings, CLI `info`/`supply`/`settlement`/`block` |
| Dispute fixture | [`tests/dispute_window.rs`](../../tests/dispute_window.rs): 3 tests; `helm-experiment/src/dispute.rs` unit tests | Fixed D3 vector, update/settlement/co-operative-close rules, expiry thresholds, Mempool Fee-rate replacement, same-Block funding unavailable, fork-tip settlement verdict |
| Harness | [`tests/experiment.rs`](../../tests/experiment.rs): 9 tests; `helm-experiment` unit tests | Manifest/JSONL schema, isolated lifecycle and cleanup, concurrent-run isolation, scenario smoke assertions, no stale processes, ancestor `.env` masking |

The scope revision removed node sponsor/payout configuration and the old
sponsorship guide. Sponsorship and payout policies are exercised through
`helm_core::miner` template requests and experiment controllers; that is the
supported interface for the revised runtime.

### Reproducing the runs

Each experiment's committed README is the authoritative procedure, command
matrix, result table, and uncertainty statement. Raw manifests, JSONL
observations, summaries, Block bodies, logs, and node storage are retained beside
each README under `docs/experiments/<run-id>/` and are excluded from git as
regenerable bulky artifacts by `.gitignore`; the commands regenerate them.
Manifests record profile JSON, `network_id`, `genesis_hash`, seeds, node/miner
configuration, workload, and status.

- Native: build `helm` and `helm-experiment`, then run the `helm-experiment run`
  commands in each published README or
  [`docs/experiments/README.md`](../experiments/README.md).
- Containerized: commit `7aa97c4` adds the `experiment` Docker target and
  `docs/experiments/README.md` Docker instructions. The image embeds
  `HELM_BUILD_REVISION` and accepts `HELM_EXPERIMENT_IMAGE` so manifests record
  the revision and optional image identifier. Use the same host/runtime setup
  when comparing wall-clock latency.
- The published comparisons were produced from native debug binaries with
  manifest revision `788b986a3aeca5b6148c553e662b8973458822e2-dirty`. Reruns
  reproduce logical/deterministic fields given the same seeds and commands;
  wall-clock timestamps and HTTP/propagation latencies vary.

## Five comparisons

The five rows below are the chapter 7 comparisons from epic #81. All use two
local nodes, fresh storage/ports, explicit peer wiring, mDNS disabled, seeded
logical pacing, and real signed template Blocks submitted through node HTTP.
Each case uses two seeded repetitions; deterministic fields are reported per
repetition, while timestamps and latencies vary.

### 1. Miner incentives and propagation (#96, comparison 1)

**Question:** how do miner size/weight, operating cost, starting Mask,
propagation delay, and Fee demand affect Mask choice, payout variance,
competing Blocks, and canonical work?

**Procedure and evidence:** [`docs/experiments/miner-monetary-2026-12-15/README.md`](../experiments/miner-monetary-2026-12-15/README.md)
(`c1-*` cases), 10 logical seconds, 4096 aggregate attempts/second, seeds
96/97.

- With zero cost, both equal miners climbed from solved Difficulty 4 through
  6, 8, 10, 12, and 14 to announced ceiling 16 in the baseline. A distinct
  starting Mask pattern changed the Mask positions but not the Difficulty
  trajectory or payouts. A 250 ms outbound delay on node 1 did not change the
  short-run Difficulty direction (6 canonical Blocks in both baseline and delay
  runs).
- Setting miner 1 cost rate to `200.0` changed its utility choice to Difficulty
  5 or lower when it was on the Tip. Repetition 0 reached Difficulty 10, dropped
  to 5 for 10 Blocks, then miner 0 pushed upward again; repetition 1 dropped to
  5 after solving 8 and climbed with mixed winners. This produced 18 vs 6
  canonical Blocks and lower canonical work per logical second: 12,560 and
  11,248 final work (about 1,256 and 1,125 work/s) vs 21,840 (2,184 work/s)
  baseline.
- Payout variance was large. In `c1-baseline` repetition 0 miner 0 received
  three payouts (74,401) and miner 1 three (130,874); in repetition 1 miner 0
  received five (173,379) and miner 1 one (31,896). In `c1-weights` (7,500/2,500
  basis points) repetition 1 miner 1 received zero payouts while miner 0
  received six. The weight split did not translate into proportional realized
  payouts at this horizon.
- `c1-fee-demand` added 1,000-unit Fee transactions to payouts without changing
  the Difficulty trajectory or Mint Pool trajectory. `c1-mixed` (simultaneous
  weight, cost, Mask, and delay changes, recorded separately) produced 10 and 6
  canonical Blocks and 8,208/21,840 final work.

**Adverse/inconclusive outcomes:** the fixed-hash-share model fails at this
horizon: baseline canonical work was about 2,184 work/logical-second against
4,096 aggregate logical attempts/second, and the cost case fell to about
1,125–1,256 work/s. Retained competing Blocks (2–7 per run in the table's
accepted/retained counts) and discrete low Block counts explain part of the
gap. Two reps cannot establish concentration or a stable miner advantage; a
longer multi-seed latency/bond sweep is required.

### 2. Monetary behavior: Reward Curve, draws, Fees, and recycling (#96, comparison 2)

**Question:** how do Reward Curve cap/slope, partial issuance, Fees, and
ordinary contributions affect Mint Pool trajectory, payouts, issuance
concentration, and replenishment?

**Procedure and evidence:** same directory (`c2-*` cases), seeds 96/97; custom
`cap-50k` and `slope-fast` profile files.

| Case | Canonical Blocks (rep0/rep1) | Final locked / outside / historical supply (rep0) | Miner payouts total |
|---|---:|---|---|
| `c2-baseline` | 6 / 6 | 794,725 / 205,275 / 205,275 | 205,275 |
| `c2-cap50k` | 6 / 6 | 897,350 / 102,650 / 102,650 | 102,650 |
| `c2-slope-fast` | 6 / 6 | 470,023 / 529,977 / 529,977 | 529,977 |
| `c2-draw50` | 6 / 6 | 897,363 / 102,637 / 102,637 | 102,637 |
| `c2-fee-demand` | 6 / 7 | rep0 794,725 / 205,275 / 205,275; rep1 741,105 / 258,895 / 258,895 | rep0 210,275; rep1 264,895 |
| `c2-contribution` | 6 / 6 | 797,225 / 202,775 / 202,775 | 202,275 |
| `c2-fee-recycle-mixed` | 5 / 6 | rep0 888,467 / 111,533 / 112,533; rep1 883,801 / 116,199 / 118,199 | rep0 115,533; rep1 120,199 |

- Lowering the cap to 50,000 halved released supply and slowed the Mint Pool
  trajectory (102,650 vs 205,275 outside the pool) while the zero-cost
  Difficulty path stayed the same. The fast slope released 529,977 (about 2.58x
  baseline) in the same six canonical Blocks. A 50% draw policy halved issuance
  and payouts (102,637 outside) with the same Difficulty trajectory.
- The contribution case reserved 500 units per Block (3,000 total) and spent
  them as ordinary Mining Transaction Inputs in the next Block. Because Block 1
  had no prior contribution input, five Blocks replenished 2,500 units; final
  locked supply was 2,500 higher than baseline (202,775 outside, payouts down
  by 3,000 to 202,275).
- Fee demand added 1,000 per accepted fee Transaction to miner payouts.
  `c2-fee-recycle-mixed` demonstrates the accounting split directly: the
  none-draw miner returned Fees to the Mint Pool without issuing them, so final
  historical Available Supply exceeded value outside the pool by 1,000 in rep0
  and 2,000 in rep1. Script-visible supply remains the outside-pool value, not
  chronological issuance.

**Adverse/inconclusive outcomes:** all `c2` runs are six-or-fewer canonical
Blocks over 10 logical seconds; they show direction (cap/slope/draw/contribution
behave as designed) but not long-run replenishment effects, sustainable Fee
recycling, issuance concentration, or security-budget outcomes.

### 3. Fork choice and recovery after a 90% hash-rate drop (#97)

**Question:** how do Difficulty ceilings affect churn, time to solve the
inherited challenge, recovery to a lower Difficulty, branch switches,
propagation/validation time, and canonical work?

**Procedure and evidence:** [`docs/experiments/fork-recovery-2026-12-15/README.md`](../experiments/fork-recovery-2026-12-15/README.md),
90 logical seconds, ceilings 8/12/16, aggregate attempt rates 64/256/2048,
drop at 15/30/50 seconds, seeds 97/98, two nodes.

Outcomes (all runs completed; both nodes agreed with the winning branch replay;
zero Tip switches observed; 1–8 retained competing Blocks per run):

| Case | Seed | Height | Final work | Post-drop result |
|---|---:|---:|---:|---|
| ceiling 8 baseline | 97 / 98 | 17 / 18 | 3,920 / 4,176 | stable baseline |
| ceiling 8 drop | 97 | 7 | 1,136 | inherited d8 solved after 53,744 ms; lower d5 recovered after 69,181 ms |
| ceiling 8 drop | 98 | 5 | 848 | **no recovery** within 90 s |
| ceiling 12 baseline | 97 / 98 | 7 / 7 | 13,648 / 13,648 | stable baseline |
| ceiling 12 drop | 97 / 98 | 5 / 4 | 5,456 / 1,360 | **no recovery** in either seed |
| ceiling 16 baseline | 97 / 98 | 7 / 8 | 87,376 / 152,912 | stable baseline |
| ceiling 16 drop | 97 / 98 | 6 / 7 | 21,840 / 87,376 | **no recovery** in either seed |

- At ceiling 8, the inherited Difficulty 8 challenge took 53.7 logical seconds
  in seed 97 and recovered to a lower Difficulty 5 Block 15.4 seconds later
  (69.2 s after the drop). Seed 98 did not solve the inherited challenge before
  the 90-second duration. At ceilings 12 and 16, neither seed produced any
  post-drop Block, so no miner could announce or solve a lower Mask. These are
  explicit `no_recovery` outcomes, not controller timeouts.
- Baselines had substantially more canonical work (ceiling 16: 87k–153k;
  ceiling 12: 13.6k; ceiling 8: 3.9k–4.2k) and more Blocks at the low ceiling
  (17–18 vs 5–7 after a drop). Retained competing Blocks appeared in every
  run, though no Tip switch was recorded.
- Validation/submission HTTP `latency_ms` medians were about 26–58 ms with
  p95 about 105–226 ms; first-observation propagation medians were about
  150–474 ms and ranged up to about 2.6 s on local loopback. Propagation was
  usually comparable to or larger than a single validation call in these debug
  runs.

**Adverse/inconclusive outcomes:** high ceilings protect against rapid upward
moves but can stall liveness after a large hash-rate loss because the inherited
Mask must be solved before a lower successor Mask can be announced. The low
ceiling recovers faster once a Block is found but produces many more Blocks per
unit time and more validation/propagation load. Restart/reorg recovery is
covered deterministically in `tests/revised_protocol.rs` and `helm-db` tests;
the published runs observed zero live switches, so zero is a lower bound on
reorg activity because the controller only counts controller-discovered
canonical acceptances. Two seeds cannot estimate recovery-time distributions.

### 4. Height-based dispute windows under different mining cadences (#98)

**Question:** what wall-clock time does the same Height delay leave a watchtower
under pilot cadence, a low-Difficulty burst, higher Fee demand, and a missed
response?

**Procedure and evidence:** [`docs/experiments/dispute-window-2026-12-15/README.md`](../experiments/dispute-window-2026-12-15/README.md),
D3 fixture with `D = 5`, fixed test key `K_AB`, 62-byte `W_d3`, state data
`d_n = n_be32 || SighashOut(settlement_n)[0..28]`, Version 3 state Outputs,
20 logical seconds, 16 attempts/second, seeds 98/99.

| Case | Seed | Old state expiry (ms) | Watchtower `U_5` inclusion (ms / blocks) | Watchtower margin (ms) | Settlement result |
|---|---:|---:|---|---:|---|
| baseline | 98 | 8,453 | 2,961 / +1 | 5,492 | `U_5` settles at h10, 12,546 ms since dispute |
| baseline | 99 | 6,535 | 1,487 / +1 | 5,048 | `U_5` settles at h10, 11,353 ms |
| low-difficulty-burst | 98 | 1,056 | 370 / +1 | 686 | `U_5` settles at h10, 1,567 ms |
| low-difficulty-burst | 99 | 818 | 186 / +1 | 632 | `U_5` settles at h10, 1,420 ms |
| higher-fee | 98/99 | same as baseline | same as baseline | same as baseline | Fee amount 500 -> 1,500; timing unchanged in deterministic fixture |
| watchtower-miss | 98 | 8,453 | — | — | **miss**: old `U_3` settles at h9, 10,758 ms since dispute |
| watchtower-miss | 99 | 6,535 | — | — | **miss**: old `U_3` settles at h9, 6,967 ms since dispute |

- The old state first becomes settlement-valid at tip Height 8 (`2 + 5 + 1`).
  With a responding watchtower, `U_5` was published in Height 3 and had
  5,048–5,492 logical ms of margin before the old state could settle.
- The low-Difficulty burst compressed the same five-Block delay from
  6.5–8.5 s to 0.8–1.1 s (about 8x shorter), cutting watchtower margin to
  632–686 ms. This is the observed Height-vs-wall-clock failure mode: a fixed
  reaction timeout cannot treat five Blocks as a stable wall-clock window.
- Higher Fee demand did not change cadence in this fixture; the Fee is paid
  from pre-split Fee UTXOs. With no watchtower response, the old state expired
  and settled; both nodes agreed on the winning Tip. Deterministic tests also
  show higher Fee Rate replacement in the Mempool, pre-expiry rejection,
  same-Block child funding unavailable, and Sighash All/Out constraints.

**Adverse/inconclusive outcomes:** the controller is a fixed single-chain
fixture; no live fork/reorg was produced in published runs. D3 branch-context
verdict differences are covered deterministically in `tests/dispute_window.rs`.
Baseline local-loopback margin is much larger than median validation and
propagation times, but the burst margin (~0.63 s) is comparable to or smaller
than the worst local propagation observed (~2.6 s in fork-recovery), so it
cannot be assumed robust without cross-host measurements.

### 5. Conditional mining payments and Mask choice (#99)

**Question:** can sponsors purchase an exact successor Mask or pool balance,
what does it cost, and how does it affect the choosing Block vs successor Mask?

**Procedure and evidence:** [`docs/experiments/sponsorship-2026-12-15/README.md`](../experiments/sponsorship-2026-12-15/README.md),
`helm-revised-pilot-v1`, 7-unit Version 2 Script offers funded in Block 1,
16 aggregate attempts/second, 10 logical seconds, seeds 55/56. `exact` and pool scripts are the #92 fixtures; `all` combines
baseline offers, exact A, pool `998000`, conflicting `997999`,
equal-Difficulty alternative B, bounds-invalid Difficulty 7, and unclaimed
offers.

| Case | Funded / claimed / rejected / unclaimed | Choosing Block solved d | Successor Mask (announced d) | Miner payout (h2) |
|---|---:|---:|---|---:|
| baseline | 0 / 0 / 0 / 0 | 4 | `cf00…` (d6), then h3 solves d6 and announces `ff00…` (d8) | 1,000 |
| exact | 2 / 1 / 1 / 1 | 4 | `0f00…` (d4), then h3 solves d4 and announces `cf00…` (d6) | 1,007 |
| alternative | 2 / 1 / 1 / 1 | 4 | `000f…` (d4, equal Difficulty, different bits) | 1,007 |
| pool | 2 / 1 / 1 / 1 | 4 | `cf00…` (d6); pool exactly 998,000 | 1,007 |
| coordinated | 4 / 2 / 2 / 2 | 4 | `0f00…` (d4); h3 solves d4 and announces `cf00…` (d6) | 1,014 |
| bounds | 2 / 0 / 2 / 2 | 4 | `cf00…` (d6); Difficulty 7 request rejected with `MaskBounds` | 1,000 |
| all | 6 / 3 / 4 / 3 | 4 | h2 `0f00…` (d4), h3 `000f…` (d4) | 1,014 then 1,007 |

- The choosing Block always solved Difficulty 4 inherited from Block 1. The
  offer changed the **successor** Mask: baseline announces Difficulty 6 while
  exact A and equal-Difficulty B announce Difficulty 4, making the next Block
  easier in the logical cadence model. A pool-only offer leaves successor
  Difficulty at 6.
- `exact` and `alternative` prove exact-Mask exclusivity: a different Mask of
  equal Difficulty (B) cannot claim offer A. `coordinated` accepts the
  compatible exact-A + pool-998000 pair and rejects conflicting pool-997999.
  `bounds` rejects a Difficulty-7 request despite valid funding, and the offer
  remains unspent. In `all`, three unclaimed offers (21 units) remain in
  canonical UTXOs. Sponsor cost is 7 units per claimed offer (14 for two, 21
  for three).
- All deterministic fields matched across the two seeds; both nodes agreed on
  the winning Tip in every case.

**Adverse/inconclusive outcomes:** the plans are deterministic 3-Block
fixtures, not a statistical mining market. The fixed block-miner schedule gives
miner 0 two payouts and miner 1 one, so concentration effects cannot be inferred.
Sponsor funding is carved from the initial Block's payout rather than external
wallet UTXOs; offer discovery, refund tooling, multiple sponsors, and strategic
miner choice among a pool of offers remain unmeasured.

## Propagation, verification, contest time, stalls, and churn

The table combines observations that were not all measured in the same run;
they bound the workload assessment and identify where liveness fails.

| Workload / condition | Observed time or outcome | Assessment |
|---|---|---|
| Pilot-cadence D3 dispute baseline (`D = 5`) | 5,048–5,492 ms watchtower margin; local validation median 26–58 ms / p95 105–226 ms; propagation median 150–474 ms, max about 2.6 s | Locally workable: median validation/propagation is much smaller than the ~5 s margin. Needs cross-host/WAN delay sweeps and live competing Blocks before treating the margin as safe |
| Low-Difficulty burst D3 dispute | 632–686 ms watchtower margin; ~8x compressed vs baseline | Not robust: margin is comparable to or smaller than the worst local propagation observed (~2.6 s); a fixed reaction timeout or non-responsive watchtower misses |
| Stable fork-recovery baselines (90 s) | Ceiling 8: 17–18 Blocks, zero switches; ceilings 12/16: 7–8 Blocks, zero switches; retained competing Blocks 1–8 per run | Liveness holds at these bounded rates; all nodes converged and agreed. Low ceiling produces churn/load; only controller-observed switches counted |
| 90% hash-rate drop at ceilings 12/16 | No post-drop Block in any of four runs within 90 s | **Liveness fails** at inherited high Difficulty within the run duration. At ceiling 16, ~410 attempts/s gives ~160 s expected logical time for the inherited challenge, longer than the 90 s run; the network can only recover after that Block |
| 90% hash-rate drop at ceiling 8 | Seed 97 recovered after 69.2 s; seed 98 no recovery within 90 s | Recovery is possible once the inherited challenge is solved, but highly variable; low ceiling also increases Block count/validation load |
| Miner-monetary cost/high-frequency case | 18 vs 6 canonical Blocks, 12,560/11,248 vs 21,840 final work; retained competing Blocks | Low-Difficulty/oscillating Masks increase churn and reduce canonical work per logical second |
| Conditional sponsorship fixtures | Exact/equal-Mask/pool/compatible/conflicting/bounds outcomes deterministic; sponsor cost 7–21 units; zero duration-driven acceptance statistics | Mechanism verified; market acceptance, sustained cadence, and concentration effects are not measured |

## Launch constraints and missing evidence

**Constraints that follow from the revised design and observed outcomes:**

1. A launch needs a pinned Network Profile and fresh Genesis/storage. The
   revised runtime refuses legacy/unknown profiles, legacy v1 storage, and
   mismatched identity; operators must use fresh paths.
2. The Difficulty ceiling and maximum increase are liveness parameters under a
   hash-rate drop. With the pilot's ceiling 16 and a 90% drop from the assumed
   baseline, the expected wait for the inherited challenge is about 160 s;
   the published 90 s runs at ceilings 12 and 16 produced no recovery. Choose a
   ceiling calibrated to the hash rate that could remain after a shock and test
   longer durations.
3. Height-based locks are not wall-clock guarantees. A burst of low-Difficulty
   Blocks compressed the same five-Block window about 8x and cut watchtower
   margin below the worst locally observed propagation time. Channel/vault
   users need either a conservative response policy or a different lock design
   evaluated against real propagation tails.
4. Sponsorship works at the script/template boundary for exact Masks and pool
   balances and is bounded by consensus Mask limits, but it can change the
   successor Challenge and therefore the next Block's expected cadence. It
   needs discovery/refund tooling and empirical acceptance/concentration data
   before production use.
5. Mint Pool accounting is exact and separates net issuance, replenishment,
   Fees, ordinary inputs, and historical Available Supply. Fee recycling can
   make historical supply exceed live outside-pool value; explorers and Scripts
   must use the branch-relative outside-pool semantics published in the network
   document.

**Missing evidence before a production launch decision:**

- Longer runs (many seeds, durations covering full post-drop recovery windows,
  not 10–90 logical seconds) and confidence intervals for Difficulty range,
  payout variance, recovery time, and issuance concentration.
- Cross-host/WAN propagation and real CPU validation measurements, larger
  node counts (the harness supports 2–8; published comparisons used 2), and
  adversarial/malicious peer behavior beyond deterministic unit/protocol tests.
- Live reorg/competing-branch contest workloads driving the dispute fixture,
  plus mixed wallet/channel usage under real Fee demand and Mempool replacement.
- Strategic multi-sponsor/miner experiments measuring offer acceptance,
  sustained cadence, and concentration; the current sponsorship runs are
  scripted 3-Block fixtures.
- A sustained randomized or policy-driven Fee market and contribution study to
  determine whether replenishment changes the security budget in practice.
- Production calibration of the Reward Curve, Difficulty ceiling, hash-rate
  assumptions, and monitoring/operational tooling; the pilot parameters are
  published experimental values, not consensus for launch.

## Epic #81 completion checklist mapping

This mapping is also linked from epic #81. Each item is backed by a closed
deliverable on `helm-revision` or a recorded experiment outcome:

| #81 completion item | Backing deliverable / outcome | Verification |
|---|---|---|
| Publish a reproducible network definition, including Genesis identity, integer Reward Curve, VM supply semantics, and target workload | [`docs/networks/helm-revised-pilot-v1.md`](../networks/helm-revised-pilot-v1.md), `helm-core/src/network.rs`, `helm-core/src/vm/mod.rs`, plus published profile JSON and target workload | Network/profile/Reward Curve/Genesis/network_id tests; `docs/networks/helm-revised-pilot-v1.md` vectors; `docs/experiments/README.md` harness assumptions |
| Demonstrate revised transitions, mining, and sponsorship through node admission with deterministic expected results | `tests/revised_protocol.rs` (6 signed-admission/replay tests), `helm-core/src/validation.rs`, `helm-core/src/miner.rs`, and `tests/dispute_window.rs` | Recycling lifecycle `950000/50000/70000`; rejection/no-state-change cases; fork/tie/shorter-winner cases; Appendix B exact-Mask, equal-Difficulty, pool-balance, compatible/conflicting/unclaimed sponsorship fixtures |
| Demonstrate branch convergence, recovery, and consistent wallet observations on persisted Ledgers | `helm-core/src/ledger/branch.rs`, `helm-db/src/indexer.rs`, `tests/peer_sync.rs` (2 tests), `tests/api.rs`, `tests/cli.rs`, and the signed branch-switch/replay/restart test | Atomic branch switch/restart equality, stale spend/confirmation removal, canonical-first lookup, Mempool revalidation, exact settlement/supply API/CLI, peer sync convergence and isolation |
| Publish the five experiment comparisons, including adverse results; identify workloads with enough time for propagation/verification/dispute response, liveness failures, and missing launch evidence | This report plus [miner-monetary](../experiments/miner-monetary-2026-12-15/README.md), [fork-recovery](../experiments/fork-recovery-2026-12-15/README.md), [dispute-window](../experiments/dispute-window-2026-12-15/README.md), and [sponsorship](../experiments/sponsorship-2026-12-15/README.md) | All five comparisons summarized with commands/manifests/raw layout, adverse/no-recovery/miss/limits documented; launch constraints and missing evidence stated above |

### Leaf issue / task mapping

- Network rules, profile, Genesis, Reward Curve, supply, LUTXO, PoW, Mask,
  storage isolation, and validation: #61, #68, #72, #85, #86, #87, #88, #89
  (Wave 1–5 tasks AW-001–AW-010, AW-023, AW-024).
- Branch adoption, recovery, sync, templates, and wallet/API/CLI: #90, #91,
  #92, #93 (AW-009–AW-012).
- Repeatable harness: #95 (AW-013).
- Signed admission/replay matrix: #94 (AW-014).
- Five experiment comparisons: #96, #97, #98, #99 (AW-015–AW-018).
- Findings report and launch constraints: #100 (AW-019, this document).

## Deferred evidence and next steps

The remaining work is measurement and policy, not a new consensus change:
run longer multi-host comparisons, replace the scripted sponsorship fixture
with strategic multi-sponsor offers, drive dispute and fork recovery with live
competing branches, and calibrate the pilot profile's ceiling/curve against
observed propagation and post-drop liveness. Operational guidance is in
[`docs/experiments/README.md`](../experiments/README.md), including the Docker
runner for repeatable images. No production launch should be inferred from the
bounded pilot results in this report.
