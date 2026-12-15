# Experiment run `smoke-1797349900044-1711205-0` (smoke)

- Status: `completed`
- Seed: `7` (repetition 1/3)
- Network ID: `1dc7e959721e15baab59554736bcb39341512a958c1256af31647210ee0c0296`
- Genesis hash: `a8d58ddd62444c14a036b3a1d33d97b4f7e82f6abb808835905ccbf51aa36afc`
- Git revision: `c3f761513604d0effb1bb440e13e96b1acec8be3-dirty`
- Duration (logical seconds): `2`
- Nodes: `2`; miners: `2`

## Observed counts

- Blocks submitted: 3
- Blocks accepted: 3 (retained non-canonical: 0)
- Blocks rejected: 0
- Tip changes: 4
- Transactions submitted/confirmed: 1/1
- Max height: 3

## Final canonical snapshot

- Tip hash: `d1a4bff94cd39a30ae90aae6cfc105c4f644d9ed1910b9ba8782ca60ca585158`
- Cumulative Work: `48`
- Locked Supply: `947578`
- Outside pool: `52422`
- Historical Available Supply: `52422`

## HTTP latency (ms)

count 14, min 0.72, median 2.69, mean 28.17, p95 106.38, max 107.32

## Event counts

| Event | Count |
|---|---:|
| `block_accepted` | 3 |
| `block_submitted` | 3 |
| `miner_funded` | 1 |
| `node_connected` | 2 |
| `node_ready` | 2 |
| `supply_snapshot` | 5 |
| `tip_changed` | 4 |
| `tx_confirmed` | 1 |
| `tx_submitted` | 1 |

## Qualitative outcomes

- completed: 3 block(s) submitted, 0 retained, 0 rejected, 4 Tip change(s), 1 confirmed tx(s)

## Repetition comparison

Each repetition uses a distinct recorded seed and fresh isolated storage/ports/network namespace. Compare `summary.json` fields across repetitions; deterministic protocol outcomes should match (network_id, genesis_hash, status, accepted/rejected counts for a saturated workload) while wall-clock latencies and `ts_utc` timestamps vary.
