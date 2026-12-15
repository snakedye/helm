# Experiment run `smoke-1797349901408-1711205-2` (smoke)

- Status: `completed`
- Seed: `9` (repetition 3/3)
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

- Tip hash: `68cc0e70aad5f0b63591e0ce0eac1d73989bad3b80e0e751baa0fab06946d7e3`
- Cumulative Work: `48`
- Locked Supply: `947578`
- Outside pool: `52422`
- Historical Available Supply: `52422`

## HTTP latency (ms)

count 14, min 0.98, median 2.46, mean 30.27, p95 104.56, max 104.96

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
