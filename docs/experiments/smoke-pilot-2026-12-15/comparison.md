# Comparison: `smoke`

- Repetitions: 3
- Matching network identity/genesis: true

| Rep | Seed | Status | Tip changes | Blocks submitted/accepted/rejected | Confirmed tx | Final work |
|---:|---:|---|---:|---|---:|---|
| 0 | 7 | `completed` | 4 | 3/3/0 | 1 | 48 |
| 1 | 8 | `completed` | 4 | 3/3/0 | 1 | 48 |
| 2 | 9 | `completed` | 4 | 3/3/0 | 1 | 48 |

## Notes

- Each repetition used a distinct recorded seed, fresh storage paths, fresh ports, and a run-unique network namespace.
- Compare deterministic protocol fields across repetitions; wall-clock latency and ts_utc timestamps vary.
