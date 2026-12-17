# Check Block Virtual Size before hashing and Fee accounting

`verify_candidate_block` and the shared node admission path enforce `MAX_BLOCK_SIZE`
before hashing the Block or consulting the Indexer.

## Status

accepted

## Context

`Block::verify` checked Virtual Size after Proof of Work and Fee accounting, and
the shared node admission path computed the Block Header hash before that check.
An oversized Block could cost hashing, Fee lookups, and UTXO lookups before
being rejected. [Issue #77](https://github.com/snakedye/helm/issues/77)

## Decision

- Add `Block::check_size`, returning `BlockError::InvalidBlockSize` when the
  Block's Virtual Size exceeds `MAX_BLOCK_SIZE`.
- Call it at the start of `verify_candidate_block`, before Mining Root computation and
  Fee lookups.
- Reuse it in the shared node admission path before hashing the Block Header,
  and avoid hashing oversized Blocks in rejection logs.

## Consequences

- **No protocol change.** Only validation ordering changes; the limit and
  accepted range are unchanged.
- **Oversized Blocks exit early.** Core validation and node admission reject
  them before header hashing, Mining Root computation, or UTXO lookups.
- **Single size rule.** Core and node share one check instead of restating the
  limit and error formatting.
