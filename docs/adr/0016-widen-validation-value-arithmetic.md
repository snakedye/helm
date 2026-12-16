# Use widened, checked value arithmetic during validation

Transaction totals, Fees, and Supply Preservation compare `u128` intermediates.
Converting a value back to `u64` is checked, and Fee calculation propagates
missing Outputs instead of asking callers to treat them as zero.

## Status

accepted

## Context

Transaction validation summed input and output amounts in `u64` with a mix of
saturating and unchecked operations. A wrapped output total could make an
unbalanced Transaction appear valid, and Fee calculation silently skipped
Inputs whose Outputs the Indexer did not know. [Issue #62](https://github.com/snakedye/helm/issues/62)

The two Mining Transaction bounds in Block validation had the same problem:
`old_supply + fees` and the mining output total can exceed `u64::MAX` even when
the Block is valid, because Fees are paid from outside the Mint Pool.

## Decision

- Sum amounts into `u128` with checked addition.
- Compare input, output, Fee, mining-output, and Supply Preservation totals in
  `u128`.
- Convert a total back to `u64` only when a public value or error field needs
  it. An unrepresentable value returns `TransactionError::AmountOverflow`.
- `Transaction::fee` returns `Result<u64, TransactionError>` and returns
  `TransactionError::MissingOutput(OutputId)` when an Input references an
  Output the Indexer does not know.
- `verify_candidate_block` sums the validated Fees once for the Mining Transaction.
- Do not use saturating arithmetic to decide whether an untrusted Transaction
  or Block is valid. Fee is not a validity decision: its result is clamped at
  zero when outputs exceed inputs, and Transaction validation rejects that
  imbalance separately. The mining builder's deliberate caps remain
  construction safeguards and are unchanged.

## Consequences

- **Consensus correction.** A wrapped total no longer passes. Debug and release
  builds take the same path because no validation decision depends on
  overflow checks.
- **Wider valid range.** A Mint Pool at `u64::MAX` can accept a valid Fee claim
  even though the Mining Transaction's total Output value exceeds `u64::MAX`.
- **API change.** Fee callers now handle a `Result`; the node maps failures to
  an invalid-transaction RPC error rather than reporting a zero Fee.
- **No activation height.** The stricter arithmetic applies in place and is a
  coordinated upgrade.
