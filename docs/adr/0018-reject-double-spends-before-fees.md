# Reject duplicate spends before Fee accounting

Transaction and Block validation reject repeated Output IDs before looking up
Fees or UTXOs.

## Status

accepted

## Context

Transaction validation counted each Input independently, letting the Mempool
admit a Transaction that spends one Output twice. Block validation summed Fees
for Transactions that repeated an Output ID across the candidate Block, leaving
Redb to reject the Block only while applying it. [Issue #74](https://github.com/snakedye/helm/issues/74)

## Decision

- Add `TransactionError::DoubleSpend(OutputId)`.
- `Transaction::verify` rejects repeated Output IDs within the Transaction
  before UTXO lookups and VM execution.
- `Block::verify` rejects repeated Output IDs across all Inputs in the candidate
  Block before Fee calculation and before consulting the Indexer.
- Keep the Indexer's removal-based defensive check as a backstop.

## Consequences

- **Earlier rejection.** Mempool admission and shared Block validation return
  `DoubleSpend` instead of counting the Output twice and relying on Redb.
- **Defensive check remains.** The Indexer still rejects a duplicate removal if
  validation is bypassed.
- **Coordinated upgrade.** The stricter check applies in place without an
  activation height.
