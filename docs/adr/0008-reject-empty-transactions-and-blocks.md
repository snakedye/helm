# Reject empty transactions and empty blocks

## Context

`Transaction::verify` accepted a transaction with no inputs and no outputs. The
accepted value carries no spendable state, but it can still be broadcast,
inserted into the mempool, and included in a block. Block indexing assumes
`transactions[0]` exists when it derives the lead output, so an empty block (or a
second genesis-shaped block arriving after the chain has a tip) can reach
`add_block` and panic instead of being rejected.

This is a consensus tightening, not a new feature. It removes two acceptance
paths that had no legitimate use: a value-less transaction and a block without
a lead transaction.

## Decision

- `Transaction::verify` returns `TransactionError::MissingInputs` when both the
  input list and the output list are empty.
- `verify_candidate_block` returns `BlockError::TransactionError(MissingInputs)` when the
  block has no transactions, before any caller indexes `transactions[0]`.

The pinned Genesis Transaction has no Inputs. A zero-input ordinary Transaction still has to balance, so it can create only zero-value Outputs.

## Consequences

- The change is a coordinated upgrade: every node must run the new rules before
  the tightened blocks are relayed. There is no activation height.
- The [candidate validation rules](0013-native-proof-of-work-with-a-fixed-lutxo-covenant.md) apply on every branch. Rejected candidates leave the canonical state unchanged.
