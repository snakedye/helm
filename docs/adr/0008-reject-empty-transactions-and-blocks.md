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
- `Block::verify` returns `BlockError::TransactionError(MissingInputs)` when the
  block has no transactions, before any caller indexes `transactions[0]`.

Zero-input funding transactions that create at least one output remain valid.
The genesis block and the bootstrap flow that starts a fresh chain rely on
them; only a transaction that carries neither side is rejected.

## Consequences

- The change is a coordinated upgrade: every node must run the new rules before
  the tightened blocks are relayed. There is no activation height.
- The node version is bumped from `0.2.2` to `0.3.0` because this changes
  validation behavior.
- A block that was previously accepted with an empty lead transaction must not
  exist on a live chain; nodes that stored one should reindex from peers.
- The persisted fork-quarantine marker added by the wallet API work prevents
  new corrupt blocks; this ADR only closes the empty-value gap at the core.
