# Lead UTXO and positional mining transactions

A block has no explicit mining-transaction type and no header-level proof-of-work fields. Instead, the first transaction of every non-genesis block is the mining transaction: its first input must spend the previous block's **Lead UTXO**, and its first output creates the next Lead UTXO, which carries the next mask and the nonce that satisfied the previous challenge. We keep this positional convention rather than adding a transaction kind or a separate coinbase structure.

## Status

accepted

## Considered options

- **An explicit `Mining` transaction variant or a coinbase flag.** Rejected: it duplicates information already implied by block position, adds a second way to express the same state, and weakens the design goal that consensus is expressed through ordinary spending semantics.
- **Proof-of-work fields in the block header.** Rejected for the same reason: the challenge and proof already live in the Lead UTXO, so a header copy could disagree with the UTXO and would need its own reconciliation rules.

## Consequences

- Everything that consumes block structure must preserve the ordering contract: mining transaction first, its first input is the prior Lead UTXO, its first output is the new Lead UTXO. Reordering transactions, or prepending a non-mining transaction, invalidates the block.
- Reward detection is also positional: `Transaction::verify` treats a transaction whose first input equals the previous block's lead output as the reward transaction and skips the normal balance check. That check is replaced by the block-level supply-preservation rule.
- Reorg handling must restore the spent Lead UTXO so a competing branch can spend it; `helm-db` does this explicitly when applying a block.
- The convention is invisible in the type system. A well-meaning refactor that introduces a `MiningTransaction` type is changing consensus shape, not just code structure.
