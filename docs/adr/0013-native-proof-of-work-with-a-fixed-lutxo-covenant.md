# Native Proof of Work with a fixed LUTXO Covenant

Give Output Version 0 a fixed **Covenant** that requires the **Mining Transaction** to recreate a version 0 **Output** at index 0 and provide a **Sighash All** signature. Block validation owns the **Proof of Work**, identifies the sole eligible **Lead UTXO** (LUTXO), and enforces the **Fee** and **Supply Preservation** rules. This puts the successor rule in the **VM** while keeping block-wide decisions tied to the candidate **Block**. [Issue #38](https://github.com/snakedye/helm/issues/38) · [Protocol](../../WHITEPAPER.md)

## Status

implemented

## Context

A competing Block can spend a different LUTXO from the current Tip. Validation must resolve the eligible LUTXO, spending conditions, Fee allowance and work credit against one parent view. See [candidate validation](../../helm-core/src/validation.rs) and [branch replay](../../helm-core/src/ledger/branch.rs).

## Decision

### Covenant

Define the version 0 **Spending Condition** as this four-byte Script in the validator. `OP_FALSE` pushes index 0. `OP_LOCK_VERSION` requires that **Output** to have the same version as the spent LUTXO. `OP_VERIFYSIG` verifies the **Sighash All** signature against the **Public Key** of the spending **Input**. The key can differ each **Block**. [VM opcodes](../../helm-core/src/vm/op.rs) · [Scanner macros](../../helm-core/src/vm/scanner.rs)

```text
OP_FALSE  OP_LOCK_VERSION  OP_SIGHASH_ALL  OP_VERIFYSIG
00        29               30              85
```

The validator selects these bytes by **Output Version** when it authorizes the parent LUTXO spend. The VM uses the same parent UTXO view that resolved that spend. The two LUTXO payload fields continue to carry the next **Mask** and the **Nonce**, and any supplied **Witness** stays input data. Each successor inherits the same **Spending Condition** by being version 0. The Script uses existing instructions and transaction introspection. [LUTXO layout](../../helm-core/src/transaction.rs) · [ADR 0002](0002-lead-utxo-positional-mining-transactions.md)

### Accounting

Block validation enforces exact Mint Pool conservation and a solved-Difficulty issuance ceiling. Let `S` and `S'` be the parent and successor
LUTXO amounts, `A` and `P` the ordinary (non-LUTXO) Mining Transaction Input
and Output totals, `F` the validated non-mining **Fees**, and `d` the solved
Difficulty from the parent Mask. Block validation requires, with checked
widened arithmetic:

```text
S' + P = S + A + F
S' >= max(0, S - R(d))
```

`R(d)` is the profile's exact integer Reward Curve with `R(0) = 0`. A
Difficulty-0 Block may therefore pay Fees (`S' = S`, `P = A + F`) but cannot
net-draw from the pool; an empty pool may roll over with zero inputs and
payouts. Replenishment via validated Fees or ordinary inputs increases `S'`
without increasing historical issuance. `net_issuance = max(0, S - S')`,
`net_replenishment = max(0, S' - S)`, and historical Available Supply is the
exact cumulative sum of `net_issuance` (which can exceed the initial supply
after recycling). `Locked Supply` is the live LUTXO amount, while `Value Outside
the Mint Pool` is `initial_supply - Locked Supply` and is what the supply
opcodes expose. Invalid ordinary Transactions, missing/unauthorized
Inputs, and repeated spends are rejected before they can contribute value to
`F`, `A`, or `P`.

### Block validation

1. Resolve the candidate's parent by its **Block Header** hash. Require `tx[0].inputs[0]` to reference that parent's LUTXO and resolve to a version 0 **Output**. Reserve Output Version 0 for that single spend and for `tx[0].outputs[0]`. Reject every other version 0 spend or creation during transaction validation, including spends of historical LUTXOs retained by the Indexer. The pinned **Genesis Block** creates the first LUTXO at the same output position. [ADR 0002](0002-lead-utxo-positional-mining-transactions.md) · [Indexer retention](../../helm-db/src/indexer.rs)
2. Check the body-bound **Proof of Work** with the parent's **Mask**, the candidate's parent hash, the miner's **Public Key**, the **Mining Root**, and the **Nonce**. The native check can read the proposed successor's 32-byte **Output Commitment** after verifying that output 0 exists. The Covenant enforces its version. Compute the **Mining Root** once, with only that commitment zeroed in the **Mining Template Hash**. Once the whole Block passes validation, hand the Indexer the work derived from the same verified **Mask**. [ADR 0001](0001-mask-bits-require-zeroes.md) · [ADR 0005](0005-bind-proof-of-work-to-block-contents.md)
3. Resolve each **Input** against the parent's **UTXO Set** and reject duplicate spends across the **Block** before crediting Fees. Validate ordinary spending conditions and balances. Sum the Fees of the validated non-mining Transactions once, then give that allowance to the **Mining Transaction** alone. Validate its ordinary **Inputs** through the same path and run the Covenant once for the authorized LUTXO **Input**. Standalone validation and **Mempool** admission reject version 0 spends and creations. [Fee calculation](../../helm-core/src/validation.rs) · [Mempool admission](../../helm-net/src/node/mempool.rs)

This replaces ADR 0002's Tip-based balance exemption with candidate-scoped validation. The positional rules of ADR 0002, the **LUTXO** Covenant, and the **Mining Root** of ADR 0005 define the transition. [ADR 0002](0002-lead-utxo-positional-mining-transactions.md) · [ADR 0005](0005-bind-proof-of-work-to-block-contents.md)

## Considered options

- **Keep the successor check native.** This is the smallest validator change and gives the same accepted Blocks if the same eligibility and balance rules apply. A fixed Covenant exercises the shared VM path and makes the version-preserving transition explicit in four bytes. Keep the native check as the fallback if the extra VM path proves harder to audit.
- **Run the challenge inside the Covenant.** A Script could express more of the transition, but it would need the authenticated parent and **Mining Root**. The node would still have to require invocation and establish the work it credits. This would add consensus machinery to express a predicate the native validator already computes.
- **Store a replaceable Script in the LUTXO.** This could expose more policy on-chain. The current layout uses both payload fields, and a recursive version 3 **Witness Output** would also bind the miner's key. A replaceable policy would need a new layout or proof format and rules for authorizing updates to a mandatory spend. [Witness Output layout](../../helm-core/src/transaction.rs) · [ADR 0009](0009-unbind-witness-output-data-from-the-address.md)

## Consequences

- The Covenant extends the existing signature Script with a fixed check of one **Output** per non-genesis **Block**. Its bytes live in the node's consensus implementation. Changing what the Script accepts requires coordinated activation. Miners still choose the next **Mask** and can choose valid payout **Outputs** within the native bounds.
- Use a distinct pinned **Genesis Block**, network name and fresh storage. Require Block Version 1 for the Genesis and its descendants so they always use body-bound work. Output Version 0 continues to select the LUTXO **Spending Condition**. Existing serialized structures suffice. [ADR 0005 deployment options](0005-bind-proof-of-work-to-block-contents.md#consequences)

### Block Version dispatch

Block Version dispatch is explicit: Version 1 is the only accepted Block
Version. The pinned Genesis contributes zero work. Its descendants use the body-bound Mining Root rule; Versions 0, 2, 255, and all other versions return
`BlockError::UnsupportedBlockVersion` before validation effects or Indexer
lookups. The check applies to candidate validation, node admission, and replay.
There is no legacy validation path or Version 0 Proof of Work rule. Output
Version 0 remains reserved for the LUTXO role and fixed Covenant rather than a
Block Version.

## Verification

[Validation tests](../../helm-core/src/validation.rs) cover eligibility, signatures, Mask bounds and accounting. [Signed admission and replay tests](../../tests/protocol.rs) exercise branch switching, supply recycling and recovery through the node.
