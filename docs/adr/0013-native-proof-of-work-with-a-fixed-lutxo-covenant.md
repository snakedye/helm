# Native Proof of Work with a fixed LUTXO Covenant

Give Output Version 0 a fixed **Covenant** that requires the **Mining Transaction** to recreate a version 0 **Output** at index 0 and provide a **Sighash All** signature. Block validation owns the **Proof of Work**, identifies the sole eligible **Lead UTXO** (LUTXO), and enforces the **Fee** and **Supply Preservation** rules. This puts the successor rule in the **VM** while keeping block-wide decisions tied to the candidate **Block**. [Issue #38](https://github.com/snakedye/helm/issues/38) · [Mining research](../research/on-chain-mining.md)

## Status

proposed

## Context

The **Mining Transaction** already uses the ordinary **Transaction** format. Its version 0 spending condition checks a signature, while block validation checks the successor's version and the **Mining Challenge**. Transaction validation identifies a mining spend by comparing the first **Input** to the Indexer's **Tip**, then skips the ordinary balance check. The Indexer calculates work separately. The proposal makes the mining context explicit and gives the successor check a single home. [Transaction validation](../../helm-core/src/transaction.rs#L565) · [Block validation](../../helm-core/src/block.rs#L201) · [Indexer](../../helm-db/src/indexer.rs#L333)

## Decision

### Covenant

Define the version 0 **Spending Condition** as this four-byte Script in the validator. `OP_FALSE` pushes index 0. `OP_LOCK_VERSION` requires that **Output** to have the same version as the spent LUTXO. `OP_VERIFYSIG` verifies the **Sighash All** signature against the **Public Key** of the spending **Input**. The key can differ each **Block**. [VM opcodes](../../helm-core/src/vm/op.rs#L13) · [Scanner macros](../../helm-core/src/vm/scanner.rs#L122)

```text
OP_FALSE  OP_LOCK_VERSION  OP_SIGHASH_ALL  OP_VERIFYSIG
00        29               30              85
```

The validator selects these bytes by **Output Version** when it authorizes the parent LUTXO spend. The VM uses the same parent UTXO view that resolved that spend. The two LUTXO payload fields continue to carry the next **Mask** and the **Nonce**, and any supplied **Witness** stays input data. Each successor inherits the same **Spending Condition** by being version 0. The Script uses existing instructions and transaction introspection. [LUTXO layout](../../helm-core/src/transaction.rs#L336) · [ADR 0002](0002-lead-utxo-positional-mining-transactions.md)

### Experimental accounting revision

On revised experimental profiles (selected by `NetworkProfile`), the earlier
bounded supply inequality is replaced by exact Mint Pool conservation and a
solved-Difficulty issuance ceiling. Let `S` and `S'` be the parent and successor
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
the Mint Pool` is `initial_supply - Locked Supply` and is what the experimental
supply opcodes expose. Invalid ordinary Transactions, missing/unauthorized
Inputs, and repeated spends are rejected before they can contribute value to
`F`, `A`, or `P`.

### Block validation

1. Resolve the candidate's parent by its **Block Header** hash. Require `tx[0].inputs[0]` to reference that parent's LUTXO and resolve to a version 0 **Output**. Reserve Output Version 0 for that single spend and for `tx[0].outputs[0]`. Reject every other version 0 spend or creation during transaction validation, including spends of historical LUTXOs retained by the Indexer. The pinned **Genesis Block** creates the first LUTXO at the same output position. [ADR 0002](0002-lead-utxo-positional-mining-transactions.md) · [Indexer retention](../../helm-db/src/indexer.rs#L274)
2. Check the body-bound **Proof of Work** with the parent's **Mask**, the candidate's parent hash, the miner's **Public Key**, the **Mining Root**, and the **Nonce**. The native check can read the proposed successor's 32-byte **Output Commitment** after verifying that output 0 exists. The Covenant enforces its version. Compute the **Mining Root** once, with only that commitment zeroed in the **Mining Template Hash**. Once the whole Block passes validation, hand the Indexer the work derived from the same verified **Mask**. [ADR 0001](0001-mask-bits-require-zeroes.md) · [ADR 0005](0005-bind-proof-of-work-to-block-contents.md)
3. Resolve each **Input** against the parent's **UTXO Set** and reject duplicate spends across the **Block** before crediting Fees. Validate ordinary spending conditions and balances. Sum the Fees of the validated non-mining Transactions once, then give that allowance to the **Mining Transaction** alone. Validate its ordinary **Inputs** through the same path and run the Covenant once for the authorized LUTXO **Input**. Standalone validation and **Mempool** admission reject version 0 spends and creations. [Current Fee calculation](../../helm-core/src/block.rs#L310) · [Mempool admission](../../helm-net/src/node/mempool.rs#L139)

The block validator applies both value bounds with widened sums. Here `M` is the parent's **Mint Pool**, `M_next` is the successor's amount, `R` is the maximum **Miner Reward** for the parent **Mask**, and `F` is the validated block Fee allowance. A miner may leave value unclaimed or return Fees to the **Mint Pool**. [Supply Preservation](../../helm-core/src/block.rs#L252)

```text
max(0, M - R) <= M_next <= M + F
sum(mining outputs) <= sum(mining inputs) + F
```

This replaces ADR 0002's Tip-based balance exemption with candidate-scoped validation. The positional rules of ADR 0002 and the **Mining Root** of ADR 0005 still define the transition. [ADR 0002](0002-lead-utxo-positional-mining-transactions.md) · [ADR 0005](0005-bind-proof-of-work-to-block-contents.md)

## Considered options

- **Keep the successor check native.** This is the smallest validator change and gives the same accepted Blocks if the same eligibility and balance rules apply. A fixed Covenant exercises the shared VM path and makes the version-preserving transition explicit in four bytes. Keep the native check as the fallback if the extra VM path proves harder to audit.
- **Run the challenge inside the Covenant.** A Script could express more of the transition, but it would need the authenticated parent and **Mining Root**. The node would still have to require invocation and establish the work it credits. This would add consensus machinery to express a predicate the native validator already computes.
- **Store a replaceable Script in the LUTXO.** This could expose more policy on-chain. The current layout uses both payload fields, and a recursive version 3 **Witness Output** would also bind the miner's key. A replaceable policy would need a new layout or proof format and rules for authorizing updates to a mandatory spend. [Witness Output layout](../../helm-core/src/transaction.rs#L424) · [ADR 0009](0009-unbind-witness-output-data-from-the-address.md)

## Consequences

- The Covenant extends the existing signature Script with a fixed check of one **Output** per non-genesis **Block**. Its bytes live in the node's consensus implementation. Changing what the Script accepts requires coordinated activation. Miners still choose the next **Mask** and can choose valid payout **Outputs** within the native bounds.
- Test on a network with a distinct pinned **Genesis Block**, network name and fresh storage. Require Block Version 1 for its descendants so they always use body-bound work. Output Version 0 continues to select the LUTXO **Spending Condition**. Existing serialized structures suffice. The stricter version 0 eligibility changes consensus, so applying it to an existing history would require an explicit activation rule. [ADR 0005 deployment options](0005-bind-proof-of-work-to-block-contents.md#consequences)

### Block Version dispatch

Block Version dispatch is explicit on all profiles. Version 0 keeps the legacy
Mining Solution rule, Version 1 keeps the body-bound Mining Root rule, and every
other version returns `BlockError::UnsupportedBlockVersion` before validation
effects or Indexer lookups. The check applies to newly validated and replayed
Blocks on both legacy and experimental profiles. Stored historical legacy Blocks
remain readable and are not revalidated merely by opening storage; re-sync or
replay rejects unsupported versions. Experimental profiles accept only the
pinned Genesis and Version 1 descendants. The experimental accounting and LUTXO
rules in the revised protocol design replace the bounded supply equations below
on those fresh networks; the legacy profile keeps its existing rules.

## Validation before adoption

An isolated VM probe at `7593d28` accepted the four-byte Script with two different miner keys and rejected a misplaced successor, a missing successor, and an invalid **Signature**. The probe ran the Script directly against the existing VM. The following checks cover the proposed Block integration.

- Check the real block, Indexer and Mempool paths with a valid rollover, then reject missing or wrong-version successors, wrong **Signatures**, extra version 0 **Outputs**, historical LUTXO spends and standalone LUTXO Transactions. Exercise two different miner keys against the same parent.
- Use fixed nonzero **Mask** vectors to check that mutating the parent, body, next **Mask** or payout changes the proof input and invalidates the old **Nonce** for those vectors. Confirm that changing the **Nonce** leaves the **Mining Root** invariant and that the Indexer credits the work from the validated parent **Mask** only after acceptance.
- Verify full and partial Fee claims, returning Fees to the **Mint Pool**, a zero-pool Fee-only Block, and rejection of duplicate inputs, missing inputs, or out-of-range amounts. Compare boundary outcomes across the native and Covenant implementations for the same eligible mining spends.
