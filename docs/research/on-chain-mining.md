# Mining through the Lead UTXO

*Implementation proposal for the revised HELM experiment*

## 1. Recommendation

Keep the Lead UTXO (LUTXO), Mining Transaction, and body-bound Proof of Work in their existing formats. Make block validation explicitly use the candidate's parent and apply the revised issuance rules there. Run ordinary Spending Conditions through the existing VM, including for ordinary Inputs in the Mining Transaction. This is enough to let users offer payments for a particular next Mask or payout without adding a mining instruction. [Revised whitepaper](revised-protocol.md) · [Positional Mining Transactions](../adr/0002-lead-utxo-positional-mining-transactions.md) · [Body-bound Proof of Work](../adr/0005-bind-proof-of-work-to-block-contents.md)

The LUTXO already puts the Mint Pool and next Mask on-chain. The block validator can enforce its mandatory rollover, check the proof against the inherited Mask, and allocate the validated block Fees. Keep the existing Sighash All authorization for the LUTXO Input. A fixed successor Covenant could move one version check into the VM. It would still need the same block context and native checks, so it adds little to the first experiment. [Current block validation](../../helm-core/src/block.rs#L211) · [Current input authorization](../../helm-core/src/transaction.rs#L619) · [Proposed fixed Covenant](../adr/0013-native-proof-of-work-with-a-fixed-lutxo-covenant.md)

## 2. One validation path for each candidate Block

The block validator supplies the only context that can authorize a LUTXO transition. Resolve the candidate's parent by its Block Header hash and validate against that parent's UTXO Set and metadata. The reference `Transaction::verify` infers mining status from the Indexer's Tip. An explicit candidate context lets both the VM and balance checks use the same branch as the Proof of Work. Mempool admission uses the ordinary transaction path and rejects spends or creations of version 0 Outputs. [Transaction validation](../../helm-core/src/transaction.rs#L619) · [VM context](../../helm-core/src/vm/mod.rs#L471) · [Mempool admission](../../helm-net/src/node/mempool.rs#L139)

1. Pin a fresh Genesis Block that puts the initial supply and initial Mask in the sole LUTXO. Require Block Version 1 for its descendants. The first Input of the first Transaction must reference the parent's live LUTXO. The first Output must be the sole new version 0 Output. Reserve version 0 for these positions so a historical LUTXO or an ordinary transaction cannot satisfy the transition. Block Version 1 selects the proof rule, and Output Version 0 identifies the LUTXO.
2. Verify the existing body-bound proof using the parent hash, the first Input's Public Key, the candidate's Mining Root, and the successor's Nonce. Derive the issuance ceiling and work credit from the parent Mask. Check the successor Mask against the Difficulty ceiling and maximum per-block increase. A decrease can take effect in one step.
3. Check duplicate spends across the entire Block. Resolve every Input from the parent's UTXO Set. Run each ordinary Input's Spending Condition against that same parent view and validate the balances of non-mining Transactions before summing their Fees. Validate the miner's Sighash All signature and apply the resulting Fee allowance once, to the Mining Transaction.
4. Return the validated UTXO changes, successor LUTXO, and work credit to the Indexer only after the entire Block passes. Genesis contributes zero work and every descendant adds exactly $2^d$ for the Mask it solved. Compare exact cumulative totals. The reference Indexer uses saturating addition, which can collapse different work totals into a tie if they exceed its range. [Reference work calculation](../../helm-db/src/indexer.rs#L345) · [Proposed fork choice](revised-protocol.md#32-canonical-chain-and-settlement)

The parent view also supplies the VM's chain context. For the experiment, use the candidate parent's Height for current-height reads and the spent Output's creation Height for historical reads. A simple supply metric for the fresh chain is initial supply minus the branch's Mint Pool balance at the requested block. The existing Indexer accumulates pool decreases, which yields a different value after replenishment. Pin the chosen supply semantics with the network parameters before sharing a test network. [Reference supply accounting](../../helm-db/src/indexer.rs#L368) · [Whitepaper accounting](revised-protocol.md#22-net-issuance-and-fee-recycling)

## 3. Exact balance through implicit Fees

Let `S` and `S_next` be the parent and successor Mint Pool balances. Let `A` be the sum of ordinary Mining Transaction Inputs, `P` the sum of its ordinary Outputs, and `F` the validated block Fees. Use the existing widened amount arithmetic to enforce the revised rules:

```text
S_next + P = S + A + F
S_next >= max(0, S - R(d))
```

Here `R(d)` is the issuance ceiling for the solved Difficulty, with `R(0) = 0`. The equality lets Fees and ordinary Inputs replenish the Mint Pool and prevents a miner from leaving value unallocated. A miner can claim less issuance by leaving value in the pool. With a pool of 100, ordinary Inputs of 30, and no Fees, a successor balance of 110 leaves 20 for ordinary Outputs and releases zero net issuance. The revised rule permits that deposit, which the separate `S_next <= S + F` bound in ADR 0013 would reject. [Revised issuance](revised-protocol.md#22-net-issuance-and-fee-recycling) · [ADR 0013 accounting](../adr/0013-native-proof-of-work-with-a-fixed-lutxo-covenant.md#block-validation) · [Widened arithmetic](../adr/0016-widen-validation-value-arithmetic.md)

Implicit Fees fit the reference validator's pre-block UTXO view. Collecting explicit fee Outputs in the same Block would add support for spending newly created Outputs. Deferred collection would require a separate rule for who can claim them. [Reference block application](../../helm-db/src/indexer.rs#L265)

## 4. Mining and sponsorship with the existing VM

The first reference miner can use a configured next Mask and check it against the parent Difficulty. Its basic template uses the LUTXO as its sole Input and pays the chosen issuance and all Fees to one ordinary Output. It can omit the payout when the total is zero. Allow the experiment to mine with an empty Mempool so it can issue the first spendable Outputs and test a rollover after depletion. The validator also accepts valid partial draws, fee recycling, and authorized ordinary Inputs. [Reference mining builder](../../helm-core/src/miner.rs#L67) · [Mining economics](revised-protocol.md#52-incentives-across-successive-blocks)

For the first sponsorship test, give the miner the Output ID of one funded sponsorship. The miner adds that ordinary Input when it can fulfill the condition, builds the payout and successor LUTXO, and commits to the template before searching for a Nonce. It records the resulting Nonce and signs the Mining Transaction. The sponsorship Script in the whitepaper reads the successor's Output Version and Mask using existing instructions. Select a sponsorship whose authorization is independent of the final Nonce. The payout, ordinary Inputs, and next Mask belong to the template before the search. [Mask sponsorship probe](revised-protocol.md#appendix-b-mask-sponsorship-probe) · [Mining template](../adr/0005-bind-proof-of-work-to-block-contents.md#decision)

A user can place conditions on the next Mask, a successor pool balance, or a particular payout by choosing what the ordinary Input's Script inspects. The miner chooses whether to include that Input. The same transaction can include several sponsorships if the template satisfies all of their conditions. A supplied Output ID is sufficient to test this interaction before adding discovery, wallet flows, or a refund policy. [Output introspection instructions](../../helm-core/src/vm/op.rs#L25)

## 5. First experiment and fork handling

Start with a deterministic local validator and miner test over a fresh Genesis Block. Choose an initial Mask that can be solved quickly, a small Difficulty ceiling, a fixed increase cap, and a simple capped integer Reward Curve with zero issuance at Difficulty zero. Use a nonzero initial Mask in the funding fixture so the first mined Outputs can fund an ordinary transaction and then a sponsorship. Separate fixtures cover the all-zero Mask and the empty pool. Record the parameter set, network name, and Genesis hash before running the experiment across nodes with fresh storage. [Experimental network parameters](revised-protocol.md#7-experimental-network-and-evaluation)

Use two parent views of a short fork to test branch behavior. For an early multi-node experiment with short histories, one candidate implementation is to replay a competing branch into a temporary Indexer from the pinned Genesis Block or an available common-ancestor snapshot. Validate before exposing the result to the node. On a strictly heavier branch, publish the new Tip and its matching state together and revalidate the Mempool. Keep the current Tip on equal work. This avoids building persistent per-fork UTXO storage for the first experiment, at the cost of replay work. The reference node quarantines on a known non-Tip parent, so a shared network needs a branch-aware acceptance path before it can test the proposed fork choice. [Reference node acceptance](../../helm-net/src/node/mod.rs#L1014) · [Revised fork choice](revised-protocol.md#32-canonical-chain-and-settlement)

| Fixture | Expected result |
| --- | --- |
| Missing or misplaced LUTXO, an extra version 0 Output, a historical LUTXO spend, or an invalid miner signature | Reject the candidate. Reject reserved spends and creations through standalone validation. |
| Duplicate spends, invalid ordinary authorization, or a fee from a transaction whose outputs exceed its inputs | Reject before crediting Fees or publishing a change to the Tip. |
| Partial issuance, a direct ordinary contribution, or recycled Fees | Accept when exact balance and the issuance ceiling hold. Reject both overpayment and unallocated value. |
| Difficulty zero with a pool decrease, or a valid zero-value rollover | Reject the decrease. Accept the rollover and credit one unit of work. |
| Positive Mask step at the increase limit, above that limit, and within the range after a decrease | Accept the boundary and decrease. Reject the oversized increase or a Mask above the ceiling. |
| Body, payout, or next-Mask mutation | Confirm the Mining Root changes. Use fixed nonzero-Mask cases in which the same Nonce fails the changed proof. |
| A different local Tip, equal-work branches, and a strictly heavier valid branch | Reach the same validation result using the candidate's parent. Keep the current Tip on a tie and switch state with the Tip on a strictly heavier branch. |
| Funded sponsorship requesting a specific Mask | Pay it only when its Spending Condition accepts the candidate's Mining Transaction. Test another Mask with the same Difficulty and an ordinary Output with matching data. |

## 6. Covenant alternatives

The fixed Covenant in ADR 0013 uses existing instructions to require an output of the same version at index zero and verify the miner's signature. Its isolated VM probe shows that the small Script expresses the successor check. That remains an option if sharing that check through the VM proves valuable. The native validator must still identify the only live LUTXO, authenticate the whole Block, check the Fees, and compute work. [Fixed Covenant and probe](../adr/0013-native-proof-of-work-with-a-fixed-lutxo-covenant.md)

Issue #38 proposes `OP_PREV_BLOCK_HASH` as a starting point. Running the proof in a Script would also require the candidate's authenticated Mining Root and a way to check the inherited Mask. A replaceable proof policy would need rules for who can change it and how each accepted proof earns work. The existing LUTXO uses both payload fields for the Mask and Nonce. A standard Witness Output would commit one field to a Script and key, so a replaceable policy also needs a place for the proof data and a way for successive miners to use different keys. [Issue #38](https://github.com/snakedye/helm/issues/38) · [Witness Output parameters](../adr/0009-unbind-witness-output-data-from-the-address.md) · [Mining Root](../adr/0005-bind-proof-of-work-to-block-contents.md)

Ergo's emission box is a precedent for a Covenant governing reward outputs while native rules check Proof of Work. Bitcoin Signet shows how to bind a mandatory Script check to a candidate Block. Tezos illustrates the separate authorization and activation process needed to make protocol changes through the chain. These precedents are relevant if HELM later has a specific policy that needs to change on-chain. [Ergo EIP-27](https://github.com/ergoplatform/eips/blob/master/eip-0027.md#general-design) · [Bitcoin Signet](https://bips.dev/325/#specification) · [Tezos amendment process](https://octez.tezos.com/docs/active/voting.html#activation)
