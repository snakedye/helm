# Bind the proof of work to block contents through a nonce-blinded Merkle root

The **Mining Solution** is currently `hash(H(B_{n-1}), pk, nonce)`. It does not commit to the **Block**'s **Transactions**, so one **Proof of Work** is valid for every **Block** that reuses the same parent, **Public Key**, and **Nonce**. We will compute the **Mining Solution** as `hash(H(B_{n-1}), pk, R̃, nonce)`. `R̃` is the **Mining Root**: the **Merkle Root** of the **Block** with leaf 0 replaced by the **Mining Transaction**'s hash, taken with the new **LUTXO**'s **Nonce** zeroed. This binds the work to the whole **Block** except the **Nonce** itself, and changes neither the **LUTXO** layout nor the wire format.

## Status

accepted

## Context

What an unbound **Mining Solution** allows, given the current validation code:

- **The miner can equivocate for free.** The miner holds the key that signs the **Mining Transaction**. After finding one **Nonce**, they can re-sign as often as they like and publish many valid **Blocks** on the same parent: different **Transaction** sets, a different next **Mask**, a different **Miner Reward** split. They can also pick **Transactions** after the work is done ("last look").
- **A relayer can swap the body.** The **LUTXO** is spent with `OP_SIGHASH_ALL, OP_VERIFYSIG`. The miner's **Signature** therefore covers the **Mining Transaction**'s **Outputs**, and a relayer without the key cannot change the next **Mask**, the **Nonce**, or the reward. But that **Sighash All** covers only the **Mining Transaction**. A relayer can keep it byte-for-byte and replace every other **Transaction**, as long as the new **Fees** cover what the miner **Output** claims. This allows censorship, swapping in a conflicting spend of a user's **Transaction**, and splitting the network over which variant arrived first.
- **Nodes can't de-duplicate.** Any number of distinct, fully valid **Blocks** can share one **Proof of Work**. Each must be validated in full, and **Cumulative Work** can't tell them apart.

Binding the work to the **Merkle Root** directly would create a circular dependency. The **Nonce** lives in the new **LUTXO**'s **Output Commitment**, the **LUTXO** is part of the **Mining Transaction**, and the **Mining Transaction** is leaf 0 of the **Merkle Tree**. Changing the **Nonce** changes the root.

## Decision

- Define the **Mining Template Hash** of a **Mining Transaction**: its **Transaction Hash** computed with `outputs[0].commitment` set to 32 zero bytes. Every other field is hashed as usual, including the input's **Public Key**, the next **Mask** in `outputs[0].data`, the **Locked Supply**, and the miner **Output**. **Signatures** are already excluded from the **Transaction Hash**.
- Define the **Mining Root** of a **Block**: the **Merkle Root** computed over `[mining_template_hash(tx_0), hash(tx_1), …, hash(tx_n)]`, using the existing tree construction.
- The **Mining Solution** becomes:

  $$
  \text{hash}(H(B_{n-1}) \,\|\, pk \,\|\, \tilde{R} \,\|\, nonce) \land M = 0
  $$

  The field order is fixed, with the **Nonce** last.
- Mining order: select **Transactions** → build the **Mining Transaction** with a zero **Nonce** → compute `R̃` → search **Nonces** → write the winning **Nonce** into the new **LUTXO** → sign with **Sighash All**. Signing already happens after the search today, and the **Mining Template Hash** doesn't depend on the **Signature**, so no new ordering constraint appears.
- `pk` stays in the hash even though `R̃` already commits to it through the **Mining Transaction**'s input. This keeps the formula recognizable, costs nothing (see below), and keeps the miner identity explicit if the **Transaction Hash** rules change later.

## Considered options

- **Nonce-blinded Mining Root in the Mining Solution.** Chosen. It commits to every byte of the **Block** except the **Nonce** and the **Signatures** (which are already non-malleable under strict Ed25519 verification and excluded from every **Transaction Hash**). It needs no new fields.
- **Commit to the block body in the Mining Transaction's Signature.** For example, a sighash variant that also covers the **Merkle Root** of `tx_1..n`. Rejected: it stops relayers but not the miner, who holds the key and can re-sign any number of bodies against one **Proof of Work**.
- **Store a body root in the LUTXO.** Rejected: both 32-byte fields of a version 0 **Output** are already taken (**Mask** and **Nonce**). Repurposing the miner **Output**'s unused **Output Data** for a body root works only if the **Mining Solution** also commits to it, which is a more complicated version of the chosen option.
- **Add a nonce or Mining Root field to the Block Header.** Rejected for the reasons in ADR 0002: a header copy of proof-of-work state can disagree with the **LUTXO**. It also changes the wire format.
- **Derive the Nonce from the Block contents** (for example, require `nonce = H(R̃ ‖ salt)`). Rejected: the salt needs somewhere to live on the wire, and it adds a second hash relation with no security gained over the chosen option.

## Consequences

- **One solution, one block.** Each distinct **Block** on a given parent needs its own **Proof of Work**. Equivocation costs about `2^Difficulty` hashes per variant, and changing the **Transaction** set or next **Mask** after the search throws away the work done so far.
- **Relayers can no longer swap the body.** Any change to `tx_1..n` changes `R̃` and invalidates the **Proof of Work**.
- **The wire format doesn't change.** `Block`, `BlockHeader`, `Transaction`, `Input`, and `Output` keep their fields and encodings. The **LUTXO** keeps its meaning: `data` is the next **Mask** and `commitment` is the **Nonce**. ADR 0002's positional rules are unchanged and become load-bearing for the proof: the **Mining Transaction** must be leaf 0.
- **Hashing cost per attempt doesn't change.** Blake2s uses 64-byte blocks. The old input (96 bytes) and the new one (128 bytes) both take two compressions. The first block, `H(B_{n-1}) ‖ pk`, is fixed for a given parent and miner, so it can be computed once, leaving one compression per **Nonce** attempt in both cases. That holds only while the **Nonce** stays last.
- **Template changes become real work, as in Bitcoin.** Refreshing the **Transaction** set or **Fees** means recomputing `R̃` and restarting the search. The node in `src/main.rs` already selects **Transactions** before mining, so only the call into `build_mining_tx` changes.
- **It's a consensus change.** Nodes on the old rule reject new **Blocks** and the reverse. Gate the new rule on `Block.version = 1`: `version = 0` keeps the old **Mining Solution** and `version = 1` uses the **Mining Root**. Alternatively, start a new **Genesis Block** if no existing chain needs to be kept.
- **Code that changes:**
  - `helm-core/src/block.rs`: `merkle_root` builds the tree from leaf hashes instead of `&[Transaction]`; add `Block::mining_root()`; `Block::verify` passes it to `mining_solution`.
  - `helm-core/src/transaction.rs`: add the **Mining Template Hash**.
  - `helm-core/src/miner.rs`: `mining_solution` takes `R̃`; `build_mining_tx` takes the hashes of the other **Transactions** in the **Block**.
  - `src/main.rs`: pass the selected **Transactions**' hashes when mining.
- **Docs:** when accepted, update `WHITEPAPER.md` §4.1.1 and the **Mining Solution** and **Nonce** entries in `GLOSSARY.md`, and add **Mining Root** and **Mining Template Hash** to the glossary.
- **Out of scope:** binding makes each variant cost about `2^Difficulty`. Miners choose the next **Mask**, so at very low **Difficulty** equivocation stays cheap. That is a question for the **Mask** and fork-choice rules, not for binding.
