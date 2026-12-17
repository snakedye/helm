# HELM protocol

HELM ties Proof of Work and issuance to a single unowned Output, the **Lead
UTXO** (LUTXO). Every non-Genesis Block must consume its parent's LUTXO and
create exactly one successor. This makes the remaining Mint Pool and the next
Mining Challenge visible in the same UTXO Set as ordinary payments.

## Network Identity

The node compiles the [Network Profile](helm-core/network.json) into
[`helm-core`](helm-core/src/network.rs). The Genesis Block has Version 1,
a zero parent hash and one Transaction with no Inputs. Its single Version 0
Output holds the entire initial supply, the initial Mask and a zero Nonce.
Only Block Version 1 is valid.

| Parameter | Value |
| --- | --- |
| Initial supply | 18,446,744,073,709,551,615 units |
| Initial Mask | `0f` followed by 31 zero bytes, Difficulty 4 |
| Maximum Difficulty | 256 |
| Maximum increase per Block | 2 bits |
| Reward cap and gap multiplier | 10,000,000 units and 61/64 |
| Genesis Block Header hash | `77a082128134c5cdd35059ff6a17b3f60199d0f6e7a9c3485d0dc68d4c77d05f` |
| Network Identity | `5fb5ddf274aac2ed9502a96d6ecf33d758ad015f267f2755c4e052bf16184253` |

The Network Identity is BLAKE2s-256 of the following bytes in order. Integers
are unsigned and big-endian. The domain separator is literal consensus data.

```text
"helm.revised.network-profile.v2" || initial_supply:u64 || initial_mask:32 bytes
|| max_difficulty:u16 || max_increase:u16 || reward_cap:u64
|| reward_num:u16 || reward_den:u16 || descendant_block_version:u8
|| 0x01 || genesis_header_hash:32 bytes
```

The byte `0x01` selects the supply semantics described below. Changing the
Reward Curve can change the Network Identity even when Genesis is identical.
Peers check the identity, and the Indexer records it alongside the storage schema.

## Transactions and spending

An Output ID pairs the creating Transaction Hash with a zero-based byte index.
A Transaction has at most 256 Inputs and 256 Outputs. It cannot be empty.
Every Input must spend an existing UTXO in the candidate parent's view and
satisfy its Spending Condition. A Block cannot spend the same Output ID twice
or spend an Output it creates.

| Output Version | Spending Condition |
| --- | --- |
| 0 | The Mining Transaction spends the parent LUTXO with a Sighash All Signature and recreates Version 0 at index 0. |
| 1 | An Ed25519 Signature authorizes all Inputs and Outputs. The Address commits to the Public Key and Output Data. |
| 2 | The VM executes the Script in Output Data. The Address serves as an index key unless the Script enforces it. |
| 3 | The Address commits to the Public Key and Witness script. The script chooses the signature check. The creator chooses the Output Data independently. |

The [VM](helm-core/src/vm/) decodes Scripts before execution and rejects
malformed instructions. It limits Witnesses to 1,024 bytes and expanded Scripts
to 1,048 operations. Covenants can inspect the spending Transaction's Outputs.

[Transaction hashing](helm-core/src/transaction.rs) includes Input references,
Witnesses, Public Keys and Outputs. It excludes the dedicated Signature fields.
The Block Header hashes the Version, parent hash and Merkle Root. A single leaf
is its Transaction Hash. For multiple leaves, split the ordered list at
`floor(n / 2)` and hash the concatenated left and right roots with BLAKE2s-256.
The Block Virtual Size limit is 1,000,000.

## Chained Mask Proof of Work

The first Input of the first Transaction spends the parent LUTXO. Its first
Output stores the next Mask in Output Data and the winning Nonce in the
Output Commitment. The miner selects the Transactions, payouts and next Mask
before searching for a Nonce.

The Mining Root uses the same tree as the Merkle Root, with leaf zero replaced
by the Mining Transaction Hash computed with a zero Nonce. This lets the miner
vary the Nonce without rebuilding the tree. The final Block Header commits to
the actual Nonce.

```text
solution = BLAKE2s-256(parent_header_hash || miner_public_key || mining_root || nonce)
(solution & parent_mask) == 0
```

Each set bit in the parent Mask requires a zero in the solution. Solving
Difficulty `d` takes an expected `2^d` attempts. The successor can announce
any Mask with Difficulty up to `min(256, d + 2)`. A decrease can happen in
one step. The reference miner repeats the parent Mask.

## Supply Preservation

Let `S` and `S'` be the parent and successor LUTXO amounts. Let `A` and `P`
be the ordinary Input and Output totals of the Mining Transaction. Each other
Transaction pays a nonnegative Fee equal to Inputs minus Outputs. Only validated
Fees contribute to their sum `F`. [Block validation](helm-core/src/validation.rs)
uses checked, widened arithmetic and requires both conditions.

```text
S' + P = S + A + F
S' >= max(0, S - R(d))
```

The Reward Curve uses the Difficulty just solved. Start with `gap = 10,000,000`.
Repeat `gap = floor(gap × 61 / 64)` exactly `d` times. Then
`R(d) = 10,000,000 - gap`. At Difficulty 4 the maximum issuance is 1,747,237.
At Difficulty 0 it is zero, though Fees can still fund a payout.

Locked Supply is `S'`. The VM supply opcodes expose the value outside the Mint
Pool, `initial_supply - locked_supply`, at the relevant Block on the branch.
Historical Available Supply accumulates `max(0, S - S')` at every transition.
Fees and ordinary contributions can replenish the pool. Releasing that value
again can make the historical total exceed the initial supply.

## Fork choice and settlement

Genesis contributes zero work. Each descendant contributes exactly `2^d` for
the Mask it solved. Full nodes retain valid competing branches and switch
only for strictly greater Cumulative Work. A tie preserves the local Tip.
Work totals use arbitrary precision and travel as decimal strings.

The containing Block counts as the first Confirmation. A branch switch can
remove a Transaction from the Canonical Chain. Check canonical settlement
and credited work before acting on a payment. Height measures Blocks, and
elapsed time varies with the chosen Masks and available hash rate.
See [operational limits](docs/operations.md#launch-criteria).
