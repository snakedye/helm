# HELM

HELM is a UTXO ledger in which consensus is expressed through a single mutable mint output — the Lead UTXO — and a mask-based proof of work, with spending conditions enforced by a small stack machine.

## Language

### Blocks and chain

**Block**:
An ordered batch of **Transactions** linked to its parent **Block** by hash. The first **Transaction** of every non-genesis **Block** is its **Mining Transaction**.
_Avoid_: batch, page

**Block Header**:
The minimal commitment to a **Block**: its protocol version, parent hash, and **Merkle Root**. A **Block** is identified by the hash of its **Block Header**.
_Avoid_: block id, block summary

**Genesis Block**:
The **Block** whose parent hash is zero. It creates the first **LUTXO** and contains no **Mining Transaction**.
_Avoid_: first block

**Tip**:
The **Block** at the head of the **Canonical Chain**.
_Avoid_: head, latest block

**Canonical Chain**:
The chain from the **Genesis Block** to the **Tip** with the greatest **Cumulative Work**.
_Avoid_: main chain, best chain

**Height**:
The number of **Blocks** between the **Genesis Block** and a given **Block**, with the **Genesis Block** at zero.
_Avoid_: depth, block number

**Confirmation**:
A **Block** on the **Canonical Chain** that includes a given **Transaction**, counting from the containing **Block** through the **Tip**. The containing **Block** is the first **Confirmation**, so a **Transaction** in the **Tip** has one; a **Transaction** not in a known **Block** has none.
_Avoid_: depth, inclusion count

**Merkle Tree**:
The binary hash tree over a **Block**'s **Transactions** whose root is the **Merkle Root**.

**Merkle Root**:
The root hash of a **Block**'s **Merkle Tree**, committed to by the **Block Header**.
_Avoid_: tx root

**Merkle Proof**:
A sequence of sibling hashes proving that a **Transaction** belongs to a **Block**'s **Merkle Root**.
_Avoid_: inclusion proof

### Transactions and outputs

**Transaction**:
A set of **Inputs** that consume existing **UTXOs** and a set of **Outputs** that create new ones.
_Avoid_: transfer, payment

**Input**:
A reference to an existing **Output**, carrying the **Public Key**, **Signature**, and **Witness** offered to satisfy that **Output**'s **Spending Condition**.
_Avoid_: spend, source

**Output**:
A spendable amount tagged with an **Output Version**, 32 bytes of **Output Data**, and a 32-byte **Output Commitment**. The version decides what those fields mean and how the amount may be spent.
_Avoid_: coin, note

**UTXO**:
An **Output** that exists in the **UTXO Set** and has not yet been consumed by an **Input**.
_Avoid_: coin, unspent output

**UTXO Set**:
The set of all **UTXOs** against which **Transactions** are validated.
_Avoid_: state, database

**Output ID**:
The pair of creating **Transaction** hash and output index that uniquely names an **Output**.
_Avoid_: outpoint, UTXO id

**Transaction Hash**:
The hash that identifies a **Transaction** and, together with an output index, forms an **Output ID**. **Signatures** are excluded so a child transaction can reference a parent before the parent is signed; the **Witness** is included, and a witness-script output fixes it through its **Address**.
_Avoid_: txid

**Sighash**:
The digest that an **Input**'s **Signature** commits to. It covers the input outpoints and the **Outputs**, but not the **Witness** or the signing key.
_Avoid_: message hash, preimage

**Sighash All**:
The **Sighash** variant that covers every **Input** and **Output** of a **Transaction**.
_Avoid_: full sighash

**Sighash Out**:
The **Sighash** variant that covers only the **Outputs** of a **Transaction**.
_Avoid_: outputs-only sighash

**Signature**:
An Ed25519 signature over an **Input**'s **Sighash**.
_Avoid_: witness, proof

**Public Key**:
The Ed25519 key revealed by an **Input** to satisfy a **Spending Condition**, and the miner identity mixed into the **Mining Solution**.
_Avoid_: account key

**Witness**:
Extra input data required by a **Spending Condition**, beyond the **Signature**. A witness-script **Output** commits to it, and a **Multisig Policy** spend uses it to carry every key but the first, followed by every **Signature** but the first; the first key and **Signature** travel in the **Input**'s own fields.
_Avoid_: signature, proof

**Multisig Policy**:
An m-of-n **Spending Condition** committing to a sorted, duplicate-free list of **Public Keys**, where any m distinct keys may authorize a spend. It is encoded as a version 2 **Script Output** using `OP_CHECKMULTISIG`.
_Avoid_: multisig wallet, shared key

**Threshold**:
The number m of distinct **Signatures** a **Multisig Policy** requires, with `1 <= m <= n` for n committed keys.
_Avoid_: quorum, minimum signatures

**Key Index**:
The one-based position of a **Public Key** in a **Multisig Policy**'s sorted key list. Signatures are ordered by the **Key Index** of their signing key; the index itself is not carried in the witness.
_Avoid_: key slot, signer number

**Fee**:
The value of an ordinary **Transaction**'s **Inputs** minus its **Outputs**. On revised experimental profiles, validated non-mining **Fees** are collected once per **Block** and may fund a mining payout or be returned to the **Mint Pool**; they cannot make an invalid **Transaction** valid. The legacy profile keeps its existing fee claim behavior.
_Avoid_: commission, tip

**Double Spend**:
Consuming the same **UTXO** with more than one **Input**.
_Avoid_: replay

### Outputs and spending

**Output Version**:
The protocol variant that fixes an **Output**'s **Spending Condition** and the meaning of its **Output Data** and **Output Commitment**. Version 0 is the **LUTXO**; version 1 is single-key; version 2 is script; version 3 is witness-script.
_Avoid_: output type, script version

**Output Data**:
The first 32-byte payload of an **Output**: the next **Mask** on a **LUTXO**, the associated data on a single-key output, the script on a scripted output, or the parameters on a **Witness Output**.
_Avoid_: metadata, payload

**Output Commitment**:
The second 32-byte payload of an **Output**: the **Address** on a spendable output, or the **Nonce** on a **LUTXO**.
_Avoid_: hash, pubkey hash

**Address**:
The **Output Commitment** value used to look up an **Output**. On a **Single-Key Output** or **Witness Output** it also locks the output; on a **Script Output** the **Script** must enforce it, so it is only an index key. It does not bind **Output Data** on a **Witness Output**, and the same value can appear on outputs of different versions.
_Avoid_: public key, account, wallet

**Spending Condition**:
The rule an **Input** must satisfy to consume an **Output**, fixed by the **Output Version**.
_Avoid_: script, lock

**Single-Key Output**:
A version 1 **Output** spendable by a **Signature** from the key named by its **Address** (P2PKH-style).
_Avoid_: P2PK output, normal output

**Script Output**:
A version 2 **Output** spendable by satisfying a **Script** carried in its **Output Data** (P2SH-style). The **Address** is not enforced unless the script checks it.
_Avoid_: smart contract output

**Witness Output**:
A version 3 **Output** whose **Address** commits to a **Public Key** and a **Witness** script; the **Output Data** are parameters chosen by whoever created the output and are not bound by the **Address**. The **Address** check does not verify a **Signature**: the **Witness** decides what `Input.signature` must sign, and a **Witness** that starts with `OP_SIGHASH_ALL, OP_VERIFYSIG` requires a **Sighash All** signature by the committed key.
_Avoid_: segwit output

**Covenant**:
A **Spending Condition** that inspects the spending **Transaction**'s **Outputs**, thereby constraining how the value may be re-created.
_Avoid_: contract

### Lead UTXO and supply

**Lead UTXO (LUTXO)**:
The single, unowned mutable **Output** at index 0 of a **Block**'s first **Transaction**. It holds the **Mint Pool** and the **Mask** for the next **Block**; any key that satisfies that **Mask** may spend it, and every **Mining Transaction** consumes and recreates it.
_Avoid_: mint output, minting output, lead output, coinbase, treasury

**Mining Transaction**:
The first **Transaction** of a non-genesis **Block**; it consumes the previous **LUTXO**, creates the next **LUTXO**, and pays the **Miner Reward**.
_Avoid_: coinbase, reward transaction

**Mint Pool**:
The unmined supply held by the **LUTXO**. It shrinks by the **Miner Reward** on each **Block** and may be replenished by **Fees**.
_Avoid_: reserve, treasury

**Locked Supply**:
The amount held by the current **LUTXO**, i.e. the size of the **Mint Pool**. On revised experimental profiles it is recorded directly as `locked_supply`.
_Avoid_: balance, reserve

**Value Outside the Mint Pool**:
On revised experimental profiles, `initial_supply - locked_supply`: the present value that has left the **Mint Pool**, whether by issuance, **Fees**, or ordinary contributions. `OP_PUSH_SUPPLY` and `OP_SELF_SUPPLY` expose this branch-relative quantity on experimental profiles. It is distinct from historical issuance after recycling.
_Avoid_: circulating supply, total supply, money supply

**Available Supply**:
On revised experimental profiles, the historical cumulative net issuance from **Genesis**: the exact sum of `max(0, old_locked_supply - new_locked_supply)` over each **Block**. It can exceed the initial supply after **Fees** or ordinary inputs replenish the pool and value is released again. It is an explorer/metric quantity and is not the value exposed by the supply opcodes. The legacy profile keeps its old running **Mint Pool** decrease metric.
_Avoid_: circulating supply, total supply, money supply

**Miner Reward**:
The newly issued value paid to a **Block**'s miner, bounded by the **Reward Curve** `R(d)` from the solved **Mask**'s **Difficulty** `d` and by the available **Mint Pool**, and taken from that pool. On revised experimental profiles, validated **Fees** and ordinary mining inputs are separate funding sources recorded apart from issuance.
_Avoid_: block reward, subsidy, coinbase reward

**Reward Curve**:
The exact integer function `R(d)` from a **Mask**'s **Difficulty** `d` to the maximum issuance ceiling, with `R(0) = 0`, deterministic floor rounding, and an upper cap. The profile fixes the recurrence and all integer parameters.
_Avoid_: emission schedule

**Supply Preservation**:
On revised experimental profiles, the pair of checked Block rules `S' + P = S + A + F` and `S' >= max(0, S - R(d))`, where `S`/`S'` are parent/successor **LUTXO** amounts, `A` is the ordinary **Mining Transaction** input total, `P` is its ordinary output total excluding output 0, `d` is the solved **Difficulty**, and `F` is validated non-mining **Fees**. A Difficulty-0 **Block** may pay **Fees** but cannot net-draw from the pool. The legacy profile keeps its old supply bounds.
_Avoid_: inflation check, balance check

### Mempool and fees

**Mempool**:
The **Transactions** that have been validated against the **UTXO Set** and are held, without a **Confirmation**, for inclusion in a future **Block**. Only **UTXOs** can be spent, so it never holds a chain of **Transactions** that spend each other's **Outputs**.
_Avoid_: txpool, pending pool, unconfirmed pool

**Replacement**:
The eviction of **Mempool** **Transactions** by a conflicting **Transaction** that spends one of the same **Outputs** at a strictly higher **Fee Rate** than each of them. The absolute **Fee** may fall.
_Avoid_: RBF, replace-by-fee, fee bump

**Virtual Size**:
The size of a **Transaction** or **Block** after discounting data that can be pruned once validated: **Signatures**, **Public Keys**, **Witnesses**, and zero-amount **Outputs**. It is the unit of the **Block** size limit and of the **Fee Rate**.
_Avoid_: weight, byte size

**Fee Rate**:
The **Fee** of a **Transaction** per unit of its **Virtual Size**. Miners prefer higher rates and the **Mempool** ranks **Transactions** by it.
_Avoid_: fee per byte, gas price

**Relay Fee Rate**:
The minimum **Fee Rate** the **Mempool** accepts. It is local policy, not a consensus rule: a **Block** may include a **Transaction** below it.
_Avoid_: minimum fee, dust limit

### Consensus and mining

**Chained Mask Proof of Work**:
The consensus mechanism in which each **LUTXO** carries the **Mask** that the next **Block**'s miner must satisfy.
_Avoid_: mining algorithm

**Mask**:
A 32-byte bit pattern defining a **Mining Challenge**; each set bit constrains the corresponding bit of the **Mining Solution** to zero.
_Avoid_: target, threshold

**Difficulty**:
The number of set bits in a **Mask**, i.e. the number of constraints a miner must satisfy.
_Avoid_: difficulty target

**Mining Challenge**:
The **Mask** that a **Block**'s miner must satisfy, carried by the previous **LUTXO**.
_Avoid_: puzzle

**Mining Template Hash**:
The **Transaction Hash** of a **Mining Transaction** with the new **LUTXO**'s **Output Commitment** replaced by 32 zero bytes. Blinding the **Nonce** breaks the circular dependency between mining and the **Merkle Root**.

**Mining Root**:
The **Merkle Root** whose leaf 0 is the **Mining Template Hash** and whose remaining leaves are the other **Transaction Hashes**. Version 1 proof of work commits to it, binding the work to every **Block** field covered by those hashes except the **Nonce**.

**Nonce**:
The miner-chosen value combined with the previous **Block Header** hash, the miner's **Public Key**, and, in version 1, the **Mining Root** to produce a **Mining Solution**. It is stored in the new **LUTXO**'s **Output Commitment**.
_Avoid_: counter, salt

**Mining Solution**:
The hash of the previous **Block Header** hash, the miner's **Public Key**, and the **Nonce** in version 0, with the **Mining Root** inserted before the **Nonce** in version 1, tested against the **Mask**.
_Avoid_: proof, hash attempt

**Proof of Work**:
A **Mining Solution** that satisfies the **Mask**; publishing it in the new **LUTXO** proves the work.
_Avoid_: puzzle solution

**Cumulative Work**:
The exact sum over a chain of `2^Difficulty` per **Block**; the **Genesis Block** contributes zero work and each descendant contributes `2^d` for the **Difficulty** it solved. The **Canonical Chain** is the chain with the greatest **Cumulative Work**. Revised profiles use arbitrary-precision decimal-string encoding so Difficulty 256 and totals above old 256-bit widths are neither truncated nor saturated.
_Avoid_: chain weight, total difficulty

**Network Profile**:
The named set of revised consensus parameters: initial supply, initial **Mask**, upper **Difficulty** bound, per-Block increase cap, **Reward Curve** parameters, descendant **Block** version, and script-visible supply semantics. A profile derives and verifies its own **Genesis Block** and **Network Identity**.
_Avoid_: network config, chain params

**Network Identity**:
The derived `network_id`, `Blake2s256` over the canonical bytes of the **Network Profile** including the derived **Genesis Block** Header hash. Distinct consensus parameters produce distinct identities and peers reject cross-profile messages.
_Avoid_: chain id, magic number

### Scripting and validation

**VM**:
The stack machine that evaluates **Spending Conditions** against a **Transaction** and the **UTXO Set**.
_Avoid_: interpreter, engine

**Script**:
Bytecode evaluated by the **VM** to decide whether an **Input** may consume an **Output**.
_Avoid_: program, code

**Opcode**:
A single **VM** instruction.
_Avoid_: instruction code

**Macro**:
A bytecode sequence that the scanner expands into **Opcodes** before execution.
_Avoid_: function, builtin

**Ledger**:
The authoritative record of all **Blocks**.
_Avoid_: database, chain

**Indexer**:
The validating view of the **Ledger**'s state: the **UTXO Set**, **Block Metadata**, and **Tip**, used to check **Blocks** and **Transactions**.
_Avoid_: database, store

**Block Metadata**:
The **Indexer**'s summary of a **Block**: **Height**, parent, **Cumulative Work**, **Available Supply**, **LUTXO** reference, and **Merkle Root**.
_Avoid_: header, block info
