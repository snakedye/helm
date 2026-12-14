# HELM (revised)

*Whitepaper proposal for an experimental proof-of-work payment network*

## 1. Abstract

HELM proposes a UTXO ledger in which one output carries both the remaining currency available for issuance and the mining challenge for the next block. Every miner solves the challenge inherited from the parent and selects the next challenge within consensus limits. That choice determines the next block's expected mining time, work credit, and issuance ceiling. All currency starts in the **Mint Pool**, which can receive value back from circulation.

The existing HELM VM provides a second way to participate in block production. A user can fund an output whose spending condition pays a miner for a particular successor Mask. The proposal tests whether miners and users can influence block production this way while sustaining predictable enough settlement for payments and programmable custody.

This exploratory design starts from a fresh Genesis Block. The [original HELM whitepaper](../../WHITEPAPER.md) describes the reference design. The requirements in chapters 2 and 3 define the proposed network. Estimates and application experiments in the remaining chapters have their own assumptions and evidence.

## 2. The Lead UTXO and monetary policy

### 2.1 The mandatory transition

A UTXO is an unspent transaction output. Ordinary transactions consume UTXOs, satisfy their spending conditions, and create new outputs. Each valid branch also has one live **Lead UTXO** (LUTXO). It holds the Mint Pool and the **Mask** that its successor must solve. Genesis places the entire initial supply in the first LUTXO and sets the initial Mask.

Every subsequent block starts with a **Mining Transaction**. Its first input consumes the parent block's LUTXO, and its first output creates the only successor LUTXO on that branch. Output Version 0 is reserved for this transition and the Genesis allocation. The Mining Transaction may spend additional ordinary inputs under their own spending conditions. A block may consume each referenced output at most once. [Positional Mining Transactions](../adr/0002-lead-utxo-positional-mining-transactions.md) · [Proposed LUTXO eligibility rules](../adr/0013-native-proof-of-work-with-a-fixed-lutxo-covenant.md)

```mermaid
flowchart LR
    Parent["Parent LUTXO<br/>Mint Pool and current Mask"]
    Extra["Authorized ordinary Inputs"]
    Fees["Validated block Fees"]
    Mine["Mining Transaction"]
    Next["Successor LUTXO<br/>Updated Mint Pool and next Mask"]
    Payout["Ordinary payout Outputs"]
    Parent --> Mine
    Extra --> Mine
    Fees -->|Fee allowance| Mine
    Mine --> Next
    Mine --> Payout
```

The transaction that moves the Mint Pool also records the next challenge. Miners can place payouts in ordinary outputs, including outputs with spending conditions. The block validator checks LUTXO eligibility, Proof of Work, and value accounting across the whole block.

### 2.2 Net issuance and fee recycling

Let $S$ and $S'$ be the parent and successor Mint Pool balances. Let $A$ be the total value of the Mining Transaction's ordinary inputs and $P$ the total value of its ordinary outputs. Let $F$ be the sum of Fees from validated non-mining transactions. A non-mining transaction's output total cannot exceed its input value, and the difference is its Fee. The Mining Transaction satisfies both rules:

$$
S' + P = S + A + F,
qquad
S' \geq \max(0, S - R(d)).
$$

The **Reward Curve** $R(d)$ is a rising, capped issuance ceiling based on the Difficulty $d$ the miner solved. It sets $R(0)=0$. Miners may release any amount up to the ceiling and available pool balance. Fees and ordinary inputs can fund payouts or replenish the pool. If the pool starts at 100, ordinary inputs contribute 30, Fees are zero, and the pool ends at 95, ordinary outputs total 35 and net issuance is 5. The proposal's exact balance and direct contributions from ordinary inputs revise the fee allowance and pool bounds considered in [ADR 0013](../adr/0013-native-proof-of-work-with-a-fixed-lutxo-covenant.md#block-validation).

**Net issuance** is $\max(0,S-S')$. **Net replenishment** is $\max(0,S'-S)$. Both are observable from consecutive LUTXOs. The equality accounts for all value without assigning a particular pool deposit to Fees or ordinary inputs. If the pool, Fees, and ordinary inputs are zero, a block can still advance by consuming the empty LUTXO and recreating it at zero value after satisfying the parent Mask.

Total value is conserved. The value held in ordinary outputs at any block is the initial supply minus that block's Mint Pool balance. This measures value outside the pool, including value under spending restrictions. Replenishment can decrease this amount, and the same units can fund more than one issuance cycle. Appendix A illustrates the resulting flows.

Fee recycling could extend the availability of Miner Rewards if replenishment continues. A miner who returns Fees to the pool gives up an immediate payout and shares the future reward opportunity with other miners. The pool can move revenue across blocks, while new revenue still depends on Fees or contributions. The entire initial distribution of ordinary outputs comes from early Mining Transactions, so the Reward Curve and early mining concentration affect who first receives the currency.

## 3. Chained Mask Proof of Work

### 3.1 Verification and next-Mask selection

A Mask is a 32-byte bit pattern. Each set bit requires the corresponding bit of the **Mining Solution** to be zero. **Difficulty** $d$ is the number of set bits. Assuming uniformly distributed hash outputs, a candidate succeeds with probability $2^{-d}$. Masks with the same Difficulty impose the same expected number of attempts under that assumption. [Mask semantics](../adr/0001-mask-bits-require-zeroes.md)

Every block after Genesis uses the same body-bound proof. Let $H(B_{\mathrm{parent}})$ be the parent Block Header hash, $pk$ the miner's Public Key, $\widetilde{R}$ the Mining Root, and $M_{\mathrm{parent}}$ the Mask carried by the parent LUTXO. Validators require:

$$
\operatorname{Blake2s256}\bigl(
H(B_{\mathrm{parent}}) \mathbin{\|} pk \mathbin{\|}
\widetilde{R} \mathbin{\|} \text{nonce}
\bigr) \mathbin{\&} M_{\mathrm{parent}} = 0.
$$

The **Mining Root** commits to the ordered Transaction Hashes, with the successor LUTXO's Nonce set to zero when hashing the Mining Transaction. The miner can search Nonces while keeping the transaction set, payout outputs, and next Mask fixed. The miner records the chosen Nonce in the successor LUTXO and signs the Mining Transaction. Validators check authorization independently of the proof. [Body-bound Proof of Work](../adr/0005-bind-proof-of-work-to-block-contents.md)

The miner chooses the exact next Mask. Its Difficulty $d'$ satisfies $0 \leq d' \leq d_{\max}$ and $d' \leq d + \Delta_{\max}$, where $\Delta_{\max}$ is a fixed limit on per-block increases. The miner may decrease Difficulty immediately within the permitted range. The current miner receives work credit and an issuance ceiling based on $d$. Its choice of $d'$ applies only to the successor. The protocol sets no target block interval.

### 3.2 Canonical Chain and settlement

Each block after Genesis adds exactly $2^d$ to **Cumulative Work**, using the Difficulty it solved. Genesis contributes zero. Nodes validate each candidate branch against its own transaction history, compare exact work totals, and switch to a strictly heavier valid branch. A node keeps its current **Tip** on equal work. Two nodes can temporarily follow different branches after seeing equal-work blocks in a different order.

Two blocks at Difficulty 15 contribute as much work as one at Difficulty 16. At Difficulty zero, every Nonce satisfies the Mask and each block contributes one unit of credited work. This minimum score reflects the fork-choice rule. There is no hash-search barrier for producing such a block.

Wallets and explorers can show confirmation count, credited work since a transaction's inclusion, and the Difficulty of the current Tip and its announced successor. A recipient can use these to distinguish a burst of easy confirmations from a comparable count of harder ones. Settlement remains probabilistic and depends on conditions such as the observed rate of competing blocks and the network's ability to propagate a candidate. Bitcoin latency research motivates these measurements, and HELM requires its own analysis. [Bitcoin latency and settlement analysis](https://arxiv.org/abs/2203.06357)

## 4. Programmable outputs and payments

### 4.1 The HELM VM

The reference VM runs a stack-based Script for an input's spending condition, with a limit of 1,048 expanded operations per Script. Version 1 supports single-key payments. Version 2 runs a short inline Script and supports native multisignature policies. Version 3 commits to a Public Key and Witness Script and gives the output separate data parameters. The Witness Script defines its own signature requirement. A wallet receiving a parameterized output needs to check its data as well as its Address. [Output validation](../../helm-core/src/transaction.rs) · [Witness Output parameters](../adr/0009-unbind-witness-output-data-from-the-address.md) · [Witness signatures](../adr/0012-witness-script-decides-the-signature-check.md)

| VM capability | Representative instructions | Application |
| --- | --- | --- |
| Authorization | `OP_CHECKSIG`, `OP_CHECKMULTISIG`, `OP_VERIFYSIG` | Single-key payments, multisignature custody, escrow |
| Output inspection | `OP_SELF_DATA`, `OP_OUT_AMT`, `OP_OUT_DATA`, `OP_OUT_COMM`, `OP_OUT_VERSION` | Covenants that restrict the amount, destination, or conditions of a successor output |
| Selective signatures | `OP_SIGHASH_ALL`, `OP_SIGHASH_OUT` | Exact spends or output-only authorizations that can accommodate additional fee inputs if every spending condition permits it |
| Chain context | `OP_PUSH_HEIGHT`, `OP_SELF_HEIGHT`, `OP_PUSH_SUPPLY`, `OP_SELF_SUPPLY` | Height locks and experiments with monetary conditions |
| Hashing and data operations | `OP_HASH_B2`, `OP_CAT`, `OP_SPLIT`, `OP_READ_U64`, `OP_ADD`, `OP_SUB`, `OP_GREATER` | Hashlocks, parameter parsing, and state comparisons |

[Instruction set](../../helm-core/src/vm/op.rs) · [VM execution](../../helm-core/src/vm/mod.rs) · [Bounded Script execution](../adr/0014-fail-closed-script-decoding-and-bounded-execution.md)

An example covenant is a vault whose normal key can authorize a limited withdrawal if the rest of the funds return to an output with the same policy. A separate recovery key can authorize a spend after a height delay. Each successive vault balance is its own UTXO. Transactions updating a shared vault or a shared liquidity output compete to consume the same UTXO, while separate UTXOs can be spent independently.

The existing instructions fit multisignature custody, escrow, hashlocks, covenant vaults, and constrained swaps. Applications built around a shared pool face contention for its UTXO. A native asset platform would also need rules for identifying assets and preserving their balances. The reference VM's limited input introspection, wrapping arithmetic, restricted control flow, and limited spend-time arguments in Witness Outputs constrain more complex financial protocols. [Multisig research](multisig.md) · [Script and transaction constraints](payment-channels.md#protocol-gaps)

### 4.2 Payment channels and dispute windows

The payment-channel research describes a two-party design in which a signed newer state supersedes any earlier state of the same channel. A Witness Script checks that the state number increases and uses a Sighash Out signature so the update can spend a compatible earlier channel UTXO. An on-chain dispute delay gives a counterparty or watchtower time to publish the newer state. This is the same general problem addressed by eltoo and Bitcoin's proposed SIGHASH_ANYPREVOUT. [HELM payment-channel research](payment-channels.md#design-d3-witness-checked-state-outputs-one-prefix-change) · [BIP 118](https://bips.dev/118/)

A delay measured in blocks can expire much faster in a burst of low-Difficulty production than during a higher-Difficulty period. At the hypothetical hash rate in Appendix A, 100 blocks at Difficulty 16 take 6.6 seconds of expected mining time. At Difficulty 24 they take about 28 minutes. Propagation and validation also affect actual windows. Lightning's watchtower model illustrates why the time available to detect and contest an old state matters. [Lightning watchtowers](https://docs.lightning.engineering/the-lightning-network/payment-channels/watchtowers)

Channel and vault experiments need deterministic branch context and a model for the real time available to react. The current reference validator resolves inputs against the pre-block UTXO Set, so a child cannot pay for inclusion of its unconfirmed parent in the same block. That limits fee bumping for disputes. An elapsed-time or work-aware lock could be evaluated if height delays prove inadequate. A work threshold by itself gives no wall-clock guarantee, especially while zero-Difficulty blocks receive positive work credit. [Channel fee and ordering constraints](payment-channels.md#what-the-protocol-can-express)

### 4.3 Conditional payments to miners

Because the Mining Transaction can consume ordinary inputs, a user can fund one that a miner may claim only by writing a requested Mask into the successor LUTXO. The Script reads the version and data of output zero and compares them with the requested version and Mask. The miner chooses whether to include the sponsored input when assembling the block. The payment purchases that choice of next Mask. The successor miner still has to solve it.

An isolated `helm-core` test used an 11-byte Script and a seven-unit sponsorship. The reference block validator accepted the Mining Transaction with the requested Mask and rejected one with a different Mask of the same Difficulty. Transaction validation also rejected a version 1 output carrying matching data. Appendix B records the Script and the scope of the result. Reserving Output Version 0 for the LUTXO makes the condition specific to block production.

The same output inspection can express payments conditional on a specified successor pool balance or payout. A sponsor could subsidize a higher Difficulty, pay for a particular equal-Difficulty Mask, or request a contribution to the Mint Pool. A subsidy for a low Mask might also shorten the available response time for height-based contracts. Miners accept only mutually compatible conditions in any one Mining Transaction. The effect of recurring sponsorship on cadence, incentives, and concentration is an experimental question. [LUTXO Covenant research](on-chain-mining.md)

## 5. Mining economics and security

### 5.1 Work, cadence, and variance

At a fixed aggregate rate $h$ of independent hash attempts per second, the expected mining time for a block at Difficulty $d$ is $2^d/h$. If everyone works on the same parent and every discovered block survives, the long-run credited work rate approaches $h$. Difficulty changes how that work is distributed, with higher values placing more credited work in fewer blocks. This model excludes template construction, propagation, validation, and competing blocks.

Very short mining intervals allow multiple miners to produce candidates before learning about each other's blocks. Work on discarded branches and time spent validating them reduce the observed rate on the Canonical Chain. At zero Difficulty, block construction, signing, propagation, and validation dominate production. In a sustained zero-Difficulty period, signatures authenticate blocks and impose processing costs, while any public key can produce a candidate. This regime can create branch churn, ledger growth, and an advantage for block producers with faster infrastructure.

An abrupt 90% loss of hash rate is a stress case. The design assumes that a loss of this magnitude is rare at scale when hash power is spread across independent operators. At the inherited Difficulty, the drop makes the expected wait for the next block ten times longer. The network can continue at a slower pace, and the miner who solves that challenge can choose a lower Difficulty for the following block. A drop of three Difficulty bits, for example, leaves the expected mining time about 25% above its pre-shock level at the new hash rate.

The Difficulty ceiling limits the hardest challenge miners can commit and reduces the risk of a prolonged stall for a given remaining hash rate. The increase cap limits how quickly the chain can reach that ceiling. The committed Mask stays in force until a miner solves it, so the ceiling needs to be calibrated against the hash rate that could remain after a sharp drop.

### 5.2 Incentives across successive blocks

Miner-selected Difficulty lets the network respond to market conditions on every block. Changes in the value of Miner Rewards, demand for block space, Fees, and the cost of mining can change which Masks miners prefer. Miners act on those preferences through the blocks they win.

The working hypothesis is that larger miners tend to push Difficulty upward and smaller miners push it downward. Larger operators can absorb longer waits between payouts and may expect to capture a greater share of the larger rewards available at higher Difficulty. Smaller miners can favor more frequent rewards and lower revenue variance. In the ideal model with fixed hash shares and uniform propagation, Difficulty changes the frequency and size of rewards while each miner's chance of winning the next block stays proportional to its hash share. A persistent difference in preferences therefore depends on economic and operational differences among miners.

The Reward Curve is intended to restrain the upward pressure. Each additional bit doubles the expected work, while the increase in the issuance ceiling shrinks as the curve approaches its cap. This reduces the subsidy incentive to choose challenges that make rewards too infrequent for smaller miners. Fees, sponsorship, or the prospect of weakening competition can still make higher Difficulty attractive. The issuance ceiling per expected hash, $R(d)/2^d$, isolates one part of that trade-off. The illustrative curve in Appendix A assumes a funded pool and full issuance and excludes Fees, competing branches, and other costs.

An equilibrium could take the form of a range of Difficulties as successive miners respond to different incentives. Its location can shift with market conditions. The experiment should test whether downward pressure checks upward moves and whether the network returns to a similar range after a shock. Other outcomes include persistence near zero, oscillation, and concentration near the ceiling. At zero Difficulty, miners can collect Fees, while successive zero Masks defer new issuance.

### 5.3 Security and adoption

A positive issuance ceiling does not establish a mining budget unless rewards have economic value. A fresh network must attract independent hash power, users paying Fees, and operators willing to verify branches. Early hash concentration can shape both the initial distribution of spendable currency and the pace at which it is released. Wallets, explorers, liquidity, and miner tooling determine whether the network can support payment use beyond a test network.

The reference node currently quarantines on a known non-Tip parent. The proposal requires validating and switching between competing branches. This affects both the UTXO Set and the chain metadata visible to Scripts. Height and supply reads in the current VM come from the indexer view and must resolve against the branch under validation in the revised network. The current `Available Supply` metric accumulates historical pool decreases, so it can exceed the value outside the pool after recycling. A revised VM specification must identify which quantity each supply instruction exposes. [Reference fork handling](../../helm-net/src/node/mod.rs#L1003) · [VM context](../../helm-core/src/vm/mod.rs#L471) · [Indexer supply accounting](../../helm-db/src/indexer.rs#L368)

Nodes and light clients also need a way to obtain the relevant block data for verification. The parent Mask and candidate Nonce live in LUTXOs, so bare Block Headers lack the information needed to check each proof independently. A lightweight verification design would need authenticated transaction data associated with those headers. [Mining Root and wire-format decision](../adr/0005-bind-proof-of-work-to-block-contents.md)

## 6. Ecosystem position

HELM fits among independent PoW settlement networks and programmable UTXO systems. Its proposed niche is a payment network where issuance, the next mining challenge, and user-funded incentives for block producers are observable through transactions. That makes it relevant to developers working on covenants, custody, channels, and mining economics.

| Network | Relevant design | Implication for HELM |
| --- | --- | --- |
| Bitcoin | UTXO settlement with network-defined Difficulty adjustments | Familiar settlement model, with a contrasting source of block cadence. [Bitcoin developer guide](https://developer.bitcoin.org/devguide/block_chain.html) |
| Bitcoin Cash | Transaction introspection, covenants, and native CashTokens | A close comparison for programmable payments and a benchmark for covenant tooling. [CashScript covenant documentation](https://cashscript.org/docs/design/covenants) |
| Ergo | PoW, programmable boxes, and an emission box, with a Difficulty algorithm targeting a regular interval | The closest architectural analogue. HELM's differentiator is that the emission output also carries a miner-selected successor challenge. [Ergo emission](https://docs.ergoplatform.com/mining/emission/) · [Ergo Difficulty](https://docs.ergoplatform.com/mining/difficulty/) · [ErgoScript context](https://docs.ergoplatform.com/dev/scs/blockchain-context/) · [EIP-27](https://github.com/ergoplatform/eips/blob/master/eip-0027.md) |
| Cardano | Extended UTXOs with application state carried by Outputs | A comparison for transaction-based applications and the tooling that supports them. [Cardano EUTXO explainer](https://docs.cardano.org/about-cardano/learn/eutxo-explainer) |
| Kaspa | PoW blockDAG that orders parallel blocks | An example of a protocol designed to use simultaneous blocks. HELM's linear Canonical Chain counts work on one branch. [Kaspa protocol overview](https://kaspa.org/lore) |
| Ethereum | EVM contracts operating on shared global state | A comparison for applications that need shared state, composable assets, and general execution. [Ethereum Virtual Machine](https://ethereum.org/developers/docs/evm/) |

Programmable custody and simple payment agreements fit the present VM and give early users a reason to care about precise spending conditions. Everyday payments and payment channels depend on predictable settlement and sufficient response time. General-purpose financial applications would require stronger tooling and application primitives. High block frequency alone gives little evidence about sustainable throughput on the Canonical Chain.

## 7. Experimental network and evaluation

Network parameters include the initial supply, initial Mask, upper Difficulty bound, maximum per-block increase, and exact Reward Curve. A test network should publish these values together with its Genesis identity and target workload so experiment results can be reproduced. The analysis uses hypothetical rates and curves in Appendix A. Those values illustrate the design and have no consensus status.

| Experiment | Comparison | Measurements |
| --- | --- | --- |
| Miner incentives and propagation | Different miner sizes and operating costs, starting Masks, network delays, fee demand, and sponsorship | Direction of Mask changes by miner size, persistence of a Difficulty range across market conditions, competing branches, and credited work per unit of time |
| Fork choice and recovery | Equal-work and strictly heavier branches, sustained low Difficulty, and abrupt hash-rate drops across different Difficulty ceilings | Time to the first post-drop block and to a lower-Difficulty regime, branch switching, restored UTXOs, and reproducible Script validation |
| Monetary behavior | Reward Curves with different caps and different rates of approach to those caps, partial draws, fee recycling, and ordinary contributions | Upward Mask choices, smaller miners' payout frequency, issuance concentration, Mint Pool trajectory, and miner revenue per unit of time |
| Wallets and channels | Identical height-based delays across different Difficulty and fee conditions | Wall-clock dispute windows, update inclusion, fee-bump feasibility, and response time required of watchtowers |
| Conditional mining payments | Independent and coordinated sponsors requesting different Masks or pool balances | Acceptance rates, cost of changing the next Mask, and effects on cadence and mining concentration |

Consensus fixtures can establish exact branch comparisons, rejection of duplicate spends, rejection of misplaced version 0 outputs, and correct pool accounting with ordinary inputs and Fees. They should also show that an empty pool can advance, that zero Difficulty cannot draw from the pool, and that the same candidate branch validates identically from different local Tips.

The launch decision depends on measured settlement and liveness under plausible hash rates, delays, and participant strategies. The parameters should support a response window for any intended height-locked application and leave enough time for peers to propagate and verify blocks. A separate test can establish whether replenishment actually changes the security budget under observed Fee and contribution levels.

## Appendix A. Illustrative economics

### Mining time at one million hash attempts per second

These are estimates at a fixed Difficulty, assuming independent attempts and omitting block construction, validation, and propagation.

| Difficulty | Attempts per block | Mean mining time per block | Mean mining time for 100 blocks |
| ---: | ---: | ---: | ---: |
| 0 | 1 | 1 μs | 0.1 ms |
| 10 | 1,024 | 1.02 ms | 0.102 s |
| 16 | 65,536 | 65.5 ms | 6.55 s |
| 20 | 1,048,576 | 1.05 s | 105 s |
| 24 | 16,777,216 | 16.8 s | 28.0 min |
| 26 | 67,108,864 | 67.1 s | 1 h 52 min |
| 30 | 1,073,741,824 | 17.9 min | 29 h 50 min |

The zero-Difficulty row represents one candidate per block in the hash-only model. It measures neither minimum block spacing nor production cost.

### Issuance per expected attempt

For illustration, let $R(d)=100(1-2^{-d/32})$. The cap is 100 units and the gap to it halves every 32 bits. Values are continuous estimates. An experimental network would define integer amounts and rounding.

| Difficulty | Maximum issuance per block | Maximum issuance per million expected attempts |
| ---: | ---: | ---: |
| 1 | 2.14 | 1,071,397 |
| 4 | 8.30 | 518,725 |
| 8 | 15.91 | 62,150 |
| 12 | 22.89 | 5,588 |
| 16 | 29.29 | 447 |
| 20 | 35.16 | 33.5 |
| 24 | 40.54 | 2.42 |
| 32 | 50.00 | 0.0116 |

### Mint Pool lifecycle

Each issuance event below can represent multiple blocks. The initial supply is one million units.

| Event | Mint Pool | Value outside the pool |
| --- | ---: | ---: |
| Genesis | 1,000,000 | 0 |
| Mining releases 10,000 | 990,000 | 10,000 |
| Mining releases another 40,000 | 950,000 | 50,000 |
| A miner returns 5,000 of Fees | 955,000 | 45,000 |
| Participants contribute 15,000 through ordinary inputs | 970,000 | 30,000 |
| Mining releases another 20,000 | 950,000 | 50,000 |

An explorer can derive the pool balance and net changes from the LUTXO history. It can report aggregate Fees and ordinary inputs as separate totals. The event labels in this example use known sources for illustration. Actual attribution can be ambiguous when both sources fund a transition.

## Appendix B. Mask sponsorship probe

The probe used a version 2 Script Output whose commitment stored the requested Mask. The executable Script below takes 11 bytes before padding to the inline output size.

```text
OP_FALSE OP_OUT_VERSION OP_FALSE OP_EQUAL OP_VERIFY
OP_FALSE OP_OUT_DATA OP_SELF_COMM OP_EQUAL OP_VERIFY
OP_RETURN
```

| Candidate | Reference validation result |
| --- | --- |
| Mining Transaction spending the sponsorship with the requested Mask | Accepted |
| Mining Transaction with a different Mask of equal Difficulty | Rejected by the sponsorship Script |
| Ordinary transaction with matching data in a version 1 output | Rejected by the sponsorship Script |

The test ran against the existing VM and block validator in a temporary copy of `helm-core` using a mock parent index and a zero-Difficulty parent. It demonstrates conditional spending through the reference validation path. Exclusivity in a full network comes from the proposed version 0 rules in chapter 2. A production wallet would also need a way to discover funded sponsorships and a refund path for unused offers. [Opcode definitions](../../helm-core/src/vm/op.rs#L13) · [Reference block validation](../../helm-core/src/block.rs#L201)
