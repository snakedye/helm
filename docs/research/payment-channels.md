# Payment channels on the HELM protocol

> **Historical research (2026-12-12).** ADR 0009 ([#55](https://github.com/snakedye/helm/issues/55)), the `p2wsh()` prefix change ([ADR 0012](../adr/0012-witness-script-decides-the-signature-check.md), [#60](https://github.com/snakedye/helm/issues/60)), and the `OP_OUT_*` bounds fix ([#56](https://github.com/snakedye/helm/issues/56)) are now implemented, along with `OP_SELF_VERSION`, `OP_OUT_VERSION`, and `OP_LOCK_VERSION` ([#44](https://github.com/snakedye/helm/issues/44)). Gap 9 is also fixed: the scanner now turns an unknown opcode byte into `Op::Err` and drops the rest of the script, so a node fails a script it cannot decode instead of accepting it. Statements below that unknown opcodes end the script (gap 9, `scanner.rs:133`), that `p2wsh()` forces a **Sighash All** signature, that `OP_OUT_*` panics, or that any of these changes is pending, describe the code at the time of writing (2026-12-11). The probe tests have not yet been ported into the repository. Design D3 no longer needs a consensus change beyond them. A witness that wants the old rule starts with `OP_SIGHASH_ALL, OP_VERIFYSIG`.

HELM can run two-party payment channels today without any consensus change. The old state-transition design does not work as drawn, because its central assumption, that a signature by the joint key `pkAB` can spend whichever earlier state was published, is false: every version 3 spend is signed over a **Sighash All** that commits to the spent outpoint. The designs below fit the protocol instead.

The goal is the old diagram's model: the newest state wins, with no penalty and no revocation secrets. Design C, the Lightning penalty model, is kept only for comparison. D1, D2, and D3 meet the goal, and D3 is the recommendation: it needs one change to the version 3 prefix, which has since been made (ADR 0012).

| Design | Model | Consensus change | Needs ADR 0009 | 2-of-2 mechanism | Updates | Toxic state |
|---|---|---|---|---|---|---|
| A. Spilman | One-way payer to payee | None | No | `OP_CHECKMULTISIG` 2-of-2, version 2 | Unlimited, one direction | None |
| B. Decrementing delays | Duplex, replace by delay | None | No, it helps | FROST key in version 3, or `OP_CHECKMULTISIG` in version 2 | Bounded by delay range per layer | None |
| C. Revocable commitments (comparison only) | Duplex, penalty | None | No | FROST key or `OP_CHECKMULTISIG` on funding; per-state key on `to_local` | Unlimited | Old commitments; the latest secret must stay private |
| D1. Floating state outputs | Duplex, latest state wins | None beyond ADR 0009 | Yes | FROST key checked by `OP_CHECKSIG` inside the witness script | Up to 2^32 − 1 | None |
| D2. Floating state outputs, native | As D1 | New opcodes and a version 3 argument field | Yes | As D1 | As D1 | None |
| **D3. Witness-checked state outputs (recommended)** | As D1 | The version 3 prefix checks only the Address | Yes | FROST key as `Input.public_key`, checked by the witness | As D1 | None |

Every script in this note was run against `Transaction::verify` in a scratch copy of `helm-core`. The copy had ADR 0009 applied, and the probe passed on 2026-12-11 (see [Probe](#probe)). D3 ran in a second copy that also had its prefix change.

## State analysed

[ADR 0009](../adr/0009-unbind-witness-output-data-from-the-address.md) was accepted and is now implemented (commit `7fefd65`, [#55](https://github.com/snakedye/helm/issues/55)). [ADR 0012](../adr/0012-witness-script-decides-the-signature-check.md) (commit `5c22c07`, [#60](https://github.com/snakedye/helm/issues/60)) removed the `OP_SIGHASH_ALL, OP_VERIFYSIG` prefix from `p2wsh()`, and the `OP_OUT_*` bounds fix (commit `1f03fba`, [#56](https://github.com/snakedye/helm/issues/56)) is in.

**This section and the line references below describe the code at commit `80a4b52`, before any of the three changes.** At that commit `Output::new_v3` hashed the data into the commitment (`helm-core/src/transaction.rs:430`), `p2wsh()` pushed `OP_SELF_DATA` (`helm-core/src/vm/mod.rs:51`) and began with `OP_SIGHASH_ALL, OP_VERIFYSIG` (`helm-core/src/vm/mod.rs:46-47`), `Output::to_address` had its old signature (`helm-core/src/transaction.rs:375-382`), and `TransactionError` had no `EmptyWitness` variant (`helm-core/src/transaction.rs:38-60`). Line numbers elsewhere in this note have not been refreshed.

The analysis uses the code at `80a4b52` for every rule outside the version 3 commitment and the `p2wsh()` prefix (the latter is analysed in D3). It uses the ADR 0009 rule for the version 3 commitment: Address `= Blake2s256(public_key || witness_script)`, Output Data free (`docs/adr/0009-unbind-witness-output-data-from-the-address.md:17-20`). For each design, the note says whether it also works under the current rule.

## What the protocol can express

### Outputs and spending

- **Version 1** runs `p2pkh()`. It checks a **Sighash All** signature by `Input.public_key`, then checks `H(pk || data) == commitment` (`helm-core/src/vm/mod.rs:23-39`). The data is free but changes the Address.
- **Version 2** runs the 32-byte `Output.data` as code. The commitment is not checked unless the script checks it (`helm-core/src/transaction.rs:586-589`). The spender supplies an arbitrary witness, which version 2 does not size-check. That witness is the only place a spender can pass extra arguments such as a second signature.
- **Version 3** runs `p2wsh()` and then runs `Input.witness` as a separate script on a fresh stack (`helm-core/src/transaction.rs:590-596`, `helm-core/src/vm/mod.rs:276-286`). `p2wsh()` starts with `OP_SIGHASH_ALL, OP_VERIFYSIG` (`helm-core/src/vm/mod.rs:46-47`), so every version 3 spend needs a signature by the committed key over a sighash that includes the input outpoints. The witness is the committed script, so it cannot carry spend-time arguments (`docs/research/multisig.md:102-106`, `docs/adr/0009-unbind-witness-output-data-from-the-address.md:36`). The witness is limited to 1,024 bytes (`helm-core/src/transaction.rs:31`, `592-594`).
- **Version 0** runs only `check_sig_script()`, a signature check by whatever key the input names (`helm-core/src/vm/mod.rs:63-66`). Nothing stops an ordinary transaction from creating a version 0 output. `Transaction::verify` never checks output versions, and `Block::verify` checks only the lead output (`helm-core/src/block.rs:290-296`). Such an output can be spent by anyone with any key. The probe `hazard_v0_output_spendable_by_any_key` confirms this.
- A script succeeds when it raises no `ExecError`. The value it leaves on the stack is discarded (`helm-core/src/transaction.rs:577-602`), so every condition must end in `OP_VERIFY`.

### Signatures and hashes

- The **Sighash** covers input outpoints and every **Output**: version, amount, data, and commitment. There are no length prefixes, but every output is a fixed 73 bytes (`helm-core/src/transaction.rs:632-656`). `OP_SIGHASH_OUT` hashes the outputs only (`helm-core/src/vm/mod.rs:468-471`).
- The **Transaction Hash** covers each input's outpoint, witness, and public key, plus the outputs. It excludes signatures (`helm-core/src/transaction.rs:510-528`).
- `OP_CHECKSIG` pops `pk`, a message, and `sig`, and verifies the signature over that message (`helm-core/src/vm/mod.rs:474-503`). The message can be any stack value, not only a sighash. The probe `hazard_checksig_arbitrary_message` confirms this. The signature must be a `Bytes` value (`helm-core/src/vm/mod.rs:488-492`), so an `OP_CAT` result must first be turned into `Bytes` with `OP_SPLIT` (`helm-core/src/vm/mod.rs:641-648`).
- `OP_CHECKMULTISIG m n` hashes the stacked key list and compares it with the spent output's commitment (`helm-core/src/vm/mod.rs:562-575`). A version 3 Address is `H(pk || W)`, never `H(keys)`, so **`OP_CHECKMULTISIG` cannot succeed in a version 3 witness script**. On-chain 2-of-2 is version 2 only. In version 3, `pkAB` must be a single Ed25519 key that two parties control, such as a FROST(Ed25519) 2-of-2 group key (`docs/research/multisig.md:28-54`, RFC 9591).

### Introspection and time

- **Own output:** `OP_SELF_AMT`, `OP_SELF_DATA`, `OP_SELF_COMM` (`helm-core/src/vm/mod.rs:355-375`).
- **Spending transaction's outputs:** `OP_OUT_AMT`, `OP_OUT_DATA`, `OP_OUT_COMM`, and `OP_OUT_COUNT` (`helm-core/src/vm/mod.rs:379-412`). There is no opcode for an output's version, and no opcode for other inputs, the input count, or the input index (`helm-core/src/vm/op.rs:25-32`).
- **Heights:** `OP_PUSH_HEIGHT` is the indexer tip's height (`helm-core/src/vm/mod.rs:430-436`, `helm-core/src/ledger/mod.rs:107-111`). `OP_SELF_HEIGHT` is the height of the block that holds the spent UTXO (`helm-core/src/vm/mod.rs:437-444`, `helm-db/src/indexer.rs:478-482`). A block is verified before the tip advances (`helm-db/src/indexer.rs:363`), so a transaction in block `h` sees `OP_PUSH_HEIGHT = h − 1`. A relative timelock is therefore a script check, `tip > self_height + D`, which is satisfied from block `self_height + D + 2`. `OP_PUSH_HEIGHT` reads the tip, not the parent of the block being checked, so a block on a side branch is checked against the main chain's height.
- **Transaction fields:** a `Transaction` has only inputs and outputs (`helm-core/src/transaction.rs:477-481`). There is no `nLockTime` or `nSequence`. A state number or delay that a signature must cover has to live in an output.

### Script-writing hazards

These hazards shape every script below.

- `OP_VERIFY` expands to `OP_FALSE, OP_EQUAL, OP_IF, OP_ERR, OP_ENDIF` (`helm-core/src/vm/scanner.rs:124-126`). `StackValue` equality is variant-sensitive (`helm-core/src/vm/mod.rs:111-118`, `603-608`), so only `U8(0)` fails. `OP_SUB` and `OP_ADD` return `U64`, and a `U64(0)` passes `OP_VERIFY`. The probe `hazard_verify_accepts_u64_zero` confirms this. Only verify `U8` booleans from `OP_EQUAL`, `OP_GREATER`, or `OP_CHECKSIG`.
- `OP_IF` does not nest. A false condition skips to the first `OP_ENDIF` and leaves the condition on the stack (`helm-core/src/vm/mod.rs:680-692`). An `OP_VERIFY` inside a skipped branch would end the skip early. The scripts below therefore evaluate every branch as a `U8`, combine them with `OP_ADD`, and compare the sum with `OP_GREATER`.
- `OP_OUT_AMT`, `OP_OUT_DATA`, and `OP_OUT_COMM` index the output vector without a bounds check (`helm-core/src/vm/mod.rs:385`, `394`, `403`). A spend with too few outputs panics the validator. The probe `hazard_out_index_panics` reproduced the panic. The bug was tracked as [issue #56](https://github.com/snakedye/helm/issues/56) and is now fixed (commit `1f03fba`): an out-of-range index returns an `ExecError`. Before the fix, a script had to check `OP_OUT_COUNT` before indexing, or put the read after a signature check that only the parties can pass.
- `OP_PUSH_U32` reads a little-endian immediate (`helm-core/src/vm/scanner.rs:46-49`). `OP_READ_U32` reads big-endian (`helm-core/src/vm/mod.rs:331-341`). Numbers stored in Output Data are big-endian here.
- `OP_CAT` produces `top || below` (`helm-core/src/vm/mod.rs:621-629`, `helm-core/src/vm/stack.rs:61-63`). To build `X1 || X2 || … || Xk`, push `Xk` first and `X1` last, then apply `OP_CLONE k−1 OP_CAT`.
- `OP_SUB` wraps (`helm-core/src/vm/mod.rs:662-671`). Write timelocks as `tip > self_height + D`, never as `tip − self_height > D`.

### Fees and ordering

- Every transaction in a block is checked against the UTXO set as it stood before the block (`helm-core/src/block.rs:305-307`). Inputs are also removed before new outputs are added (`helm-db/src/indexer.rs:277-293`). A child therefore cannot be in the same block as its parent, and child-pays-for-parent is impossible. Each step of a close takes at least one block.
- The mempool checks transactions against the chain only, so it holds no unconfirmed chains (`helm-net/src/node/mempool.rs:149`, `162-163`). It replaces a conflicting spend only at a strictly higher fee rate (`helm-net/src/node/mempool.rs:184-186`).
- An input signed with **Sighash All** fixes the input set, so the transaction cannot take extra fee inputs. A script that checks a signature over `OP_SIGHASH_OUT`, or an exact output template, lets anyone add fee inputs without breaking it.

## The old design against the current protocol

| Assumption in the diagram | Status | Evidence |
|---|---|---|
| Funding outputs are version 2 with `data: 1` and `commitment: hash(pkAB, 1)` | Broken | Version 2 data is the script. In either byte order, `1` decodes to one `OP_TRUE` and 31 `OP_FALSE` pushes with no `OP_VERIFY`, so anyone can spend it (`helm-core/src/transaction.rs:586-589`, `helm-core/src/vm/scanner.rs:80-81`) |
| Two funding outputs, one per party | Unnecessary | One output is enough. Both parties add inputs to one transaction, and each signs the shared sighash (`docs/research/multisig.md:20-26`). Two outputs that accept the same floating signature allow a half-spend (see D1) |
| Funding inputs signed over `[TX0, 0]` and `[TX0, 1]` | Holds | **Sighash All** covers every input outpoint and every output (`helm-core/src/vm/mod.rs:461-467`) |
| "TX_ID is no longer constrained by the signature" | Holds, but only one way round | The Transaction Hash excludes signatures (`helm-core/src/transaction.rs:510-528`), so a child can be built and signed before its parent is signed. This enables dual funding. The Sighash still includes input outpoints, so a signature is bound to its parent's hash |
| `pkAB` with one `sigAB` | Needs a construction | Version 3 checks one key. `pkAB` must be a FROST 2-of-2 group key. `OP_CHECKMULTISIG` cannot be used in version 3 (see above) |
| `witness: *bytecode`, "segwit has been implemented in V3" | Holds | `helm-core/src/transaction.rs:590-596`. The witness is the committed script and carries no arguments |
| State outputs with `data: n`, `commitment: hash(pkAB, n)` | Needs ADR 0009 | The current rule hashes the data, so each `n` gives a new Address (`helm-core/src/transaction.rs:430`). Under ADR 0009 every state shares `H(pkAB || W)`, which is what the diagram wants. Version 1 is no substitute: `H(pkAB || n)` has no script |
| "Each private transaction can move the funds to any future state" | Broken | `p2wsh()` requires a `pkAB` signature over **Sighash All** (`helm-core/src/vm/mod.rs:46-47`). `TXn` therefore spends only the outpoints it was signed for. A counterparty who publishes `TX(n−3)` cannot be overridden by the `TXn` signed against `TX(n−1)` |
| `block_height − self_block_height > 1000` | Holds | `OP_PUSH_HEIGHT` and `OP_SELF_HEIGHT` exist. Use the addition form against `OP_SUB` wrap-around, and allow for the tip offset |
| `hash(pk, data, witness) == commitment` in the witness | Redundant | `p2wsh()` already checks this before the witness runs (`helm-core/src/vm/mod.rs:42-60`). After ADR 0009 the check is `hash(pk, witness)` |
| `pkAB == pk` | Redundant | The committed Address already fixes `pk` |
| `N > new_output[i].data` | Can be expressed, but the direction is reversed | `OP_OUT_DATA` exists. Replacement needs `new > own`. `OP_GREATER` compares numbers only (`helm-core/src/vm/mod.rs:610-620`), so read the number with `OP_READ_U32`. "N, same as the transaction" has no counterpart, because transactions have no sequence field |
| `check_sig(pk, sighash_out, sig)` | Broken in version 3 | `OP_SIGHASH_OUT` and `OP_CHECKSIG` exist, but the only signature a version 3 spender supplies is `Input.signature`. `p2wsh()` has already verified it over **Sighash All**, so it cannot also verify over **Sighash Out**. A second signature needs a version 2 witness or a workaround (D1) |
| `A \|\| B` in the bytecode | Needs rewriting | There is no boolean OR, and `OP_IF` does not nest. Use `OP_ADD` and `OP_GREATER` |
| Exit Address `hash(pkA, pkB, *bytecode)` | Needs a construction | Version 3 commits to one key. Use a FROST key, version 2, or a covenant on outputs |

## Design A: Spilman one-way channel

A payer A streams payments to a payee B (BIP 65, "Payment Channels"). A 29-byte version 2 script holds the whole policy. It needs no ADR 0009 and no consensus change beyond the `OP_CHECKMULTISIG` that `helm-core` already implements (ADR 0003 and ADR 0006).

```text
F: funding (A's inputs) ──► O_F  v2  data = S_spilman(T)   commitment = H(sort(pkA, pkB))
                              │
           P_x: payment       ├──► [v1 pay B x, v1 change A]    A signs, B adds sig_B to close
           R:   refund        └──► [v1 A, data[0] = 0x01]       both sign at setup; valid after height T
```

```text
OP_SIGHASH_ALL OP_PUSH_WITNESS OP_CLONE 2 OP_SPLIT 32 OP_SPLIT 64
OP_CHECKMULTISIG 2 2 OP_VERIFY                   ; 2-of-2 over Sighash All
OP_PUSH_HEIGHT OP_PUSH_U32 <T> OP_GREATER        ; expired = tip > T
OP_PUSH_BYTE 0 OP_OUT_DATA OP_READ_BYTE OP_FALSE OP_EQUAL   ; payment = out0.data[0] == 0
OP_ADD OP_FALSE OP_GREATER OP_VERIFY             ; expired || payment
```

- **Funding:** the witness is `pk_sorted_1 || pk_sorted_2 || sig_1 || sig_2`, built by the wallet as sorted keys followed by signatures. The output is built with `Output::new_v2_with_commitment` and the extended script (ADR 0006).
- **Update:** A signs a new `P_x` for each payment and sends `sig_A`. B keeps only the highest one.
- **Close:** B adds `sig_B` and broadcasts. A cannot broadcast a payment without `sig_B`. Before `T`, A cannot broadcast `R`, because `R`'s output 0 is marked.
- **Refund and dispute:** none. B must close before `T`, after which A can broadcast `R`. Both sign `R` before A signs `F`, which works because `F`'s hash does not depend on `F`'s signatures.
- **Dual funding:** not meaningful for a one-way channel.
- **ADR 0009:** not needed. A version 3 variant with a FROST key, `data = T`, and a shared script `W` also works, and makes `T` a parameter rather than part of the code.
- **Security:** the `OP_OUT_DATA` read comes after the 2-of-2 check, so only the two parties together could trigger the index panic. B stores one transaction, and no watchtower is needed. A's funds are locked until `T`.

## Design B: decrementing-delay duplex channel

Decker and Wattenhofer's "replace by timelock" lets each new state become valid sooner than the one before it (Decker and Wattenhofer 2015, §3.2 and "Invalidation Tree"). The paper used absolute `nLockTime`. HELM has no lock field, so the delay goes in the data of the spending transaction's output 0, which the 2-of-2 signature covers. The spent output's script then enforces it as a relative lock.

```text
F ──► O_F (2-of-2) ──► K: kickoff (signed before F) ──► O_K  v3  pk = K_AB, W = W_dw
                                                           │
            S_1 (d = 100) ─┐                               │
            S_2 (d =  90) ─┼── all spend O_K; the lowest d is valid first
            S_n (d = 100 − 10(n−1)) ─┘   outputs: [pay A (data[0..4] = d), pay B]
```

```text
W_dw (9 bytes):
OP_PUSH_HEIGHT OP_SELF_HEIGHT OP_PUSH_BYTE 0 OP_OUT_DATA OP_READ_U32 OP_ADD OP_GREATER OP_VERIFY
                                                ; tip > self_height + out0.data[0..4]
```

- **Funding output:** version 3, `pk = K_AB` (FROST 2-of-2), `W = W_dw`, Address `H(K_AB || W_dw)`. The same 9 bytes can follow the 12-byte `OP_CHECKMULTISIG` 2-of-2 prefix in a 21-byte version 2 script. The probe tests both.
- **Update:** both parties sign `S_{i+1}` with a delay `Δ` blocks shorter than `S_i`'s.
- **Unilateral close:** broadcast `K`, then the latest `S_n` once its delay has passed.
- **Dispute:** the counterparty's `S_i` with `i < n` becomes valid `Δ` blocks later than `S_n`, so the honest party wins if it broadcasts in time.
- **Cooperative close:** one `K_AB` spend of `O_F` with the final balances. The kickoff is never broadcast.
- **Dual funding:** both parties add inputs to `F`. `K` and `S_0` are signed before `F`.
- **ADR 0009:** each state transaction's output 0 has to carry its delay `d`. If output 0 is a version 1 payout, `d` changes the payee's Address to `H(pkA || d)`. If it pays the payee's version 3 Address, `d` is a free parameter and the Address stays `H(pkA || W_A)`. Under the current rule, use version 1 or a zero-amount marker output.
- **Security:** no state is toxic, so nothing needs to be revoked. Each party stores only the latest `S_n`, and a watchtower holding `S_n` cannot steal. The update count is bounded by `d_max / Δ`. The paper's invalidation tree adds layers to multiply it. The honest party must come online within `Δ` blocks of the newest state becoming valid. Funds are locked for up to `d_max`.

## Design C: revocable commitments

This design is kept for comparison only. It is the penalty model that the state-transition design set out to avoid. It follows the Lightning penalty model (Poon and Dryja 2016; BOLT 3, `to_local`). BOLT 3's `to_local` script needs two keys: a revocation key and a delayed key. A version 3 output has one key, so here the per-commitment key `P^A_n = s^A_n·G` is itself the `to_local` key. Only A knows `s^A_n` until A revokes state `n` by revealing it. An output template then limits what the shared key can do before the delay ends.

```text
F ──► O_F (2-of-2: FROST K_AB v1/v3, or v2 OP_CHECKMULTISIG)
        │
        ├── C_A,n (held by A, signed by B) ──► to_local  v3  pk = P^A_n, W = W_pen, data = T^B_n
        │                                   └► to_remote v1 B
        └── C_B,n (held by B, signed by A) ──► mirror image
                       │
   to_local ──► A's sweep: any outputs, after D blocks          (A signs with s^A_n)
            └─► B's penalty: outputs exactly T^B_n, at any time (B signs with the revealed s^A_n)
```

```text
W_pen (16 bytes, identical for every channel and state):
OP_PUSH_HEIGHT OP_SELF_HEIGHT OP_PUSH_U32 <D> OP_ADD OP_GREATER   ; delay_ok
OP_SIGHASH_OUT OP_SELF_DATA OP_EQUAL                              ; outputs == template
OP_ADD OP_FALSE OP_GREATER OP_VERIFY                              ; delay_ok || template_ok
```

`T^B_n = sighash([], penalty_outputs)` is the **Sighash Out** of the penalty transaction, which pays B the whole `to_local` amount minus a fixed fee. It is a template covenant in the style of BIP 119, built from existing opcodes. It pins the version, amount, data, and Address of every output.

- **Update:** exchange signatures on `C_A,n+1` and `C_B,n+1`, then reveal `s^A_n` and `s^B_n`. Derive secrets with BOLT 3's per-commitment scheme so the counterparty can store them compactly ("Per-commitment Secret Requirements" and "Efficient Per-commitment Secret Storage"). The secrets serve directly as Ed25519 seeds.
- **Unilateral close:** broadcast the latest commitment, wait `D`, sweep.
- **Dispute:** if A broadcasts a revoked `C_A,k`, B signs with `s^A_k` and sweeps through the template branch before the delay ends. The template pays only B, so A gains nothing by racing that branch.
- **Cooperative close:** one 2-of-2 spend of `O_F`.
- **Dual funding:** both add inputs to `F`. `C_A,0` and `C_B,0` are signed before `F`.
- **ADR 0009:** not required. `T^B_n` is known when the commitment is built, so the current rule also works. It is the design that relies on the 2-of-2 least, so ADR 0009 adds little here. With ADR 0009, B can derive every future `to_local` Address from A's per-commitment points before the amounts are known.
- **Multisig:** only the funding output is 2-of-2. A version 2 funding output has a malleable Transaction Hash (see [Gaps](#protocol-gaps)), which does not matter here, because no pre-signed transaction spends a commitment output.
- **Funder-chosen data:** A builds `C_A,n`, so B must check `T^B_n` before signing the funding input. A third party who funds `H(P^A_n || W_pen)` with other data gives away money that only A, or B after revocation, can spend.
- **Fees:** the commitment's funding input is signed with **Sighash All**, so its fee must be agreed in advance. HELM has no child-pays-for-parent. The penalty and the sweep can take extra fee inputs.
- **Storage, watchtower, and liveness:** storage is `O(log n)` secrets plus each revoked state's `to_local` amount, which a tower needs to rebuild `T^B_n`. A tower given `s^A_k` could take a revoked `to_local` after `D` if B never acts. The honest party must react within `D` blocks of a revoked commitment confirming.

## Design D1: floating state outputs, zero changes beyond ADR 0009

This design keeps the old diagram's intent: any newer state overrides any older one, and only the latest state needs storing (eltoo; Decker, Russell, Osuntokun 2018, Figure 2 and the state-number construction). Eltoo needs a signature that does not commit to the outpoint, as in BIP 118. HELM has **Sighash Out**, but a version 3 key must sign **Sighash All**. D1 works around this with three devices, all within current consensus.

1. **A public-secret input key.** The channel Address commits to `G`, an Ed25519 key whose secret is published, for example `[0x42; 32]`. Anyone can produce the mandatory `p2wsh()` signature, so the witness script is the only authority.
2. **The update signature travels in an output.** Output 1 has amount 0, version 1, `data = sig[0..32]`, and `commitment = sig[32..64]`. `K_AB` (FROST 2-of-2) signs only `d_n`, the new state's Output Data. That signature commits to no outpoint, which makes it a floating signature.
3. **The script rebuilds the Sighash Out.** No opcode exposes an output's version. The script therefore hashes `[v3, own amount, d_n, own Address] ++ [v1, 0, sig]` and compares the result with `OP_SIGHASH_OUT`. This pins output 0 to version 3 at the same Address and amount, and allows exactly two outputs.

**Parameters.** `d_n = n (u32, big-endian) || SighashOut(settlement_n)[0..28]`. The Address is `H(G || W_eltoo(K_AB, D))`, the same for every state because ADR 0009 leaves `d_n` out. This answers the question in the diagram: yes, the parameters carry the state number, and `n_new > n_old` is enforced on-chain.

```text
F (dual-funded) ──► U_0  v3 @ H(G||W)  data = (0, T_0 refund)        no pre-signing needed
                     │
   update (any older U_k, k < n) ──► [U_n v3 @ same Address, same amount, data = d_n] + [carrier: sig_KAB(d_n)]
                     │                  + fee inputs; anyone holding (d_n, sig) can broadcast
   settle (tip > self_height + D, or n = 0xFFFFFFFF) ──► outputs whose Sighash Out[0..28] = d_n[4..32]
```

```text
W_eltoo (134 bytes)
OP_OUT_COUNT OP_PUSH_BYTE 1 OP_GREATER OP_VERIFY                ; guard: >= 2 outputs (no index panic)
; settle_ok = template_ok && (delay_ok || final)
OP_PUSH_HEIGHT OP_SELF_HEIGHT OP_PUSH_U32 <D> OP_ADD OP_GREATER
OP_SELF_DATA OP_READ_U32 OP_PUSH_U32 0xFFFFFFFE OP_GREATER       ; n == 0xFFFFFFFF
OP_ADD OP_FALSE OP_GREATER
OP_SIGHASH_OUT OP_SPLIT 28 OP_DROP OP_SELF_DATA OP_SPLIT 4 OP_SWAP OP_DROP OP_EQUAL
OP_ADD OP_PUSH_BYTE 1 OP_GREATER
; update_ok = (n_new > n_old) && checksig(K_AB, out0.data, out1.data||out1.comm) && outputs_ok
OP_PUSH_BYTE 0 OP_OUT_DATA OP_READ_U32 OP_SELF_DATA OP_READ_U32 OP_GREATER
OP_PUSH_BYTE 1 OP_OUT_COMM OP_PUSH_BYTE 1 OP_OUT_DATA OP_CAT OP_SPLIT 64 OP_DROP
OP_PUSH_BYTE 0 OP_OUT_DATA OP_PUSH_BYTES 32 <K_AB> OP_CHECKSIG OP_ADD
OP_PUSH_BYTE 1 OP_OUT_COMM OP_PUSH_BYTE 1 OP_OUT_DATA OP_PUSH_BYTES 8 <0^8> OP_PUSH_BYTE 1
OP_SELF_COMM OP_PUSH_BYTE 0 OP_OUT_DATA OP_SELF_AMT OP_PUSH_BYTE 3
OP_CLONE 7 OP_CAT OP_HASH_B2 OP_SIGHASH_OUT OP_EQUAL
OP_ADD OP_PUSH_BYTE 2 OP_GREATER
OP_ADD OP_FALSE OP_GREATER OP_VERIFY                             ; settle_ok || update_ok
```

- **Update:** sign `d_{n+1}` with `K_AB` in one FROST session. Both parties keep only the latest `(d_n, sig)`.
- **Unilateral close:** broadcast an update to `U_n`. If funding went straight to `U_0`, skip the update when the current state is already on-chain. Then settle after `D`. Settlement needs no signature, and anyone can broadcast it.
- **Dispute:** if the counterparty publishes `U_k`, publish `U_n` on top of it. The probe accepts `0 → 5` and `3 → 5` and rejects `5 → 3` and `5 → 5`.
- **Cooperative close:** sign `d` with `n = 0xFFFFFFFF`. No later state can exist, so the final state settles without waiting. That still takes two transactions in two blocks. For a one-transaction cooperative close, fund a version 1 FROST output `F`, and pre-sign a trigger `F → U_0` that is broadcast only on a unilateral close (eltoo's setup and trigger). The cooperative close is then one `K_AB` spend of `F`.
- **Dual funding:** `U_0`'s template refunds each contribution, and the covenant enforces it, so the funding can be signed at once with nothing pre-signed. If a trigger is used, it is signed before `F`.
- **Fees:** fee inputs are added freely, because the covenant pins outputs, not inputs. An update must leave no change, since it allows exactly two outputs, so the fee input is spent in full. A settlement's fee is either fixed in its template or comes from the extra inputs.

**Security of D1.**

- **Old-state replay:** blocked by `n_new > n_old`. A party can publish at most the states it holds signatures for, and each one costs it a fee and gives the other side a new `D` window.
- **Funder-chosen data (ADR 0009, `docs/adr/0009-unbind-witness-output-data-from-the-address.md:34`):** anyone can fund the channel Address with any `(n, T)` and any amount. The script is safe for any 32 bytes, and its reads cannot fail on a well-formed output. The risk is floating-signature replay (BIP 118, "Signature replay"). Any UTXO at the Address with a lower `n` accepts a published `(d_n, sig)` and can then settle into `T_n`. A stranger's UTXO costs the parties nothing: the amount carries over, and a settlement that underpays the template is invalid. Two UTXOs at the same Address, however, can both settle in one transaction against one template, and half the value goes to fees. This is BIP 119's half-spend problem. HELM cannot rule it out, because no opcode exposes the input count or index. Keep exactly one channel UTXO per `K_AB`, never fund the Address twice, and do not copy the diagram's two-output funding.
- **Malleability:** the update transaction's hash depends on its fee inputs, and anyone can rebuild those. This does no harm, because nothing references an update's hash.
- **Storage and watchtowers:** each party stores `O(1)`: the latest `(d_n, sig)` and the settlement outputs. A watchtower stores the same data, cannot steal, and can broadcast updates itself.
- **Liveness:** a party must act within `D` blocks of any update confirming. Mempool replacement needs a strictly higher fee rate (`helm-net/src/node/mempool.rs:184-186`). An attacker can therefore delay a newer state by one block with a high-fee old one. The newer state can still override it on-chain afterwards, so `D` must cover that block.
- **Costs:** each update leaves a zero-amount carrier output in the UTXO set. The indexer stores every output (`helm-db/src/indexer.rs:304-323`). The witness is 134 bytes and is charged at half weight (`helm-core/src/transaction.rs:220-226`).
- **Under the current rule:** without ADR 0009, `U_n`'s Address would be `H(G || d_n || W)`. The script would have to rebuild that Address from `OP_PUSH_PK`, `OP_OUT_DATA 0`, and `OP_PUSH_WITNESS` instead of comparing with `OP_SELF_COMM`. That variant was not probed. ADR 0009 reduces the covenant to one equality and gives watchers one Address per channel to query (ADR 0004).

## Design D2: floating state outputs with protocol support

D2 is D1 with its three workarounds replaced by protocol features. Each item below is a proposed addition, not an existing opcode or rule.

- **Version 3 spend-time arguments.** For example, the Address binds only a witness prefix, which is the option ADR 0009 rejected (`docs/adr/0009-unbind-witness-output-data-from-the-address.md:27`). Alternatively, a proposed `OP_PUSH_ARG` reads a new input field. The update signature then moves out of the carrier output.
- **A key path that does not force Sighash All.** For example, a version 3 variant whose prefix only checks the Address and leaves all signature checks to the script. This removes the public-secret key `G`, and lets a script check `K_AB` over `OP_SIGHASH_OUT` like BIP 118's ANYPREVOUT.
- **`OP_OUT_VERSION`, now implemented ([issue #44](https://github.com/snakedye/helm/issues/44), commits `fc81f05` and `1a49999`)** along with `OP_SELF_VERSION` and an `OP_LOCK_VERSION` macro. `OP_LOCK_VERSION` pops an output index and expands to `OP_OUT_VERSION OP_SELF_VERSION OP_EQUAL OP_VERIFY`, so it passes only when that output has the spent UTXO's version. A fixed version `N` is checked by pushing `N` and running `OP_PUSH_BYTE <idx> OP_OUT_VERSION OP_EQUAL OP_VERIFY`. With the macro, the "same Address, version 3, same amount" check is three comparisons instead of rebuilding the hash.
- **Optional input introspection.** A proposed `OP_IN_COUNT` or `OP_SELF_INDEX` would rule out half-spends, as BIP 119 does by committing to the input count and index.

With these, the update path is `n_new > n_old && checksig(K_AB, SighashOut, arg_sig) && out0 is v3 at the same Address and amount`. The settle path is unchanged. All four are consensus changes, and every new opcode carries the activation hazard that unknown opcode bytes currently end a script (`helm-core/src/vm/scanner.rs:133`, ADR 0003 consequences).

## Design D3: witness-checked state outputs, one prefix change

D3 makes D2's second item, alone, and finds that it removes all three of D1's workarounds. No new opcode is needed.

**The change.** `p2wsh()` drops its leading `OP_SIGHASH_ALL, OP_VERIFYSIG` (`helm-core/src/vm/mod.rs:46-47`) and keeps only the Address check `H(public_key || witness) == commitment`. The witness script then decides what, if anything, `Input.signature` must sign. This is how Bitcoin's P2WSH works: the script, not the output type, checks signatures. Implemented by [ADR 0012](../adr/0012-witness-script-decides-the-signature-check.md).

Why this one change is enough:

1. **No public-secret key.** The Address commits to `K_AB` (FROST 2-of-2) directly, and the witness reads it with `OP_PUSH_PK`.
2. **No carrier output.** `Input.signature` is no longer used by the prefix, so it is free to carry the floating update signature. It is a spend-time field outside the Address, outside the Transaction Hash (`helm-core/src/transaction.rs:510-528`), and outside both Sighashes. That makes it the spend-time argument that gap 3 says version 3 lacks, limited to one 64-byte value.
3. **No rebuilt Sighash Out.** `K_AB` signs `OP_SIGHASH_OUT` of the update's outputs, which pins every output's version, amount, data, and Address (`helm-core/src/transaction.rs:643-654`). Gap 2, the missing `OP_OUT_VERSION`, does not arise.

**Parameters.** As in D1: `d_n = n (u32, big-endian) || SighashOut(settlement_n)[0..28]`, and the Address is `H(K_AB || W_d3(D))`, the same for every state of the channel.

```text
F (dual-funded) ──► U_0  v3 @ H(K_AB||W)  data = (0, T_0 refund)
                     │
   update   (any U_k, k < n)      ──► [U_n v3 @ same Address, data = d_n]   Input.signature = sig_KAB(SighashOut)
   settle   (tip > self_height + D, or n = 0xFFFFFFFF) ──► outputs whose Sighash Out[0..28] = d_n[4..32]   no signature
   co-op    (any time)            ──► any outputs                            Input.signature = sig_KAB(SighashAll)
```

```text
W_d3 (62 bytes; identical for every channel with the same D)
OP_OUT_COUNT OP_FALSE OP_GREATER OP_VERIFY                       ; guard: >= 1 output (no index panic)
; settle_ok = (delay_ok || final) && template_ok
OP_PUSH_HEIGHT OP_SELF_HEIGHT OP_PUSH_U32 <D> OP_ADD OP_GREATER
OP_SELF_DATA OP_READ_U32 OP_PUSH_U32 0xFFFFFFFE OP_GREATER
OP_ADD OP_FALSE OP_GREATER
OP_SIGHASH_OUT OP_SPLIT 28 OP_DROP OP_SELF_DATA OP_SPLIT 4 OP_SWAP OP_DROP OP_EQUAL
OP_ADD OP_PUSH_BYTE 1 OP_GREATER
; update_ok = checksig(K_AB, SighashOut, Input.signature) && n_new > n_old
OP_PUSH_SIG OP_SIGHASH_OUT OP_PUSH_PK OP_CHECKSIG
OP_PUSH_BYTE 0 OP_OUT_DATA OP_READ_U32 OP_SELF_DATA OP_READ_U32 OP_GREATER
OP_ADD OP_PUSH_BYTE 1 OP_GREATER
OP_ADD
; coop_ok = checksig(K_AB, SighashAll, Input.signature)
OP_PUSH_SIG OP_SIGHASH_ALL OP_PUSH_PK OP_CHECKSIG
OP_ADD OP_FALSE OP_GREATER OP_VERIFY                             ; settle_ok || update_ok || coop_ok
```

`OP_CHECKSIG` returns `U8(0)` for a wrong signature rather than failing (`helm-core/src/vm/mod.rs:493-501`), so every branch can be evaluated before the result is combined.

- **Update:** one FROST session signs the Sighash Out of `[U_{n+1}]`. Each party keeps only the latest `(d_n, sig)`. The signature is the same bytes whichever older `U_k` it lands on, and the probe applies one signature to both `U_0` and `U_3`.
- **Unilateral close:** broadcast the latest update on top of whatever state is on-chain, wait `D`, then settle. Settlement needs no signature, and anyone can broadcast it.
- **Dispute:** if the counterparty publishes `U_k`, publish `U_n` on top of it within `D` blocks. There is no penalty: the cheater loses only the fee. The probe accepts `0 → 5` and `3 → 5`, and rejects `5 → 3`, `5 → 5`, and any update from a final state.
- **Cooperative close:** one transaction, at any time, to any outputs, signed by `K_AB` over **Sighash All**. That signature is bound to the channel outpoint, so it cannot be replayed on another UTXO at the Address. The probe confirms this.
- **Dual funding:** as D1. `F` pays straight to `U_0`, whose template refunds each contribution. Nothing has to be pre-signed, and each party signs its own `F` inputs over **Sighash All** as usual.
- **Multisig:** `K_AB` is a FROST(Ed25519) 2-of-2 group key (RFC 9591, `docs/research/multisig.md:28-54`). `OP_CHECKMULTISIG` still cannot work in version 3, because it compares its key list with the Address (`helm-core/src/vm/mod.rs:562-575`).
- **Fees:** the update signature pins the full output set, so an update can have no change output, and a fee input is spent in full. Pre-split fee UTXOs to the size you expect to pay. A settlement's fee is fixed in its template or comes from extra inputs. A cooperative close sets its own fee.

**Security of D3.**

- **Old-state replay and watchtowers:** as D1. `n_new > n_old` blocks replay, storage is `O(1)`, and a watchtower holding `(d_n, sig)` can only publish the agreed state.
- **Funder-chosen data and half-spends:** as D1. A stranger who funds the Address only gives money away, but two UTXOs at the Address can settle against one template. Keep exactly one UTXO per `K_AB`.
- **No domain tag between the two Sighashes.** **Sighash All** hashes 33-byte outpoints (`helm-core/src/transaction.rs:246-247`) followed by 73-byte outputs, without length prefixes. **Sighash Out** hashes outputs only. The two preimages can only coincide when the input count is a multiple of 73. Cooperative closes have one input, so this does not arise in practice, but a domain tag would remove the question.
- **The cost of the prefix change falls on every version 3 script.** A witness that never checks a signature can be spent by anyone. The probe shows that `W = OP_TRUE` can be spent with a zero signature, and that the 2-byte witness `OP_SIGHASH_ALL OP_VERIFYSIG` restores today's behaviour. B's `W_dw` and C's `W_pen` rely on the current prefix and would need those 2 bytes prepended. ADR 0009 already rejects an empty witness, and this change extends that reasoning: the Address owner is responsible for the whole spending condition.
- **Activation:** no version 3 output exists on any chain. Like ADR 0009, the change was made in place with no new output version. It is a consensus change, and it got its own ADR ([ADR 0012](../adr/0012-witness-script-decides-the-signature-check.md)) rather than an amendment to ADR 0009. Both are implemented, so the remaining work for D3 is tooling, not protocol.

## Protocol gaps

Ranked by how much they block channels.

1. **Fixed: `OP_OUT_*` panicked on an out-of-range index** (`helm-core/src/vm/mod.rs:385`, `394`, `403` at `80a4b52`). Tracked as [issue #56](https://github.com/snakedye/helm/issues/56), closed by commit `1f03fba`. Before the fix, any script that anyone can satisfy and that reads an output, such as D1 or D3, could crash validators unless it checked `OP_OUT_COUNT` first. The fix returns an `ExecError` for an out-of-range index, as ADR 0006 did for `OP_SPLIT`, and leaves in-range reads unchanged.

   With the fix in, the `OP_OUT_COUNT` guards in D1 and D3 are redundant. Both scripts read their output indexes on every path, so a spend with too few outputs fails either way: an `ExecError` replaces the guard's `OP_VERIFY`. Dropping the guard shortens D1 to 129 bytes and D3 to 58. The guards are harmless, and they make each script safe on any node, whether or not it has the fix.
2. **No output-version introspection (opcodes now implemented, gap 9 still open).** A covenant that pins only `OP_OUT_COMM` can be satisfied by a version 0 output, which anyone can spend with any key, or by a version 2 output whose script ignores the commitment. The workaround is an exact template (`OP_SIGHASH_OUT == param`) or a rebuilt Sighash Out (D1). The fix, [issue #44](https://github.com/snakedye/helm/issues/44), is implemented: `OP_SELF_VERSION`, `OP_OUT_VERSION`, and an `OP_LOCK_VERSION` macro that checks an output's version against the spent UTXO's version. D3 does not depend on it, because both its update signature and its settlement template cover output versions through **Sighash Out**. It would shorten D1 and harden covenants that pin only an Address, such as A's marker check. It is blocked by gap 9: until unknown opcodes fail, a node without the new opcodes ends the script at the unknown byte without an error (`helm-core/src/vm/scanner.rs:133`). It therefore accepts any spend that reaches the new opcode, including spends that upgraded nodes reject.
3. **Version 3 has no spend-time arguments.** No second signature can be passed in, and `OP_CHECKMULTISIG` cannot succeed in version 3. The workaround is a carrier output (D1) or version 2's 32-byte script. See D2.
4. **Version 3 forces a Sighash All key signature.** Floating signatures need the public-secret key workaround. D3 closes this gap, and gaps 2 and 3 for channels, by moving the signature check from `p2wsh()` into the witness. Fixed by [ADR 0012](../adr/0012-witness-script-decides-the-signature-check.md) ([#60](https://github.com/snakedye/helm/issues/60)). Gap 3 remains for anything that needs more than one spend-time signature.
5. **No in-block parent and child.** There is no child-pays-for-parent, every close step takes at least one block, and the mempool holds no unconfirmed chains (`helm-core/src/block.rs:305-307`, `helm-net/src/node/mempool.rs:162-163`). Fees must be agreed in advance, or the design must sign over **Sighash Out** or templates so that inputs can be added.
6. **Version 2 Transaction Hash malleability.** `Input.public_key` is in the Transaction Hash (`helm-core/src/transaction.rs:517`), but a multisig spend never reads it (ADR 0006). The version 2 witness is also outside the Sighash. A relayer can therefore change the hash of a 2-of-2 spend. The probe `hazard_v2_multisig_txid_malleable` confirms this. Any pre-signed child of a version 2 spend is at risk, so funding and commitment paths should use a FROST key in version 1 or 3, or a script that pins `OP_PUSH_PK`.
7. **Height opcodes read the tip.** `OP_PUSH_HEIGHT` is not the height of the block being validated, and on a side branch it is another chain's height (`helm-core/src/vm/mod.rs:430-436`). Timelocks count from the tip, one below the including block's height, and on a side branch they are not a pure function of the block's ancestry. Proposed fix: pass the validated block's height into the VM.
8. **Script ergonomics.** `OP_VERIFY` accepts `U64(0)`. `OP_IF` does not nest and has no `OP_ELSE`. There is no boolean AND or OR, and no `OP_PICK` or `OP_OVER`. None of these blocks a design, but each makes covenant scripts easier to get wrong.
9. **Unknown opcodes end the script instead of failing it** (`helm-core/src/vm/scanner.rs:133`). Every proposed opcode needs this fixed first (ADR 0003).
10. **No input introspection.** Half-spend protection for floating outputs is impossible (D1).

| Design | Consensus change required | Recommended fixes before mainnet |
|---|---|---|
| A. Spilman | None | None specific |
| B. Decrementing delays | None | 7 |
| C. Revocable commitments | None | 5, 7 |
| D1. Floating outputs | ADR 0009 only (works pre-ADR with a longer script). Implemented | 7 (gap 1 is fixed, [#56](https://github.com/snakedye/helm/issues/56)) |
| D2. Floating outputs, native | 2, 3, 4, and optionally 10, behind 9 | All of the above |
| D3. Witness-checked outputs | ADR 0009 plus the `p2wsh()` prefix change (gap 4, ADR 0012); no new opcode. Both implemented | 7 (gap 1 is fixed, [#56](https://github.com/snakedye/helm/issues/56)) |

## Recommendation

The requirement is the old diagram's model: the newest state wins and nobody is punished. That rules out **design C**.

Adopt **design D3**. It needed three changes in one consensus upgrade: ADR 0009, the `p2wsh()` prefix change (ADR 0012), and the `OP_OUT_*` bounds fix ([issue #56](https://github.com/snakedye/helm/issues/56), gap 1). All three are implemented. No version 3 output exists, so the prefix change strands nothing. D3 delivers what the old diagram drew:

- One Address per channel, `H(K_AB || W_d3)`, with the state number and settlement template as ADR 0009 Output Data.
- A `K_AB` signature that moves any older state to the newer one, because it signs **Sighash Out** and binds no outpoint.
- Dual funding with nothing pre-signed.
- `O(1)` storage, no toxic state, watchtowers that cannot steal, and a one-transaction cooperative close.

It needs no new opcode, its 62-byte script is shared by every channel with the same delay, and the multisig is a FROST 2-of-2 key.

The prefix change was accepted, so D1 is not needed. It would have given the same model under ADR 0009 alone, at the cost of a public-secret key, a zero-amount carrier output per update, and a 134-byte script. **D2** is no longer needed for channels. `OP_OUT_VERSION` ([issue #44](https://github.com/snakedye/helm/issues/44)) and input introspection remain useful for other covenants, behind the unknown-opcode fix (gap 9). **Design B** is the other penalty-free duplex option, if a consensus change is ruled out entirely, but its update count is bounded. For one-way pay-per-use, **design A** is the smallest correct construction.

## Open questions

- ~~Should D3's prefix change amend ADR 0009, or get its own ADR?~~ Settled: [ADR 0012](../adr/0012-witness-script-decides-the-signature-check.md).
- Should the Sighash gain a domain tag, or length prefixes, so that a **Sighash All** and a **Sighash Out** preimage can never coincide? D3 is the first design to use both with one key. Undecided: ADR 0012 explicitly declined to add a domain tag, for the same reason as ADR 0009 (no wire-format change), so this stays open as a separate question.
- Should `OP_PUSH_HEIGHT` take the height from the block being validated (gap 7)? Every timelock here assumes `tip = block height − 1`.
- Should version 3 gain spend-time arguments, or should a new output version carry them? ADR 0009 rejected a witness prefix to keep that change small.
- Is FROST 2-of-2 signing in each update acceptable for wallets, given its two rounds and nonce handling? The alternative is version 2 `OP_CHECKMULTISIG` with its Transaction Hash malleability.
- Should zero-amount outputs, such as D1's carriers, be pruned from the UTXO set? The `vsize` comment suggests it (`helm-core/src/transaction.rs:316`), but the indexer stores them.
- Hashed timelock contracts for routing were not designed. `OP_HASH_B2` and template outputs make them expressible inside C's commitments or D1's settlement templates, but their two-stage transactions need either pre-signed children, which run into gap 6, or covenants.
- Should a node policy refuse to relay non-lead version 0 outputs, which anyone can spend (gap 2)?

## Probe

The scripts were tested in a scratch copy of `helm-core` on 2026-12-11. The copy had ADR 0009 applied: `p2wsh()` without `OP_SELF_DATA` and one `OP_CAT`, and `new_v3` hashing `pk || witness`. A mock indexer supplied distinct UTXO and tip heights. Nine tests passed:

- `design1_penalty`: design C. The sweep is rejected at tip 244 and accepted at tip 245 with `self_height = 100` and `D = 144`. The template branch is accepted at once, and other outputs are rejected.
- `design2_dw_v3_and_v2`: design B, in both its version 3 and its 21-byte version 2 form.
- `design3_spilman_v2`: design A. A payment is accepted at any time. The refund is rejected up to `T` and accepted after it.
- `design4a_eltoo_carrier`: design D1. Both states share one Address. The probe covers the update and replay cases, a wrong signer, a version 0 output 0, a drained amount with an extra output, settlement before and after `D`, a wrong template, the immediate final-state close, and zero or one output (rejected without a panic).
- `hazard_out_index_panics`, `hazard_verify_accepts_u64_zero`, `hazard_v0_output_spendable_by_any_key`, `hazard_v2_multisig_txid_malleable`, and `hazard_checksig_arbitrary_message`.

D3 ran in a second copy that also had `OP_SIGHASH_ALL, OP_VERIFYSIG` removed from `p2wsh()`. All twelve tests passed there, the nine above included:

- `design_d3_sighash_out_witness`: both states share one Address. One update signature is accepted on `U_0` and `U_3`. The probe rejects replays (`5 → 3`, `5 → 5`), a wrong signer, a missing signature, a version 0 output, and an extra output. It also checks settlement before and after `D`, a wrong template, the immediate final-state close, an update from a final state (rejected), and zero outputs (rejected without a panic).
- `design_d3_coop_close`: a **Sighash All** close is accepted before the delay, and its signature is rejected on another channel UTXO.
- `d3_prefix_empty_or_sigless_witness_is_anyone_can_spend`: the cost of the prefix change, and the 2-byte witness that restores today's behaviour.

## References

- `helm-core/src/transaction.rs:116-139`, `292-311`: `Input` and `Output`.
- `helm-core/src/transaction.rs:375-382`, `424-437`: `to_address` and `new_v3` (pre-ADR 0009).
- `helm-core/src/transaction.rs:510-528`: Transaction Hash. `543-616`: `verify`. `632-656`: Sighash.
- `helm-core/src/vm/mod.rs:23-66`: `p2pkh`, `p2wsh`, `check_sig_script`.
- `helm-core/src/vm/mod.rs:355-471`: introspection, heights, and sighash opcodes. `474-595`: `OP_CHECKSIG` and `OP_CHECKMULTISIG`. `603-692`: comparisons, `OP_CAT`, `OP_SPLIT`, arithmetic, `OP_IF`.
- `helm-core/src/vm/op.rs:13-76`: opcode set. `helm-core/src/vm/scanner.rs:46-49`, `80-133`: immediates and macros.
- `docs/adr/0006-checkmultisig-stack-operands.md`: multisig stack operands and witness layout.
- `helm-core/src/block.rs:290-307`: lead-output version check and pre-block transaction validation.
- `helm-db/src/indexer.rs:277-323`, `363-372`, `478-482`: UTXO updates, verify before apply, heights.
- `helm-net/src/node/mempool.rs:149-205`: mempool verification and replace-by-fee-rate.
- `GLOSSARY.md`: **Sighash**, **Sighash Out**, **Transaction Hash**, **Witness Output**, **Address**, **Covenant**.
- ADR 0003, ADR 0006, ADR 0009. `docs/research/multisig.md`.
- J. Poon, T. Dryja, "The Bitcoin Lightning Network: Scalable Off-Chain Instant Payments", 2016: https://lightning.network/lightning-network-paper.pdf
- BOLT #3, "Bitcoin Transaction and Script Formats": `to_local` output, "Per-commitment Secret Requirements", "Efficient Per-commitment Secret Storage": https://github.com/lightning/bolts/blob/master/03-transactions.md
- C. Decker, R. Russell, O. Osuntokun, "eltoo: A Simple Layer2 Protocol for Bitcoin", 2018: https://blockstream.com/eltoo.pdf
- BIP 118, SIGHASH_ANYPREVOUT, "Signature replay": https://github.com/bitcoin/bips/blob/master/bip-0118.mediawiki
- BIP 119, CHECKTEMPLATEVERIFY, "Committing to the number of inputs", "Committing to the current input's index": https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki
- C. Decker, R. Wattenhofer, "A Fast and Scalable Payment Network with Bitcoin Duplex Micropayment Channels", SSS 2015, §3.2 and "Invalidation Tree": https://tik-db.ee.ethz.ch/file/716b955c130e6c703fac336ea17b1670/duplex-micropayment-channels.pdf
- BIP 65, CHECKLOCKTIMEVERIFY, "Payment Channels" (Spilman-style channels, citing J. Spilman, bitcoin-dev, April 2013): https://github.com/bitcoin/bips/blob/master/bip-0065.mediawiki
- RFC 9591, FROST, §6.1 FROST(Ed25519, SHA-512): https://www.rfc-editor.org/rfc/rfc9591
