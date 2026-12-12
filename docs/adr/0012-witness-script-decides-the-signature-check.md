# Let the Witness script decide the signature check

A version 3 spend no longer requires a **Sighash All** **Signature** by the committed key before the **Witness** runs. The **Witness** script decides what, if anything, `Input.signature` must sign, as in Bitcoin's P2WSH. A script that wants today's behaviour starts with `OP_SIGHASH_ALL, OP_VERIFYSIG`.

## Status

accepted

## Context

`p2wsh()` (`helm-core/src/vm/mod.rs`) begins with `OP_SIGHASH_ALL, OP_VERIFYSIG`. Every version 3 spend therefore needs a **Sighash All** **Signature** by `Input.public_key`, which also fixes the spend to the exact set of input **Output IDs** and **Outputs** in the **Transaction**. A **Witness** cannot verify a **Signature** over any other message: a script that checks `OP_SIGHASH_OUT` finds that the only signature a spender supplies has already been verified over **Sighash All**. This blocks floating signatures, newest-state-wins payment channels (`docs/research/payment-channels.md`, designs D1 and D3, gap 4), and FROST keys that sign something other than **Sighash All**.

ADR 0009 already rewrote the rest of `p2wsh()` in place, and no version 3 **Output** exists on any chain.

## Decision

- `p2wsh()` checks the **Address** only: `H(public_key || witness) == commitment`. It no longer runs `OP_SIGHASH_ALL, OP_VERIFYSIG`.
- `Input.signature` and `Input.public_key` are still part of the **Input**. The **Witness** reads them with `OP_PUSH_SIG` and `OP_PUSH_PK`, and the **Address** still commits to the key.
- A **Witness** that wants the previous rule starts with `OP_SIGHASH_ALL, OP_VERIFYSIG` (`check_sig_script()`).
- An empty **Witness** stays rejected (`TransactionError::EmptyWitness`, ADR 0009). With no prefix check, an empty witness would be an unconditionally spendable **Output**; the reasoning that rejected it now covers the whole **Spending Condition**.
- The rule is redefined in place: no new **Output Version**, no block-version gate, and no domain tag, for the same reason as ADR 0009.

## Considered options

- **Keep the prefix and give channels a public-secret key (D1).** Anyone can then produce the mandatory signature and the **Witness** is the only authority. It works with no consensus change but costs a longer script and a zero-amount carrier output per update. Rejected as a workaround for a restriction the protocol does not need.
- **A new output version with the lighter prefix.** No version 3 output exists to strand, so keeping the current rule would preserve nothing and leave two meanings for one version number. Rejected.
- **A flag on the Output or Input selecting the prefix.** This changes the layout, with it the **Transaction Hash** and **Sighash**, for a one-opcode-pair difference. Rejected.

## Consequences

- **Unsafe default.** A **Witness** that never checks a signature can be spent by anyone: `OP_RETURN` alone spends with a zero signature. The **Address** owner is responsible for the whole **Spending Condition**, and the two bytes `OP_SIGHASH_ALL, OP_VERIFYSIG` are the cost of the old safety.
- **Floating signatures become possible.** A **Witness** can verify a **Signature** over `OP_SIGHASH_OUT`, or by any key it names, which is what newest-state-wins channels need.
- **Wire format.** Unchanged: the **Transaction Hash**, **Sighash**, **Mining Root**, address index and storage are untouched.
- **Consensus change.** Nodes on the old rule reject spends of any new version 3 output whose **Witness** checks no **Sighash All** signature, so a coordinated upgrade is required; nothing already on a chain is affected.
- **Code that changes:** `p2wsh()` and its doc comment in `helm-core/src/vm/mod.rs`, and the version 3 tests in `helm-core/src/transaction.rs`.
- **Docs:** `GLOSSARY.md` (**Witness Output**) and `docs/research/multisig.md`.
