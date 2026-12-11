# Unbind a Witness Output's data from its Address

A version 3 **Output**'s **Output Commitment** no longer hashes its **Output Data**. The **Address** becomes `H(public_key || witness_script)`, so the Address identifies the code and the key, and the 32 bytes of **Output Data** become parameters chosen by whoever funds the output. This turns a version 3 output into a real pay-to-script: one Address, many independent parameterisations.

## Status

accepted

## Context

`Output::new_v3` computes the commitment as `H(public_key || data || witness_script)` (`helm-core/src/transaction.rs:424-437`), and `p2wsh()` re-derives it at spend time with `OP_SELF_DATA` in the hash (`helm-core/src/vm/mod.rs:42-60`). The data is therefore part of the Address: the payer and the payee must agree on all 32 bytes before the Address exists, and one script yields a different Address for every parameter set.

No version 3 **Output** exists on any chain, and `new_v3` is called only from tests, so the formula can be redefined in place without stranding funds.

## Decision

- A version 3 **Output Commitment** is `Blake2s256(public_key || witness_script)`.
- `p2wsh()` drops `OP_SELF_DATA` and one `OP_CAT`, so the spend-time check is `H(public_key || witness) == commitment`.
- The **Output Data** stays a fixed 32 bytes and stays in the **Output**. It is no longer bound by the **Address**, but the creating **Transaction**'s hash and **Sighash** still cover it, so it is immutable once funded.
- The **Witness** script reads its parameters by pushing `OP_SELF_DATA` itself. `Vm::run` starts a fresh stack on every call, so the prefix script hands nothing over to the witness run.
- An empty witness is rejected. `Transaction::verify`'s version 3 arm returns a new `TransactionError::EmptyWitness` for an empty `Input.witness`, and `new_v3` panics on an empty `witness_script`. Creation-side enforcement is impossible in consensus: an **Output** carries only its commitment, so no validator can tell whether an Address came from an empty witness. An output built through `to_address` from `H(public_key)` is therefore unspendable.
- `Output::to_address(version, amount, address, data)` takes the version first and builds the **Output** verbatim for any version, with no check. The 15 existing call sites pass `Version::ONE`.
- The rule is redefined in place: no new **Output Version**, no block-version gate, and no domain tag on the commitment.

## Considered options

- **Bind only a prefix of the witness, leave the tail free.** This would give spend-time parameters as well, but it needs a rule for where the script ends and the parameters begin, changes the witness-size check, and rewrites more of `p2wsh()` than the goal requires. Rejected.
- **A new output version, or a block-version gate.** No version 3 output exists to strand, so freezing the current rule would preserve nothing and leave two meanings for one version number. Rejected.
- **A domain tag on the version 3 commitment.** The **Address** is not version-unique today: version 1 is `H(public_key || data)`, version 2 is `H(public_key || script)`, and a version 3 output with an empty witness is `H(public_key || data)`. The **Spending Condition** is chosen by the **Output Version**, never by the Address, so consensus is unaffected, and tagging version 3 alone would not make Addresses version-unique. Rejected, and the property is recorded in the **Address** entry of `GLOSSARY.md`.
- **A wider parameter field.** This changes the **Output** layout, and with it the **Transaction Hash**, the **Sighash**, the **Mining Root**, the encoding and the indexer storage. Rejected as out of proportion to the goal.

## Consequences

- Parameters are untrusted funder input. A **Script** must be safe for any 32 bytes, and a payee cannot refuse funding. A payee who wants fixed parameters compares `OP_SELF_DATA` against a constant inside the script.
- One Address now identifies a script, and each funded output carries its own parameters, in the style of a contract address plus constructor arguments.
- The spender still supplies nothing but a **Signature**, and the witness stays fully committed. The conclusion in `docs/research/multisig.md` — that a version 3 output has to be created after its witness bytes are final — is unchanged.
- Fifteen call sites of `Output::to_address` change, all of them version 1.
- No wire-format change. The **Transaction Hash**, **Sighash**, **Mining Root**, address index and storage are untouched.
- It remains a consensus change. Nodes on the old rule reject spends of any new version 3 output, so a coordinated upgrade is still required; nothing already on a chain is affected.
- **Code that changes:** `helm-core/src/transaction.rs` (`new_v3`, the version 3 arm of `verify`, `TransactionError`, `to_address`) and `helm-core/src/vm/mod.rs` (`p2wsh`), plus the version 3 tests at `helm-core/src/transaction.rs:1126-1233`.
- **Docs:** `GLOSSARY.md` (**Output Data**, **Witness Output**, **Address**) and the version 3 formula in `docs/research/multisig.md`.
