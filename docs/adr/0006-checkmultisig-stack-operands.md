# Checkmultisig takes its operands from the stack

`OP_CHECKMULTISIG m n` is a stack primitive. The script supplies the `n` **Public Keys** and `m` **Signatures** as ordinary stack items instead of the opcode reading `Input.public_key` and `Input.witness` implicitly. The opcode still binds the key list to the spent **Output**'s **Commitment**, verifies the signatures, and pushes a boolean.

## Status

accepted

The reference `MultisigPolicy` helper described below was later removed from
`helm-core`. The script and witness layout are left to spenders; the opcode and
its stack semantics are unchanged.

## Context

ADR 0003 introduced `OP_CHECKMULTISIGVERIFY` as a VM execution primitive that read key 1 from `Input.public_key`, keys 2..=n from `Input.witness`, and indexed signature entries from the rest of the witness. It verified the key commitment and the signatures and did not push a result.

That design hides three things inside the opcode:

- the source of the key list (`Input.public_key` plus part of the witness),
- the witness layout (keys first, then one index byte per signature), and
- the result (verification failure is an `ExecError`, not a value the script can use).

Script authors cannot reorder, subset, or otherwise arrange the keys themselves, and the opcode's behaviour depends on an `Input` field that has no meaning for a script spend.

## Decision

- Rename the operation to `OP_CHECKMULTISIG m n`. The byte value stays `0x89`; only the name and semantics change.
- On entry the stack, from bottom to top, is `sighash, pk_1..pk_n, sig_1..sig_m`.
- The opcode pops `m` signatures, then `n` public keys, then the 32-byte sighash. Every key must be 32 bytes and every signature 64 bytes.
- Keys must be strictly ascending and duplicate-free. This preserves the rule that one signer cannot satisfy more than one signature slot.
- Signatures must appear in ascending key order. Verification walks the key list in order, so each signature consumes a distinct key.
- The key list must hash to the spent **Output**'s **Commitment**, exactly as ADR 0003 required.
- On success the opcode pushes `1`; on a failed commitment or signature it pushes `0`. Malformed operand sizes, invalid `m`/`n`, and non-ascending keys are execution errors.
- A wallet-side multisig script encodes `OP_SIGHASH_ALL, OP_PUSH_WITNESS`, `n` splits at 32 bytes, `m - 1` splits at 64 bytes, `OP_CHECKMULTISIG m n, OP_VERIFY`. It compresses repeated splits with `OP_CLONE`. The witness is the complete key list followed by the signatures, without index bytes. Core provides no canonical policy helper: the scheme is up to spenders.
- `Input.public_key` and `Input.signature` are not read by a multisig spend. The builder still requires a non-zero public key, so the helper keeps setting the first policy key; it has no consensus effect. *Superseded by ADR 0011: the policy script now reads both fields. The key covered by the **Transaction Hash** is bound by the **Address**, so a relayer can no longer change it.*

## Considered options

- **Stack operands.** Chosen. The script owns the operand order, the opcode is a pure stack operation, and the boolean result composes with `OP_VERIFY` or other checks.
- **Keep reading `Input.public_key` and the witness** (ADR 0003). Rejected because the script cannot control the key list and the opcode depends on an input field that has no meaning for scripts.
- **Read keys from the stack but signatures from the witness.** Rejected because it still hides the signature layout in the opcode. The caller must already supply the signatures in a witness, so it can just as well push them as operands.

## Consequences

- A multisig spend's witness carries every key, including the first one the old encoding took from `Input.public_key`.
- The script is larger than four bytes but still fits the 32-byte version 2 script field for every policy the witness bound permits, because `OP_CLONE` keeps repeated splits at a flat four bytes.
- Scripts that call `OP_CHECKMULTISIG` must follow it with `OP_VERIFY` (or consume the boolean another way), since the opcode now returns a value instead of failing in place.
- `OP_SPLIT` now returns an execution error when its index exceeds the value length. The derived script and hostile witnesses both rely on that check.
- The activation hazard from ADR 0003 is unchanged: old nodes treat `0x89` as the end of the script until a coordinated upgrade enforces it.
