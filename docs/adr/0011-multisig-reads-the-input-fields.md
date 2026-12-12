# Multisig spends read the Input's Public Key and Signature fields

A **Multisig Policy** spend takes key 1 from `Input.public_key` and the **Signature** of the lowest-**Key Index** signer from `Input.signature`. The **Witness** carries only keys 2..n and **Signatures** 2..m. This binds a field that is currently malleable, moves 96 bytes out of every policy **Input**'s **Witness**, and needs no protocol change.

## Status

accepted

The reference `MultisigPolicy` implementation of this layout was later removed
from `helm-core`. The script form remains available to wallets that want it;
core provides no policy helper or transaction workflow.

## Context

ADR 0006 made `OP_CHECKMULTISIG` a stack primitive and left `Input.public_key` and `Input.signature` unread by a multisig spend. Both fields are fixed width and always encoded, so each policy **Input** carries 96 bytes the script ignores. `build_spend_inputs` fills the key with key 1 only because the builder rejects an all-zero key (`helm-core/src/multisig.rs:589-591`).

ADR 0006 says that key "has no consensus effect". That is true for validity, but the **Transaction Hash** covers `Input.public_key` (`helm-core/src/transaction.rs:517`). Anyone relaying a policy spend can replace the key with any non-zero 32 bytes, and the spend still verifies under a different **Transaction Hash**. That breaks pre-signed children of the spend; gap 6 in `docs/research/payment-channels.md` describes the same issue.

The script engine already has `OP_PUSH_PK` and `OP_PUSH_SIG`, so a script can read both fields with no consensus change.

## Decision

- The policy script pushes `OP_PUSH_PK` as key 1, ahead of the keys split from the **Witness**. `OP_CHECKMULTISIG` hashes it into the key commitment, so a changed `Input.public_key` fails the **Address** check.
- `Input.signature` holds the **Signature** of the signer with the lowest **Key Index**. The script pushes it with `OP_PUSH_SIG` and moves it under the rest with `OP_SWAP` before the remaining **Signatures** are split, which keeps the ascending key order `OP_CHECKMULTISIG` requires for any m.
- The **Witness** is keys 2..n followed by **Signatures** 2..m: `32(n−1) + 64(m−1)` bytes.
- The script has three forms. `split(k, i)` is `k` copies of `OP_SPLIT i`, compressed with `OP_CLONE` as today:

  | Shape | Script | Witness |
  |---|---|---|
  | m ≥ 2 | `OP_SIGHASH_ALL OP_PUSH_PK OP_PUSH_WITNESS split(n−1, 32) OP_PUSH_SIG OP_SWAP split(m−2, 64) OP_CHECKMULTISIG m n OP_VERIFY` | keys 2..n, sigs 2..m |
  | m = 1, n ≥ 2 | `OP_SIGHASH_ALL OP_PUSH_PK OP_PUSH_WITNESS split(n−2, 32) OP_PUSH_SIG OP_CHECKMULTISIG 1 n OP_VERIFY` | keys 2..n |
  | 1-of-1 | `OP_SIGHASH_ALL OP_PUSH_PK OP_PUSH_SIG OP_CHECKMULTISIG 1 1 OP_VERIFY` | empty |

  For 2-of-3 the script is `OP_SIGHASH_ALL OP_PUSH_PK OP_PUSH_WITNESS OP_CLONE 2 OP_SPLIT 32 OP_PUSH_SIG OP_SWAP OP_CHECKMULTISIG 2 3 OP_VERIFY` (13 bytes) and the **Witness** is `pk2 ‖ pk3 ‖ sig2` (128 bytes, was 224). Every script fits in 17 bytes.
- The **Address** stays `Blake2s256(pk_1 ‖ … ‖ pk_n)`. The **Output Data** changes, because it holds the script.

## Considered options

- **Keep ADR 0006's layout and pin `Input.public_key` with an extra check.** This fixes the malleability, but it costs script bytes and leaves the 96 bytes unused. Rejected.
- **Make the fields optional in the encoding.** This is the approach of ADR 0010 on `adr/nullable-fields-tx`. It changes the wire format, still leaves the key unbound, and saves less. Rejected for multisig.
- **FROST threshold key in a version 1 output.** At 81 vsize per input this is smaller, but it hides the policy and the signer set on-chain and needs interactive signing. It complements this layout rather than replacing it; see `docs/research/multisig.md`.

## Consequences

- Each policy **Input** is 48 vsize smaller (96 **Witness** bytes) for every m-of-n. A 2-of-3 spend with a payment and change goes from 339 to 291 vsize.
- `Input.public_key` is bound by the **Address**, so a relayer can no longer change a policy spend's **Transaction Hash**.
- **Signatures** are outside the **Transaction Hash**, so a 1-of-n spend's hash is known before signing and is the same whichever key signs. For m ≥ 2, **Signatures** 2..m are still in the **Witness**, so the hash depends on which signers took part.
- The placeholder key in `build_spend_inputs` goes away. `MultisigPolicy::witness` returns the first **Signature** separately from the **Witness** bytes.
- Old and new policy outputs share an **Address** but have different **Output Data**. `policy_utxos` matches outputs by their script, so outputs carrying the ADR 0006 script are no longer selected. Spend or migrate them before upgrading.
- `witness_size` shrinks, so the wallet's 1,024-byte bound in `MultisigPolicy::new` admits larger policies than before. Consensus does not bound a version 2 **Witness**.
- This supersedes the last bullet of ADR 0006's decision. ADR 0006's other decisions and the activation hazard for `OP_CHECKMULTISIG` are unchanged.
- **Evidence:** scratch tests outside the repo ran against `Transaction::verify`. They accepted every signer subset for 1-of-1 through 7-of-10, rejected bad spends (wrong input key, signatures out of order, a repeated signer, truncated or padded witnesses, an outside signer), and showed the current layout's key is malleable while the new layout's is not.
- **Code that changes:** `helm-core/src/multisig.rs` (`script`, `witness`, `witness_size`, `build_spend_inputs`, `policy_utxos`, the module docs, and tests).
- **Docs:** `GLOSSARY.md` (**Witness**), ADR 0006, and `docs/research/multisig.md`.
