# Multisig on the HELM protocol

HELM already enforces general m-of-n on-chain. Issue #47 added `OP_CHECKMULTISIG` and `MultisigPolicy`, and every node that runs the current code enforces them. This note looks for a smaller encoding that the current verifier already accepts: no new **Opcode**, no consensus rule change, and no change to the **Output** or **Input** formats.

> Update 2026-12-11: the `MultisigPolicy` helper, its CLI commands, and the
> node's multisig plan/spend endpoints were removed from this repository.
> `OP_CHECKMULTISIG` remains a VM primitive; scripts and witnesses are now
> wallet-defined. References to `MultisigPolicy` below describe the helper as
> it existed before removal.

Two encodings beat today's. A FROST(Ed25519) group key in a **Single-Key Output** is the smallest by far: 81 vsize per **Input** for any m-of-n. For an on-chain **Multisig Policy**, an *input-field layout* moves key 1 and the first **Signature** out of the **Witness** and into the **Input**'s own **Public Key** and **Signature** fields. Today those fields carry 96 unused bytes. The change saves 48 vsize on every policy **Input** and changes only wallet code. It also pins `Input.public_key`, which closes the **Transaction Hash** malleability that `docs/research/payment-channels.md` lists as gap 6. Every other idea evaluated here either needs a protocol change or makes spends larger.

| Approach | Policy visible on-chain | Bytes per policy input (vsize) | Consensus change | Status |
|---|---|---|---|---|
| Multi-input co-signing | No shared policy | 81 per participant | None | Works today; no shared custody |
| `MultisigPolicy`, current layout | Yes, version 2 | `81 + 16n + 32m` | None beyond `OP_CHECKMULTISIG` | Implemented before removal |
| **`MultisigPolicy`, input-field layout** | Yes, version 2 | `33 + 16n + 32m` | None beyond `OP_CHECKMULTISIG` | Implemented before removal; wallet-only change |
| **FROST(Ed25519) group key, version 1** | No | 81 | None | Works today with the `frost-ed25519` crate |
| Hand-written 2-of-2, version 2 | Yes | 129 | None, not even `OP_CHECKMULTISIG` | Works today; fixed 2-of-2 only |
| Merkle tree of keys or key subsets | Yes | Larger for most policies | New opcode or larger script field | Rejected |
| Only the m signing keys plus a bitmap | Yes | `33 + 16m + 32m` if it existed | New opcode or a new commitment rule | Rejected |

Every script in this note was run against `Transaction::verify` in a scratch copy of `helm-core` on 2026-12-11 (see [Probe](#probe)).

## State analysed

The analysis uses `main` at `c591465`. `OP_CHECKMULTISIG` and `MultisigPolicy` landed with issue #47 and shipped in release 0.2.1 (commits `df93b3f`, `de96de4`). The code has no activation height or version gate for the opcode. The opcode's byte value is `0x89` (`helm-core/src/vm/op.rs:51`), and the scanner decodes its two immediates (`helm-core/src/vm/scanner.rs:105-113`). A node older than #47 still treats `0x89` as the end of the script and accepts the spend without checking it (`helm-core/src/vm/scanner.rs:133`). The removed module documentation warned against using the policy on a network until every validating node enforces the opcode; the same warning applies to any wallet-defined scheme. This note treats `OP_CHECKMULTISIG` as part of the current engine and carries that warning forward.

[ADR 0009](../adr/0009-unbind-witness-output-data-from-the-address.md) is accepted and implemented (issue #55): `Output::new_v3` hashes only the public key and the witness script, and the **Output Data** is a free parameter. ADR 0010, "Keep Output and Input fields fixed-width; make only the Input Signature optional", exists only on the unmerged branch `adr/nullable-fields-tx` (commit `a66b2a9`), with status *proposed*.

## How the current code spends a Multisig Policy

### Outputs

A **Multisig Policy** output is a version 2 **Script Output**. Its **Output Data** is a script of at most 32 bytes, zero-padded, and its **Output Commitment** is `Blake2s256(pk_1 || … || pk_n)` over the sorted key list (`helm-core/src/multisig.rs:291-293`, `345-368`). The **Threshold** is not in the commitment; it is an immediate in the script. An **Output** costs 73 vsize however long its script is: version 1 byte, amount 8 bytes, data 32 bytes, commitment 32 bytes (`helm-core/src/transaction.rs:313-318`). **Script** length therefore has no effect on transaction size. The policy output is already as small as an **Output** can be.

### Script and witness

The script is `OP_SIGHASH_ALL, OP_PUSH_WITNESS`, then `n` splits at 32 bytes, then `m − 1` splits at 64 bytes, then `OP_CHECKMULTISIG m n, OP_VERIFY`. Two or more repeated splits are compressed with `OP_CLONE` (`helm-core/src/multisig.rs:345-360`, `606-620`). The longest form is 14 bytes. The **Witness** is the complete key list followed by `m` signatures in ascending **Key Index** order, with no index bytes. Its length is `32n + 64m` (`helm-core/src/multisig.rs:310-343`, `622-630`).

`OP_CHECKMULTISIG` pops `m` 64-byte signatures, `n` 32-byte keys, and a 32-byte sighash. It requires strictly ascending keys and compares their hash with the spent **Output**'s **Address**. It then walks the keys in order, so each **Signature** consumes a distinct key, and pushes the boolean result (`helm-core/src/vm/mod.rs:504-595`). The design is recorded in ADR 0003 and ADR 0006.

### Inputs

An **Input** has fixed fields: an **Output ID** (32-byte hash, 1-byte index), a 32-byte **Public Key**, and a 64-byte **Signature**. The **Witness** is the only variable-length field (`helm-core/src/transaction.rs:116-139`). Its vsize is `33 + (32 + 64 + witness)/2`, because the key, the signature, and the witness are prunable and count at half weight (`helm-core/src/transaction.rs:220-226`, `271-275`). A **Block** is limited to 1,000,000 vsize (`helm-core/src/block.rs:52`, `157-162`, `299-303`), so vsize is the cost that matters for consensus and fees.

The policy script never reads `Input.public_key` or `Input.signature`. `build_spend_inputs` fills the key with the policy's first key only because `InputBuilder::build` rejects an all-zero key, and it leaves the signature at 64 zero bytes (`helm-core/src/multisig.rs:584-604`, `helm-core/src/transaction.rs:149-156`, `193-199`). Every policy **Input** therefore carries 96 dead bytes, 48 of them counted in vsize. A 2-of-3 spend costs `33 + (96 + 224)/2 = 193` vsize per policy **Input**.

### Input selection

`prepare` takes every **UTXO** of the policy, up to 255, unless the caller pins specific inputs. `create_from_outputs` does the same with the funder's **Single-Key Outputs** (`helm-core/src/multisig.rs:398-402`, `426-428`, `487-512`). Every spend therefore sweeps the policy, and every policy **Input** carries its own full witness. The VM can only read the **Input** it is checking (`helm-core/src/vm/mod.rs:256-258`), so one input cannot reuse another's signatures. Change goes back to the policy as one 73-vsize **Output** (`helm-core/src/multisig.rs:553-565`).

### Witness bound

`MultisigPolicy::new` rejects a policy whose witness would exceed `MAX_WITNESS_SIZE`, 1,024 bytes (`helm-core/src/multisig.rs:263-270`, `helm-core/src/transaction.rs:31`). Consensus enforces that bound only for version 3 (`helm-core/src/transaction.rs:590-594`). A version 2 witness is unbounded except by the **Block** size and the one-byte `n` operand. The probe `version_2_witness_above_1024_bytes_is_accepted_by_consensus` spends a 1-of-31 output with a 1,056-byte witness, which `MultisigPolicy::new` refuses to build. The 1,024-byte limit on version 2 is a wallet rule. The "protocol bound" wording in `MultisigPolicy::new`'s documentation and the "1,024-byte witness" row of ADR 0003 overstate it.

### Wire size

The vsize figures above count raw bytes. On disk and in gossip, blocks are postcard-encoded (`helm-db/src/fs.rs:82`, `128`; `helm-db/src/indexer.rs:52`; `helm-net/src/node/mod.rs:1160`, `1225`). Every fixed field and the witness are serialised through `serialize_to_hex`, which writes a hex string (`helm-core/src/lib.rs:132-137`). Each byte therefore costs two bytes on the wire, plus a length prefix. The probe measured 262 bytes for an **Input** with an empty witness and 132 bytes for an **Output**. A saving of one witness byte saves two wire bytes. ADR 0010 states that postcard writes `[u8; N]` as N raw bytes; that is not true for these fields.

## Direction 1: use the Input's own fields (input-field layout)

The script can push `Input.public_key` with `OP_PUSH_PK` and `Input.signature` with `OP_PUSH_SIG` (`helm-core/src/vm/mod.rs:446-457`). Both fields are already paid for. If they carry key 1 and the first signature, the witness shrinks by 96 bytes, and the operand order `OP_CHECKMULTISIG` expects is still easy to build:

- **`Input.public_key` = key 1**, the smallest key in the sorted list. The current builder already sets this value (`helm-core/src/multisig.rs:591`).
- **`Input.signature` = the signature with the lowest Key Index** among the signers, whichever key that is. Signatures are ordered by **Key Index**, so the bottom signature slot always belongs to the lowest-indexed signer.
- **Witness** = keys 2..n, then signatures 2..m. Its length is `32(n − 1) + 64(m − 1)`.

For 2-of-3 the script is 13 bytes (`30 50 52 84 02 73 20 51 04 89 02 03 80`):

```text
OP_SIGHASH_ALL                 ; h
OP_PUSH_PK                     ; h pk1
OP_PUSH_WITNESS                ; h pk1 W
OP_CLONE 2 OP_SPLIT 32         ; h pk1 pk2 pk3 rest      rest = sig_b
OP_PUSH_SIG OP_SWAP            ; h pk1 pk2 pk3 sig_a sig_b
OP_CHECKMULTISIG 2 3 OP_VERIFY
```

The general form:

| Policy | Script |
|---|---|
| `m ≥ 2` | `OP_SIGHASH_ALL, OP_PUSH_PK, OP_PUSH_WITNESS`, `n − 1` splits at 32, `OP_PUSH_SIG, OP_SWAP`, `m − 2` splits at 64, `OP_CHECKMULTISIG m n, OP_VERIFY` |
| `m = 1, n ≥ 2` | `OP_SIGHASH_ALL, OP_PUSH_PK, OP_PUSH_WITNESS`, `n − 2` splits at 32, `OP_PUSH_SIG, OP_CHECKMULTISIG 1 n, OP_VERIFY` |

Splits are encoded as they are today: none, one `OP_SPLIT k`, or `OP_CLONE c OP_SPLIT k`. The longest script is 17 bytes, so every policy fits the 32-byte field. A 1-of-1 policy needs no witness, but it should be a **Single-Key Output** anyway.

### Cost

Per policy **Input**, vsize drops from `81 + 16n + 32m` to `33 + 16n + 32m`, which is 48 vsize for every shape. Raw witness bytes drop by 96, and wire bytes by 192. The probe `compact_accepts_every_signer_subset` confirmed the 48-vsize difference for 12 shapes from 1-of-1 to 7-of-10 against `MultisigPolicy`'s own spends. For 2-of-3 the policy input falls from 193 to 145 vsize, 25% smaller. A 2-of-3 transaction with one policy **Input**, a payment, and change falls from 339 to 291 vsize. With three policy inputs and one **Output**, the probe measured 652 vsize for the current layout and 508 for the input-field layout.

The same 1,024-byte wallet bound admits policies 96 bytes larger, for example 1-of-33 instead of 1-of-30, and 11-of-12 instead of 10-of-10.

### Security

- **Same checks, same keys.** `OP_CHECKMULTISIG` still hashes the full key list against the **Address** and checks each **Signature** against its own key (`helm-core/src/vm/mod.rs:556-592`). The probe `compact_rejects_bad_spends` rejects all of the following: an input key other than key 1, a zero input signature, signatures out of key order, one signer used twice, a truncated or padded witness, a single signature, and a signature by a key outside the policy.
- **Closes payment-channels gap 6.** Today `Input.public_key` is hashed into the **Transaction Hash** but never checked, so a relayer can change it and the hash of a policy spend (`helm-core/src/transaction.rs:517`, `docs/research/payment-channels.md:311`). Under the input-field layout the key list must hash to the **Address**, so any other key fails. The probe `current_layout_input_key_is_malleable_compact_is_not` shows both behaviours. `Input.signature` stays outside the **Transaction Hash** (`helm-core/src/transaction.rs:510-528`), as it is for every **Output Version**.
- **Accountability is unchanged.** Every key and every signature is still on-chain, so anyone can check which keys signed.
- **Activation is unchanged.** The script still contains `OP_CHECKMULTISIG`, so a pre-#47 node stops at `0x89` and accepts the spend without checking it.

### What changes

This was wallet code only: `MultisigPolicy::script`, `witness`, `witness_size`, and `build_spend_inputs` (since removed from `helm-core`), plus the CLI and API types that carried a signature list. The **Address** is unchanged, because it hashes only the keys. The **Output Data** is different, though, and `policy_utxos` matches outputs on their data (`helm-core/src/multisig.rs:520-530`). Outputs carrying the ADR 0006 script are no longer selected, so they must be spent before upgrading.

This direction contradicts ADR 0006's statement that `Input.public_key` and `Input.signature` are not read by a multisig spend. It is worth reopening, because the reason ADR 0006 rejected reading those fields was that the opcode read them *implicitly*. Here the script pushes them explicitly with `OP_PUSH_PK` and `OP_PUSH_SIG`, which keeps ADR 0006's principle that the script owns the operand order. It also removes the multisig motivation in ADR 0010, which assumes a policy spend carries 64 unused signature bytes. `GLOSSARY.md`'s **Witness** and **Key Index** entries describe the current layout and would need updating.

## Direction 2: a threshold key (FROST)

A group can hold one Ed25519 key and split its secret into shares. FROST(Ed25519, SHA-512) is the standardised threshold scheme for this curve, and it is meant to produce Ed25519-compliant signatures (RFC 9591, §6.1). Signing takes two rounds and a Coordinator who aggregates the shares (RFC 9591, §5). The output is a normal **Single-Key Output**, `Output::new_v1(amount, &group_pk, &data)` (`helm-core/src/transaction.rs:355-363`). The spending **Input** carries the group key and one 64-byte signature, and `p2pkh()` verifies it like any other signature (`helm-core/src/vm/mod.rs:23-39`, `474-503`).

The probe `frost_2_of_3_signature_verifies_as_version_1_spend` built a 2-of-3 key with `frost-ed25519` 3.0.0, signed a transaction **Sighash**, and passed `Transaction::verify`. `ed25519-dalek`'s `verify_strict` also accepted the signature. The input costs 81 vsize for any m and n: 112 less than the current 2-of-3 layout and 64 less than the input-field layout. When a spend has several policy inputs, all of them sign the same **Sighash All**, so one signing session produces one signature that every input reuses. Each input still pays its 81 vsize.

Trade-offs:

- **Interaction and state.** Each spend needs two rounds and a Coordinator (RFC 9591, §5). Nonces must be random and must never be used twice. Deterministic nonces allow a full key-recovery attack (RFC 9591, §1, §4.1, §5.1-5.2). An ordinary Ed25519 signature has no such state, because RFC 8032 derives its nonce from the key and the message.
- **Key generation and rogue keys.** RFC 9591 leaves key generation out of scope and gives only a trusted-dealer procedure, in which the dealer sees the secret (§1, Appendix C). `frost-core` 3.0.0 also implements a DKG whose round-1 packages carry a proof of knowledge, which is the standard defence against rogue-key contributions (`frost-core-3.0.0/src/keys/dkg.rs:81-82`). The crate requires a threshold of at least 2 (`frost-core-3.0.0/src/keys.rs:840-849`).
- **Accountability.** The aggregate signature is only `(R, z)` and does not say who signed (RFC 9591, §5.3, Appendix A). Shares from misbehaving signers can be identified during signing, but a signer who refuses to take part cannot (RFC 9591, §5.4). The policy is invisible on-chain. That helps privacy, but nobody can audit the policy from the chain.
- **Verification equation.** RFC 9591 §6.1 says verifiers MUST check the cofactored equation `[8][z]B = [8]R + [8][c]PK`. The VM calls `ed25519-dalek`'s `verify`, which recomputes `R` and compares it with the signature's `R` without the cofactor (`helm-core/src/vm/mod.rs:501`; `ed25519-dalek` 3.0.0, `VerifyingKey::raw_verify`). An honestly aggregated signature satisfies both equations, as the probe shows. The two checks differ only on crafted signatures with small-order components.

MuSig2 is not a separate option here. BIP 327 specifies it only for BIP 340 keys and signatures on secp256k1, and it is an n-of-n scheme (BIP 327, "Abstract", "Motivation"). FROST with threshold equal to n covers n-of-n with a standardised Ed25519 ciphersuite, at the same 81 vsize.

## Direction 3: fewer inputs

Each extra policy **Input** costs a full input: 193 vsize for 2-of-3 today, 145 under the input-field layout, and 81 with FROST. `prepare` sweeps every policy **UTXO** (`helm-core/src/multisig.rs:494-497`). Sweeping keeps later spends at one input, but it charges the current spend for every deposit that has arrived since the last one. A fewest-inputs selection, such as largest first, would charge only what the amount needs, and the wallet could sweep separately when block space is cheap. Pinned inputs already let a caller choose (`helm-core/src/multisig.rs:499-511`). This is wallet policy and needs no protocol change. The change **Output** costs 73 vsize and is avoided only when the inputs exactly cover the amount.

## Rejected directions

### Commit to a Merkle tree of keys or of key subsets

The idea comes from BIP 342, footnote 5: one leaf per k-of-k combination reveals only the participating keys. BIP 342 notes that this is cheaper only for small k. In HELM it fails on mechanism before it reaches cost:

- `OP_CHECKMULTISIG` pops exactly `n` keys and compares their flat hash with the **Address** (`helm-core/src/vm/mod.rs:530-575`). It cannot check a subset against a root.
- A script that checks the path itself must pick the left or right sibling at every level. The VM has only `OP_DUP`, `OP_SWAP`, and `OP_DROP` for stack access. `OP_IF` does not nest and leaves its condition on the stack when false. `OP_GREATER` rejects byte strings (`helm-core/src/vm/mod.rs:297-314`, `610-620`, `680-692`). It would also need `m` signature checks and a leaf hash in the same 32 bytes. Version 2 has no other place for code: nothing runs witness bytes as a script.
- Version 3 does run the witness as code, but the witness is the committed script (see below), so it cannot carry spend-time arguments.

It would not pay off even if it were possible. The witness would be `32m + 64m + 32⌈log₂ C(n, m)⌉`. For 2-of-3 that is 256 bytes, against 224 today and 128 under the input-field layout. It wins only when m is small and n is large; 1-of-8, for example, saves 32 witness bytes over the input-field layout.

### Put only the m signing keys and a bitmap in the witness

Keys and hashes are both 32 bytes, so a flat commitment cannot drop a non-signer's key without replacing it with something just as large. Dropping it needs either a tree, rejected above, or an opcode that checks the signing subset against a different commitment. That is a new opcode or a consensus rule change. The witness already carries no index bytes: signature order encodes the **Key Index** (`helm-core/src/vm/mod.rs:576-592`).

### Carry keys in outputs instead of the witness

`OP_OUT_DATA` and `OP_OUT_COMM` let a script read the spending transaction's **Outputs** (`helm-core/src/vm/mod.rs:388-405`). Every **Output** byte counts at full weight, though (`helm-core/src/transaction.rs:313-318`), while witness bytes count at half (`helm-core/src/transaction.rs:220-226`). Moving 64 bytes of keys into a 73-vsize output costs more than the 32 vsize they cost in the witness.

### Shorter scripts and macros

The **Output Data** is always 32 bytes, so a shorter **Script** saves nothing on-chain. Macros matter only for fitting a script into 32 bytes, and every policy already fits. `OP_CLONE` repeats a fixed expression and cannot iterate over witness items (`helm-core/src/vm/scanner.rs:82-88`). `OP_VERIFYSIG` always reads `Input.signature` and `Input.public_key` (`helm-core/src/vm/scanner.rs:121-123`). Neither adds authority or saves bytes beyond what the input-field layout already does. The probe repeats the sighash once: `OP_CHECKMULTISIG` verifies all m signatures over one pushed sighash.

### Share one witness across inputs

The VM reads only the current **Input** (`helm-core/src/vm/mod.rs:256-258`), and no opcode reads another input (`helm-core/src/vm/op.rs:25-47`). Each policy **Input** must prove its own authority.

### Use a version 3 Witness Output

A version 3 **Address** commits to the witness: `H(pk || witness)` since ADR 0009 (`Output::new_v3` in `helm-core/src/transaction.rs`). Verification runs `p2wsh()` and then the witness as code (`Transaction::verify`, version 3 arm). A signature added at spend time would change the **Address**. A spending signature also cannot exist before the **Output ID** is fixed, and the **Output ID** depends on a **Transaction Hash** that includes the witness. The only free spend-time value is `Input.signature`. Since [ADR 0012](../adr/0012-witness-script-decides-the-signature-check.md), `p2wsh()` no longer checks it: the witness decides what it signs, and a witness that starts with `OP_SIGHASH_ALL, OP_VERIFYSIG` requires a **Sighash All** signature by the committed key. A version 3 **Address** is never a key-list hash, so `OP_CHECKMULTISIG` cannot succeed there either. Shared custody of a version 3 output needs a FROST key.

### Drop the unused signature field (ADR 0010)

ADR 0010 proposes `Input.signature: Option<Signature>` so that a policy **Input** stops carrying 64 unused bytes. It changes the postcard encoding of blocks and gossip, which is a format change and out of scope here. The input-field layout puts the field to use instead and saves more: 96 raw bytes rather than 64.

### Make version 2 enforce a witness bound

This is a consensus rule change. It would cap the policy size rather than reduce spend size.

## Multi-input co-signing

A transaction can spend up to 256 distinct **UTXOs** (`helm-core/src/transaction.rs:34`, `553-558`). Every **Input** signs the same **Sighash All**, which covers every input **Output ID** and every **Output** but not the witness or the keys (`helm-core/src/transaction.rs:632-656`). The wallet already builds this shape when it signs every selected **UTXO** with one key (`helm-cli/src/main.rs:253-265`). When several participants each add their own **UTXO**, the transaction is atomic and costs 81 vsize per input. It is not shared custody: each participant can still spend their own **UTXO** elsewhere. The indexer rejects a **Block** that spends one **UTXO** twice (`helm-db/src/indexer.rs:277-292`).

## Hand-written 2-of-2 without `OP_CHECKMULTISIG`

Before #47, the only on-chain policy was a fixed 21-byte version 2 script. It uses `Input.public_key` and `Input.signature` for the first key and signature, and a 96-byte witness `sig2 || pk2` for the second. It checks `H(pk1 || pk2)` against the **Address** with `OP_CAT`, `OP_HASH_B2`, and `OP_SELF_COMM`, then verifies both signatures with `OP_VERIFYSIG` and `OP_CHECKSIG`:

```text
50 52 73 40 04 03 04 70 61 22 62 80 30 85 52 73 40 30 04 60 80   (+ 11 zero bytes)
```

The probe `hand_written_2_of_2_without_checkmultisig_still_verifies` accepted a valid spend under the current code and rejected a corrupted witness. It costs 129 vsize per input, the same as the input-field 2-of-2. It uses only opcodes that predate #47, so it is the one on-chain policy that is safe on a network where `OP_CHECKMULTISIG` is not yet enforced everywhere. It cannot generalise: the 11 spare bytes do not hold a 2-of-3. `OP_VERIFY` leaves a `U8(0)` on the stack when it succeeds (`helm-core/src/vm/scanner.rs:124-126`, `helm-core/src/vm/mod.rs:680-692`), and this script tolerates that residue. The public `Output::new_v2` hashes `pk || script` into the commitment, so only the crate-private `Output::new_v2_with_commitment` can build this output (`helm-core/src/transaction.rs:391-414`).

## Recommendation

1. **When the policy does not have to be visible on-chain, use a FROST(Ed25519) group key in a Single-Key Output.** It costs 81 vsize per input for any m-of-n, needs no activation on any node version, and hides the policy. In exchange, the group needs a Coordinator, single-use random nonces, safe key generation (a DKG with proofs of knowledge, or a trusted dealer), and accepts that the chain cannot show who signed.
2. **When the policy must be enforced and auditable on-chain, build wallet scripts with the input-field layout.** It saves 48 vsize on every policy input, which is 25% of a 2-of-3 input. It closes the `Input.public_key` malleability, keeps the same keys, checks, and **Address**, and changes no consensus code. It needs an amendment to ADR 0006, drops support for outputs with the ADR 0006 script, and the same `OP_CHECKMULTISIG` activation as today.
3. **In both cases, select the fewest policy inputs that cover the amount** instead of sweeping every **UTXO**, and consolidate separately when block space is cheap.
4. **Before every validating node enforces `OP_CHECKMULTISIG`, use only the hand-written 2-of-2 or FROST.**

### Byte-cost comparison

vsize of one policy **Input**, as computed by `Input::vsize` (`helm-core/src/transaction.rs:220-226`). Witness bytes are raw; wire bytes are about twice the raw count.

| Policy | Current layout (witness) | Input-field layout (witness) | Saving | FROST, version 1 | Hand-written 2-of-2 |
|---|---|---|---|---|---|
| 1-of-2 | 145 (128 B) | 97 (32 B) | 48 (33%) | 81 | — |
| 2-of-2 | 177 (192 B) | 129 (96 B) | 48 (27%) | 81 | 129 (96 B) |
| 1-of-3 | 161 (160 B) | 113 (64 B) | 48 (30%) | 81 | — |
| 2-of-3 | 193 (224 B) | 145 (128 B) | 48 (25%) | 81 | — |
| 3-of-3 | 225 (288 B) | 177 (192 B) | 48 (21%) | 81 | — |
| 3-of-5 | 257 (352 B) | 209 (256 B) | 48 (19%) | 81 | — |
| 5-of-5 | 321 (480 B) | 273 (384 B) | 48 (15%) | 81 | — |
| 7-of-10 | 465 (768 B) | 417 (672 B) | 48 (10%) | 81 | — |
| Formula | `81 + 16n + 32m` | `33 + 16n + 32m` | 48 | 81 | — |

Whole transaction, 2-of-3, one policy input, a payment **Output**, and a change **Output** (146 vsize of outputs): current 339, input-field 291, FROST 227. With three policy inputs: 725, 581, and 389. The policy output and the change output cost 73 vsize each in every design.

## Open questions

- **Resolved:** `MultisigPolicy` switches to the input-field layout and does not offer a second script form. `policy_utxos` selects only the new script, so outputs carrying the ADR 0006 script must be spent before upgrading.
- Should version 2 have a consensus witness bound? Today the 1,024-byte limit exists only in `MultisigPolicy::new`, which is a protocol question outside this note's scope.
- The **Address** of a policy hashes only the keys, so a 1-of-3 and a 2-of-3 over the same keys share one **Address**. A payer who holds only the **Address** cannot build the version 2 **Output** and may create an unspendable version 1 output with `Output::to_address` (`helm-core/src/multisig.rs:937-950`). Should the commitment, or the way a policy is shared, include the threshold and the script form?
- Is the cofactorless `verify` in `OP_CHECKSIG` and `OP_CHECKMULTISIG` the intended consensus rule? It matches every honest FROST signature, but RFC 9591 §6.1 specifies the cofactored check, and any second implementation of the HELM VM must reproduce dalek's exact behaviour.
- ADR 0010 should be revised now that the input-field layout is adopted. Its multisig motivation goes away, and its claim that postcard writes fixed arrays raw does not hold for fields serialised through `serialize_to_hex`.

## Probe

The probe ran in a scratch copy of the workspace at `c591465`, with `frost-ed25519` 3.0.0, `rand` 0.8, and `postcard` 1 added as dev-dependencies of `helm-core`. No consensus code changed. All eight tests passed on 2026-12-11:

- `compact_accepts_every_signer_subset`: the input-field layout for 1-of-1, 1-of-2, 2-of-2, 1-of-3, 2-of-3, 3-of-3, 2-of-4, 2-of-5, 3-of-5, 5-of-5, 1-of-10, and 7-of-10. Every signer subset is accepted, scripts are 7 to 17 bytes, and each input is exactly 48 vsize smaller than `MultisigPolicy`'s own spend.
- `compact_rejects_bad_spends`: the eight rejections listed under [Security](#security).
- `compact_multi_input_and_pinned_key`: three 2-of-3 policy inputs share one witness; 508 vsize against 652 for the current layout.
- `current_layout_input_key_is_malleable_compact_is_not`: changing `Input.public_key` changes the **Transaction Hash** and still verifies under the current layout, and fails under the input-field layout.
- `version_2_witness_above_1024_bytes_is_accepted_by_consensus`: a 1-of-31 spend with a 1,056-byte witness passes `Transaction::verify`, and `MultisigPolicy::new` rejects the same policy.
- `hand_written_2_of_2_without_checkmultisig_still_verifies`: the 21-byte script; 129 vsize.
- `frost_2_of_3_signature_verifies_as_version_1_spend`: a FROST 2-of-3 signature over the **Sighash** passes `Transaction::verify` and `verify_strict`; 81 vsize.
- `postcard_encodes_fixed_fields_as_hex_strings`: 262 bytes for an **Input** with an empty witness and 132 bytes for an **Output**.

## References

- `docs/adr/0011-multisig-reads-the-input-fields.md`: input-field layout; the reference helper that implemented it has been removed from `helm-core`.
- `helm-core/src/transaction.rs:31`, `34`: `MAX_WITNESS_SIZE`, `MAX_ALLOWED`. `116-139`: `Input`. `149-156`, `193-199`: `InputBuilder` defaults and the non-zero key check. `220-226`, `271-275`, `313-318`: vsize. `355-437`: output constructors. `510-528`: Transaction Hash. `543-616`: `verify`, including the version 3-only witness bound at `590-594`. `632-656`: Sighash.
- `helm-core/src/vm/mod.rs:23-60`: `p2pkh`, `p2wsh`. `256-258`: the VM reads only the current input. `297-314`: stack operations. `388-405`: output introspection. `446-467`: key, signature, witness, and sighash pushes. `474-503`: `OP_CHECKSIG`. `504-595`: `OP_CHECKMULTISIG`. `610-620`, `630-651`, `680-692`: `OP_GREATER`, `OP_SPLIT`, `OP_IF`.
- `helm-core/src/vm/op.rs:10-76`: opcode set. `helm-core/src/vm/scanner.rs:82-88`, `105-133`: `OP_CLONE`, `OP_CHECKMULTISIG` immediates, macros, and the unknown-byte end of script.
- `helm-core/src/block.rs:52`, `157-162`, `299-303`: block vsize limit.
- `helm-core/src/lib.rs:132-137`: `serialize_to_hex`. `helm-db/src/indexer.rs:52`, `277-292`: postcard storage and the in-block double-spend check.
- `helm-cli/src/main.rs:253-265`: multi-input signing with one key.
- `docs/adr/0003-checkmultisigverify-primitive-over-macro.md`, `docs/adr/0006-checkmultisig-stack-operands.md`, `docs/adr/0009-unbind-witness-output-data-from-the-address.md`. ADR 0010 on branch `adr/nullable-fields-tx`, commit `a66b2a9`.
- `docs/research/payment-channels.md:311`: gap 6, version 2 Transaction Hash malleability.
- `GLOSSARY.md`: **Multisig Policy**, **Threshold**, **Key Index**, **Witness**, **Script Output**, **Single-Key Output**, **Witness Output**, **Address**, **Sighash All**, **Transaction Hash**.
- RFC 9591, The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol, §1, §4.1, §5, §5.1-5.4, §6.1, Appendix A, Appendix C: https://www.rfc-editor.org/rfc/rfc9591
- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA): https://www.rfc-editor.org/rfc/rfc8032
- `frost-ed25519` and `frost-core` 3.0.0: https://docs.rs/frost-ed25519/3.0.0 and https://docs.rs/frost-core/3.0.0 (`src/keys/dkg.rs:81-82`, `src/keys.rs:840-849` in the published crate).
- `ed25519-dalek` 3.0.0, `VerifyingKey::verify` and `verify_strict`: https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html
- BIP 327, MuSig2 for BIP340-compatible Multi-Signatures: https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki
- BIP 342, Validation of Taproot Scripts, footnote 5 (alternatives to `OP_CHECKMULTISIG`): https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki
