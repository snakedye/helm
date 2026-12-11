# Multisig on the HELM protocol

HELM supports multi-signature transactions in two practical forms today, and a third form only in a constrained special case.

| Requirement | Supported today | Mechanism |
|---|---|---|
| One transaction carrying several signatures | Yes | Up to 256 inputs, one signature each, all signing one sighash |
| m-of-n control of one output | Yes, off-chain | FROST threshold signature presented as one Ed25519 signature |
| m-of-n enforced by one output on-chain | Only small fixed policies | A 32-byte version 2 script, such as the 2-of-2 script below |
| General on-chain m-of-n | No | Needs a new opcode or output version |

## The verification model gives one signature per input

An `Input` has exactly one 32-byte public key, one 64-byte signature, and an arbitrary witness byte vector (`helm-core/src/transaction.rs:116-139`). `Transaction::verify` walks the inputs, looks up each referenced UTXO, and runs a script chosen by the UTXO version (`helm-core/src/transaction.rs:516-581`). Version 1 runs the fixed P2PKH script, version 2 runs the 32-byte script stored in the output data, and version 3 runs the P2WSH script followed by the witness itself as a script.

The VM has `OP_PUSH_PK` and `OP_PUSH_SIG`, which read the current input's single key and signature, and `OP_CHECKSIG`, which verifies a stack-supplied pair (`helm-core/src/vm/mod.rs:446-503`). Before issue #47 there was no `OP_CHECKMULTISIG`, `OP_CHECKSIGADD`, or opcode that reads another input's signature (`helm-core/src/vm/op.rs:10-75`). A script can read its own witness with `OP_PUSH_WITNESS`, so extra signature material can be carried in the witness.

The sighash covers every input outpoint and every output, but not the witness, the public key, or the signature (`helm-core/src/transaction.rs:596-621`). This lets every signer sign the same digest independently once the input set and output set are fixed. The transaction hash includes the witness and public keys but excludes signatures (`helm-core/src/transaction.rs:488-513`).

## Multi-input transactions already carry several signatures

A transaction can spend up to 256 distinct UTXOs, each with its own key and signature (`helm-core/src/transaction.rs:31-34`, `helm-core/src/transaction.rs:526-531`). Every input signs the same `sighash(inputs, outputs)`. The result is one atomic transaction that fails unless every input verifies. The wallet code already builds this shape when it signs every selected UTXO with one key (`helm-cli/src/main.rs:140-153`).

For a group, each participant supplies one UTXO locked to their own key and signs the shared sighash. No participant can change the outputs after signing without invalidating every signature. The indexer rejects a block that spends the same UTXO twice (`helm-db/src/indexer.rs:255-271`), so the inputs must be distinct.

Co-signing does not create shared custody. Each participant can still spend their own UTXO in a different transaction. A transaction that spends all N UTXOs is atomic, but consensus does not require the N UTXOs to be spent together. It therefore does not produce an m-of-n policy over a single balance.

## Threshold signatures give true m-of-n with the current protocol

A group can hold one ordinary Ed25519 public key and split the corresponding secret into shares. FROST(Ed25519, SHA-512) is the standardized threshold scheme for this curve (`RFC 9591`, section 6.1). A threshold of participants cooperates to produce one 64-byte signature. RFC 9591 states that the Ed25519 ciphersuite produces signatures that an RFC 8032 compliant verifier accepts, so the existing `ed25519_dalek::Verifier::verify` call in the VM accepts the result (`helm-core/src/vm/mod.rs:494-502`). A probe with `frost-ed25519` 3.0.0 and `ed25519-dalek` 3.0.0-pre.3 produced a 2-of-3 signature that both `verify` and `verify_strict` accepted on 2026-11-28.

Operationally, the group creates a FROST key package and a group verifying key, then creates a normal version 1 output with `Output::new_v1(amount, &group_pk, &data)` (`helm-core/src/transaction.rs:355-363`). To spend, t participants run the two FROST signing rounds over the transaction sighash and the coordinator aggregates one signature. The input carries the group public key and that one signature, so no new output version, opcode, or consensus rule is involved. The `frost-ed25519` crate provides trusted-dealer and DKG key generation, signing rounds, and aggregation.

```rust
let (shares, pubkey_package) =
    frost::keys::generate_with_dealer(n, t, IdentifierList::Default, &mut rng)?;
let group_pk: [u8; 32] = pubkey_package.verifying_key().serialize()?.try_into().unwrap();
let output = Output::new_v1(amount, &group_pk, &data);

// The signers run round 1 and round 2 over the same sighash; the coordinator aggregates.
let group_sig: [u8; 64] =
    frost::aggregate(&signing_package, &signature_shares, &pubkey_package)?
        .serialize()?
        .try_into()
        .unwrap();
let mut input = Input::builder()
    .with_output_id(utxo_id)
    .with_public_key(group_pk)
    .build()
    .unwrap();
input.set_signature(group_sig);
```

The trade-offs are operational. Signing needs a coordinator and two communication rounds, nonces must never be reused, and key shares must be stored and backed up separately. The threshold policy is invisible on-chain, which is good for privacy and bad for auditability. The group key is a normal key to everyone else, so losing t shares loses the funds.

## A 2-of-2 policy fits in one version 2 output

Version 2 stores a 32-byte script in `Output.data` and an arbitrary 32-byte commitment in `Output.commitment` (`helm-core/src/transaction.rs:384-399`). The verifier runs `Output.data` as code (`helm-core/src/transaction.rs:551-554`). The commitment is not checked by the protocol for version 2; the script must check it if it is meant to lock the output. This leaves room for a small script that commits to two keys and requires two signatures.

The macro-compressed 21-byte script, padded with 11 `OP_FALSE` bytes, is the default form. It was tested against the current code in a scratch copy of `helm-core` on 2026-11-28. The probe test `probe_v2_two_of_two` accepted a valid 2-of-2 spend and rejected an invalid second signature and a wrong commitment.

```rust
// data: 21 bytes of code, then 11 OP_FALSE padding bytes.
const SCRIPT: [u8; 32] = [
    0x50,             // OP_PUSH_PK
    0x52,             // OP_PUSH_WITNESS
    0x73, 0x40,       // OP_SPLIT 64
    0x04,             // OP_SWAP
    0x03,             // OP_DROP
    0x04,             // OP_SWAP
    0x70,             // OP_CAT
    0x61,             // OP_HASH_B2
    0x22,             // OP_SELF_COMM
    0x62,             // OP_EQUAL
    0x80,             // OP_VERIFY
    0x30,             // OP_SIGHASH_ALL
    0x85,             // OP_VERIFYSIG
    0x52,             // OP_PUSH_WITNESS
    0x73, 0x40,       // OP_SPLIT 64
    0x30,             // OP_SIGHASH_ALL
    0x04,             // OP_SWAP
    0x60,             // OP_CHECKSIG
    0x80,             // OP_VERIFY
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
```

The output is version 2 with `data = SCRIPT` and `commitment = Blake2s256(pk1 || pk2)`. To spend it, the input sets `public_key = pk1`, `signature = sig1`, and `witness = sig2 || pk2`, where both signatures sign `sighash([utxo_id], outputs)`. The first block checks that the witness-held `pk2` and the input key `pk1` hash to the stored commitment. `OP_SIGHASH_ALL` followed by `OP_VERIFYSIG` verifies `sig1` immediately, and the final `OP_PUSH_WITNESS`, `OP_SPLIT 64`, `OP_SIGHASH_ALL`, `OP_SWAP`, `OP_CHECKSIG`, `OP_VERIFY` sequence verifies `sig2`. One valid signature is not enough because both checks must pass.

This construction has four limits. It only fits because the script is 21 bytes, well inside the 32-byte version 2 script field; the remaining 11 bytes cannot hold a general m-of-n parser. The core library has no constructor for a version 2 output with a caller-chosen commitment, because `Output::new_v2` computes `H(public_key || script)` (`helm-core/src/transaction.rs:391-399`). A client can construct the output through its public `Deserialize` implementation or a new constructor is needed, and the CLI only builds version 1 outputs (`helm-cli/src/main.rs:133-153`). The version 2 witness has no minimum length, and `OP_SPLIT` calls `split_at` without a bounds check (`helm-core/src/vm/mod.rs:538-552`). A spender who supplies a witness shorter than 64 bytes panics the validator. A probe test against the current code reproduced this with `mid > len` at `src/vm/mod.rs:542`. This must be fixed before any such script is deployed.

The scanner expands `OP_VERIFY` into `OP_FALSE, OP_EQUAL, OP_IF, OP_ERR, OP_ENDIF` (`helm-core/src/vm/scanner.rs:115-117`). When the check succeeds, `Op::If` recurses with the pre-pop stack, so the tested value and the pushed zero remain on the stack (`helm-core/src/vm/mod.rs:583-596`). The default script tolerates this residue: the `OP_VERIFY` checks are last, and the residue from `OP_VERIFYSIG` sits below the second signature check. Scripts that continue after `OP_VERIFY` must not assume an empty stack.

## Macro compression and its limit

The default script above is the macro-compressed form of a 27-byte equivalent. The uncompressed version checks the input signature with four bytes, `OP_PUSH_SIG, OP_SIGHASH_ALL, OP_PUSH_PK, OP_CHECKSIG`, and combines the two signature results with `OP_ADD, OP_PUSH_BYTE 1, OP_GREATER, OP_VERIFY`. Replacing the input check with `OP_SIGHASH_ALL, OP_VERIFYSIG` and dropping the combine step saves six bytes. The scanner expands `OP_VERIFYSIG` into `OP_PUSH_SIG, OP_SWAP, OP_PUSH_PK, OP_CHECKSIG, OP_VERIFY` (`helm-core/src/vm/scanner.rs:112-114`). The comment on the opcode in `op.rs:70` says the macro includes `OP_SIGHASH_ALL`, but the scanner implements `OP_SWAP`; the scanner is the code that runs.

The other macros do not save much in this script. `OP_VERIFY` is already a one-byte macro for five ops (`helm-core/src/vm/scanner.rs:115-117`). `OP_CLONE` repeats the next decoded expression N times and costs two bytes plus that expression (`helm-core/src/vm/scanner.rs:82-88`); repeating a one-byte op saves one byte only at four or more copies, and repeating a two-byte `OP_SPLIT 32` saves two bytes only at three or more copies. For example, `OP_CLONE 3 OP_SPLIT 32` is four encoded bytes and expands to three splits, but it still leaves the keys in stack order. The repeated `OP_PUSH_WITNESS, OP_SPLIT 64` sequence appears twice, so grouping it with `OP_PRAGMA` and cloning costs seven bytes instead of six. `OP_PRAGMA` alone adds two bytes and compresses nothing (`helm-core/src/vm/scanner.rs:118-121`).

Macros are expanded before execution, so they change encoded size, not runtime semantics. `OP_VERIFYSIG` still runs five ops, and it always reads `Input.signature` and `Input.public_key`, so it compresses only the input key's check, not a witness signature. `OP_CLONE 2 OP_VERIFYSIG` is three bytes and expands to two checks of the same input key and signature, so it adds no authority. `OP_CLONE` repeats a fixed expression; it cannot iterate over witness items, vary operands, or implement an m-of-n loop. The only input signature is still the one in `Input.signature`, and the VM still has no random access to stack values. The 11 spare bytes do not admit a general 2-of-3. The smallest 2-of-3 layout I built required 33 bytes and still needed stack reordering that the VM does not provide, because checking one witness signature against two candidate keys leaves the first result between the signature and the second key.

## Version 3 cannot carry signatures added after output creation

Version 3 commits to the witness itself. `Output::new_v3` computes the commitment as `H(public_key || witness_script)` (`helm-core/src/transaction.rs:409-422`), and verification runs the P2WSH script and then the witness as code (`helm-core/src/transaction.rs:555-561`). The witness is both the script and the committed value, so adding a signature to the witness changes the commitment. [ADR 0009](../adr/0009-unbind-witness-output-data-from-the-address.md) removed the output data from the commitment; the witness itself is still committed.

A UTXO therefore has to be created after its witness bytes are final. A spending signature over the transaction sighash cannot exist before the UTXO outpoint is fixed, because the outpoint includes the creating transaction hash, which includes the witness. The only escape is to sign `OP_SIGHASH_OUT` over a fixed set of outputs and embed the signatures in the witness at creation. That produces a pre-signed transaction with fixed outputs, not a general m-of-n spending condition. Version 3 scripts can still use the input's single signature, and can embed fixed keys or data, but they have no second variable signature to verify.

## General on-chain m-of-n needs a protocol change

The VM can run several `OP_CHECKSIG` operations in sequence when the keys and signatures are on the stack. The blockers are the 32-byte version 2 script field and the one-signature input model. A general solution needs one of two changes.

One change is a new opcode and an input-level carrier for multiple signatures, for example `OP_CHECKMULTISIG` that reads a signature vector from the witness, plus a length-prefixed witness layout. The other change is a new output version that separates the committed script hash from the witness arguments, in the style of P2SH with a witness: the output commits to `H(script)`, the input supplies `script || signatures`, and the verifier hashes and runs the script with the signatures as stack arguments.

Neither exists today. A new output version is unspendable on old nodes; they reject the spend through the `_ => InvalidVersion` arm (`helm-core/src/transaction.rs:562`), so it can be introduced as a hard fork. A new opcode is harder: the scanner treats an unknown byte as the end of the script (`helm-core/src/vm/scanner.rs:123-124`), so old nodes stop executing instead of rejecting the transaction. Adding opcodes safely also requires a scanner change that rejects unknown bytes.

The whitepaper's statement that the VM enables multisig (`WHITEPAPER.md:54`) is true only in the co-signing and threshold-signature senses. It is not true for arbitrary m-of-n enforced by one output.

## Deployment note for `OP_CHECKMULTISIG` (issue #47)

Issue #47 implements the general on-chain option as `OP_CHECKMULTISIG` with immediate `m` and `n` operands, plus the public `MultisigPolicy` helper in `helm-core/src/multisig.rs`. It is a consensus change even though it fits the existing version 2 script field.

Activation is a prerequisite, not part of this implementation. Until a coordinated upgrade makes every validating node run the new opcode, old nodes treat its byte as the end of the script (`helm-core/src/vm/scanner.rs`) and accept the spend without verifying the key commitment or signatures. Deploying an output that uses the opcode before activation therefore risks a consensus split: upgraded nodes reject spends that old nodes accept. Node operators and wallet developers must not create such outputs on a live network until activation is scheduled and enforced. Unknown-opcode fail-closed behavior remains a separate prerequisite.

The opcode is a stack primitive. Its script supplies the operands: the stack, from bottom to top, is `sighash, pk_1..pk_n, sig_1..sig_m`, and the opcode pushes a boolean. `MultisigPolicy` builds a script that pushes the witness (the complete key list followed by the signatures) and splits it into those operands. Keys must be strictly ascending, signatures must follow key order, and the key list must still hash to the output commitment. `Input.public_key` and `Input.signature` are not read by a multisig spend.

## Recommendation

For a transaction that needs several parties to sign the same payment, use multiple inputs. It needs no protocol change, each signature commits to the same outputs, and the transaction is atomic.

For a shared balance with an m-of-n policy, use FROST(Ed25519) and a version 1 output. It is the only approach that supports arbitrary thresholds with the current consensus rules, and the chain sees a normal single-key output.

For a 2-of-2 on-chain policy, the version 2 script above works, but it needs a custom output constructor, a bounds-check fix in `OP_SPLIT`, and tests that cover short witnesses, wrong keys, and signature malleability. Do not deploy it on a node that validates untrusted transactions until the split panic is fixed.

## References

- `helm-core/src/transaction.rs:116-139`: `Input` structure with one public key, one signature, and a witness.
- `helm-core/src/transaction.rs:516-581`: per-input verification and version dispatch.
- `helm-core/src/transaction.rs:596-621`: sighash over input outpoints and outputs.
- `helm-core/src/transaction.rs:488-513`: transaction hash includes witness and public keys, excludes signatures.
- `helm-core/src/transaction.rs:355-363`, `384-399`, `409-422`: version 1, 2, and 3 output constructors.
- `helm-core/src/vm/mod.rs:22-60`: P2PKH, P2WSH, and signature-check scripts.
- `helm-core/src/vm/mod.rs:446-503`: `OP_PUSH_PK`, `OP_PUSH_SIG`, `OP_CHECKSIG`.
- `helm-core/src/vm/mod.rs:538-552`: `OP_SPLIT` without a bounds check.
- `helm-core/src/vm/mod.rs:583-596`: `OP_IF` stack behavior behind the `OP_VERIFY` residue.
- `helm-core/src/vm/op.rs:10-75`: opcode set, with no multisig opcode.
- `helm-core/src/vm/scanner.rs:82-88`: `OP_CLONE` expansion.
- `helm-core/src/vm/scanner.rs:112-121`: `OP_VERIFYSIG`, `OP_VERIFY`, and `OP_PRAGMA` expansion.
- `helm-db/src/indexer.rs:255-271`: double-spend rejection inside a block.
- `helm-cli/src/main.rs:140-153`: multi-input signing with one key.
- RFC 9591, The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol, section 6.1: https://www.rfc-editor.org/rfc/rfc9591
- `frost-ed25519` crate, FROST(Ed25519, SHA-512): https://docs.rs/frost-ed25519
