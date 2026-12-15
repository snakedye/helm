# Mining Sponsorship Guide

Mining sponsorship lets a sponsor fund a Version 2 Script Output that a miner
includes as an ordinary Input of the Mining Transaction. The Script restricts
one choice of the successor Block while leaving the rest of the template free.
Sponsorship is optional; omitting all offers mines a normal no-offer Block.

The miner only builds a Block when the Mempool is non-empty under the default
`HELM_MINING_LAZY=true` setting. Use `HELM_MINING_LAZY=false` when you want a
local miner to produce Blocks from an empty Mempool for sponsorship or
no-offer experiments.

## Output shapes

An offer is a funded **Version 2 Script Output**. Its `data` field is the
32-byte Script and its `commitment` is the value the Script reads through
`OP_SELF_COMM`.

### Exact-Mask offer

Script (`data`), 11 bytes padded with 21 `OP_FALSE` bytes to 32 bytes:

```text
00 28 00 62 80 00 24 22 62 80 81 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00
```

Hex:

```text
0028006280002422628081000000000000000000000000000000000000000000
```

Semantics: `OP_FALSE OP_OUT_VERSION OP_FALSE OP_EQUAL OP_VERIFY OP_FALSE
OP_OUT_DATA OP_SELF_COMM OP_EQUAL OP_VERIFY OP_RETURN`.

Set `commitment` to the requested 32-byte successor Mask. The Script requires
successor Output 0 to have Version 0 and its `data` (the successor Mask) to
equal this commitment. Any equal-Difficulty Mask with a different bit pattern
is rejected by the Script; Mask bounds remain enforced by consensus admission.

Example requested Mask (Difficulty 4):

```text
0f00000000000000000000000000000000000000000000000000000000000000
```

### Pool-balance offer

Script (`data`), 12 bytes padded with 20 `OP_FALSE` bytes to 32 bytes:

```text
0028006280002322766280810000000000000000000000000000000000000000
```

Semantics: `OP_FALSE OP_OUT_VERSION OP_FALSE OP_EQUAL OP_VERIFY OP_FALSE
OP_OUT_AMT OP_SELF_COMM OP_READ_U64 OP_EQUAL OP_VERIFY OP_RETURN`.

Set `commitment` to `requested_pool_amount: u64 big-endian || 24 zero bytes`.
For the published 950,000 example:

```text
00000000000e7ef0000000000000000000000000000000000000000000000000
```

The Script requires successor Output 0 to have Version 0 and amount equal to
the committed pool amount. It allows any successor Mask that passes consensus
bounds. A 7-unit offer with commitment 950,000 accepts successor pool 950,000
and rejects 949,999, 950,001, a Version 1 Output 0, or a wrong commitment.

## Funding and using an offer

1. Fund an ordinary wallet transaction whose recipient Output has:
   - Version `2`
   - amount = sponsorship value in base units
   - `data` = the exact Script hex above
   - `commitment` = the requested Mask hex or committed pool amount hex
2. Submit the funding transaction through `POST /transactions` and wait until
   it is confirmed so the offer is a canonical UTXO at the parent Tip.
3. Configure the miner with the offer outpoint(s):

```bash
HELM_MINING_SPONSOR_OUTPUTS=<tx_hash>:<output_index>
```

Multiple offers are comma-separated. The miner includes compatible offers as
prebuilt ordinary Inputs of the Mining Transaction. Their values contribute to
the ordinary-input total `A` in Mint Pool conservation.

4. Set the successor Mask and pool draw policy:

```bash
HELM_MINING_NEXT_MASK=0f00000000000000000000000000000000000000000000000000000000000000 \
HELM_MINING_POOL_DRAW=max \
HELM_MINING_SPONSOR_OUTPUTS=<tx_hash>:<output_index> \
HELM_MINING_LAZY=false
```

The default payout pays the conservation remainder to the node key (or emits
no payout when the remainder is zero, such as `HELM_MINING_POOL_DRAW=none`).
To direct payouts explicitly, set `HELM_MINING_PAYOUTS` to a JSON list of
ordinary Outputs whose total equals the conservation remainder. If the list
total does not satisfy conservation, template preparation rejects the
iteration.

## No-offer miner configuration

Omit `HELM_MINING_SPONSOR_OUTPUTS` (or leave it empty). No sponsor Input is
offered and the default payout pays the remainder to the node key:

```bash
HELM_MINING_NEXT_MASK=0f00000000000000000000000000000000000000000000000000000000000000 \
HELM_MINING_POOL_DRAW=max \
HELM_MINING_LAZY=false
```

`HELM_MINING_NEXT_MASK` omitted inherits the parent LUTXO Mask.
`HELM_MINING_POOL_DRAW` accepts `max` (default), `none`, `75pct`, `50pct`, or a
literal `u64`. `none` draws nothing and returns validated Fees and ordinary
Input value to the Mint Pool rather than paying them to the miner.
`HELM_MINING_LAZY=false` makes the loop mine even when the Mempool is empty;
the default `true` only mines when a Mempool transaction is available. A
sponsorship offer is a canonical UTXO, so claiming one with an otherwise empty
Mempool requires `HELM_MINING_LAZY=false`.

## Offer behavior

- **Compatible offers**: an exact-Mask offer and a pool-balance offer can be
  satisfied by the same template when the successor Mask and pool amount match
  both. Both Inputs pass validation together.
- **Conflicting offers**: an offer whose Script fails against the selected
  template is omitted. The node mining loop filters sponsor offers
  individually so compatible offers remain included and incompatible offers
  are skipped rather than creating an invalid Block.
- **Unclaimed offers**: if no Block spends the offer outpoint, it remains an
  unspent canonical UTXO and can be offered again. Offers are opt-in Inputs;
  they are never automatically swept.
- **Bounds-invalid requests**: the miner must still choose a successor Mask
  within the profile's `max_difficulty` and `max_increase`; a sponsor request
  outside those bounds fails template preparation with `MaskBounds`.

## Template API

Controllers and tests can build the same templates directly with
`helm_core::miner`:

```rust
let prepared = prepare_mining_template(&view, &profile, &secret_key, request)?;
let nonce = find_template_nonce(&prepared, start..end).ok_or("no nonce")?;
let block = finalize_template_block(prepared, nonce, &current_parent)?;
```

`prepare_mining_template` validates the complete Mining Transaction before
search. A prebuilt Input whose condition contains `OP_SIGHASH_ALL`,
`OP_SIGHASH_OUT`, or `OP_OUT_COMM` is rejected with
`TemplateError::NonceDependentSignature`, including a Version 1 P2PKH prebuilt
Input; provide miner-owned ordinary Inputs with matching keys in
`extra_signing_keys` so they are re-signed after Nonce selection.
`finalize_template_block` rejects a stale parent or unsolved Nonce, writes the
Nonce into Output 0, re-signs, revalidates against the parent snapshot, and
returns a complete Block for independent node admission.
