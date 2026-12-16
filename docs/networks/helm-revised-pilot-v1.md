# HELM Revised Pilot Network `helm-revised-pilot-v1`

This document publishes the consensus parameters, pinned Genesis, network
identity, Reward Curve, script-visible supply semantics, and target experiment
workload for the pilot network. Select `NetworkProfile::pilot()` in `src/main.rs`
and rebuild `helm` to run this profile.
[Pilot definition](../../helm-core/src/network.rs) · [Node startup](../../src/main.rs)

## Profile parameters

```json
{
  "initial_supply": 1000000,
  "initial_mask": "0f00000000000000000000000000000000000000000000000000000000000000",
  "max_difficulty": 16,
  "max_increase": 2,
  "reward_cap": 100000,
  "reward_num": 61,
  "reward_den": 64,
  "descendant_block_version": 1,
  "supply_semantics": "outside_mint_pool"
}
```

This JSON records the parameters defined in Rust. Validation requires:

- `initial_supply > 0`.
- `initial_mask` is exactly 32 hex-decoded bytes.
- `mask_difficulty(initial_mask) <= max_difficulty` and
  `max_difficulty <= 256` (the pilot initial Mask has Difficulty 4).
- `max_increase <= max_difficulty` and `max_increase <= 256`.
- `reward_cap > 0` and `0 < reward_num < reward_den`.
- `descendant_block_version == 1`.
- `supply_semantics` is the fixed profile marker `"outside_mint_pool"`.
- The stored `genesis_hash` and `network_id` match the derived values.

## Reward Curve

For Difficulty `d`:

```text
gap_0 = reward_cap
gap_{d+1} = floor(gap_d * reward_num / reward_den)
R(d) = reward_cap - gap_d
```

`R(0) = 0`; issuance rises strictly until reaching the cap. Pilot values:

| d | 0 | 1 | 2 | 4 | 8 | 12 | 16 | 24 | 32 | 48 | 64 | 128 | 188 | 256 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `R(d)` | 0 | 4688 | 9156 | 17474 | 31896 | 43798 | 53620 | 68415 | 78490 | 90027 | 95380 | 99797 | 100000 | 100000 |

The pilot reaches `100000` at Difficulty 188 and stays capped through 256.

## Genesis and network identity

The pinned Genesis Block is:

- `version = 1`, `prev_block_hash = 32 zero bytes`.
- One zero-input Transaction with one Version 0 Output.
- Output fields: `amount = 1_000_000`, `data = initial_mask`,
  `commitment = 32 zero bytes` (zero Nonce).

Published vectors:

- Genesis Transaction Hash:
  `ec641ac1d33c6e76a9fbaa21954ef0760531e46db93cc116e80f5d4e79efeaf6`
- Genesis Block Header hash (`genesis_hash`):
  `a8d58ddd62444c14a036b3a1d33d97b4f7e82f6abb808835905ccbf51aa36afc`
- Derived `network_id` (version 2 encoding):
  `c3658bd0684dac6d3d837d8bca0ad2f4143d0b7348a1bce30b0cec59644d2a47`

Genesis metadata: Height 0, Cumulative Work 0, work credit 0, solved
Difficulty 0, announced successor Difficulty `mask_difficulty(initial_mask) = 4`,
Locked Supply 1,000,000, outside pool 0, historical Available Supply 0.

Canonical profile bytes are:

```text
domain = UTF-8 "helm.revised.network-profile.v2" (no length prefix)
initial_supply: u64 big-endian
initial_mask: 32 bytes
max_difficulty: u16 big-endian
max_increase: u16 big-endian
reward_cap: u64 big-endian
reward_num: u16 big-endian
reward_den: u16 big-endian
descendant_block_version: u8 = 1
supply_semantics marker: u8 = 1 (outside_mint_pool)
genesis_hash: 32 bytes
```

`network_id = Blake2s256(canonical_bytes())`. Every consensus parameter and the
derived Genesis hash are bound into the identity, so alternate curves,
ceilings, or increase bounds get a distinct `network_id` even when they share
the same Genesis. `NetworkProfile::network_id()` computes the identity on demand.
`NetworkProfile::verify_profile` validates the parameter bounds and checks the
pinned Genesis hash.

Version 2 of the profile encoding changes the Network Identity while
preserving the Genesis Block. Start with fresh storage and use the same
encoding on all peers.

## Cumulative Work encoding and storage

Exact `CumulativeWork` stores normalized little-endian `u64` limbs, with zero
represented by an empty limb list. Arithmetic supports adding `2^d` for every
allowed Difficulty `0..=256` and exact checked subtraction. Ordering is exact
numeric comparison. Serde, peer announcements, and client serialization encode
the canonical lowercase decimal string; `to_be_bytes` produces minimal
big-endian bytes with zero as the empty byte string, and `from_be_bytes`
accepts canonical or zero-padded input.

Genesis has `work_credit = 0` and `cumulative_work = 0`. Each validated
descendant credits exactly `2^d`, where `d` is the Difficulty of the Mask it
solved, and adds that credit to its parent branch's cumulative work.

Revised storage records exact `CumulativeWork` in the v2 metadata table
(`block_index_v2`) and stores `schema_version` 3 and `network_id` in the
recovery table. Startup creates that
identity on fresh paths and resumes only matching revised storage. Legacy v1
storage, storage with a mismatched profile identity, and storage with an
unsupported or mismatched schema fail with `storage_profile_mismatch` and
fresh-path guidance without modifying existing data. There is no legacy v1
metadata codec, legacy storage branch, or pruned-startup fallback in the node
runtime.

## LUTXO placement and covenant

Output Version 0 is reserved exclusively for the LUTXO transition. In every
non-Genesis Block, only `tx[0].inputs[0]` may spend the parent's live LUTXO and
only `tx[0].outputs[0]` may create the successor Version 0 Output. The LUTXO
Input is authorized by the fixed four-byte covenant `00 29 30 85` (`OP_FALSE
OP_LOCK_VERSION OP_SIGHASH_ALL OP_VERIFYSIG`) and a Sighash All signature
verified against the Input's Public Key. Every other Input and Output in the
Block is ordinary; historical LUTXOs, misplaced Version 0 spends/outputs, and
Version 0 use in standalone transaction, RPC preflight, or Mempool validation
are rejected. Ordinary validation rejects every Version 0 spend or creation,
including a transaction matching the Tip LUTXO; the Tip-based mining exemption
is removed.

## Accounting and script-visible supply

The revised profile tracks three distinct quantities:

- **Locked Supply `S`**: the amount held by the current LUTXO (the live Mint
  Pool).
- **Value outside the Mint Pool `O`**: `initial_supply - S`. This is the
  present value outside the pool and is what `OP_PUSH_SUPPLY` and
  `OP_SELF_SUPPLY` expose.
- **Historical Available Supply**: cumulative net issuance
  `sum over Blocks max(0, S - S')` from Genesis. It can exceed the initial
  supply when Fees or ordinary inputs replenish the pool and value is released
  again. It is never exposed by the supply opcodes.

`OP_PUSH_HEIGHT` and `OP_PUSH_SUPPLY` read the validation context Block (the
candidate parent during candidate Block validation; the canonical Tip for
standalone/Mempool validation). `OP_SELF_HEIGHT` and `OP_SELF_SUPPLY` read the
Block that created the spent Output on the same branch. Supply opcodes always
use this branch-relative semantics; there is no fallback to a historical
supply counter.

Recycling example (initial supply 1,000,000):

| Event | Locked Supply S | Outside pool | Historical Available Supply | Net issuance | Net replenishment |
|---|---:|---:|---:|---:|---:|
| Genesis | 1,000,000 | 0 | 0 | 0 | 0 |
| Release 10,000 | 990,000 | 10,000 | 10,000 | 10,000 | 0 |
| Release 40,000 | 950,000 | 50,000 | 50,000 | 40,000 | 0 |
| Return 5,000 Fees | 955,000 | 45,000 | 50,000 | 0 | 5,000 |
| Contribute 15,000 ordinary Inputs | 970,000 | 30,000 | 50,000 | 0 | 15,000 |
| Release 20,000 | 950,000 | 50,000 | 70,000 | 20,000 | 0 |

At the final Tip, `OP_PUSH_SUPPLY` reads `50000`, while historical Available
Supply is `70000`. The recycling event therefore cannot be confused with fresh
issuance by a Script.

## Target workload and pacing assumptions

- 2–4 local loopback nodes, 60 logical-second pilot runs, 3 seeded repetitions
  with distinct recorded seeds.
- Aggregate logical attempt rate: 4096 attempts/sec baseline.
- After a 90% hash-rate drop: ~410 attempts/sec.
- Expected logical block time `2^d / rate`: at pilot ceiling `d = 16`, about
  16 s at baseline and about 160 s after the drop.
- Pilot Difficulty ceiling 16; starting Mask Difficulty 4; maximum per-Block
  increase 2; masks allow decreases down to Difficulty 0.

The archived runs used a logical clock for pacing and recorded wall-clock
validation and propagation timings separately.

## Running a revised node

Nodes require fresh or matching revised storage. Build `helm` with
`NetworkProfile::pilot()` and start a full node with the following settings.

```bash
HELM_GOSSIP_NAMESPACE=helm-exp-pilot \
HELM_INDEX_DB_PATH=./var/pilot/node-0/index.db \
HELM_BLOCK_FILE=./var/pilot/node-0/blocks.dat \
HELM_SECRET_KEY=0000000000000000000000000000000000000000000000000000000000000001 \
HELM_API_PORT=3000 \
HELM_P2P_PORT=4000 \
HELM_MDNS=false \
HELM_PEER_DISCOVERY=explicit \
./target/debug/helm
```

For an alternate network, construct its profile in `src/main.rs` and build a
matching node binary. `NetworkProfile::new` validates the supplied
`NetworkProfileParams` and pins the Genesis hash. The resulting profile exposes
the parameters through a shared reference. Fresh paths initialize storage with
the derived Network Identity. Restarting with matching storage resumes the same Ledger
and pinned Genesis. Omit `HELM_BLOCK_FILE` to run a pruned node that persists
only the index DB. Pruned nodes can extend the current Tip. Block body reads
and fork switches require the full store. Legacy v1 paths and
storage with a mismatched revised identity or schema fail with
`storage_profile_mismatch` and fresh-path guidance.

The gossip topic defaults to the Network Identity in hex. Set
`HELM_GOSSIP_NAMESPACE` to use `{namespace}/{network_id_hex}`. Direct peer sync
checks `network_id`. To isolate runs that share a profile, dial only peers in
the same run.

To migrate an existing setup, copy the value of `HELM_NETWORK_NAME` to
`HELM_GOSSIP_NAMESPACE` on each peer to keep its gossip topic. Replace any
`HELM_MINING_DIFFICULTY` setting used to enable mining with
`HELM_MINING_ENABLED=true`.

```bash
curl -s http://127.0.0.1:3000/info
```

`/info` reports `network_name`, `network_id`, `genesis_hash`, `initial_supply`,
`cumulative_work`, `tip_solved_difficulty`, `tip_announced_difficulty`,
`locked_supply`, `outside_pool`, and `historical_available_supply` with exact
decimal strings for monetary/work values. Both `/info` and `/supply` report
`network_name` as an empty string when the namespace is unset. Genesis uses
solved Difficulty 0, announced Difficulty 4 (`mask_difficulty(initial_mask)`),
and cumulative work `"0"`.

Wallet, explorer, and experiment clients can query canonical snapshots:

```bash
curl -s http://127.0.0.1:3000/supply
curl -s http://127.0.0.1:3000/transactions/<tx_hash>/settlement
curl -s http://127.0.0.1:3000/blocks/latest
curl -s http://127.0.0.1:3000/blocks/<block_hash>/body
curl -s -X POST -H 'content-type: application/json' \
  --data @block.json http://127.0.0.1:3000/blocks
```

Settlement reports canonical confirmations (Tip inclusion = 1, off-canonical =
0), `included_height`, and exact `credited_work` from the containing Block
through the Tip (Genesis credit is zero). `POST /blocks` returns
`accepted`/`duplicate` with canonical Tip status; unknown parents return
`404 block_not_found`. The `helm-cli` exposes the same values through `info`,
`supply`, `settlement <tx_hash>`, `block latest`, and `block <hash>`.

Peers synchronize competing branches by advertised exact Cumulative Work:
a peer announcement only selects what to fetch, and acceptance recomputes work
from the stored Blocks and inherited Masks. Missing parents are fetched by
hash and buffered out-of-order Blocks are applied once their ancestry is known;
equal-work delivery keeps the local Tip. Set `HELM_MDNS=false` and
`HELM_PEER_DISCOVERY=explicit` with a run-unique `HELM_GOSSIP_NAMESPACE` for
isolated local experiments; mDNS discovery is otherwise used by default.

Block Version dispatch is explicit: Version 1 is the only accepted Block
Version for the pinned Genesis and all descendants. Versions 0, 2, 255, and any
other version return `BlockError::UnsupportedBlockVersion` before validation
effects or Indexer lookups. Output Version 0 still designates the LUTXO role; it
is not a legacy proof rule.

## Mining configuration

The node miner performs ordinary mining only: it inherits the successor Mask
from the parent LUTXO, draws the full permitted Reward Curve allowance from the
Mint Pool, and pays the conservation remainder to the node key.

```bash
export HELM_MINING_ENABLED=true
export HELM_MINING_LAZY=false
```

- `HELM_MINING_ENABLED` defaults to `false`. Set `true` to run the node miner.
- `HELM_MINING_LAZY` defaults to `true`. Set `false` to mine with an empty
  Mempool.

The node miner makes no conditional payments; its successor Mask is inherited
and its payout is the conservation remainder to the node key. Sponsorship and
custom payout/Mask policies use `helm_core::miner::MiningTemplateRequest` and
`prepare_mining_template`/`find_template_nonce`/`finalize_template_block`.
The template and signed node admission tests cover both offer types.

### Sponsorship offers and template requests

An offer is a funded Version 2 Script Output. Fund it by creating an ordinary
output whose Output Data is the Script and whose Output Commitment is the
requested value; then include that Output ID in
`MiningTemplateRequest.ordinary_inputs` when preparing a template. The Script
constraints run during template preparation and are revalidated at
finalization and Block admission. Omit `ordinary_inputs` for a no-offer Block.

The template miner signs only the LUTXO Input. Each supplied ordinary Input
must satisfy its Spending Condition in both the zero-Nonce draft and the final
Mining Transaction. Custom miners that need an ordinary Input to sign the
final Nonce can build the candidate with all Public Keys and Witnesses fixed,
search using its Mining Root, write the winning Nonce, and sign the resulting
Sighash before submitting the Block.

Exact-Mask offer:

- Output Data (32 bytes): `0028006280002422628081` followed by 21 `00` bytes
  (`OP_FALSE OP_OUT_VERSION OP_FALSE OP_EQUAL OP_VERIFY OP_FALSE OP_OUT_DATA
  OP_SELF_COMM OP_EQUAL OP_VERIFY OP_RETURN`, padded with `OP_FALSE`).
- Output Commitment: the exact 32-byte requested successor Mask, for example
  `0f00000000000000000000000000000000000000000000000000000000000000`.
- Set `next_mask` to the requested Mask. A different Mask of equal Difficulty
  fails the Script; consensus Mask bounds still apply.

Pool-balance offer:

- Output Data (32 bytes):
  `0028006280002322766280810000000000000000000000000000000000000000`
  (`OP_FALSE OP_OUT_VERSION OP_FALSE OP_EQUAL OP_VERIFY OP_FALSE OP_OUT_AMT
  OP_SELF_COMM OP_READ_U64 OP_EQUAL OP_VERIFY OP_RETURN`, padded with
  `OP_FALSE`).
- Output Commitment: `requested_pool_amount: u64 big-endian || 24 zero bytes`.
  For 950,000 units this is
  `00000000000e7ef0000000000000000000000000000000000000000000000000`.
- Set `next_pool_amount` to the committed amount. The Script constrains Output
  0's amount (and Version 0) but allows any valid successor Mask.

Compatible exact-Mask and pool-balance inputs can be included together; a
conflicting offer fails template validation and is omitted; an offer not
included in a Block remains unspent in the canonical UTXO set until a
Transaction spends it.
