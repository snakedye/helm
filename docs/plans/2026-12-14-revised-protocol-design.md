# Revised HELM Experimental Network Design Spec

## Summary

Implement the revised HELM protocol from epic #81 on fresh revised-network storage, starting with pilot profile `helm-revised-pilot-v1`. Every node on `helm-revision` runs a revised Network Profile. Deliver pinned Genesis/network identity, strict Lead UTXO (LUTXO) placement and covenant rules, exact Mint Pool conservation and Reward Curve ceilings, body-bound Version 1 Proof of Work with bounded successor Masks, exact Cumulative Work, branch validation/adoption/recovery, peer synchronization, miner templates with sponsorship, wallet/API settlement and monetary observations, deterministic signed-node verification, and five repeatable experiment comparisons with a findings report.

Implementation lands on `helm-revision`; PRs target `helm-revision`. Existing Ledger activation/migration, legacy storage compatibility, and production launch are out of scope.

## Context

At project start, `helm-revision` implemented legacy/Version 1 proof rules in `helm-core/src/block.rs` (unknown versions accidentally took the Version 1 path), body-bound Mining Root, positional Mining Transaction assumptions, `U256` saturating work in `helm-db/src/indexer.rs`, a Tip-based mining balance exemption in `helm-core/src/transaction.rs`, historical LUTXO retention, an approximate `calculate_reward` with nonzero Difficulty-0 issuance, `BlockMetadata.available_supply` as historical pool decreases, VM supply opcodes reading that `available_supply`, and fork quarantine in `helm-net/src/node/mod.rs` on any known non-Tip parent. The implementation now removes those legacy paths; see Scope Revision below.

The 19 leaf issues under features #82, #83, #84, and #71 define acceptance criteria and native blockers. This spec fixes shared interfaces and pilot values so work executes in dependency waves without conflicting assumptions. Existing ADRs 0001, 0002, 0005, 0009, 0012, 0014, 0016, 0018, and 0019 remain authoritative. This spec revises the experimental accounting/LUTXO rules of ADR 0013 and the supply/accounting terms in `GLOSSARY.md`.

## Scope Revision

The approved scope was revised during execution and supersedes legacy compatibility requirements in the original design, linked issue criteria, and legacy portions of ADR 0013:

- Every node runs a revised Network Profile. Unset `HELM_NETWORK_PROFILE` selects the built-in pilot; `helm-revised-pilot-v1` and validated `file:<path>` profiles are supported. `legacy`, unknown profiles, invalid profiles, and startup without `HELM_BLOCK_FILE` are rejected.
- Revised storage is the only runtime storage. The revised v2 table set uses schema version 3, pinned Genesis identity, and `storage_profile_mismatch` with fresh-path guidance for legacy v1, mismatched identity, or mismatched schema storage; existing data is left unchanged. There is no legacy v1 codec, legacy startup fallback, pruned startup, or migration path.
- Consensus admits and replays only Block Version 1 with body-bound work. Output Version 0 is reserved for the live LUTXO and its fixed Covenant. Revised conservation, Reward Curve, Mint Pool accounting, branch validation, and branch-relative VM supply semantics apply to every path.
- Peer messages always carry Network Identity; untagged peer behavior and fork quarantine are removed. API/CLI expose revised exact values without legacy compatibility aliases or fallback fields.
- Commit `788b986` further simplifies node mining to ordinary mining. Node env controls `HELM_MINING_NEXT_MASK`, `HELM_MINING_POOL_DRAW`, `HELM_MINING_SPONSOR_OUTPUTS`, `HELM_MINING_PAYOUTS`, and `PoolDrawPolicy` are removed. The node inherits the parent Mask, draws the permitted Reward Curve allowance, pays the remainder to the node key, and `docs/guides/mining-sponsorship.md` is deleted. Sponsorship, payouts, and Mask choices are exercised through `helm_core::miner` template requests and `helm-experiment` controllers.
- Waves 1 and 2 record completed work before this revision. Requirements validation and the verification checklist are in `docs/plans/2026-12-15-revised-protocol-verification-checklist.md`.

## Design

### Architecture

```text
NetworkProfile (helm-core/src/network.rs)
  pilot/alternate params, profile JSON, Genesis, network_id, reward(difficulty)
        │
        ▼
ReplayView (helm-core/src/ledger/branch.rs)
  read-only parent branch: BlockMetadata + UTXO map + creator-block map
  replayed from pinned Genesis using stored Blocks
        │
        ├── verify_candidate_block / verify_transaction_for_mode
        │     Version dispatch, LUTXO/covenant, ordinary txs before Fees,
        │     conservation, Mask bounds, body-bound PoW, branch VM context
        │
        ├── MiningTemplate (helm-core/src/miner.rs)
        │     validate fixed template → search Nonce → finalize/sign Block
        │
        ▼
HelmNode admission (helm-net/src/node/mod.rs)
  profile check → ReplayView → validate → compare exact work
  ├─ strictly heavier: atomic unwind/apply + Mempool revalidation
  ├─ equal/lower work: retain valid branch metadata/body, keep Tip
  └─ invalid: no canonical mutation, no work credit
        │
        ▼
helm-db/src/indexer.rs
  revised schema (v2 tables, schema version 3): all-branch block_index,
  canonical UTXO/address/tx, block undo journal, atomic reorg,
  startup replay reconciliation
        │
        ├── HTTP/RPC/CLI exact settlement + supply metrics
        ├── profile-bound gossip/sync + exact work announcements
        └── helm-experiment harness: isolated nodes, manifests, JSONL
```

Every node runs a revised `NetworkProfile`; unset selection defaults to the pilot. There is no legacy startup or consensus profile.

### Components

| Component | Responsibility | File Path |
|---|---|---|
| Network profile | Pilot/alternate parameters, JSON parsing, canonical encoding, derived Genesis/network identity, profile-aware Reward Curve, validation | `helm-core/src/network.rs` |
| Exact work | Arbitrary-precision `CumulativeWork`, add `2^d`, subtract for settlement, exact `Ord`, decimal-string serde, canonical bytes | `helm-core/src/work.rs` |
| Validation | Explicit Block Version dispatch (Version 1 only), LUTXO/covenant, Version 0 ban outside position, ordinary tx validation before Fees, conservation, Mask bounds, PoW, structured errors | `helm-core/src/block.rs`, `helm-core/src/transaction.rs`, `helm-core/src/validation.rs` |
| Branch view | `ReplayView` implementing `Indexer` for branch parent context; replay from stored Blocks; no active mutation | `helm-core/src/ledger/branch.rs`, `helm-core/src/ledger/mod.rs` |
| VM context | Branch-relative Height/Supply opcodes using `outside_pool`; exact `Ordinary` mode | `helm-core/src/vm/mod.rs`, `helm-core/src/transaction.rs` |
| Miner templates | Template preparation/validation, Nonce search, finalization with miner-owned ordinary signatures, sponsorship support | `helm-core/src/miner.rs` |
| Storage/indexer | Revised v2 tables/metadata/undo (schema version 3), retained losing branches, atomic reorg/recovery, rejection of legacy v1 or mismatched storage without modification | `helm-db/src/indexer.rs`, `helm-db/src/fs.rs` |
| Node/node config | Profile selection/default pilot, startup identity/storage checks, branch admission/switch, Mempool revalidation, peer protocol, propagation-delay knob, ordinary node mining loop | `helm-net/src/node/mod.rs`, `helm-net/src/config.rs`, `helm-net/src/protocol.rs`, `src/main.rs` |
| HTTP API / CLI | Settlement, supply, block/body/network queries, exact string encodings, `POST /blocks`, OpenAPI, CLI commands | `src/api/mod.rs`, `src/api/dto.rs`, `src/api/openapi.rs`, `helm-cli/src/main.rs` |
| Experiment harness | CLI, isolated process lifecycle, profile selection, deterministic miner/controller scenarios, manifest/JSONL/summary output | `helm-experiment/Cargo.toml`, `helm-experiment/src/main.rs`, scenario modules |
| Integration tests | Signed node admission/replay acceptance matrix, recovery, sponsorship, dispute-window fixture tests | `tests/revised_protocol.rs`, `tests/api.rs`, `tests/cli.rs`, crate tests |
| Docs | Pilot definition/commands, revised ADR 0013, glossary, experiment procedure/results, findings report, requirements verification checklist | `docs/networks/helm-revised-pilot-v1.md`, `docs/adr/0013-native-proof-of-work-with-a-fixed-lutxo-covenant.md`, `GLOSSARY.md`, `docs/experiments/README.md`, `docs/reports/revised-network-findings.md`, `docs/plans/2026-12-15-revised-protocol-verification-checklist.md` |

### NetworkProfile and pilot definition (#85)

`NetworkProfile` fields stored in memory:

```rust
pub enum SupplySemantics { OutsideMintPool = 1 }

pub struct NetworkProfile {
    pub name: String,
    pub initial_supply: u64,
    pub initial_mask: Hash,
    pub max_difficulty: u16,
    pub max_increase: u16,
    pub reward_cap: u64,
    pub reward_num: u16,
    pub reward_den: u16,
    pub descendant_block_version: Version,
    pub supply_semantics: SupplySemantics,
    pub genesis_hash: Hash,   // derived, never trusted from input JSON
    pub network_id: Hash,     // derived, never trusted from input JSON
}
```

Profile JSON accepted by `NetworkProfile::from_json` and `HELM_NETWORK_PROFILE=file:<path>` uses only consensus inputs (unknown fields rejected):

```json
{
  "name": "helm-revised-pilot-v1",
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

`from_json` rejects unknown fields, including supplied derived `genesis_hash`/`network_id` fields, and validates: `initial_supply > 0`; `initial_mask` is 32 hex-decoded bytes; `mask_difficulty(initial_mask) <= max_difficulty`; `max_difficulty <= 256`; `max_increase <= max_difficulty` and `max_increase <= 256`; `reward_cap > 0`; `0 < reward_num < reward_den`; `descendant_block_version == 1`; `supply_semantics == OutsideMintPool`; and non-empty profile name within `u16` length. `verify_profile()` additionally recomputes the Genesis Block Header hash and `network_id` from the canonical bytes and rejects any struct whose derived fields do not match.

Generic Reward Curve for any profile:

```rust
pub fn reward(&self, difficulty: u16) -> u64 {
    let mut gap = self.reward_cap;                  // u128 intermediate
    for _ in 0..difficulty {
        gap = (gap * self.reward_num as u128) / self.reward_den as u128; // floor
    }
    self.reward_cap - gap as u64
}
```

Pilot constants: `name = "helm-revised-pilot-v1"`, `initial_supply = 1_000_000`, `initial_mask = 0x0f || 31 zero bytes` (Difficulty 4), `max_difficulty = 16`, `max_increase = 2`, `reward_cap = 100_000`, `reward_num = 61`, `reward_den = 64`, `descendant_block_version = 1`, `supply_semantics = OutsideMintPool`. Pilot `R(0) = 0`; `R(d)` strictly rises until reaching `100_000` at Difficulty 188 and stays capped through 256:

| d | 0 | 1 | 2 | 4 | 8 | 12 | 16 | 24 | 32 | 48 | 64 | 128 | 188 | 256 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `R(d)` | 0 | 4688 | 9156 | 17474 | 31896 | 43798 | 53620 | 68415 | 78490 | 90027 | 95380 | 99797 | 100000 | 100000 |

#### Genesis, canonical bytes, and identity vectors

Genesis Block: `version = 1`, `prev_block_hash = [0; 32]`, one zero-input Transaction with one Version 0 Output: `amount = initial_supply`, `data = initial_mask`, `commitment = 32 zero bytes` (Nonce zero). Genesis metadata: Height 0, Cumulative Work 0, work credit 0, solved Difficulty 0, announced successor Difficulty `mask_difficulty(initial_mask) = 4`, Locked Supply 1,000,000, outside pool 0, historical Available Supply 0.

Existing Transaction Hash and Block Header hash rules produce:

- Genesis Transaction Hash: `ec641ac1d33c6e76a9fbaa21954ef0760531e46db93cc116e80f5d4e79efeaf6`
- Genesis Block Header hash: `a8d58ddd62444c14a036b3a1d33d97b4f7e82f6abb808835905ccbf51aa36afc`

`canonical_bytes()`:

```text
domain = UTF-8 "helm.revised.network-profile.v1" (no length prefix)
name_len: u16 big-endian || profile_name UTF-8
initial_supply: u64 big-endian
initial_mask: 32 bytes
max_difficulty: u16 big-endian
max_increase: u16 big-endian
reward_cap: u64 big-endian
reward_num: u16 big-endian
reward_den: u16 big-endian
descendant_block_version: u8 = 1
supply_semantics: u8 = 1 (OutsideMintPool)
genesis_hash: 32 bytes
```

`network_id = Blake2s256(canonical_bytes())`. Pilot `network_id = 1dc7e959721e15baab59554736bcb39341512a958c1256af31647210ee0c0296`. Since all consensus parameters and derived Genesis hash are included, profiles with equal Genesis but different curve/ceilings/bounds have different identities.

#### Script-visible supply semantics

- `OP_PUSH_HEIGHT`: Height of the validation context's current Block (candidate parent for candidate Block validation; canonical Tip for standalone/Mempool).
- `OP_SELF_HEIGHT`: Height of the Block that created the spent Output on the validated branch (branch ReplayView for candidates; canonical branch for standalone/Mempool).
- `OP_PUSH_SUPPLY`: branch-relative `outside_pool` at the validation context Block (candidate parent; canonical Tip for standalone).
- `OP_SELF_SUPPLY`: `outside_pool` at the creating Block of the spent Output on that branch.
- Historical Available Supply is not exposed by these opcodes; it is cumulative net issuance `sum max(0, S - S')`.

Recycling example (Appendix A, initial 1,000,000):

| Event | Locked Supply S | Outside pool | Historical Available Supply | Net issuance | Net replenishment |
|---|---:|---:|---:|---:|---:|
| Genesis | 1,000,000 | 0 | 0 | 0 | 0 |
| Release 10,000 | 990,000 | 10,000 | 10,000 | 10,000 | 0 |
| Release 40,000 | 950,000 | 50,000 | 50,000 | 40,000 | 0 |
| Return 5,000 Fees | 955,000 | 45,000 | 50,000 | 0 | 5,000 |
| Contribute 15,000 ordinary Inputs | 970,000 | 30,000 | 50,000 | 0 | 15,000 |
| Release 20,000 | 950,000 | 50,000 | 70,000 | 20,000 | 0 |

At the final Tip, `OP_PUSH_SUPPLY` reads 50,000; historical Available Supply is 70,000.

### Data model

```rust
// helm-core/src/work.rs
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CumulativeWork(Vec<u64>); // normalized LE limbs, zero = empty

impl CumulativeWork {
    pub const ZERO: Self;
    pub fn add_pow2(&mut self, difficulty: u16) -> Result<(), WorkError>; // 0..=256
    pub fn checked_sub(&self, other: &Self) -> Result<Self, WorkError>;
    pub fn to_be_bytes(&self) -> Vec<u8>; // minimal big-endian, zero = []
    pub fn from_be_bytes(bytes: &[u8]) -> Self;
}
// Serialize/Deserialize as canonical lowercase decimal string; Ord is exact numeric.
```

```rust
// helm-core/src/ledger/branch.rs
pub struct ReplayView { /* private: profile + metadata/UTXO/creator maps */ }

impl ReplayView {
    /// Replay stored Blocks from pinned Genesis to `parent_hash` in memory.
    /// Requires every ancestor body via Ledger::get_block; never mutates active state.
    pub fn from_ledger<L: Ledger + Indexer>(
        ledger: &L,
        profile: &NetworkProfile,
        parent_hash: &Hash,
    ) -> Result<Self, BranchViewError>;
    pub fn parent_hash(&self) -> Hash;
    pub fn metadata(&self) -> &BlockMetadata;
}
// Implements Indexer for validation: last metadata = parent, get_output = parent UTXO,
// get_block_from_output = branch creator block, query_outputs/address operations unused.
```

```rust
// helm-core/src/ledger/mod.rs
pub struct BlockMetadata {
    pub version: Version,
    pub hash: Hash,
    pub prev_block_hash: Hash,
    pub height: u32,
    pub cumulative_work: CumulativeWork,
    pub work_credit: CumulativeWork,        // 2^solved_difficulty; Genesis = 0
    pub solved_difficulty: u16,             // parent Mask Difficulty; Genesis 0
    pub announced_difficulty: u16,          // successor LUTXO Mask Difficulty; Genesis = initial Mask Difficulty
    pub locked_supply: u64,
    pub outside_pool: u64,                  // initial_supply - locked_supply
    pub historical_available_supply: u128,  // cumulative net issuance; may exceed initial supply
    pub net_issuance: u64,                  // max(0, S - S')
    pub net_replenishment: u64,             // max(0, S' - S)
    pub fees: u128,                         // validated non-mining Fees F
    pub ordinary_mining_inputs: u128,       // A on Mining Transaction
    pub lead_output: OutputId,
    pub merkle_root: Hash,
    pub cursor: Option<Cursor>,
}
```

`BlockMetadata` has no legacy `available_supply` field; the revised schema version is 3.

```rust
// helm-core/src/validation.rs
pub enum TxValidationMode {
    /// Standalone, Mempool, and non-mining Block Transactions:
    /// reject every Version 0 Input spend and Output creation; require balance.
    Ordinary,
    /// Transaction zero of a non-Genesis Block:
    /// input[0] spends parent LUTXO under the fixed covenant and output[0]
    /// creates the sole Version 0 Output; every other Input/Output is ordinary;
    /// balance is replaced by Block-level conservation.
    MiningCandidate,
}

pub struct ValidatedBlock {
    pub hash: Hash,
    pub metadata: BlockMetadata,
    pub fees: u128,
    pub ordinary_mining_inputs: u128,
}

/// `parent_view` must be the branch view at `block.prev_block_hash`.
/// `require_pinned_genesis = true` is used only for startup/Genesis validation:
/// block.prev_block_hash == 0 must equal the profile's pinned Genesis hash.
/// Non-Genesis calls pass false and always require a matching parent_view.
pub fn verify_candidate_block<L: Indexer>(
    block: &Block,
    profile: &NetworkProfile,
    parent_view: &L,
    require_pinned_genesis: bool,
) -> Result<ValidatedBlock, BlockError>;

pub fn verify_transaction_for_mode<L: Indexer>(
    tx: &Transaction,
    view: &L,
    profile: &NetworkProfile,
    mode: TxValidationMode,
) -> Result<(), TransactionError>;
```

`BlockError` adds `UnsupportedBlockVersion(u8)`, `GenesisMismatch`, `SecondGenesis`, `InvalidLutxoPlacement`, `InvalidLutxoVersion`, `InvalidLutxoSignature`, `ConservationError`, `RewardCeilingError`, `MaskTooDifficult`, `MaskIncreaseTooLarge`, `WorkOverflow`. `TransactionError` adds `ReservedVersionZero`, `LutxoPlacement`, `UnauthorizedLutxo`.

#### Storage schema and profile identity

Every node uses the revised table set in `helm-db/src/indexer.rs` with `SCHEMA_VERSION = 3` (bumped from 2 when the legacy `available_supply` metadata field was removed):

- `recovery_table`: `schema_version=3`, `network_id`, `profile_name`, `canonical_tip`.
- `block_index_v2`: `Hash -> BlockMetadata` (postcard codec without `available_supply`) for all valid retained Blocks (canonical + losing branches).
- `utxo_set_v2`: canonical Tip UTXO set only.
- `address_table_v2`: canonical Tip address multimap.
- `canonical_tx_table_v2`: canonical `TransactionHash -> BlockHash`.
- `transaction_blocks_v2`: all retained `TransactionHash -> BlockHash` multimap for orphaned status.
- `block_undo_v2`: canonical Block undo records (spent Output + creating-Block hash, created Output IDs/transaction hashes).
- `BLOCK_FILE`: append-only block bodies; cursor stored in metadata.

Fresh paths initialize the schema/identity and pinned Genesis. Matching revised storage resumes the same Ledger. Legacy v1 storage (detected by old recovery markers or `block_index` tables), storage with mismatched profile identity (including profiles differing only in non-Genesis parameters), unsupported schema versions, and storage with unexpected tables fail read-only with `storage_profile_mismatch` and fresh-path guidance without modifying existing data. There is no legacy v1 metadata codec, legacy storage branch, pruned-startup fallback, or migration/reinterpretation of existing v1 data. Startup always reconciles/rebuilds retained metadata and canonical tables/undo journal from stored revised Blocks, repairing interrupted switches.

#### Validation and adoption rules (revised runtime)

Every node runs a revised `NetworkProfile`; the rules below are the sole consensus path. There is no legacy validation profile, Version 0 Proof of Work rule, Tip-based mining exemption, legacy reward/supply bound, or fork quarantine.

1. Candidate Genesis must equal the profile's pinned Genesis hash and a second Genesis is rejected. Genesis and every non-Genesis candidate must be Block Version 1. Block Version dispatch is explicit; versions 0, 2, 255, and any other version return `UnsupportedBlockVersion` before validation effects or Indexer lookups.
2. Candidate parent must be a known Block on the same profile. Node admission constructs a read-only `ReplayView` for that parent by replaying stored Blocks from pinned Genesis using `BLOCK_FILE`. Missing history yields `MissingParentHistory`/missing-parent retry or sync, never quarantine.
3. Reject empty Blocks, check Virtual Size before hashing/UTXO lookup, and reject duplicate spends across all Inputs in the Block before any Fee calculation. Inputs resolve only against the parent view; same-Block child spends fail.
4. Validate every non-mining Transaction in `Ordinary` mode against the parent view; verify its input/output balance and count its Fee once (`F`). Any invalid non-mining Transaction rejects the whole Block before Fees can fund a payout.
5. LUTXO placement and authorization: `tx[0].inputs[0]` must reference the parent's live LUTXO; `tx[0].outputs[0]` must be Version 0. Version 0 is forbidden at every other Input or Output position in the entire Block: only `tx[0].inputs[0]` may consume a Version 0 Output (including historical LUTXOs via any other Input), and only `tx[0].outputs[0]` may create one. The LUTXO Input is authorized by the fixed four-byte covenant `[0x00, 0x29, 0x30, 0x85]` (`OP_FALSE OP_LOCK_VERSION OP_SIGHASH_ALL OP_VERIFYSIG`) against the Version 0 parent Output; verify the Sighash All Signature independently of PoW using `inputs[0].public_key`, and require successor Output Version 0. Every other Input of the Mining Transaction and every Input of non-mining Transactions uses its ordinary Spending Condition through the VM against the parent view.
6. Conservation: let `S`/`S'` be parent/successor LUTXO amounts, `A` ordinary Mining Transaction Input total, `P` ordinary Mining Transaction Output total (excluding output 0), `d` solved Difficulty from parent Mask, and `F` validated non-mining Fees. Enforce with widened checked arithmetic: `S' + P == S + A + F` and `S' >= max(0, S - R(d))`, `R(0) == 0`. A Difficulty-0 Block may pay Fees (`S' = S`, `P` up to `F + A`) and must not net-draw; empty-LUTXO zero rollover is valid. Unrepresentable values/intermediates reject.
7. Mask bounds: `d = mask_difficulty(parent_lutxo.data)`, `d' = mask_difficulty(successor_lutxo.data)`. Require `d' <= profile.max_difficulty` and `d' <= d + profile.max_increase`. Equal-Difficulty distinct Masks are allowed; decreases to zero are allowed; exact bounds accepted, one bit above rejects.
8. Version 1 PoW: `Blake2s256(parent_header_hash || input0.public_key || mining_root || nonce) & parent_mask == 0`, where `mining_root` uses Mining Template Hash with only `tx[0].outputs[0].commitment` (Nonce) zeroed and other leaves as Transaction Hashes in order. Credit `work_credit = 2^d` only after full validation succeeds; cumulative work = parent work + credit.
9. Standalone transaction validation, RPC preflight, and Mempool validation use `Ordinary` mode and reject every Version 0 spend or creation, including a transaction matching the Tip LUTXO.
10. Rejected candidates mutate no canonical state and earn no work. Valid losing branches persist metadata/body/tx index only; canonical tables remain unchanged. Valid strictly heavier candidates adopt; equal work keeps current Tip. Competing branches never quarantine.

### Interfaces and API surface

#### Node startup/config (#88)

- `HELM_NETWORK_PROFILE`: unset or `helm-revised-pilot-v1` selects the pilot; `file:<path>` selects a JSON profile validated via `NetworkProfile::from_json`. `legacy`, unknown, missing, or invalid profiles fail startup.
- Node startup requires `HELM_BLOCK_FILE`; missing returns `experimental_network_requires_block_store`.
- Revised storage requires fresh or matching identity; legacy v1, mismatched identity, or mismatched schema returns `storage_profile_mismatch` with fresh-path guidance without modifying existing data. Matching storage resumes same Ledger and pinned Genesis; a substitute or second Genesis is rejected.
- Gossipsub topic is always `"{HELM_NETWORK_NAME}/{network_id_hex}"`; every gossip/sync payload carries `network_id` and mismatches are rejected/ignored (`cross_profile_message`). Untagged fallback is removed.
- `HELM_BLOCK_PROPAGATION_DELAY_MS` (default 0, local policy) delays outbound gossip of accepted/mined Blocks; non-consensus.
- Node miner configuration is ordinary mining only: `HELM_MINING_DIFFICULTY` enables the mining loop when set (its numeric value is not used as a Mask), and `HELM_MINING_LAZY` defaults to `true`. The loop inherits the successor Mask from the parent LUTXO, draws the permitted Reward Curve allowance, and pays the conservation remainder to the node key. There are no node env controls for next Mask, pool draw, payouts, or sponsor selection; `helm_core::miner` template requests and `helm-experiment` controllers exercise those choices. `HELM_MDNS` defaults to `true`; harness runs set `HELM_MDNS=false` and `HELM_PEER_DISCOVERY=explicit`.
- Operator commands are documented in `docs/networks/helm-revised-pilot-v1.md`: isolated revised node startup with fresh paths, `/info` identity query, ordinary local mining, sponsorship fixture construction/use through template requests, and storage/profile rejection checks.

#### Miner template interface (#92)

```rust
pub struct MiningTemplateRequest {
    pub parent_hash: Hash,
    pub next_mask: Hash,
    pub next_pool_amount: u64,
    pub ordinary_inputs: Vec<Input>,        // prebuilt Inputs
    pub extra_signing_keys: Vec<SecretKey>, // keys for miner-owned ordinary Inputs
    pub payout_outputs: Vec<Output>,        // ordinary outputs at index 1..
    pub extra_transactions: Vec<Transaction>, // non-mining txs, already valid against parent view
}

pub struct PreparedMiningTemplate {
    /* parent snapshot, draft Mining Tx, fees, Mining Root,
       miner_secret_key + extra_signing_keys retained only for finalize;
       non-Debug, cleared/dropped after finalization */
}

pub enum TemplateError {
    InvalidTransaction(String),
    MaskBounds,
    Conservation,
    NonceDependentSignature,
    NonceNotSolution,
    StaleTemplate,
}

pub fn prepare_mining_template(
    view: &ReplayView,
    profile: &NetworkProfile,
    secret_key: &SecretKey,
    request: MiningTemplateRequest,
) -> Result<PreparedMiningTemplate, TemplateError>;

pub fn find_template_nonce(
    prepared: &PreparedMiningTemplate,
    range: impl IntoIterator<Item = u64>,
) -> Option<[u8; 32]>;

pub fn finalize_template_block(
    prepared: PreparedMiningTemplate,
    nonce: [u8; 32],
    current_parent: &Hash,
) -> Result<Block, TemplateError>;
```

Template behavior:

- `prepare_mining_template` builds the complete Mining Transaction before search: `outputs[0] = Output::new_v0(next_pool_amount, next_mask, [0; 32])`, then `payout_outputs`; `inputs[0]` spends parent LUTXO; `ordinary_inputs` follow. It validates LUTXO placement/covenant, Mask bounds, conservation ceiling/equality, ordinary Input conditions, and Version 1 PoW shape once before search. `extra_transactions` are validated and their Fees `F` included once.
- Ordinary Inputs have two explicit classes:
  1. **Prebuilt Inputs** (no matching key in `extra_signing_keys`): the builder decodes the referenced Spending Condition (`p2pkh` for Version 1, Output Data script for Version 2, witness script for Version 3) and rejects any condition containing `OP_SIGHASH_ALL`, `OP_SIGHASH_OUT`, or `OP_OUT_COMM` with `NonceDependentSignature`, because those read the Nonce-dependent Sighash or output-0 Commitment. Version 1 P2PKH prebuilt Inputs are therefore rejected unless provided as miner-signed. Remaining prebuilt Inputs (e.g., Appendix B Script, hashlock/witness conditions using fixed data/amount/version reads) are validated against a Nonce-zero draft and later revalidated at finalization.
  2. **Miner-signed ordinary Inputs**: for Inputs whose `public_key` matches a verifying key in `extra_signing_keys`, the builder signs over the Nonce-zero draft Sighash for template validation and re-signs over the final Sighash All after Nonce selection. Supports single-signature conditions (`p2pkh` and scripts ending in `OP_SIGHASH_ALL OP_VERIFYSIG`); multi-external-signature or externally pre-signed Sighash All conditions are not supported because their signatures commit to the final Nonce.
- `find_template_nonce` searches the range solely by varying the Nonce over the fixed Mining Root (attempt encoded `[u64 big-endian attempt || 24 zero bytes]`) against the inherited parent Mask, returning the winning 32-byte Nonce or `None`.
- `finalize_template_block` is the once-per-search post-search check: it returns `StaleTemplate` if `current_parent != prepared.parent_hash`, verifies the supplied Nonce against parent Mask/Mining Root (`NonceNotSolution` if invalid), writes it into `outputs[0].commitment`, signs `inputs[0]` and `extra_signing_keys` ordinary Inputs with Sighash All, then revalidates the finalized transaction/conditions against the stored parent snapshot (`InvalidTransaction`/`NonceDependentSignature` if a prebuilt condition did not remain valid) and returns the complete Block with extra transactions. Node admission independently validates the final Block. Tip/template changes require a new `prepare_mining_template`.
- Appendix B exact-Mask sponsorship fixture: Version 2 Script Output with commitment = requested Mask and 32-byte Output Data = script `OP_FALSE OP_OUT_VERSION OP_FALSE OP_EQUAL OP_VERIFY OP_FALSE OP_OUT_DATA OP_SELF_COMM OP_EQUAL OP_VERIFY OP_RETURN` padded with `OP_FALSE` bytes to 32 bytes (`00 28 00 62 80 00 24 22 62 80 81` + 21 zero bytes). A requested-Mask template accepts; a different equal-Difficulty Mask fails the Script; matching data on a Version 1 Output fails the version check; sponsor Mask bounds remain enforced by Block admission.
- Pool-balance sponsorship fixture: Version 2 Script Output with 32-byte Output Data `00 28 00 62 80 00 23 22 76 62 80 81` + 20 zero bytes (`0028006280002322766280810000000000000000000000000000000000000000`) = `OP_FALSE OP_OUT_VERSION OP_FALSE OP_EQUAL OP_VERIFY OP_FALSE OP_OUT_AMT OP_SELF_COMM OP_READ_U64 OP_EQUAL OP_VERIFY OP_RETURN` padded with `OP_FALSE`. Its Output Commitment encodes exactly `requested_pool_amount: u64 big-endian || 24 zero bytes`; for 950,000 units the commitment is `00000000000e7ef0000000000000000000000000000000000000000000000000`. The Script requires output 0 to have Version 0 and amount equal to `OP_READ_U64(commitment)`, selecting the exact successor Mint Pool balance while allowing any valid successor Mask. Test vector: a 7-unit funded offer with commitment 950,000 accepts next pool 950,000 and rejects 949,999 or 950,001, a Version 1 output 0, or a wrong commitment; it is nonce-independent (no `OP_SIGHASH_*`/`OP_OUT_COMM`).
- Compatible sponsor Inputs (exact Mask and/or exact pool balance) pass together; conflicting offers fail validation and are omitted; unclaimed offers remain unspent. Funding/use, pool-balance and exact-Mask offer examples, and no-offer behavior are documented in `docs/networks/helm-revised-pilot-v1.md` and `docs/experiments/README.md`; executable fixture construction lives in `helm-experiment/src/sponsorship.rs` and template tests in `helm-core/src/miner.rs`.

#### Node query/API/CLI and multi-branch lookup (#93)

All responses expose the revised profile directly; there are no legacy-only fields, omitted compatibility fields, or deprecated aliases. Monetary/work fields are JSON **decimal strings** to round-trip exact values above 2^53 without client rounding; difficulty/height/confirmation counts are JSON numbers (small bounded ranges).

- `GET /info` (`NodeInfo`) returns `profile`, `network_id` (hex), `genesis_hash` (hex), `initial_supply`, `cumulative_work`, `tip_solved_difficulty`, `tip_announced_difficulty`, `locked_supply`, `outside_pool`, and `historical_available_supply`. Genesis convention: solved 0, announced 4, work `"0"`. The removed `available_supply`/`cummulative_difficulty` aliases are not serialized.
- `GET /blocks/{hash}` and `/blocks/latest` (`BlockSummary`) return `cumulative_work`, `work_credit`, `solved_difficulty`, `announced_difficulty`, `locked_supply`, `outside_pool`, `historical_available_supply`, `net_issuance`, `net_replenishment`, `fees`, `ordinary_mining_inputs`, plus block hashes/height/lead transaction hash/merkle root.
- `GET /transactions/{tx_hash}/settlement`: returns `tx_hash`, `canonical: bool`, `block_hash: Option<String>`, `confirmations: u64`, `credited_work: String`, `included_height: Option<u32>`. Confirmations count containing Block through Tip (Tip = 1). `credited_work` equals the exact sum of `work_credit` for canonical Blocks from containing Block through Tip inclusive, computed as `tip.cumulative_work - containing.cumulative_work + containing.work_credit`; Genesis `work_credit = 0` so Genesis contributes no phantom work. Known off-canonical Block: 200 with `canonical=false`, `confirmations=0`, `credited_work="0"`; mempool pending: 200 canonical false/zero work/null block; unknown transaction: 404 `transaction_not_found`.
- `GET /supply`: returns `tip_hash`, `network_id`, `profile` as strings; `cumulative_work`, `initial_supply`, `locked_supply`, `outside_pool`, `historical_available_supply` as decimal strings; and `tip_solved_difficulty`, `tip_announced_difficulty` as JSON numbers (u16, same convention as `/info`). Each query reads Tip/supply fields under one indexer read lock for a consistent canonical snapshot.
- `POST /blocks`: submits candidate Block through shared admission path, returns accepted/duplicate/error.
- `GET /blocks/{hash}/body`: full Block JSON from `BLOCK_FILE` for experiment controllers (requires full store; 501 `full_block_store_required` otherwise).
- CLI (`helm-cli`): `info`, `supply`, `settlement <tx_hash>`, `block latest`, `block <hash>` print exact values; existing `send-to`, `broadcast`, `info` remain. OpenAPI includes all new routes/schemas.

Multi-branch transaction lookup: `Indexer::get_block_from_transaction(tx_hash)` returns the canonical containing Block hash if the Transaction is in the canonical chain; otherwise it returns the retained Block with greatest `cumulative_work`, tie-broken by lowest Block hash bytes. Add `Indexer::get_block_hashes_from_transaction(tx_hash) -> Vec<Hash>` (default wrapper returning the single lookup) for all retained branches. `transaction_status` and settlement use canonical-first lookup; if a Transaction appears in both canonical and losing branches, canonical wins (Confirmed/canonical settlement); after a switch that reverses them, lookup returns the new canonical Block. Transaction present only in retained losing branch(es) reports `Orphaned`/`canonical=false` with zero canonical confirmations/work. Tests cover duplicate inclusion across competing branches, tie/heavier switches, status preference, and settlement zeroing.

#### Peer synchronization (#91) and profile/run isolation

- `ChainTip` carries `network_id`, `hash`, `cumulative_work: CumulativeWork`; other gossip/sync messages carry `network_id` and reject mismatches. Announcements only select fetch candidates; work is credited only by recomputing from accepted Blocks and inherited Masks.
- Add `SyncRequest::GetBlockByHash { network_id, hash }` and `SyncResponse::Block { network_id, block: Option<Block> }` (plus profile tags on existing sync variants) for missing ancestor/Block fetch. Missing parent triggers fetch/retry when parent arrives; duplicates/out-of-order leave state consistent. Equal-work delivery orders retain local Tip; extending one side and syncing through this path converges Tip/UTXO sets.
- Node config includes `HELM_MDNS` (default `true`; harness sets `false`) and `HELM_PEER_DISCOVERY=explicit` so only configured bootstrap/dial peers connect. Gossipsub topic includes both `HELM_NETWORK_NAME` and `network_id`; the harness assigns a run-unique `HELM_NETWORK_NAME` namespace (`helm-exp-<run_id>`), disables mDNS on all spawned nodes, and connects only nodes within that run. This prevents concurrent local runs on the same profile from discovering or gossiping with each other in addition to profile-tag rejection.

### Key data flows

#### Candidate admission and branch switch

1. `accept_block`: profile check, Virtual Size check, duplicate hash check, Genesis/parent checks; build `ReplayView` for parent from stored Blocks (or `MissingParentHistory` for retry/sync).
2. `verify_candidate_block`: on error return structured rejection with zero state/work mutation.
3. On success compare exact work to current Tip. Equal/lower: append/commit Block body, retain metadata + tx index; leave canonical tables/Tip unchanged. Strictly heavier: append/commit Block body, then in one Redb write transaction unwind canonical Tip to common ancestor using `block_undo_v2`, apply branch Blocks from common ancestor to new Tip, update canonical UTXO/address/tx tables, write undo records, insert metadata, update `canonical_tip`. Crash or failure before commit rolls back all canonical changes; file tail beyond committed cursors is unreferenced.
4. After commit, revalidate Mempool against new Tip: remove included/conflicting/invalid entries, preserve unrelated eligible entries. Failed candidate leaves Mempool/canonical state intact.
5. Restart: recover Tip from `recovery_table`, verify schema/profile/Genesis, reconstruct/verify canonical tables and undo journal against clean replay of winning branch, repair any interrupted-switch inconsistency from stored Blocks. Noncanonical spends/confirmations disappear from canonical views.

#### Mining flow

1. Controller/node selects parent `ReplayView`, exact next Mask, pool amount, payouts, ordinary/sponsored Inputs.
2. `prepare_mining_template` validates once, computes fixed Mining Root; `find_template_nonce` returns winning Nonce; `finalize_template_block` writes Nonce/signs; complete Block goes through `POST /blocks` or node mining loop and independent admission. Stale Tip/template discards derivation.

## Error Handling

| Failure | Behavior |
|---|---|
| Unsupported Block Version | `BlockError::UnsupportedBlockVersion(u8)`; reject before state/work effects |
| Wrong/substitute/second Genesis | `GenesisMismatch` / `SecondGenesis`; startup/admission rejects, state unchanged |
| Version 0 spend/output outside Mining position, historical LUTXO spend, standalone/Mempool v0 use | `ReservedVersionZero` / `LutxoPlacement` / `InvalidLutxoPlacement`; reject before Fees/work |
| Wrong parent LUTXO, bad LUTXO Signature, duplicate/missing Input | Structured Transaction/Block error; no Fee credit/work |
| Invalid non-mining tx or balance | Reject whole Block before mining payout acceptance; no Fee credit |
| Overspend/unallocated value/overflow/unrepresentable | `InvalidBalance` / `ConservationError` / `AmountOverflow`; widened checked arithmetic rejects |
| Draw above Reward Curve or Difficulty-0 net draw | `RewardCeilingError`; allow Fee-funded payout and zero rollover |
| Successor over max Difficulty or increase cap | `MaskTooDifficult` / `MaskIncreaseTooLarge`; allow drops to zero/equal-Difficulty distinct Masks |
| Invalid PoW/mutated body | `ChallengeError`; reject, no work |
| Unknown parent/missing ancestor history | `MissingParentHistory`/invalid parent; no quarantine; sync fetch/retry |
| Invalid competing branch/inflated announcement | Reject/no work; canonical Tip and Mempool unchanged |
| Interrupted switch/storage failure | Atomic Redb rollback or startup replay reconciliation; canonical view equals replay |
| Storage/profile mismatch or cross-profile message | `storage_profile_mismatch` / `cross_profile_message`; refuse open or ignore |
| Revised startup without full block store | `experimental_network_requires_block_store` |
| Invalid template | `prepare_mining_template` returns `MaskBounds`/`Conservation`/`NonceDependentSignature`/`InvalidTransaction` before search; `finalize_template_block` returns `StaleTemplate`/`NonceNotSolution`/`InvalidTransaction` or `NonceDependentSignature` on final revalidation |
| Unknown/ambiguous API transaction/body/hash | 404 `transaction_not_found`/`block_not_found`; pruned body 501 `full_block_store_required`; canonical-first lookup for duplicate branch inclusion |

## Testing Strategy

Primary correctness boundary is signed Blocks/Transactions through normal node admission with real `FileStore`, `RedbIndexer`, VM, and Mempool, compared to independent expected values and clean replay. Unit tests cover pure types; integration tests cover node/API/CLI; experiment tests cover harness lifecycle/manifests and short scenario runs.

- **Core/profile/work tests**: canonical profile JSON parse/roundtrip/unknown-field/invalid-bound reject; derived `genesis_hash`/`network_id` mismatch reject; alternate profile curve changes behavior; `CumulativeWork` Difficulty 0, 1, 255, 256, sums beyond 256 bits, subtraction, ordering, decimal-string roundtrip; pilot Reward Curve vectors incl. d=0/188/256; Genesis/network_id vectors; Version dispatch requires Version 1 and rejects 0/2/255/other before effects; `ReplayView` creation/self Height/Supply context across branches, including after replenishment; unsupported stored versions rejected during replay.
- **Core validation tests**: revised LUTXO placement: only `inputs[0]` may spend v0 and only `outputs[0]` may create v0, rejecting a second v0 Input (including additional Mining Tx Input) or extra v0 Output anywhere in Block; fixed covenant and independent Sighash All; ordinary tx/Fee validated before credit; duplicate spends within/across txs; same-Block child rejection; conservation `S=100,A=30,F=0,S'=95` accepts `P=35`, rejects `P=34/36`; `F=2` accepts `S'=125,P=7`; draw one above ceiling rejects; partial/multiple payouts, replenishment, empty-pool rollover, Difficulty-0 Fee payout/net draw reject, any-Nonce valid authorization at Difficulty 0; Mask exact max/increase bound accepted, one-bit-over rejected, equal-Difficulty distinct Masks accepted, drop to zero accepted; fixed nonzero Mask mutation vectors (parent, key, payout, next Mask, tx order) with old Nonce failures and re-signed proof isolation; overflow/unrepresentable reject.
- **Signed node admission/replay (#94)**: pinned Genesis, multiple independent nodes produce same Genesis hash/network identity; substitute/second Genesis reject; two miners on one parent; wrong parent LUTXO, missing/misplaced successor, extra v0 Output, historical LUTXO spend, bad Signature, standalone/Mempool v0 rejection; excluded state/work mutation on rejected Blocks; Appendix A recycling lifecycle metrics 950,000 locked / 50,000 outside / 70,000 historical with net issuance/replenishment/Fees/ordinary inputs; fork paths `[1,2]` vs `[1,1,1]` equal 6 work and opposite orders preserve each Tip then extension converges; `[1,2]` vs `[1,0,0]` shorter wins; invalid branches/inflated work cannot win; competing spends on one Output with Height/supply Scripts give same verdict from different local Tips incl. replenishment, resolving SelfHeight/SelfSupply to creator Block on branch; branch switch/replay/restart/interrupted switch compares Tip, LUTXO, UTXO Set, Address index, metadata, Transaction status/confirmations including transactions duplicated across canonical/losing branches with canonical-first resolution, stale spend disappearance, Mempool eviction/preservation; ordinary fork does not quarantine and active view unchanged on invalid candidate; startup rejects legacy profile selection, legacy/mismatched storage, and cross-profile peer data.
- **Exact work above old width boundary (#72/#94)**: consensus node admission always validates PoW from real signed Blocks; no prepared metadata bypasses admission. Work totals beyond the old 256-bit width are covered by (a) core work arithmetic tests and node metadata/settlement/sync tests constructing prepared `BlockMetadata` or branch state and asserting exact `CumulativeWork` ordering/settlement arithmetic (no node-admission claim), and (b) startup reconciliation/replay tests verifying exact work recomputed from actual stored Blocks matches metadata. Mineable-difficulty signed admission tests assert exact work credits/rejections for valid/invalid branches. This defines the exact boundary between arithmetic-prepared fixtures and admission/replay verification.
- **Miner/sponsorship/API/CLI (#92/#93)**: template prepares once, `find_template_nonce` returns exact Nonce, `finalize_template_block` checks current parent (`StaleTemplate`), unsolved Nonce (`NonceNotSolution`), writes/signs/revalidates final conditions; prebuilt Input with `OP_SIGHASH_ALL`/`OP_SIGHASH_OUT`/`OP_OUT_COMM` or v1 P2PKH without signer rejected structurally with `NonceDependentSignature`; Miner-signed ordinary Input re-signed after Nonce; payouts split, partial/no issuance, fee recycling, pool contribution, compatible/conflicting sponsors, unclaimed offer unspent; Appendix B 7-unit exact-Mask fixture accept/different equal-Difficulty reject/v1 matching data reject; pool-balance fixture commitment `950000 BE || zeros` accepts 950,000 and rejects 949,999/950,001/v1 output/wrong commitment; no-offer ordinary mining documented/verified; API/CLI Tip settlement confirmations=1, Genesis credited_work zero, off-canonical/pending/unknown settlement, supply and block metrics follow switch/restart, exact large strings round-trip, OpenAPI; canonical-first transaction lookup status/settlement tests across duplicate competing branches.
- **Peer sync (#91)**: two profile-tagged nodes discover/extend branch from common ancestor; missing parent fetch/retry; duplicate/out-of-order consistency; reported work drives fetch but recomputed work drives credit; inflated announcement/invalid branch can't win; equal-work opposite delivery orders then extension converges Tip/UTXO sets over real peer path; explicit-peer/mDNS-disabled namespace isolation test shows concurrent same-profile runs do not connect or share gossip.
- **Dispute fixture (#98)**: deterministic two-party D3 fixture with fixed test key `K_AB`, `D=5`, `W_d3` 62-byte script vector, state data `d_n = n_be32 || SighashOut(settlement_n)[0..28]`, settlement template matching `d_n[4..32]`, wrap-safe delay/final check, and Sighash All co-op close; tests `0→5`/`3→5` accept, `5→3`/`5→5`/update-from-final reject, settlement before expiry reject and at/after `self_height + D + 1` accept, wrong signer/extra output/v0 output reject; fee replacement fixture uses higher Fee Rate Mempool replacement with pre-Block UTXO rules; same-Block child funding rejected. Fixture lives in experiment/test code only.
- **Harness/experiment tests (#95–#100)**: harness manifest/JSONL schema tests; process start/readiness/stop cleanup, port/storage/mDNS/namespace isolation, kill-on-drop/no stale processes, concurrent-run non-discovery; block-body files present and referenced for submitted/accepted/rejected/tip events; deterministic seed/rate behavior; two-node smoke run produces manifest+observations+summary repeatable; each scenario has short smoke assertions and published repeated pilot runs; report checklist maps every #81 completion item to closed deliverable or recorded experiment outcome.
- **Project checks**: `cargo test --workspace`, `cargo test -p helm --test api -- --ignored`, `cargo build --workspace`, `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` (or repo-configured equivalents). No new suppressions/skips to pass checks; full suite run after final wave.

### Experiment harness and comparisons (#95–#100)

New workspace crate `helm-experiment` (binary `helm-experiment`). CLI:

```text
helm-experiment run \
  --scenario smoke|miner-monetary|fork-recovery|dispute-window|sponsorship \
  --profile helm-revised-pilot-v1|file:<profile.json> \
  --node-bin <path-to-helm> \
  --nodes <2..8> --duration-secs <u64> --seed <u64> --repetitions <u64> \
  --attempts-per-sec <u64>                 # aggregate simulated hash attempts/sec, default 4096
  --miner id:weight_bps:cost_rate:start_mask_hex:draw_policy[:fee_threshold] ... \
  --delay-ms node=<ms> ... \
  --drop-at-ms <logical-ms>                # fork-recovery 90% drop time, optional
  --out <run-dir>
```

Controller timing model (reproducible across implementations):

- The harness maintains a **logical simulation clock** (`elapsed_ms`). Aggregate attempt rate defaults to `4096` attempts/sec; each miner `i` has logical attempt rate `rate_i = attempts_per_sec * weight_bps_i / 10000`. For a branch whose inherited Mask Difficulty is `d`, miner `i` schedules its next candidate attempt after a seeded exponential interval with mean `2^d / rate_i` seconds, using a per-miner `StdRng::seed_from_u64(seed ^ miner_index)` and inverse-CDF `-ln(1-u)/lambda`. The earliest scheduled attempt wins; ties break by miner id. The controller keeps a branch view from Blocks observed via node HTTP; a stale parent naturally yields competing Blocks.
- At each scheduled event the controller performs a real bounded Nonce search (`find_template_nonce`, start nonce derived from seed + attempt counter, attempt cap `64 * 2^d` capped at 1_000_000) so submitted Blocks are real signed Blocks through admission. If no Nonce is found in the cap, the event is recorded as `attempt_failed` and rescheduled. Pilot experiment profiles cap Difficulty at 16 so expected search work stays local-fast; real wall time is not used for cadence metrics (logical `elapsed_ms` is), while `ts_utc` records wall timestamps and actual validation/propagation durations are measured separately.
- For `fork-recovery`, at `--drop-at-ms` the harness multiplies every miner's logical rate and successful submission cadence by `0.10` (90% drop), logs `hash_rate_drop`, and measures logical time to first post-drop accepted Block at inherited Difficulty and first accepted Block with lower Difficulty; if neither occurs before `duration_secs`, the run records an explicit `no_recovery` outcome. Baseline runs use the same seeds with no drop.
- `--delay-ms node=<ms>` sets each spawned node's `HELM_BLOCK_PROPAGATION_DELAY_MS` and records per-node delay; controllers poll `/info` and fetch `/blocks/.../body` to update branch views, so delayed propagation can produce stale-parent attempts and competing branches. Defaults: 2 nodes, 60 logical seconds, 4096 aggregate attempts/sec, 3 repetitions with distinct recorded seeds; `docs/networks/helm-revised-pilot-v1.md` records these assumed rates, remaining ~410 attempts/sec after 90% drop, and workload sizes.

Lifecycle/output contract:

- Creates fresh `<out>/nodes/node-<i>/` with distinct `index.db` and `blocks.dat`, allocates free loopback API/P2P ports, and spawns `helm` with the selected revised profile env, `HELM_MDNS=false`, `HELM_PEER_DISCOVERY=explicit`, a run-unique `HELM_NETWORK_NAME=helm-exp-<run_id>`, mining disabled (harness controllers submit Blocks), explicit propagation delay, and `--node-bin`; logs go to `<out>/logs/node-<i>.log`. Nodes connect only via explicit `HELM_BOOTSTRAP_MULTIADDR`/`POST /peers/dial` within the run.
- Waits until each node's `GET /info` responds 200 with matching `network_id`/profile; on failure/timeout kills/reaps all children and exits non-zero with logs. Uses child kill-on-drop plus explicit shutdown/reap and port-close check on normal exit, error, and SIGINT; tests verify no stale processes and concurrent runs do not discover/gossip across runs.
- Controllers use the real node HTTP path: `GET /info`, `/blocks/.../body`, `/supply`, `/transactions/.../settlement`, `POST /transactions`, `POST /blocks`; they build/sign Transactions and Blocks with `helm-core` (`ReplayView`, `MiningTemplate`) and update local branch views from fetched Block bodies.
- `manifest.json` (schema version 1) records: `run_id`, `scenario`, `started_at`/`finished_at` RFC3339, `git_revision`, node binary path/revision, canonical profile JSON + `network_id` + `genesis_hash`, `network_namespace`, `duration_secs`, `seed`, `repetitions` index/count, nodes (index, api_url, p2p_port, delay_ms, storage/log paths), miners (id, weight_bps, cost_rate, start_mask, draw_policy, fee_threshold, strategy version), workload parameters, block-file directory, status (`completed|failed|aborted`), error.
- Raw Block bodies for every candidate/submitted/accepted/rejected and canonical Tip-change Block are written to `<out>/blocks/<block_hash>.json` (full `Block` JSON) and referenced by relative `block_file` path in events. `observations.jsonl` records one JSON object per event with required fields `ts_utc`, `elapsed_ms`, `node` (or controller id), `event`, and payload. `block_submitted`/`block_accepted`/`block_rejected`/`tip_changed` events include `block_hash`, `parent_hash`, `block_file`, `canonical: bool`, and when known `height`, `cumulative_work` string, `solved_difficulty`, `announced_difficulty`, plus `reason` for rejection. Other events cover `node_ready`, `tx_submitted`, `tx_confirmed`, `supply_snapshot`, `offer_created`, `offer_claimed`, `offer_unclaimed`, `dispute_started`, `expiry_reached`, `watchtower_response`, `error`; snapshots include height, tip hash, exact cumulative work, solved/announced difficulty, and monetary values as strings.
- `summary.json`/`summary.md` derive per-run metrics from raw JSONL and list seed, parameters, counts, mean/median/min/max/percentile where applicable, and qualitative outcomes. Repetitions use distinct recorded seeds; deterministic protocol assertions use fixed keys/Nonces, while wall-clock timing varies and reports include observed ranges and environmental assumptions (CPU-local loopback, short pilot duration, controller pacing). Every comparison changes one variable at a time from its baseline and records mixed scenarios separately.

Scenario contract and report requirements:

| Scenario | Baselines and variables | Strategy and measurements | Smoke assertion / output |
|---|---|---|---|
| `smoke` (#95) | 2 nodes, pilot profile, 0 delay, seed; repeat run comparison | Start, connect, fund miner payouts, submit tx, mine/accept a few Blocks, stop | Manifest + JSONL + summary generated; block files retained; ports released; no stale processes; repeated smoke has matching network_id/Genesis and structured compare instructions in `docs/experiments/README.md` |
| `miner-monetary` (#96) | Comparison 1 baseline: equal miner weights, zero delay, zero Fee demand, starting Mask Difficulty 4, full draw; vary miner weight/size, cost_rate, start Mask, delay, Fee demand one at a time. Comparison 2 baseline: pilot cap/slope, full draw, no Fees/contributions; vary cap/slope profiles, draw policy, Fee demand, recycling, ordinary contribution | Miner utility strategy: for candidate `d' in {0..=min(d+max_increase,max_difficulty)}`, choose `d'` maximizing `R(d') - cost_rate * 2^d'` (tie chooses lower `d'`); weight_bps determines deterministic seeded block-production share; fee_threshold controls inclusion; draw policy controls pool draw. Measure mask change direction by miner type, payout frequency/variance, Difficulty persistence/oscillation, competing blocks, canonical work/time; Mint Pool trajectory, revenue/time, issuance concentration, replenishment effect | Short seeded run with bounded Blocks; asserts payments/recycling metrics and reproducible manifest; reports raw data/summary/uncertainty and where fixed-hash-share model fails |
| `fork-recovery` (#97) | Stable-hash-rate baseline; one variable at a time: 90% aggregate attempt-rate drop at configured time, Difficulty ceilings (e.g., max 8/12/16 profiles), starting Masks | After drop, controllers reduce block submission rate to 10%; record time to first post-drop Block at inherited Mask, time to first lower-Difficulty Block or explicit no-recovery within duration, branch switches, propagation/validation time, canonical work/time, winning-branch replay agreement | Smoke run produces baseline + drop records; report includes no-recovery cases, manifests, observations, uncertainty; discusses slow recovery vs low-Difficulty churn |
| `dispute-window` (#98) | Same Height delay `D` baseline across pilot cadence, low-Difficulty burst, higher Fee demand, intermediate fork; wall-clock/Difficulty variants | Deterministic D3 channel fixture: fixed test key `K_AB` (stand-in for FROST 2-of-2), Address `H(K_AB || W_d3(D))`, 62-byte `W_d3` from `docs/research/payment-channels.md` with opcode bytes `26006380414210050000007163217410feffffff6371006331731c0321730404036271110163513150601100247421746371110163715130506071006380` for `D=5`, state Output Version 3 at same Address with data `d_n = n (u32 BE) || SighashOut(settlement_n)[0..28]`, settlement outputs whose `SighashOut[0..28]` equals `d_n[4..32]`, update signature over Sighash Out in `Input.signature`, and wrap-safe delay `tip > self_height + D` or final state. Deterministic vectors: fixed settlement outputs derive `d_n`; `0→5` and `3→5` updates accepted, `5→3`/`5→5`/update-from-final rejected, settlement rejected before `self_height + D + 1` and accepted at/after expiry, Sighash All cooperative close accepted any time; wrong signer/extra output/version-0 output rejected. Exercise Mempool higher-Fee-Rate Replacement and pre-Block UTXO constraints (same-Block child funding unavailable, Spending Conditions/Sighash All limits) | Smoke fixture reports inclusion→expiry, newer inclusion delay, required watchtower response, misses/forks; report limits implementation to fixtures and publishes procedure/uncertainty |
| `sponsorship` (#99) | Unsponsored baseline; independent exact-Mask sponsors, coordinated sponsors, equal-Difficulty alternative requests, successor pool balance requests (Version 2 Script with commitment `requested_pool_amount: u64 BE || 24 zeros` and Output Data `0028006280002322766280810000000000000000000000000000000000000000`), compatible/conflicting offers, bounds-invalid requests | Sponsors create funded Version 2 Script Outputs from #92 fixtures requesting exact Mask or exact successor pool balance; miner strategy includes compatible offers when net utility improves, rejects conflicting, enforces consensus bounds. Record sponsor cost, offer acceptance, unsuccessful offers, chosen Block vs successor Mask effect, cadence, mining concentration | Smoke run has one accepted exact-Mask offer, one accepted exact-pool offer, one rejected equal-Difficulty/v1 attempt, and one unclaimed offer remaining unspent; report includes reproducible inputs/manifests/raw observations/uncertainty |

Documentation deliverables:

- `docs/networks/helm-revised-pilot-v1.md`: profile JSON, Genesis/network_id vectors, target workloads (2–4 local nodes, 60 logical-second runs, default 4096 aggregate attempts/sec, 3 seeded repetitions, pilot Difficulty ceiling 16), assumed logical hash-attempt rates (4096/sec baseline; ~410/sec after a 90% drop; expected logical block time `2^d / rate`, e.g. d=16 ~16s baseline / ~160s post-drop), Reward Curve vectors, VM supply semantics + recycling example, isolated startup/identity commands, ordinary node mining, storage/profile rejection checks, and sponsorship fixture construction/use through template requests.
- `docs/adr/0013-native-proof-of-work-with-a-fixed-lutxo-covenant.md`: revised accounting/LUTXO rules and Version 1 dispatch; `GLOSSARY.md`: Fee, Miner Reward, Supply Preservation, Available Supply, Locked Supply, Reward Curve, Cumulative Work, network terms.
- `docs/experiments/README.md`: harness command, manifest/JSONL schema, output comparison/repetition instructions, environmental assumptions, per-scenario commands.
- `docs/experiments/<run-id>/`: manifests, raw observations, summaries for each comparison, including adverse/inconclusive runs.
- `docs/reports/revised-network-findings.md`: deterministic evidence summary, all five comparisons, measured settlement/liveness/Mint Pool/concentration/sponsorship/dispute windows, propagation/verification/contest time assessment, stalls/churn, missing launch evidence/improvements, and mapping of every epic #81 completion checklist item to closed deliverable or experiment outcome; linked from #81.
- `docs/plans/2026-12-15-revised-protocol-verification-checklist.md`: requirement-by-requirement validation matrix for #81 and its 19 leaf issues, mapping acceptance criteria to code/tests/published runs and recording superseded legacy compatibility criteria and resolved gaps.

## Migration Path

Work stays on `helm-revision`; PRs target `helm-revision`. Every runtime uses the revised profile and fresh revised storage; `HELM_NETWORK_PROFILE` unset selects the published pilot, `helm-revised-pilot-v1` and `file:<path>` select alternate profiles. `legacy`, unknown/invalid profiles, missing `HELM_BLOCK_FILE`, legacy v1 storage, mismatched revised identity, and mismatched schema are rejected. Legacy v1 storage is detected read-only and left unchanged with `storage_profile_mismatch` and fresh-path guidance; there is no legacy codec, startup fallback, pruned startup, or migration of existing Ledgers/balances. Rollback is reverting code on `helm-revision`; fresh experiment directories are disposable. Requirements reconciliation and proof for epic #81 are in `docs/plans/2026-12-15-revised-protocol-verification-checklist.md`.

## Decision Log

| Decision | Options Considered | Chosen | Rationale |
|---|---|---|---|
| Pilot Reward Curve | Linear ramp, existing approximate curve, concave recurrence | `gap_{d+1}=floor(gap_d*61/64)`, cap 100,000, generic profile params | Strictly rising, concave, deterministic integer rounding, R(0)=0, capped at 188, profile-reusable for experiments |
| Pilot parameters | Appendix A exact vs local-run values | Supply 1,000,000; initial Mask Difficulty 4; max 16; increase 2 | Fast local mining, nonzero initial challenge, 90% drop/ceiling experiments, matches Appendix A lifecycle |
| Profile JSON identity | Trust supplied hashes vs derive | Derive/verify Genesis hash and network_id from consensus inputs; reject mismatches | Prevents profile-file spoofing/mismatched peers/storage; #88 requires binding non-Genesis params |
| Script supply semantics | Historical Available Supply vs outside pool | Opcodes expose branch-relative outside-pool value; historical Available Supply separate metric | Recycling makes historical issuance exceed live value; Scripts need present value and explorers need both |
| Branch validation baseline | Persistent per-fork UTXO storage vs replay | Read-only `ReplayView` from stored Blocks; undo journal + atomic reorg for canonical state | Research baseline, isolates candidate validation, avoids per-fork storage; startup replay reconciles recovery |
| Branch persistence | Quarantine vs retain losing branches | Retain valid losing branch metadata/bodies; canonical state changes only on strictly heavier switch; tie keeps Tip | Extendable losing branches, stable ties, no ordinary-fork quarantine |
| Cumulative Work | U256/U512/saturating/arbitrary | Arbitrary-precision `CumulativeWork` with decimal-string serde | Exact at Difficulty 256 and beyond old width without truncation/saturation |
| Revised storage schema / legacy rejection | Rewrite legacy tables/rules vs revised-only storage | v2 revised tables with `SCHEMA_VERSION = 3`; reject legacy v1/mismatched storage unchanged with fresh-path guidance | One revised runtime; no silent reinterpretation of legacy data; existing data preserved |
| Miner ordinary signatures / template finalization | Only nonce-independent Inputs vs post-Nonce signing | Prebuilt scripts reject `OP_SIGHASH_*`/`OP_OUT_COMM`; miner-owned Inputs draft-signed then re-signed; finalize checks `StaleTemplate`/`NonceNotSolution` and revalidates final conditions | Supports authorized ordinary Inputs while preventing hidden Nonce dependence and guaranteeing admission-compatible output |
| Sponsorship offers | Only Mask offer Script vs add pool-balance Script | Add concrete 32-byte Version 2 pool-balance Script with u64 BE commitment encoding alongside Appendix B Mask Script | Enables #92/#99 exact successor pool-balance offers with deterministic vectors and no new opcodes |
| Node mining interface | Node env sponsor/payout controls vs ordinary node miner + template/harness interface | Ordinary node mining only (`HELM_MINING_DIFFICULTY`/`HELM_MINING_LAZY`); template requests and harness controllers drive sponsorship/payout/Mask experiments | Scope revision simplifies node config; keeps experiment interface explicit and reproducible |
| Harness isolation | Unique storage/ports only vs network isolation | Run-unique `HELM_NETWORK_NAME`, `HELM_MDNS=false`, `HELM_PEER_DISCOVERY=explicit`, explicit intra-run dials, block-body files + required JSONL fields | Prevents concurrent same-profile local runs from discovering/gossiping and preserves raw Block evidence |
| Profile activation | Default revised rules vs opt-in profile | Unset `HELM_NETWORK_PROFILE` defaults to the pilot; named/file revised profiles supported; legacy/unknown rejected | Every node runs revised rules while retaining explicit profile selection for experiments |
| API exact large values | JSON numbers vs decimal strings | All monetary/work values are decimal strings; revised fields required with no legacy aliases | Avoid JS/client precision loss; exact round-trip; one revised response shape |
| Settlement credited work | Sum solved difficulties incl Genesis vs work-credit difference | Exact `work_credit` sum excluding Genesis phantom work; zero for Genesis work | Matches Cumulative Work definition where Genesis contributes zero |
| Transaction test boundary | Internal call order vs signed node admission | Signed Blocks/Transactions through real Ledger/Indexer/VM/Mempool + replay | Epic requirement; deterministic integration coverage |
| Experiment harness | Ad-hoc scripts vs workspace crate | `helm-experiment` crate with isolated processes, manifest/JSONL/summary | Reproducible lifecycle, profiles, pacing/seeds, raw evidence |
| Experiment scope | Long runs vs bounded pilot comparisons | Short repeated seeded local runs with documented baselines, uncertainty, and adverse/no-recovery reporting | Epic values adverse outcomes; produces reproducible evidence within session constraints |
| Requirements reconciliation | Leave stale spec vs update design and checklist | Update approved design and verification checklist; mark superseded legacy criteria explicitly | Audit trail matches revised-only runtime and epic #81 evidence |
