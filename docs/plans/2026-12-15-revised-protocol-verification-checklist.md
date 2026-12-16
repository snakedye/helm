# Revised Protocol Requirements Verification Checklist

The experiment sections record the former harness, which has been removed from the workspace.

Date: 2026-12-15
Scope: revised-only protocol on `helm-revision` for epic #81 and its 19 leaf
issues (#61, #68, #72, #85–#100).
Approved design: [`2026-12-14-revised-protocol-design.md`](2026-12-14-revised-protocol-design.md)
published findings: [`docs/reports/revised-network-findings.md`](../reports/revised-network-findings.md).

## Validation Basis

This checklist reconciles the approved design, epic #81 completion checklist,
and every leaf-issue acceptance criterion with the revised-only Scope Revision:
every node runs a revised Network Profile, legacy profiles and legacy v1 storage
are rejected, only Block Version 1 is admitted/replayed, API/CLI have no legacy
aliases, node mining is ordinary mining only, and sponsorship/payout/Mask
choices use `helm_core::miner` templates plus `helm-revised-experiments` controllers.

Requirements superseded by the Scope Revision are marked **Superseded** with
the replacement behavior and its test/documentation evidence. No requirement
is left unclassified.

### Commands run for this validation

- `cargo test --workspace` — **348 passed, 0 failed, 15 ignored** (6 bin +
  232 core + 15 db + 17 experiment unit + 58 net + 3 dispute_window + 9
  experiment integration + 2 peer_sync + 6 revised_protocol; 8 API + 7 CLI
  ignored).
- `cargo test -p helm --test api -- --ignored` — **8 passed, 0 failed**.
- `cargo test -p helm --test cli -- --ignored` — **7 passed, 0 failed**.
- Full build, format, and clippy signals are executed by AW-022 (Wave 11).

## Leaf Issue Acceptance Matrix

### #61 — Reserve Output Version 0 for the Lead UTXO

| Criterion | Result | Evidence |
|---|---|---|
| Genesis creates the first v0 LUTXO at output 0 of tx 0; only `tx[0].inputs[0]` may spend v0 and only `tx[0].outputs[0]` may create v0; it must spend the parent's live LUTXO. | Met | `helm-core/src/validation.rs` `verify_candidate_block`; `pinned_genesis_accepts_and_mismatch_or_second_rejected`, `wrong_parent_lutxo_is_rejected_even_with_valid_signature`, `missing_or_wrong_version_successor_is_rejected`, `historical_lutxo_spend_and_misplaced_v0_are_rejected`; node test `tests/revised_protocol.rs::signed_admission_rejects_invalid_candidates_without_state_change` (including added wrong-parent-LUTXO candidate). |
| Mining balance rules apply only to the Mining Transaction; fixed covenant plus Sighash All verified independently of PoW; ordinary Inputs keep Spending Conditions; ordinary Transactions/Fees are validated before any miner claim. | Met | `helm-core/src/validation.rs` `covenant_bytes_are_the_fixed_four_byte_script`, `bad_lutxo_signature_is_rejected`, `ordinary_transactions_and_fees_are_validated_before_mining_claim`, `duplicate_spend_and_same_block_child_are_rejected`; `helm-core/src/vm/mod.rs` `lutxo_covenant`; `helm-core/src/transaction.rs` Ordinary/MiningCandidate modes. |
| Standalone validation and Mempool admission reject every v0 spend/creation, including the Tip LUTXO and historical LUTXOs. | Met | `helm-core/src/validation.rs` `standalone_ordinary_mode_rejects_v0_spend_and_creation`; `helm-net/src/node/mempool.rs` `rejects_version_zero_spend_even_when_it_matches_tip_lead_output`, `prune_invalid_uses_ordinary_validation`; `helm-net/src/node/mod.rs` `rpc_preflight_and_mempool_agree_on_ordinary_validation`; `tests/revised_protocol.rs::signed_admission_rejects_invalid_candidates_without_state_change`. |
| Node-level exercise of correct/incorrect placement and authorization, including two keys on one parent and wrong parent LUTXO with valid authorization. | Met | `tests/revised_protocol.rs` signed admission test; `tests/peer_sync.rs::equal_work_branches_in_opposite_delivery_orders_keep_local_tips` and `peers_sync_competing_branches_and_isolate_explicit_runs` accept two different miner keys building on one parent; core `two_keys_accept_the_same_parent_with_valid_authorization`. |
| New rule activation documented and tested. | Met | `docs/adr/0013-native-proof-of-work-with-a-fixed-lutxo-covenant.md`, `docs/networks/helm-revised-pilot-v1.md` LUTXO section; validation/version/replay tests above. |

### #68 — Reject unsupported Block Versions

| Criterion | Result | Evidence |
|---|---|---|
| Dispatch supported versions explicitly and return a structured unsupported-version error. | Met | `BlockError::UnsupportedBlockVersion(u8)` in `helm-core/src/block.rs`; `helm-core/src/validation.rs` checks Version 1 before Indexer lookups (`candidate_version_dispatch_requires_version_one_before_indexer_access`); `helm-db/src/indexer.rs` `unsupported_block_versions_rejected_before_state_mutation`; node admission test rejects 0 and 2. |
| Cover Version 0 and Version 1 under existing rules and reject unsupported versions. | **Superseded for Version 0** | Scope Revision admits only Block Version 1. Version 1 is covered across validation/admission/replay; Version 0 (and 2/255) return `UnsupportedBlockVersion` before effects (`tests/revised_protocol.rs`, `helm-core/src/ledger/branch.rs::replay_rejects_unsupported_block_versions`). |
| Check historical replay and document when the check takes effect. | Met | `helm-core/src/ledger/branch.rs::replay_rejects_unsupported_block_versions`; `tests/revised_protocol.rs::rejected_startup_profile_storage_and_cross_profile_peer_data` (ReplayView rejects stored unsupported version); `docs/adr/0013` Block Version dispatch and pilot network doc. |

### #72 — Represent Cumulative Work without truncation or saturation

| Criterion | Result | Evidence |
|---|---|---|
| Work representation handles all allowed Mask difficulties and preserves exact ordering as work accumulates. | Met | `helm-core/src/work.rs` `CumulativeWork` arbitrary-precision normalized LE limbs; `zero_encoding_and_ordering`, `add_pow2_covers_zero_one_255_and_256`, `totals_beyond_old_width_preserve_ordering_and_subtraction`, `ordering_is_numeric_not_lexicographic`. |
| Cover Difficulty 0, 255, 256 and compare totals above old 256-bit limit. | Met | Same `work.rs` tests; prepared-metadata/settlement tests `helm-net/src/node/mod.rs::settlement_reports_exact_credited_work_confirmations_and_zero_for_orphans` and `find_sync_target_compares_reported_exact_work` use `2^256` work; `chain_tip_roundtrips_exact_work_as_decimal_string`. |
| Same exact representation in comparison, persisted metadata, peer announcements, client serialization; Genesis 0, descendants `2^d`. | Met | `helm-core/src/ledger/mod.rs` `cumulative_work`/`work_credit`; `helm-db/src/indexer.rs` v2 metadata/undo; `helm-net/src/protocol.rs` `ChainTip`/DTO strings; `helm-core/src/validation.rs` work credits; integration `signed_admission_replays_recycling_lifecycle_metrics` and fork tests. |
| Define metadata rebuild/migration and corrected-rule activation; document exact encoding and storage compatibility. | Met (migration superseded) | Startup reconciliation recomputes retained metadata from stored Blocks (`helm-db/src/indexer.rs::reconcile`, `revision_branch_switch_updates_all_canonical_views_and_survives_restart` corrupts stored work then repairs it); encoding documented in `docs/networks/helm-revised-pilot-v1.md` and design Storage section. Legacy v1 metadata migration is superseded: legacy storage is rejected read-only (`legacy_v1_storage_is_rejected_without_modification`). |

### #85 — Publish pilot network parameters and VM supply semantics

| Criterion | Result | Evidence |
|---|---|---|
| Exact Reward Curve with deterministic rounding, zero issuance at Difficulty 0, literal expected values at representative/boundary Difficulties, valid Mask/Difficulty ranges. | Met | `helm-core/src/network.rs` `reward`, `pilot_profile_round_trips_and_matches_published_vectors`, `pilot_reward_curve_matches_published_vectors`, `profile_validation_rejects_each_invalid_bound`, `profile_json_rejects_unknown_fields_and_invalid_json`; published table/bounds in `docs/networks/helm-revised-pilot-v1.md`. |
| Publish pilot Genesis construction and network identity inputs; alternate profile yields distinct identity. | Met | Vectors in `docs/networks/helm-revised-pilot-v1.md`; `canonical_bytes_encode_fields_in_documented_order`, `verify_profile_rejects_mismatched_derived_fields`, `alternate_profiles_get_distinct_identity_and_curve`. |
| Define branch-relative current/self Height and supply Opcodes, choose outside-pool semantics, include distinct recycling example. | Met | `docs/networks/helm-revised-pilot-v1.md` Accounting section; `helm-core/src/vm/mod.rs` `test_op_supply_height_branch_context_and_recycling_values`; `tests/revised_protocol.rs::signed_admission_replays_recycling_lifecycle_metrics` (final 950,000 / 50,000 / 70,000); `helm-core/src/ledger/branch.rs` replenishment context test. |
| Record Locked Supply, historical Available Supply, outside pool distinctly; specify exact historical accumulation that can exceed initial supply. | Met | `BlockMetadata` fields and formulas in `helm-core/src/validation.rs`; `GLOSSARY.md` definitions; validation `conservation_vectors_and_metrics`, `fee_replenishment_and_partial_multiple_payouts_are_accepted`; integration recycling lifecycle metrics; report Mint Pool comparison `c2-fee-recycle-mixed` shows historical > outside pool. |

### #86 — Exact Mint Pool conservation and solved-Difficulty ceiling

| Criterion | Result | Evidence |
|---|---|---|
| Enforce `S' + P = S + A + F` and `S' >= max(0, S - R(d))` with checked widened arithmetic. | Met | `helm-core/src/validation.rs` checked u128 conservation/ceiling; `conservation_vectors_and_metrics`, `conservation_rejects_missing_unauthorized_and_overflowing_inputs`, `reward_ceiling_boundaries_difficulty_zero_and_empty_pool`. |
| Accept/reject exact vectors S=100,A=30,F=0,S'=95 P=35/34/36; F=2 accepts S'=125,P=7; reject draw one above ceiling. | Met | `helm-core/src/validation.rs::conservation_vectors_and_metrics`, `fee_replenishment_and_partial_multiple_payouts_are_accepted`, `reward_ceiling_boundaries_difficulty_zero_and_empty_pool`. |
| Partial issuance, multiple payouts, replenishment, empty-pool rollover, Difficulty-0 Fee payout/no draw; missing/unauthorized/repeated spends rejected before value credit. | Met | Same validation tests plus `duplicate_spend_and_same_block_child_are_rejected`; node integration `signed_admission_rejects_invalid_candidates_without_state_change` and `signed_admission_replays_recycling_lifecycle_metrics`. |
| Update ADR 0013 and glossary Supply Preservation/Fee/Miner Reward. | Met | `docs/adr/0013-native-proof-of-work-with-a-fixed-lutxo-covenant.md` Revised accounting; `GLOSSARY.md` Fee, Miner Reward, Supply Preservation, Mint Pool, Locked Supply, Value Outside the Mint Pool, Available Supply. |

### #87 — Body-bound Proof of Work and successor Mask limits

| Criterion | Result | Evidence |
|---|---|---|
| Require Version 1 for descendants; Blake2s256 over parent hash, miner key, Mining Root, Nonce; ordered Mining Root with only successor Nonce zeroed; verify signature independently. | Met | `helm-core/src/validation.rs` `verify_candidate_block`, `fixed_nonzero_mask_mutations_fail_with_old_nonce_after_resigning`, `bad_lutxo_signature_is_rejected`; `helm-core/src/miner.rs` search/finalize; `helm-core/src/block.rs` `mining_root`/`mining_solution`; `helm-core/src/ledger/branch.rs::replay_rejects_unsupported_block_versions`. |
| Apply max Difficulty and max increase from solved Difficulty; accept exact bounds and drops to zero; reject one over; allow distinct equal-Difficulty Masks. | Met | `helm-core/src/validation.rs::successor_mask_bounds_equal_difficulty_and_downward_moves`; `helm-core/src/network.rs` profile bounds; `helm-core/src/miner.rs::template_rejects_mask_bounds_conservation_and_nonce_dependent_prebuilt`; integration sponsorship bounds rejection. |
| Fixed nonzero Mask vectors prove parent/key/payout/successor Mask/tx-order mutations invalidate old Nonce; re-sign isolates proof; Difficulty 0 any Nonce with valid authorization. | Met | `helm-core/src/validation.rs::fixed_nonzero_mask_mutations_fail_with_old_nonce_after_resigning`, `difficulty_zero_accepts_any_nonce_with_valid_authorization`. |

### #88 — Pin Genesis and isolate startup/storage

| Criterion | Result | Evidence |
|---|---|---|
| Deterministically build exact published Genesis with sole v0 LUTXO; reject substitute and second Genesis. | Met | `helm-core/src/network.rs::pilot_profile_round_trips_and_matches_published_vectors`; `helm-core/src/validation.rs::pinned_genesis_accepts_and_mismatch_or_second_rejected`; `helm-db/src/indexer.rs::fresh_storage_initializes_revised_identity_and_resumes`; `tests/revised_protocol.rs::signed_admission_rejects_invalid_candidates_without_state_change`. |
| Two independent nodes produce same Genesis hash/network identity; reject cross-profile peer data and mismatched storage including non-Genesis parameter differences. | Met | `helm-core/src/network.rs::alternate_profiles_get_distinct_identity_and_curve`; `helm-net/src/config.rs::default_configuration_uses_the_published_pilot`, `peer_topic_always_includes_network_identity`; `helm-db/src/indexer.rs::fresh_storage_initializes_revised_identity_and_resumes` (mismatched `max_increase` rejected unchanged); `tests/revised_protocol.rs::rejected_startup_profile_storage_and_cross_profile_peer_data`; `tests/peer_sync.rs::peers_sync_competing_branches_and_isolate_explicit_runs`. |
| Matching storage restart resumes the Ledger. Verify startup with mismatched and legacy storage. | Met | `helm-db/src/indexer.rs::fresh_storage_initializes_revised_identity_and_resumes`, booted-node restart in `tests/revised_protocol.rs::signed_branch_switch_scripts_mempool_replay_and_restart`, compiled-profile startup mismatch in `tests/revised_protocol.rs::rejected_startup_profile_storage_and_cross_profile_peer_data`, and legacy v1 storage rejection in `helm-db/src/indexer.rs::legacy_v1_storage_is_rejected_without_modification`. See `docs/networks/helm-revised-pilot-v1.md` for startup and identity commands. |

### #89 — Validate candidate Block against read-only parent branch view

| Criterion | Result | Evidence |
|---|---|---|
| Two branches spend same common Output differently; active inputs do not leak; creation-context Opcodes resolve against creating Block on candidate branch. | Met | `helm-core/src/ledger/branch.rs::branches_isolate_spends_of_common_outputs`, `branch_supply_height_script_resolves_creator_and_context`, `branch_supply_script_after_replenishment_uses_context_and_creator_values`; `tests/revised_protocol.rs::signed_branch_switch_scripts_mempool_replay_and_restart`. |
| Height/supply Scripts give same verdict for same candidate from different local Tips, including after replenishment. | Met | `helm-core/src/ledger/branch.rs::branch_supply_height_script_resolves_creator_and_context` (different local Tips), `branch_supply_script_after_replenishment_uses_context_and_creator_values` (added: outside pool 900 after 100 replenishment, creator value 1000, different heights); integration branch-script verdict from two nodes with different Tips (`same error` assertion in `signed_branch_switch_scripts_mempool_replay_and_restart`). |
| Obtaining view/testing invalid candidate leaves active Ledger/Mempool intact; publish adoption interface. | Met | `ReplayView` public `from_ledger`/`parent_hash`/`metadata` + `Indexer` impl in `helm-core/src/ledger/branch.rs`; read-only active-state assertions in branch tests; `tests/revised_protocol.rs` `assert_same_state` around invalid branch candidates; missing history returns `MissingHistory`. |

### #90 — Adopt strictly heavier branches and recover canonical state

| Criterion | Result | Evidence |
|---|---|---|
| Keep Tip on tie; retain valid losing branches; adopt only strictly heavier valid branch even if shorter; invalid earns no work and canonical state intact. | Met | `helm-db/src/indexer.rs::opposite_delivery_order_keeps_local_tip_on_equal_work`, `revision_branch_switch_updates_all_canonical_views_and_survives_restart`; `tests/revised_protocol.rs::signed_fork_choice_paths_tie_opposite_order_extension_and_shorter_winner`; node `accept_block_rejects_unknown_parents_without_quarantine`. |
| Consistent Tip/LUTXO/UTXO Set/Address index/metadata/Transaction status; revalidate Mempool, evict included/conflicting, preserve unrelated. | Met | `helm-db/src/indexer.rs` atomic unwind/apply + undo journal; `revision_branch_switch_updates_all_canonical_views_and_survives_restart`; `helm-net/src/node/mod.rs::branch_switch_revalidates_mempool_against_new_canonical_tip`; `tests/revised_protocol.rs` branch switch Mempool eviction/preservation assertions. |
| Restart/interrupted-switch recovery equals clean replay; disconnected spends/confirmations not canonical; ordinary competing branches never quarantine. | Met | `helm-db/src/indexer.rs::revision_branch_switch_updates_all_canonical_views_and_survives_restart` (reconcile after corrupt tip/work); `tests/revised_protocol.rs::signed_branch_switch_scripts_mempool_replay_and_restart` (restart equals replay, orphan confirmations/work zero, UTXO set); `helm-net/src/node/mod.rs::accept_block_rejects_unknown_parents_without_quarantine`, `duplicate_historical_block_reports_canonical_from_chain`; `status_prefers_the_canonical_block_over_a_fork_duplicate`. |

### #91 — Synchronize competing branches over existing peer protocol

| Criterion | Result | Evidence |
|---|---|---|
| Same-profile peers discover/extend from shared ancestor; missing parent requests/retries; duplicate/out-of-order delivery leaves state consistent. | Met | `tests/peer_sync.rs::peers_sync_competing_branches_and_isolate_explicit_runs`; `helm-net/src/node/mod.rs::sync_progress_waits_for_inflight_parents_and_requests_new_ones`, `sync_response_must_match_requested_hash_and_valid_block`, `duplicate_historical_block_reports_canonical_from_chain`. |
| Reported work selects fetch; only recomputed accepted work credited; inflated announcement/invalid branch cannot win. | Met | `helm-net/src/node/mod.rs::find_sync_target_compares_reported_exact_work`, `finish_sync_reconciles_inflated_peer_work_and_clears_state`, `cross_profile_sync_response_clears_active_sync_state`; `tests/peer_sync.rs` convergence assertions; protocol `ChainTip` exact work tests. |
| Equal-work opposite delivery order retains local Tip; extension syncs over real peer path to matching Tip/UTXO sets. | Met | `tests/peer_sync.rs::peers_sync_competing_branches_and_isolate_explicit_runs` (equal work + extension convergence + UTXO equality), `equal_work_branches_in_opposite_delivery_orders_keep_local_tips`. |

### #92 — Revised mining templates with payouts and sponsored Inputs

| Criterion | Result | Evidence |
|---|---|---|
| Take exact next Mask, pool amount, ordinary Inputs, payout Outputs; partial/no issuance, fee recycling, contributions, compatible sponsors; validate once, fixed-root search, write Nonce/sign, refresh on Tip/template change. | Met | `helm-core/src/miner.rs` public interfaces and tests `template_prepare_search_finalize_and_checks`, `template_rejects_mask_bounds_conservation_and_nonce_dependent_prebuilt`, `miner_signed_ordinary_input_is_resigned_after_nonce_selection`, `extra_transactions_count_fees_once_and_reject_duplicate_spends`, `compatible_sponsors_pass_together_and_conflicting_offer_fails`; node loop refresh/stale check in `src/main.rs`; integration sponsorship fixtures in `tests/revised_protocol.rs`. |
| Appendix B 7-unit exact-Mask offer accepted for exact Mask, equal-Difficulty different Mask rejected, matching v1 Output rejected; sponsor condition and Mask bounds checked at admission. | Met | `helm-core/src/miner.rs::appendix_b_exact_mask_sponsorship_accepts_and_rejects`, `appendix_b_pool_balance_sponsorship_checks_exact_pool_amount`; `tests/revised_protocol.rs::signed_admission_enforces_sponsorship_fixtures`; experiment `sponsorship_scripts_match_published_vectors` and published sponsorship runs include equal-Difficulty/v1/bounds rejections. |
| Document funding/use locally, no-offer miner configuration, compatible/conflicting offers, unclaimed offers remain unspent. | Met / **Superseded for node controls & deleted guide** | `docs/networks/helm-revised-pilot-v1.md` Sponsorship offers and template requests section (added in AW-021); `docs/experiments/README.md` and `docs/experiments/sponsorship-2026-12-15/README.md`; no-offer ordinary node miner documented in pilot doc; compatible/conflicting/unclaimed tests above and published `all` run (21 units unspent). Removed `HELM_MINING_NEXT_MASK`, `HELM_MINING_POOL_DRAW`, `HELM_MINING_SPONSOR_OUTPUTS`, `HELM_MINING_PAYOUTS`, `PoolDrawPolicy`, and `docs/guides/mining-sponsorship.md` per Scope Revision. |

### #93 — Canonical settlement and Mint Pool metrics for wallet clients

| Criterion | Result | Evidence |
|---|---|---|
| Report canonical Confirmations and exact credited work containing→Tip; Tip=1 confirmation; off-canonical zero/zero; solved and announced Tip Difficulty with Genesis convention. | Met | `helm-net/src/node/mod.rs::settlement_reports_exact_credited_work_confirmations_and_zero_for_orphans`, `status_confirmed_pending_and_unknown`, `status_reports_orphaned_transactions`; protocol `block_summary_and_settlement_serialize_exact_fields`; API E2E `api_revised_supply_settlement_block_and_submission`, `api_branch_switch_updates_settlement_supply_and_orphans`; Genesis convention documented in pilot doc. |
| Report Locked Supply, outside pool, historical Available Supply, net issuance/replenishment/Fees/ordinary inputs; Appendix A lifecycle 950,000/50,000/70,000. | Met | `tests/revised_protocol.rs::signed_admission_replays_recycling_lifecycle_metrics`; `helm-core/src/validation.rs` conservation metrics tests; `BlockSummary`/`SupplyInfo` fields in `helm-net/src/protocol.rs`; API/CLI fields documented. |
| API/CLI follow branch switches and restart; large values exact round-trip; each response consistent canonical snapshot. | Met | `tests/api.rs::api_branch_switch_updates_settlement_supply_and_orphans`; `tests/cli.rs::cli_reports_revised_supply_settlement_and_block`; `helm-net/src/node/mod.rs::settlement_reports...` uses >256-bit work; `helm-net/src/protocol.rs::revised_node_info_uses_exact_strings_and_no_legacy_aliases`, `supply_and_submission_round_trip` (u128 max string); read-lock snapshot in `supply_snapshot`/API snapshot handlers; OpenAPI listed in `src/api/openapi.rs`, asserted by `api_info_version_openapi_and_error_shape`. |

### #94 — Signed node admission and replay verification

| Criterion | Result | Evidence |
|---|---|---|
| Combined Genesis/eligibility/version/monetary/proof/sponsorship matrix through signed node admission; rejected Blocks do not affect work/balances; same-Block input dependencies and negative Fee cases. | Met | `tests/revised_protocol.rs::signed_admission_rejects_invalid_candidates_without_state_change`, `signed_admission_enforces_sponsorship_fixtures`, `signed_admission_replays_recycling_lifecycle_metrics`; core validation vectors; deterministic fixed keys/nonces. |
| From parent Difficulty 1 compare `[1,2]` vs `[1,1,1]` (6 work tie keeps Tip, opposite orders, extension converges); `[1,2]` vs `[1,0,0]` shorter wins; invalid cannot win. | Met | `tests/revised_protocol.rs::signed_fork_choice_paths_tie_opposite_order_extension_and_shorter_winner`; `helm-db/src/indexer.rs::opposite_delivery_order_keeps_local_tip_on_equal_work`; node exact-work target/inflated tests. |
| Signed spends/branch-sensitive Scripts exercise switch, compare winning view/metrics/Mempool with clean replay and restart; fixed Nonces/keys; real node rejects legacy startup/storage, unsupported versions and cross-profile peer data. | Met | `tests/revised_protocol.rs::signed_branch_switch_scripts_mempool_replay_and_restart`, `rejected_startup_profile_storage_and_cross_profile_peer_data`; `tests/peer_sync.rs`; exact >256-bit work boundary covered by prepared metadata/unit tests in `work.rs` and node settlement/sync tests as documented in design Testing Strategy. |

### #95 — Repeatable multi-node experiment harness

| Criterion | Result | Evidence |
|---|---|---|
| Command starts/stops isolated run without stale processes/mixed storage, waits readiness, uses explicit rates/weights/delays/duration/seeds. | Met | `helm-revised-experiments` CLI/lifecycle; `tests/experiment.rs::smoke_harness_isolates_repetitions_and_cleans_up`, `concurrent_smoke_runs_do_not_discover_or_mix_runs`, `failed_node_run_fails_fast_reaps_children_and_records_error_event`, `ancestor_dotenv_does_not_enable_mining_or_external_bootstrap`; `experiments/revised-network/src/harness.rs` child drop tests. |
| Manifest records network identity, revision, parameters, workload, miner settings; retain timestamps/candidate/canonical Blocks/Tip changes/errors; capture monetary/settlement inputs through node interfaces. | Met | `experiments/revised-network/src/manifest.rs` schema v1; `tests/experiment.rs` manifest/JSONL/block-file assertions; `expected_profile_and_sponsorship_scenario_are_recorded`, `miner_monetary_scenario_paces_strategy_payouts_and_recycling`. |
| Repeat two-node smoke run and publish commands/output/comparison instructions, environmental assumptions, variation. | Met | `docs/experiments/README.md`; published `docs/experiments/smoke-pilot-2026-12-15/README.md` (3 repetitions, matching `network_id`/genesis, final work 48, locked 947578, latency range); harness CLI tests. |

### #96 — Measure miner choices, payouts, Mint Pool recycling

| Criterion | Result | Evidence |
|---|---|---|
| Define miner strategies (cost utility), change one variable at a time for baselines, record mixed separately. | Met | `docs/experiments/miner-monetary-2026-12-15/README.md`; `experiments/revised-network/src/pacing.rs` utility/pacing tests; published `c1-*` and `c2-*` command matrix (mixed cases separate). |
| Repeated runs with manifest/raw/summary/uncertainty for both comparisons; discuss fixed-hash-share model failure. | Met | Published two-seeded runs under `docs/experiments/miner-monetary-2026-12-15/`; report section 1/2 includes uncertainty, adverse outcomes, fixed-hash-share failure; integration `miner_monetary_scenario_paces_strategy_payouts_and_recycling`. |

### #97 — Fork churn and recovery after sudden hash-rate loss

| Criterion | Result | Evidence |
|---|---|---|
| Compare stable-hash baseline; 90% attempt-rate drop across ceilings; measure first post-drop Block at inherited Mask and lower-Difficulty recovery; explicit no-recovery cases. | Met | `helm-revised-experiments` `fork-recovery` controller and `tests/experiment.rs::fork_recovery_records_drop_recovery_no_recovery_and_node_agreement`; published `docs/experiments/fork-recovery-2026-12-15/README.md` ceilings 8/12/16 with recovery/no-recovery outcomes. |
| Report branch switches, propagation/validation time, canonical work/time; verify switched nodes agree with winning branch replay. | Met | Published README latency tables, `winning_branch_agreement` all runs, zero switches recorded; report section 3. |
| Publish run manifests/observations/uncertainty and discuss slow recovery vs low-Difficulty churn. | Met | Same published README/report section 3; manifests/raw layout documented (ignored bulky artifacts regenerated by commands). |

### #98 — Height-based dispute windows

| Criterion | Result | Evidence |
|---|---|---|
| Record inclusion→expiry elapsed time, newer-state inclusion delay, watchtower response time, misses and fork/low-Difficulty effects. | Met | `experiments/revised-network/src/dispute.rs` unit tests (`witness_and_state_vectors_are_fixed`, `update_accepts_newer_states_and_rejects_replay_wrong_signer_and_missing_sig`, `settlement_uses_height_delay_and_final_state`, `cooperative_close_is_valid_any_time_and_signature_error_rejects`); `tests/dispute_window.rs`; published `docs/experiments/dispute-window-2026-12-15/README.md`; report section 4; fork limitation documented. |
| Exercise permitted Fee increases under Mempool/pre-Block UTXO rules; record same-Block child funding and Spending Condition/Sighash constraints. | Met | `tests/dispute_window.rs::fee_increase_replaces_conflicting_channel_transaction_by_fee_rate`, `settlement_waits_for_delay_and_same_block_funding_is_not_spendable`; experiment `dispute_window_records_response_expiry_and_watchtower_miss`; published higher-fee case/README. |
| Publish procedure, runs, uncertainty; limit implementation to experiment fixtures. | Met | Published README/report; fixture lives only in `experiments/revised-network/src/dispute.rs` and tests; no consensus opcode changes. |

### #99 — Conditional mining payments and Mask choice

| Criterion | Result | Evidence |
|---|---|---|
| Unsponsored baseline plus compatible/conflicting offers; record sponsor cost, offer acceptance, effect on successor Masks, cadence, mining concentration. | Met with documented fixture limit | `experiments/revised-network/src/sponsorship.rs` script vectors/tests; controller and `tests/experiment.rs` scenario tests; published `docs/experiments/sponsorship-2026-12-15/README.md` (baseline/exact/alternative/pool/coordinated/bounds/all; 7-unit cost, successor Mask changes; concentration is fixed-schedule fixture and limitation documented). |
| Record unsuccessful offers, consensus Mask bounds effects, and choosing Block vs successor distinctly. | Met | Published runs record rejected equal-Difficulty/conflicting/v1/bounds offers and unclaimed UTXOs; events `offer_decision`/`offer_claimed` separate `chosen_block_solved_difficulty` vs `successor_announced_difficulty`/`successor_mask`; `signed_admission_enforces_sponsorship_fixtures` and `template_rejects_mask_bounds...`. |
| Publish reproducible inputs, manifests, raw observations, comparison with uncertainty. | Met | Published sponsorship README command matrix/raw evidence layout/uncertainty; report section 5. |

### #100 — Publish revised network findings and launch constraints

| Criterion | Result | Evidence |
|---|---|---|
| Summarize measured settlement, liveness, Mint Pool behavior, mining concentration, sponsorship, dispute windows; include adverse/inconclusive outcomes. | Met | `docs/reports/revised-network-findings.md` sections Summary/Deterministic evidence/Five comparisons including no-recovery, watchtower miss, fixed-hash-share failure, fixture limitations. |
| Identify workloads with enough time for propagation/verification/contest, stalls/churn, and missing launch evidence. | Met | Report "Propagation, verification, contest time, stalls, and churn", "Launch constraints and missing evidence"; explicit launch verdict not production-ready. |
| Link final report from #81 and verify every epic completion item backed by closed deliverable or recorded experiment outcome. | Met | Report linked in issue #81 comment 7745105366; all four #81 completion checkboxes checked on #81; report "Epic #81 completion checklist mapping"; issue comment records deterministic/experiment evidence. |

## Epic #81 Completion Checklist

| #81 completion item | Result | Backing evidence |
|---|---|---|
| Publish reproducible network definition (Genesis identity, integer Reward Curve, VM supply semantics, target workload). | Met | `docs/networks/helm-revised-pilot-v1.md`, `helm-core/src/network.rs`, `helm-core/src/vm/mod.rs`; network/profile/reward/Genesis/network_id tests; pilot vectors and target workload/pacing assumptions. |
| Demonstrate revised transitions, mining, sponsorship through node admission with deterministic expected results. | Met | `tests/revised_protocol.rs` (6 signed admission/replay tests), `helm-core/src/validation.rs` (19 tests), `helm-core/src/miner.rs` (10 tests), `tests/dispute_window.rs`; recycling 950,000/50,000/70,000; fork/tie/shorter winner; Appendix B exact-Mask/pool/equal-Difficulty/compatible/conflicting/unclaimed. |
| Demonstrate branch convergence, recovery, consistent wallet observations on persisted Ledgers. | Met | `helm-core/src/ledger/branch.rs`, `helm-db/src/indexer.rs`, `tests/peer_sync.rs` (2 tests), `tests/api.rs` (8 E2E), `tests/cli.rs` (7 E2E), signed branch-switch/replay/restart integration; exact settlement/supply/CLI/OpenAPI; atomic recovery/reconciliation. |
| Publish five experiment comparisons including adverse results; identify workloads/time, liveness failures, missing launch evidence. | Met | `docs/reports/revised-network-findings.md`, four published comparison directories (`miner-monetary`, `fork-recovery`, `dispute-window`, `sponsorship`) plus the published `smoke-pilot` run; adverse/no-recovery/miss/limits and launch constraints documented. |

## Design Reconciliation and Gap Resolution

Updated [`2026-12-14-revised-protocol-design.md`](2026-12-14-revised-protocol-design.md)
to the Scope Revision and current implementation:

- Removed stale legacy-profile, legacy v1 codec/storage, legacy consensus,
  legacy pruning, and legacy API compatibility requirements; documented the
  revised-only profile, schema version 3, rejection behavior, and no-migration
  policy.
- Replaced removed node mining env controls (`HELM_MINING_NEXT_MASK`,
  `HELM_MINING_POOL_DRAW`, `HELM_MINING_SPONSOR_OUTPUTS`, `HELM_MINING_PAYOUTS`,
  `PoolDrawPolicy`) and deleted sponsorship guide references with ordinary node
  mining and template/harness interfaces.
- Corrected details found during validation: schema version 3 (not 2), no
  `BlockMetadata.available_supply`, `NodeInfo` includes `genesis_hash`, CLI
  prints exact/missing fields rather than a legacy fallback, and exact-work
  above old width proof references prepared metadata/node tests rather than
  absent indexer tests.
- Added the sponsorship fixture and template-request section to
  `docs/networks/helm-revised-pilot-v1.md` so local offer funding/use and
  no-offer behavior remain documented after guide deletion.

Gaps found and resolved during validation:

1. **#89 replenishment context proof** — added
   `helm-core/src/ledger/branch.rs::branch_supply_script_after_replenishment_uses_context_and_creator_values`:
   replenishes the Mint Pool by 100 while outside-pool value is 900 and
   historical supply is 1000, proving a script sees context value 900 and
   creator value 1000 at different heights. Passes.
2. **#61 wrong-parent-LUTXO node proof** — extended
   `tests/revised_protocol.rs::signed_admission_rejects_invalid_candidates_without_state_change`
   with a fully signed/mined candidate spending the spent Genesis LUTXO against
   a Block 1 parent; rejected with `Invalid LUTXO placement` and no state/work
   change. Passes.
3. **#92 local sponsorship documentation after guide deletion** — documented
   exact-Mask and pool-balance offer construction, funding, template use,
   compatibility/conflict/unclaimed behavior in the pilot network doc. No
   node env config was reintroduced.

No unresolved requirement gaps. Remaining non-blocking performance/measurement
limitations stay in Deferred Work and the findings report (full per-candidate
`ReplayView` replay and full Mempool revalidation retained per architecture;
bounded experiment seeds/durations are documented; production launch evidence
gaps are listed in the report).
