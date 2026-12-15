//! End-to-end tests for the repeatable multi-node harness.

use helm_experiment::run_cli;
use serde_json::Value;
use std::{fs, net::TcpListener, path::Path, thread};
use tempfile::TempDir;

fn node_bin() -> String {
    env!("CARGO_BIN_EXE_helm").to_string()
}

fn run_args(out: &Path, seed: u64, repetitions: u64) -> Vec<String> {
    vec![
        "helm-experiment".into(),
        "run".into(),
        "--scenario".into(),
        "smoke".into(),
        "--profile".into(),
        "helm-revised-pilot-v1".into(),
        "--node-bin".into(),
        node_bin(),
        "--nodes".into(),
        "2".into(),
        "--duration-secs".into(),
        "2".into(),
        "--seed".into(),
        seed.to_string(),
        "--repetitions".into(),
        repetitions.to_string(),
        "--attempts-per-sec".into(),
        "4096".into(),
        "--out".into(),
        out.to_string_lossy().into_owned(),
    ]
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap_or_else(|err| {
        panic!("read {}: {err}", path.display());
    }))
    .unwrap_or_else(|err| panic!("parse {}: {err}", path.display()))
}

fn validate_run_dir(dir: &Path, expected_seed: u64) {
    let manifest = read_json(&dir.join("manifest.json"));
    assert_eq!(manifest["schema_version"], 1);
    assert_eq!(manifest["scenario"], "smoke");
    assert_eq!(manifest["status"], "completed");
    assert_eq!(manifest["seed"], expected_seed);
    assert_eq!(manifest["network_id"], helm_experiment_network_id());
    assert_eq!(
        manifest["genesis_hash"],
        "a8d58ddd62444c14a036b3a1d33d97b4f7e82f6abb808835905ccbf51aa36afc"
    );
    assert_eq!(manifest["profile"]["name"], "helm-revised-pilot-v1");
    assert_eq!(manifest["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(manifest["miners"].as_array().unwrap().len(), 2);
    assert_eq!(manifest["workload"]["kind"], "smoke");
    assert!(!manifest["network_namespace"].as_str().unwrap().is_empty());

    let summary = read_json(&dir.join("summary.json"));
    assert_eq!(summary["status"], "completed");
    assert_eq!(summary["blocks_accepted"], 3);
    assert_eq!(summary["blocks_rejected"], 0);
    assert_eq!(summary["tx_confirmed"], 1);
    assert_eq!(summary["max_height"], 3);
    assert!(dir.join("summary.md").exists());

    let events: Vec<Value> = fs::read_to_string(dir.join("observations.jsonl"))
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(!events.is_empty());
    let mut block_files = 0;
    let mut connected = 0;
    for event in &events {
        assert!(event["ts_utc"].is_string());
        assert!(event["elapsed_ms"].is_u64());
        assert!(event["node"].is_string());
        assert!(event["event"].is_string());
        assert!(event["payload"].is_object());
        if let Some(relative) = event["payload"].get("block_file").and_then(Value::as_str) {
            assert!(
                dir.join(relative).exists(),
                "missing block file {relative} in {}",
                dir.display()
            );
            block_files += 1;
        }
        if event["event"] == "node_connected" {
            connected += 1;
            assert_eq!(event["payload"]["peer_count"], 1);
        }
    }
    assert!(block_files >= 3);
    assert_eq!(connected, 2);
    assert_eq!(
        fs::read_dir(dir.join("blocks")).unwrap().count(),
        3,
        "one raw block file per submitted block"
    );
    assert!(dir.join("logs/node-0.log").exists());
    assert!(dir.join("logs/node-1.log").exists());
    assert!(dir.join("nodes/node-0/index.db").exists());
    assert!(dir.join("nodes/node-1/blocks.dat").exists());

    for node in manifest["nodes"].as_array().unwrap() {
        let pid = node["pid"].as_u64().unwrap();
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "node pid {pid} still exists after harness exit"
        );
        for key in ["api_port", "p2p_port"] {
            let port = node[key].as_u64().unwrap() as u16;
            TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|err| {
                panic!("port {port} not released after harness exit: {err}");
            });
        }
    }
}

fn helm_experiment_network_id() -> &'static str {
    "1dc7e959721e15baab59554736bcb39341512a958c1256af31647210ee0c0296"
}

#[test]
fn smoke_harness_isolates_repetitions_and_cleans_up() {
    let temp = TempDir::new().unwrap();
    let out = temp.path().join("smoke-run");
    run_cli(&run_args(&out, 5, 2)).unwrap();

    let comparison = read_json(&out.join("comparison.json"));
    assert_eq!(comparison["schema_version"], 1);
    assert_eq!(comparison["matching_network_identity"], true);
    assert_eq!(comparison["repetitions"].as_array().unwrap().len(), 2);
    assert!(out.join("comparison.md").exists());

    validate_run_dir(&out.join("repetition-0"), 5);
    validate_run_dir(&out.join("repetition-1"), 6);

    let rep0 = read_json(&out.join("repetition-0/manifest.json"));
    let rep1 = read_json(&out.join("repetition-1/manifest.json"));
    assert_ne!(rep0["network_namespace"], rep1["network_namespace"]);
    assert_ne!(rep0["nodes"][0]["api_port"], rep1["nodes"][0]["api_port"]);
    assert_ne!(rep0["nodes"][0]["p2p_port"], rep1["nodes"][0]["p2p_port"]);
}

#[test]
fn concurrent_smoke_runs_do_not_discover_or_mix_runs() {
    let temp_a = TempDir::new().unwrap();
    let temp_b = TempDir::new().unwrap();
    let out_a = temp_a.path().join("run-a");
    let out_b = temp_b.path().join("run-b");
    let args_a = run_args(&out_a, 11, 1);
    let args_b = run_args(&out_b, 12, 1);
    let handle_a = thread::spawn(move || run_cli(&args_a));
    let handle_b = thread::spawn(move || run_cli(&args_b));
    handle_a.join().unwrap().unwrap();
    handle_b.join().unwrap().unwrap();

    validate_run_dir(&out_a, 11);
    validate_run_dir(&out_b, 12);
    let peers_a = observed_peers(&out_a);
    let peers_b = observed_peers(&out_b);
    assert_eq!(peers_a.len(), 2);
    assert_eq!(peers_b.len(), 2);
    assert!(
        peers_a.is_disjoint(&peers_b),
        "concurrent runs shared peer identities: {peers_a:?} vs {peers_b:?}"
    );
}

fn observed_peers(dir: &Path) -> std::collections::HashSet<String> {
    fs::read_to_string(dir.join("observations.jsonl"))
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["event"] == "node_connected")
        .flat_map(|event| {
            event["payload"]["peers"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .filter_map(|peer| peer.as_str().map(ToOwned::to_owned))
        .collect()
}

#[test]
fn failed_node_run_fails_fast_reaps_children_and_records_error_event() {
    let temp = TempDir::new().unwrap();
    let out = temp.path().join("failed-run");
    let mut args = run_args(&out, 3, 1);
    let node_index = args.iter().position(|arg| arg == "--node-bin").unwrap() + 1;
    args[node_index] = "/bin/false".into();
    let err = run_cli(&args).unwrap_err();
    assert!(
        err.to_string().contains("exited early"),
        "unexpected error: {err}"
    );

    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["status"], "failed");
    assert!(manifest["error"].as_str().unwrap().contains("exited early"));
    for node in manifest["nodes"].as_array().unwrap() {
        let pid = node["pid"].as_u64().unwrap();
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }
    let observations = fs::read_to_string(out.join("observations.jsonl")).unwrap();
    let events: Vec<Value> = observations
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let error_event = events
        .iter()
        .find(|event| event["event"] == "error")
        .expect("error observation emitted");
    assert_eq!(error_event["payload"]["status"], "failed");
    assert!(
        error_event["payload"]["message"]
            .as_str()
            .unwrap()
            .contains("exited early")
    );
    assert!(out.join("summary.json").exists());
}

#[test]
fn non_empty_output_directory_is_rejected() {
    let temp = TempDir::new().unwrap();
    let out = temp.path().join("occupied");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("existing"), "keep").unwrap();
    let err = run_cli(&run_args(&out, 3, 1)).unwrap_err();
    assert!(
        err.to_string().contains("fresh or empty"),
        "unexpected error: {err}"
    );
    assert_eq!(fs::read_to_string(out.join("existing")).unwrap(), "keep");
}

#[test]
fn file_profile_and_sponsorship_scenario_are_recorded() {
    let temp = TempDir::new().unwrap();
    let profile_path = temp.path().join("alternate-profile.json");
    let alternate = helm_core::network::PILOT_PROFILE_JSON
        .replace("\"max_increase\": 2", "\"max_increase\": 1");
    fs::write(&profile_path, alternate).unwrap();
    let out = temp.path().join("alternate-run");
    let mut args = run_args(&out, 4, 1);
    let profile_index = args.iter().position(|arg| arg == "--profile").unwrap() + 1;
    args[profile_index] = format!("file:{}", profile_path.display());
    run_cli(&args).unwrap();
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["status"], "completed");
    assert_eq!(
        manifest["profile_selection"],
        format!("file:{}", profile_path.display())
    );
    assert_eq!(manifest["profile"]["name"], "helm-revised-pilot-v1");
    assert_eq!(manifest["profile"]["max_increase"], 1);
    assert_ne!(manifest["network_id"], helm_experiment_network_id());
    assert_eq!(
        manifest["genesis_hash"],
        "a8d58ddd62444c14a036b3a1d33d97b4f7e82f6abb808835905ccbf51aa36afc"
    );
    assert!(out.join("profile.json").exists());

    let sponsorship_out = temp.path().join("sponsorship-run");
    let mut sponsorship_args = run_args(&sponsorship_out, 5, 1);
    let scenario_index = sponsorship_args
        .iter()
        .position(|arg| arg == "--scenario")
        .unwrap()
        + 1;
    sponsorship_args[scenario_index] = "sponsorship".into();
    let sponsorship_duration = sponsorship_args
        .iter()
        .position(|arg| arg == "--duration-secs")
        .unwrap()
        + 1;
    sponsorship_args[sponsorship_duration] = "10".into();
    sponsorship_args.extend(["--sponsor-mode".into(), "all".into()]);
    run_cli(&sponsorship_args).unwrap();
    let manifest = read_json(&sponsorship_out.join("manifest.json"));
    assert_eq!(manifest["scenario"], "sponsorship");
    assert_eq!(manifest["status"], "completed");
    assert_eq!(manifest["workload"]["details"]["sponsor_mode"], "all");
    let summary = read_json(&sponsorship_out.join("summary.json"));
    assert_eq!(summary["event_counts"]["offer_funded"], 6);
    assert_eq!(summary["event_counts"]["offer_claimed"], 3);
    assert_eq!(summary["event_counts"]["offer_rejected"], 4);
    assert_eq!(summary["event_counts"]["offer_unclaimed"], 3);
    assert_eq!(summary["event_counts"]["sponsor_summary"], 1);
    assert_eq!(
        summary["scenario_metrics"]["winning_branch_agreement"]["all_agreed"],
        true
    );
    let events: Vec<Value> = fs::read_to_string(sponsorship_out.join("observations.jsonl"))
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let rejected_kinds: std::collections::HashSet<&str> = events
        .iter()
        .filter(|event| event["event"] == "offer_rejected")
        .filter_map(|event| event["payload"]["kind"].as_str())
        .collect();
    for kind in ["bounds", "equal_difficulty", "conflicting", "v1_successor"] {
        assert!(rejected_kinds.contains(kind), "missing rejection {kind}");
    }
    let unclaimed_kinds: std::collections::HashSet<&str> = events
        .iter()
        .filter(|event| event["event"] == "offer_unclaimed")
        .filter_map(|event| event["payload"]["kind"].as_str())
        .collect();
    for kind in ["pool_conflict", "bounds", "unclaimed"] {
        assert!(unclaimed_kinds.contains(kind), "missing unclaimed {kind}");
    }
    let claimed_kinds: std::collections::HashSet<&str> = events
        .iter()
        .filter(|event| event["event"] == "offer_claimed")
        .filter_map(|event| event["payload"]["kind"].as_str())
        .collect();
    for kind in ["exact", "pool", "alternative"] {
        assert!(claimed_kinds.contains(kind), "missing claim {kind}");
    }

    let baseline_out = temp.path().join("sponsorship-baseline-run");
    let mut baseline_args = run_args(&baseline_out, 6, 1);
    let scenario_index = baseline_args
        .iter()
        .position(|arg| arg == "--scenario")
        .unwrap()
        + 1;
    baseline_args[scenario_index] = "sponsorship".into();
    let baseline_duration = baseline_args
        .iter()
        .position(|arg| arg == "--duration-secs")
        .unwrap()
        + 1;
    baseline_args[baseline_duration] = "10".into();
    baseline_args.extend(["--sponsor-mode".into(), "baseline".into()]);
    run_cli(&baseline_args).unwrap();
    let summary = read_json(&baseline_out.join("summary.json"));
    assert_eq!(summary["status"], "completed");
    assert!(summary["blocks_accepted"].as_u64().unwrap() >= 3);
    assert_eq!(summary["event_counts"].get("offer_funded"), None);
    assert_eq!(summary["event_counts"].get("offer_claimed"), None);
    assert!(
        !summary["scenario_metrics"]["miner_payouts"]
            .as_object()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn miner_monetary_scenario_paces_strategy_payouts_and_recycling() {
    let temp = TempDir::new().unwrap();
    let out = temp.path().join("miner-monetary-run");
    let mut args = run_args(&out, 24, 1);
    let scenario_index = args.iter().position(|arg| arg == "smoke").unwrap();
    args[scenario_index] = "miner-monetary".into();
    let duration_index = args
        .iter()
        .position(|arg| arg == "--duration-secs")
        .unwrap()
        + 1;
    args[duration_index] = "8".into();
    args.extend([
        "--miner".into(),
        format!("m0:6000:0.0:{}:max", "0f".to_string() + &"00".repeat(31)),
        "--miner".into(),
        format!("m1:4000:0.0:{}:75pct", "0f".to_string() + &"00".repeat(31)),
        "--fee-demand".into(),
        "1000".into(),
        "--contribution".into(),
        "500".into(),
    ]);
    run_cli(&args).unwrap();
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["scenario"], "miner-monetary");
    assert_eq!(manifest["status"], "completed");
    assert_eq!(manifest["workload"]["details"]["fee_demand"], 1000);
    assert_eq!(manifest["workload"]["details"]["contribution"], 500);
    assert_eq!(manifest["miners"].as_array().unwrap().len(), 2);

    let summary = read_json(&out.join("summary.json"));
    assert_eq!(summary["status"], "completed");
    assert!(summary["blocks_accepted"].as_u64().unwrap() >= 3);
    assert_eq!(summary["blocks_rejected"], 0);
    assert!(summary["tx_submitted"].as_u64().unwrap() >= 1);
    assert!(summary["tx_confirmed"].as_u64().unwrap() >= 1);
    let payouts = summary["scenario_metrics"]["miner_payouts"]
        .as_object()
        .unwrap();
    assert!(!payouts.is_empty());
    for payout in payouts.values() {
        assert!(payout["count"].as_u64().unwrap() >= 1);
        assert!(payout["total"].as_f64().unwrap() > 0.0);
        assert!(payout["variance"].as_f64().unwrap() >= 0.0);
    }
    let difficulty = summary["scenario_metrics"]["difficulty_trajectory"]
        .as_array()
        .unwrap();
    assert!(difficulty.len() >= 3);
    let supply = summary["scenario_metrics"]["supply_trajectory"]
        .as_array()
        .unwrap();
    assert!(supply.len() >= 3);

    let events: Vec<Value> = fs::read_to_string(out.join("observations.jsonl"))
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let contribution_events = events
        .iter()
        .filter(|event| event["event"] == "contribution_reserved")
        .count();
    assert!(contribution_events >= 1);
    let fee_events = events
        .iter()
        .filter(|event| {
            event["event"] == "tx_submitted" && event["payload"]["kind"] == "fee_demand"
        })
        .count();
    assert!(fee_events >= 1);
    let mut last_elapsed = 0u64;
    for event in &events {
        let elapsed = event["elapsed_ms"].as_u64().unwrap();
        assert!(elapsed >= last_elapsed, "logical clock regressed");
        last_elapsed = elapsed;
    }
    // Raw block files retained for every submitted block event.
    for event in events
        .iter()
        .filter(|event| event["event"] == "block_submitted")
    {
        let relative = event["payload"]["block_file"].as_str().unwrap();
        assert!(out.join(relative).exists(), "missing {relative}");
    }
    let blocks = fs::read_dir(out.join("blocks")).unwrap().count();
    assert_eq!(blocks as u64, summary["blocks_submitted"].as_u64().unwrap());
}

#[test]
fn fork_recovery_records_drop_recovery_no_recovery_and_node_agreement() {
    let temp = TempDir::new().unwrap();
    let profile_path = temp.path().join("fork-profile.json");
    let profile = serde_json::json!({
        "name": "helm-revised-forkexp-test-v1",
        "initial_supply": 1000000,
        "initial_mask": "0f".to_string() + &"00".repeat(31),
        "max_difficulty": 6,
        "max_increase": 2,
        "reward_cap": 100000,
        "reward_num": 61,
        "reward_den": 64,
        "descendant_block_version": 1,
        "supply_semantics": "outside_mint_pool",
    });
    fs::write(
        &profile_path,
        serde_json::to_string_pretty(&profile).unwrap(),
    )
    .unwrap();
    let mask = "0f".to_string() + &"00".repeat(31);

    let out = temp.path().join("fork-recovery-run");
    let mut args = run_args(&out, 77, 1);
    let scenario_index = args.iter().position(|arg| arg == "smoke").unwrap();
    args[scenario_index] = "fork-recovery".into();
    let profile_index = args.iter().position(|arg| arg == "--profile").unwrap() + 1;
    args[profile_index] = format!("file:{}", profile_path.display());
    let duration_index = args
        .iter()
        .position(|arg| arg == "--duration-secs")
        .unwrap()
        + 1;
    args[duration_index] = "15".into();
    let attempts_index = args
        .iter()
        .position(|arg| arg == "--attempts-per-sec")
        .unwrap()
        + 1;
    args[attempts_index] = "128".into();
    args.extend([
        "--miner".into(),
        format!("m0:5000:0.0:{mask}:max"),
        "--miner".into(),
        format!("m1:5000:0.0:{mask}:max"),
        "--drop-at-ms".into(),
        "2000".into(),
    ]);
    run_cli(&args).unwrap();
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["scenario"], "fork-recovery");
    assert_eq!(manifest["status"], "completed");
    let summary = read_json(&out.join("summary.json"));
    let fork = &summary["scenario_metrics"]["fork_recovery"];
    assert_eq!(fork["drop_at_ms"], 2000);
    assert_eq!(fork["inherited_difficulty"], 6);
    assert!(fork["first_post_drop_ms"].is_u64());
    assert_eq!(fork["first_post_drop_solved_difficulty"], 6);
    assert_eq!(fork["recovered_lower_difficulty"], true);
    assert!(
        fork["recovery_lower_ms"].as_u64().unwrap() >= fork["first_post_drop_ms"].as_u64().unwrap()
    );
    assert!(fork["recovery_solved_difficulty"].as_u64().unwrap() < 6);
    assert_eq!(
        summary["scenario_metrics"]["winning_branch_agreement"]["all_agreed"],
        true
    );
    assert_eq!(
        summary["scenario_metrics"]["winning_branch_agreement"]["checked"],
        2
    );
    assert_eq!(summary["event_counts"]["hash_rate_drop"], 1);
    assert_eq!(summary["event_counts"]["recovery_lower_difficulty"], 1);
    assert_eq!(summary["event_counts"].get("no_recovery"), None);

    // A very low rate after an immediate drop yields explicit no_recovery.
    let no_recovery_out = temp.path().join("fork-no-recovery-run");
    let mut no_args = run_args(&no_recovery_out, 78, 1);
    let scenario_index = no_args.iter().position(|arg| arg == "smoke").unwrap();
    no_args[scenario_index] = "fork-recovery".into();
    let profile_index = no_args.iter().position(|arg| arg == "--profile").unwrap() + 1;
    no_args[profile_index] = format!("file:{}", profile_path.display());
    let duration_index = no_args
        .iter()
        .position(|arg| arg == "--duration-secs")
        .unwrap()
        + 1;
    no_args[duration_index] = "1".into();
    let attempts_index = no_args
        .iter()
        .position(|arg| arg == "--attempts-per-sec")
        .unwrap()
        + 1;
    no_args[attempts_index] = "1".into();
    no_args.extend([
        "--miner".into(),
        format!("m0:5000:0.0:{mask}:max"),
        "--miner".into(),
        format!("m1:5000:0.0:{mask}:max"),
        "--drop-at-ms".into(),
        "0".into(),
    ]);
    run_cli(&no_args).unwrap();
    let summary = read_json(&no_recovery_out.join("summary.json"));
    let fork = &summary["scenario_metrics"]["fork_recovery"];
    assert_eq!(fork["recovered_lower_difficulty"], false);
    assert_eq!(fork["no_recovery"], true);
    assert_eq!(summary["event_counts"]["hash_rate_drop"], 1);
    assert_eq!(summary["event_counts"]["no_recovery"], 1);
    assert!(fork.get("first_post_drop_ms").is_none());
}

#[test]
fn dispute_window_records_response_expiry_and_watchtower_miss() {
    let temp = TempDir::new().unwrap();
    let mask = "0f".to_string() + &"00".repeat(31);
    let out = temp.path().join("dispute-window-run");
    let mut args = run_args(&out, 98, 1);
    let scenario_index = args.iter().position(|arg| arg == "smoke").unwrap();
    args[scenario_index] = "dispute-window".into();
    let duration_index = args
        .iter()
        .position(|arg| arg == "--duration-secs")
        .unwrap()
        + 1;
    args[duration_index] = "20".into();
    let attempts_index = args
        .iter()
        .position(|arg| arg == "--attempts-per-sec")
        .unwrap()
        + 1;
    args[attempts_index] = "16".into();
    args.extend([
        "--miner".into(),
        format!("m0:5000:0.0:{mask}:max"),
        "--miner".into(),
        format!("m1:5000:0.0:{mask}:max"),
    ]);
    run_cli(&args).unwrap();
    let summary = read_json(&out.join("summary.json"));
    assert_eq!(summary["status"], "completed");
    assert_eq!(summary["scenario"], "dispute-window");
    assert_eq!(summary["event_counts"]["dispute_started"], 1);
    assert_eq!(summary["event_counts"]["settlement_rejected_early"], 1);
    assert_eq!(summary["event_counts"]["newer_state_included"], 1);
    assert_eq!(summary["event_counts"]["dispute_expiry"], 1);
    assert_eq!(summary["event_counts"]["newer_state_expiry"], 1);
    assert_eq!(summary["event_counts"]["settlement_included"], 1);
    assert_eq!(summary["event_counts"].get("watchtower_miss"), None);
    let dispute = &summary["scenario_metrics"]["dispute_window"];
    assert_eq!(dispute["channel_funded"]["state"], 0);
    assert_eq!(dispute["newer_state_included"]["inclusion_delay_blocks"], 1);
    assert!(
        dispute["newer_state_included"]["inclusion_delay_ms"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(dispute["dispute_expiry"]["watchtower_responded"], true);
    assert!(
        dispute["dispute_expiry"]["watchtower_margin_ms"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(dispute["settlement_included"]["state"], 5);
    assert_eq!(
        summary["scenario_metrics"]["winning_branch_agreement"]["all_agreed"],
        true
    );

    let miss_out = temp.path().join("dispute-window-miss-run");
    let mut miss_args = run_args(&miss_out, 99, 1);
    let scenario_index = miss_args.iter().position(|arg| arg == "smoke").unwrap();
    miss_args[scenario_index] = "dispute-window".into();
    let miss_duration = miss_args
        .iter()
        .position(|arg| arg == "--duration-secs")
        .unwrap()
        + 1;
    miss_args[miss_duration] = "20".into();
    let attempts_index = miss_args
        .iter()
        .position(|arg| arg == "--attempts-per-sec")
        .unwrap()
        + 1;
    miss_args[attempts_index] = "16".into();
    miss_args.extend([
        "--miner".into(),
        format!("m0:5000:0.0:{mask}:max"),
        "--miner".into(),
        format!("m1:5000:0.0:{mask}:max"),
        "--dispute-miss".into(),
    ]);
    run_cli(&miss_args).unwrap();
    let summary = read_json(&miss_out.join("summary.json"));
    assert_eq!(summary["status"], "completed");
    assert_eq!(summary["event_counts"]["watchtower_miss"], 1);
    assert_eq!(summary["event_counts"].get("newer_state_included"), None);
    assert_eq!(
        summary["scenario_metrics"]["dispute_window"]["watchtower_miss"]["missed"],
        true
    );
    assert_eq!(
        summary["scenario_metrics"]["dispute_window"]["settlement_included"]["watchtower_missed"],
        true
    );
    assert_eq!(
        summary["scenario_metrics"]["dispute_window"]["settlement_included"]["state"],
        3
    );
}

#[test]
fn ancestor_dotenv_does_not_enable_mining_or_external_bootstrap() {
    let temp = TempDir::new().unwrap();
    fs::write(
        temp.path().join(".env"),
        "HELM_MINING_DIFFICULTY=13\nHELM_MINING_LAZY=false\nHELM_BOOTSTRAP_MULTIADDR=/ip4/127.0.0.1/tcp/1\nHELM_TEST_SLOW_HANDLER_MS=5000\nHELM_MDNS=true\nHELM_PEER_DISCOVERY=auto\n",
    )
    .unwrap();
    let out = temp.path().join("nested/env-run");
    run_cli(&run_args(&out, 6, 1)).unwrap();
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["status"], "completed");
    validate_run_dir(&out, 6);
}
