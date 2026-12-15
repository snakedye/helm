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
fn file_profile_and_skeleton_scenario_are_recorded() {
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

    let skeleton_out = temp.path().join("skeleton-run");
    let mut skeleton_args = run_args(&skeleton_out, 5, 1);
    let scenario_index = skeleton_args
        .iter()
        .position(|arg| arg == "--scenario")
        .unwrap()
        + 1;
    skeleton_args[scenario_index] = "sponsorship".into();
    run_cli(&skeleton_args).unwrap();
    let manifest = read_json(&skeleton_out.join("manifest.json"));
    assert_eq!(manifest["scenario"], "sponsorship");
    assert_eq!(manifest["status"], "completed");
    let summary = read_json(&skeleton_out.join("summary.json"));
    assert_eq!(summary["event_counts"]["scenario_skeleton"], 1);
    assert_eq!(summary["max_height"], 0);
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
