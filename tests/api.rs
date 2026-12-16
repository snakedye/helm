//! End-to-end wallet API tests.
//!
//! Each test boots its own `helm` node in a temp directory and talks to it over
//! HTTP. Ignored by default because they spawn a real process (and the funded
//! test mines real blocks). Run with:
//!
//! ```sh
//! cargo test -p helm --test api -- --ignored
//! ```

mod support;

use axum::{
    body::{Body, Bytes},
    http::{Request, Response, StatusCode},
};
use const_hex as hex;
use helm_core::{
    Block, Hash, Input, Output, OutputId, SecretKey, Transaction, Version, commitment, keypair,
    matches_mask, miner::mining_solution, sighash,
};
use helm_net::protocol::{
    AddressSummary, BlockSubmission, BlockSubmissionStatus, BlockSummary, DeriveAddressResponse,
    FeeEstimate, NodeInfo, NodeStatus, SighashResponse, SupplyInfo, TransactionDetails,
    TransactionPlan, TransactionSettlement, TransactionStatus,
};
use std::{
    fs::File,
    net::TcpListener,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};
use support::{HttpClient, JsonResponse, node_profile};

struct Node {
    child: Child,
    dir: tempfile::TempDir,
    http: HttpClient,
}

impl Node {
    fn start(mining_enabled: bool, extra_env: &[(&str, &str)]) -> Self {
        Self::start_with_block_file(mining_enabled, extra_env, true)
    }

    fn start_with_block_file(
        mining_enabled: bool,
        extra_env: &[(&str, &str)],
        full_store: bool,
    ) -> Self {
        let dir = tempfile::tempdir().expect("create node directory");
        let log = File::create(dir.path().join("node.log")).expect("create node log");
        let port = free_port();

        let mut command = Command::new(env!("CARGO_BIN_EXE_helm"));
        command
            .current_dir(dir.path())
            .env_clear()
            .env("HELM_INDEX_DB_PATH", dir.path().join("index.db"))
            .env("HELM_API_PORT", port.to_string())
            .env("HELM_SECRET_KEY", hex::encode([1u8; 32]))
            .env("HELM_API_RATE_LIMIT_PER_MIN", "0")
            .env("HELM_MIN_RELAY_FEE_RATE", "0")
            .env("HELM_MDNS", "false")
            .env("HELM_PEER_DISCOVERY", "explicit")
            .stdout(log.try_clone().expect("clone node log"))
            .stderr(log);
        if full_store {
            command.env("HELM_BLOCK_FILE", dir.path().join("blocks.dat"));
        }
        if mining_enabled {
            command.env("HELM_MINING_ENABLED", "true");
        }
        for (key, value) in extra_env {
            command.env(key, value);
        }
        let child = command.spawn().expect("spawn helm node");

        let node = Self {
            child,
            dir,
            http: HttpClient::new(port, Duration::from_secs(10)),
        };
        node.wait_until("the HTTP API is up", Duration::from_secs(30), || {
            node.http.get("/info").is_ok()
        });
        node
    }

    fn get(&self, path: &str) -> Response<Bytes> {
        self.http.get(path).expect("send GET")
    }

    fn post_json<B: serde::Serialize>(&self, path: &str, body: &B) -> Response<Bytes> {
        self.http.post_json(path, body).expect("send POST")
    }

    fn wait_until(&self, what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + timeout;
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(200));
        }
    }

    fn wait_confirmed(&self, tx_hash: &str) -> TransactionStatus {
        let mut status = None;
        self.wait_until("transaction confirmation", Duration::from_secs(90), || {
            let response = self.get(&format!("/transactions/{tx_hash}/status"));
            if !response.status().is_success() {
                return false;
            }
            let parsed: TransactionStatus = response.json().expect("status json");
            let confirmed = parsed.status == helm_net::protocol::TxStatus::Confirmed;
            status = Some(parsed);
            confirmed
        });
        status.expect("status was polled")
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if thread::panicking() {
            let log = std::fs::read_to_string(self.dir.path().join("node.log")).unwrap_or_default();
            let tail: Vec<&str> = log.lines().rev().take(40).collect();
            eprintln!("--- node.log (last {} lines) ---", tail.len());
            for line in tail.into_iter().rev() {
                eprintln!("{line}");
            }
        }
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .map(|addr| addr.port())
        .expect("reserve a local port")
}

fn address(secret: &SecretKey) -> Hash {
    commitment(
        &keypair(secret).verifying_key().to_bytes(),
        Some([0u8; 32].as_slice()),
    )
}

fn signed_block(
    parent_hash: Hash,
    parent_mask: Hash,
    lead_id: OutputId,
    lead_sk: &SecretKey,
    next_supply: u64,
    next_mask: Hash,
    payout: Output,
) -> Block {
    let miner_pk = keypair(lead_sk).verifying_key().to_bytes();
    let outputs = vec![Output::new_v0(next_supply, &next_mask, &[0; 32]), payout];
    let digest = sighash([&lead_id], outputs.iter());
    let input = Input::builder()
        .with_output_id(lead_id)
        .sign(lead_sk, digest)
        .build()
        .unwrap();
    let mut block = Block::new(Version::ONE, parent_hash);
    block.transactions = vec![Transaction::new(vec![input], outputs)];
    let root = block.mining_root();
    let nonce = (0u64..2_000_000)
        .find_map(|attempt| {
            let mut nonce = [0u8; 32];
            nonce[..8].copy_from_slice(&attempt.to_be_bytes());
            let solution = mining_solution(&parent_hash, &miner_pk, &root, &nonce);
            matches_mask(&parent_mask, &solution).then_some(nonce)
        })
        .expect("test nonce");
    block.transactions[0].outputs[0] = Output::new_v0(next_supply, &next_mask, &nonce);
    let digest = sighash([&lead_id], block.transactions[0].outputs.iter());
    block.transactions[0].inputs[0] = Input::builder()
        .with_output_id(lead_id)
        .sign(lead_sk, digest)
        .build()
        .unwrap();
    block
}

#[test]
#[ignore = "end-to-end: spawns a helm node"]
fn api_info_version_openapi_and_error_shape() {
    let node = Node::start(false, &[]);

    let info: NodeInfo = node.get("/info").json().expect("info json");
    assert_eq!(info.status, NodeStatus::Ok);
    assert!(info.network_name.is_empty());
    assert_ne!(info.tip_hash, [0u8; 32]);
    assert_ne!(info.public_key, [0u8; 32]);

    assert_eq!(node.get("/health").status(), StatusCode::NOT_FOUND);

    let version: serde_json::Value = node.get("/version").json().expect("version json");
    assert_eq!(version["name"], "helm");

    let openapi: serde_json::Value = node.get("/openapi.json").json().expect("openapi json");
    assert!(openapi["paths"]["/transactions/plan"].is_object());
    assert!(openapi["paths"]["/info"].is_object());
    assert!(openapi["paths"]["/health"].is_null());
    assert!(openapi.get("components").is_some());
    assert!(openapi["components"].get("securitySchemes").is_none());
    let info_schema = &openapi["components"]["schemas"]["NodeInfo"];
    assert!(info_schema["properties"]["status"].is_object());
    assert!(info_schema["properties"]["needs_reindex"].is_null());
    assert!(info_schema["properties"]["available_supply"].is_null());
    assert!(info_schema["properties"]["cummulative_difficulty"].is_null());
    assert!(info_schema["properties"]["historical_available_supply"].is_object());
    for path in [
        "/supply",
        "/transactions/{hash}/settlement",
        "/blocks",
        "/blocks/{hash}/body",
    ] {
        assert!(
            openapi["paths"][path].is_object(),
            "missing OpenAPI path {path}"
        );
    }
    for schema in [
        "BlockSummary",
        "TransactionSettlement",
        "SupplyInfo",
        "BlockSubmission",
    ] {
        assert!(
            openapi["components"]["schemas"][schema].is_object(),
            "missing OpenAPI schema {schema}"
        );
    }
    let status_schema = &openapi["components"]["schemas"]["NodeStatus"];
    assert_eq!(status_schema["enum"][0], "ok");
    assert_eq!(status_schema["enum"].as_array().map(Vec::len), Some(1));

    assert_eq!(node.get("/blocks/latest").status(), StatusCode::OK);
    let unknown_block = "bb".repeat(32);
    let response = node.get(&format!("/blocks/{unknown_block}"));
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = response.json().expect("block error json");
    assert_eq!(body["code"], "block_not_found");

    let unknown = "aa".repeat(32);
    let response = node
        .http
        .request(
            &format!("/transactions/{unknown}"),
            Request::builder().header("x-request-id", "abc"),
            Body::empty(),
        )
        .expect("GET unknown transaction");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response
            .headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok()),
        Some("abc")
    );
    let body: serde_json::Value = response.json().expect("error json");
    assert_eq!(body["code"], "transaction_not_found");
    assert_eq!(body["request_id"], "abc");
    assert!(body.get("error").is_none());
    assert!(body.get("details").is_some());
}

#[test]
#[ignore = "end-to-end: spawns a helm node"]
fn api_rate_limit_is_per_ip_and_exempts_info() {
    let node = Node::start(false, &[("HELM_API_RATE_LIMIT_PER_MIN", "2")]);

    for _ in 0..5 {
        assert_eq!(node.get("/info").status(), StatusCode::OK);
        assert_eq!(node.get("/version").status(), StatusCode::OK);
    }

    assert_eq!(node.get("/blocks/latest").status(), StatusCode::OK);
    assert_eq!(node.get("/blocks/latest").status(), StatusCode::OK);

    let limited = node.get("/blocks/latest");
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        limited
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok()),
        Some("60")
    );
    let body: serde_json::Value = limited.json().expect("rate limit json");
    assert_eq!(body["code"], "rate_limited");
}

#[test]
#[ignore = "end-to-end: spawns a helm node"]
fn api_body_limit_is_json_and_configurable() {
    let node = Node::start(false, &[("HELM_API_MAX_BODY_BYTES", "1024")]);
    let body = serde_json::json!({
        "inputs": [],
        "outputs": [],
        "pad": "x".repeat(2048),
    });
    let response = node.post_json("/transactions/validate", &body);
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let error: serde_json::Value = response.json().expect("body limit json");
    assert_eq!(error["code"], "payload_too_large");

    // A larger configured limit lets a >2 MiB body reach the handler, proving
    // Axum's default 2 MiB cap was disabled.
    let node = Node::start(false, &[("HELM_API_MAX_BODY_BYTES", "16777216")]);
    let body = serde_json::json!({
        "inputs": [],
        "outputs": [],
        "pad": "x".repeat(3 * 1024 * 1024),
    });
    let response = node.post_json("/transactions/validate", &body);
    assert_ne!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[test]
#[ignore = "end-to-end: spawns a helm node and mines blocks"]
fn api_plan_and_broadcast_flow() {
    let miner: SecretKey = [1u8; 32];
    let node = Node::start(true, &[]);
    let miner_address = address(&miner);

    // Two zero-value self-sends start the chain; with the relay floor disabled
    // the zero-fee bootstrap transaction is accepted. Give each round distinct
    // output data so the hashes differ and each send waits for its own block.
    for round in 0..2u8 {
        let tx = Transaction::new(
            Vec::new(),
            vec![Output::to_address(
                Version::ONE,
                0,
                &miner_address,
                &[round; 32],
            )],
        );
        let response = node.post_json("/transactions", &tx);
        assert_eq!(response.status(), StatusCode::CREATED);
        let body: Hash = response.json().expect("broadcast returns hash");
        node.wait_confirmed(&hex::encode(body));
    }

    let summary: AddressSummary = node
        .get(&format!("/addresses/{}", hex::encode(miner_address)))
        .json()
        .expect("address summary");
    let expected_balance = node_profile().reward(4) * 2;
    assert!(
        summary.balance >= expected_balance,
        "miner should be funded, has {} (expected at least {expected_balance})",
        summary.balance
    );

    let fees: FeeEstimate = node.get("/fees").json().expect("fee estimate");
    assert!(fees.suggested_fee_rate >= 0.0);

    // Derive an address and compare it with the expected commitment.
    let public = keypair(&[2u8; 32]).verifying_key().to_bytes();
    let derived: DeriveAddressResponse = node
        .post_json(
            "/addresses",
            &serde_json::json!({ "public_key": hex::encode(public) }),
        )
        .json()
        .expect("derive address");
    assert_eq!(derived.version, 1);
    assert_eq!(
        derived.address,
        commitment(&public, Some([0u8; 32].as_slice()))
    );

    // Plan a payment, sign it locally, and broadcast it.
    let recipient = address(&[3u8; 32]);
    let plan_request = serde_json::json!({
        "from_addresses": [hex::encode(miner_address)],
        "recipients": [{ "address": hex::encode(recipient), "amount": 1_000 }],
        "fee_rate": 1.0,
    });
    let plan: TransactionPlan = node
        .post_json("/transactions/plan", &plan_request)
        .json()
        .expect("transaction plan");
    assert!(!plan.inputs.is_empty());

    let inputs: Vec<Input> = plan
        .inputs
        .iter()
        .map(|entry| {
            Input::builder()
                .with_output_id(entry.id)
                .sign(&miner, plan.sighash)
                .build()
                .expect("sign input")
        })
        .collect();
    let tx = Transaction::new(inputs, plan.outputs.clone());
    let response = node.post_json("/transactions", &tx);
    assert_eq!(response.status(), StatusCode::CREATED);
    assert!(response.headers().get("x-transaction-fee").is_some());
    let broadcast_hash = hex::encode(tx.hash());
    let expected_location = format!("/transactions/0x{broadcast_hash}");
    assert_eq!(
        response
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok()),
        Some(expected_location.as_str())
    );

    let status = node.wait_confirmed(&broadcast_hash);
    assert_eq!(status.status, helm_net::protocol::TxStatus::Confirmed);
    assert!(status.confirmations >= 1);

    // Revised nodes always keep the full block store, so full transaction
    // lookup is available.
    let lookup = node.get(&format!("/transactions/{broadcast_hash}"));
    assert_eq!(lookup.status(), StatusCode::OK);
    let details: TransactionDetails = lookup.json().expect("transaction details json");
    assert_eq!(details.transaction.hash(), tx.hash());

    // The sighash helper stays consistent with the plan.
    let digest: SighashResponse = node
        .post_json(
            "/transactions/sighash",
            &serde_json::json!({
                "inputs": [{ "tx_hash": hex::encode(plan.inputs[0].id.tx_hash), "index": plan.inputs[0].id.index }],
                "outputs": plan.outputs.clone(),
            }),
        )
        .json()
        .expect("sighash");
    assert_eq!(
        digest.sighash,
        sighash(
            plan.inputs.iter().map(|entry| &entry.id),
            plan.outputs.iter()
        )
    );
}

#[test]
#[ignore = "end-to-end: spawns a helm node"]
#[cfg(debug_assertions)]
fn api_timeout_returns_json() {
    let node = Node::start(
        false,
        &[
            ("HELM_TEST_SLOW_HANDLER_MS", "2000"),
            ("HELM_API_TIMEOUT_SECS", "1"),
        ],
    );
    let response = node.get("/__test/slow");
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    let error: serde_json::Value = response.json().expect("timeout json");
    assert_eq!(error["code"], "request_timeout");
}

#[test]
#[ignore = "end-to-end: spawns a helm node"]
fn api_revised_supply_settlement_block_and_submission() {
    let network_name = "helm-api-revised-test";
    let node = Node::start(false, &[("HELM_GOSSIP_NAMESPACE", network_name)]);
    let profile = node_profile();
    let initial_supply = u64::MAX.to_string();
    let genesis = profile.genesis_block();
    let genesis_hash = profile.genesis_hash();
    let genesis_tx_hash = genesis.transactions[0].hash();

    let info: serde_json::Value = node.get("/info").json().expect("info json");
    assert_eq!(info["network_name"], network_name);
    assert_eq!(info["network_id"], hex::encode(profile.network_id()));
    assert_eq!(info["genesis_hash"], hex::encode(profile.genesis_hash()));
    assert_eq!(info["initial_supply"], initial_supply);
    assert_eq!(info["cumulative_work"], "0");
    assert_eq!(info["tip_solved_difficulty"], 0);
    assert_eq!(info["tip_announced_difficulty"], 4);
    assert_eq!(info["locked_supply"], initial_supply);
    assert_eq!(info["outside_pool"], "0");
    assert_eq!(info["historical_available_supply"], "0");
    assert!(info.get("available_supply").is_none());
    assert!(info.get("cummulative_difficulty").is_none());
    let typed_info: NodeInfo = serde_json::from_value(info).expect("typed NodeInfo");
    assert_eq!(typed_info.tip_hash, genesis_hash);

    let supply: SupplyInfo = node.get("/supply").json().expect("supply json");
    assert_eq!(supply.tip_hash, genesis_hash);
    assert_eq!(supply.network_name, network_name);
    assert_eq!(supply.network_id, hex::encode(profile.network_id()));
    assert_eq!(supply.initial_supply, initial_supply);
    assert_eq!(supply.locked_supply, initial_supply);
    assert_eq!(supply.outside_pool, "0");
    assert_eq!(supply.historical_available_supply, "0");
    assert_eq!(supply.tip_solved_difficulty, 0);
    assert_eq!(supply.tip_announced_difficulty, 4);

    let latest: serde_json::Value = node.get("/blocks/latest").json().expect("latest json");
    assert!(latest.get("available_supply").is_none());
    assert_eq!(latest["cumulative_work"], "0");
    assert_eq!(latest["work_credit"], "0");
    assert_eq!(latest["solved_difficulty"], 0);
    assert_eq!(latest["announced_difficulty"], 4);
    let summary: BlockSummary = serde_json::from_value(latest).expect("typed BlockSummary");
    assert_eq!(summary.hash, genesis_hash);
    assert_eq!(summary.locked_supply, initial_supply);

    let body: Block = node
        .get(&format!("/blocks/{}/body", hex::encode(genesis_hash)))
        .json()
        .expect("block body json");
    assert_eq!(body, genesis);
    let missing_body = node.get(&format!("/blocks/{}/body", "cd".repeat(32)));
    assert_eq!(missing_body.status(), StatusCode::NOT_FOUND);

    let settlement: TransactionSettlement = node
        .get(&format!(
            "/transactions/{}/settlement",
            hex::encode(genesis_tx_hash)
        ))
        .json()
        .expect("settlement json");
    assert!(settlement.canonical);
    assert_eq!(settlement.block_hash, Some(genesis_hash));
    assert_eq!(settlement.confirmations, 1);
    assert_eq!(settlement.credited_work, "0");
    assert_eq!(settlement.included_height, Some(0));

    let unknown = node.get(&format!("/transactions/{}/settlement", "ab".repeat(32)));
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = unknown.json().expect("settlement error json");
    assert_eq!(body["code"], "transaction_not_found");

    let duplicate = node.post_json("/blocks", &genesis);
    assert_eq!(duplicate.status(), StatusCode::OK);
    let submission: BlockSubmission = duplicate.json().expect("submission json");
    assert_eq!(submission.block_hash, genesis_hash);
    assert_eq!(submission.status, BlockSubmissionStatus::Duplicate);
    assert_eq!(submission.tip_hash, genesis_hash);
    assert_eq!(submission.height, 0);
    assert!(submission.canonical);

    let mut unsupported = genesis.clone();
    unsupported.version = Version::TWO;
    let rejected = node.post_json("/blocks", &unsupported);
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = rejected.json().expect("block rejection json");
    assert_eq!(body["code"], "invalid_request");
}

#[test]
#[ignore = "end-to-end: spawns a helm node"]
fn pruned_node_resumes_and_mines_without_a_block_file() {
    let storage = tempfile::tempdir().expect("create persistent storage directory");
    let index_path = storage.path().join("index.db");
    let index_path = index_path.to_str().unwrap();
    let node = Node::start_with_block_file(false, &[("HELM_INDEX_DB_PATH", index_path)], false);

    let profile = node_profile();
    let genesis = profile.genesis_block();
    let reward = profile.reward(4);
    let secret = [8; 32];
    let miner = keypair(&secret).verifying_key().to_bytes();
    let child = |tag| {
        signed_block(
            profile.genesis_hash(),
            profile.parameters().initial_mask,
            OutputId::new(genesis.transactions[0].hash(), 0),
            &secret,
            profile.parameters().initial_supply - reward,
            profile.parameters().initial_mask,
            Output::new_v1(reward, &miner, &[tag; 32]),
        )
    };
    let block = child(1);
    let hash = block.header().hash();
    let response = node.post_json("/blocks", &block);
    assert!(response.status().is_success());
    let submission: BlockSubmission = response.json().unwrap();
    assert_eq!(submission.status, BlockSubmissionStatus::Accepted);
    assert_eq!(submission.tip_hash, hash);

    let body_path = format!("/blocks/{}/body", hex::encode(hash));
    let response = node.get(&body_path);
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    let error: serde_json::Value = response.json().unwrap();
    assert_eq!(error["code"], "full_block_store_required");
    assert_eq!(
        node.post_json("/blocks", &child(2)).status(),
        StatusCode::BAD_REQUEST
    );
    assert!(!node.dir.path().join("blocks.dat").exists());
    drop(node);

    let node = Node::start_with_block_file(
        true,
        &[
            ("HELM_INDEX_DB_PATH", index_path),
            ("HELM_BLOCK_FILE", ""),
            ("HELM_MINING_LAZY", "false"),
        ],
        false,
    );
    let block_path = format!("/blocks/{}", hex::encode(hash));
    let summary: BlockSummary = node.get(&block_path).json().unwrap();
    assert_eq!(summary.hash, hash);
    node.wait_until(
        "a mined Block after restart",
        Duration::from_secs(20),
        || {
            let tip: BlockSummary = node.get("/blocks/latest").json().unwrap();
            tip.height > 1
        },
    );
    assert!(!node.dir.path().join("blocks.dat").exists());
}

#[test]
#[ignore = "end-to-end: spawns a helm node"]
fn api_branch_switch_updates_settlement_supply_and_orphans() {
    let node = Node::start(false, &[]);
    let profile = node_profile();
    let initial_supply = profile.parameters().initial_supply;
    let genesis = profile.genesis_block();
    let genesis_lead = OutputId::new(genesis.transactions[0].hash(), 0);
    let x_sk = [61u8; 32];
    let x_pk = keypair(&x_sk).verifying_key().to_bytes();
    let x1 = signed_block(
        profile.genesis_hash(),
        profile.parameters().initial_mask,
        genesis_lead,
        &x_sk,
        initial_supply - 1_000,
        profile.parameters().initial_mask,
        Output::new_v1(1_000, &x_pk, &[0x11; 32]),
    );
    let x1_hash = x1.header().hash();
    let x1_tx_hash = hex::encode(x1.transactions[0].hash());

    let response = node.post_json("/blocks", &x1);
    assert_eq!(response.status(), StatusCode::OK);
    let submitted: BlockSubmission = response.json().expect("submission json");
    assert_eq!(submitted.status, BlockSubmissionStatus::Accepted);
    assert!(submitted.canonical);
    assert_eq!(submitted.tip_hash, x1_hash);
    assert_eq!(submitted.height, 1);

    let info: NodeInfo = node.get("/info").json().expect("info json");
    assert_eq!(info.tip_height, 1);
    assert_eq!(info.cumulative_work, "16");
    assert_eq!(info.tip_solved_difficulty, 4);
    assert_eq!(info.tip_announced_difficulty, 4);
    assert_eq!(info.locked_supply, (initial_supply - 1_000).to_string());
    assert_eq!(info.outside_pool, "1000");
    assert_eq!(info.historical_available_supply, "1000");

    let settlement: TransactionSettlement = node
        .get(&format!("/transactions/{x1_tx_hash}/settlement"))
        .json()
        .expect("x1 settlement json");
    assert!(settlement.canonical);
    assert_eq!(settlement.block_hash, Some(x1_hash));
    assert_eq!(settlement.confirmations, 1);
    assert_eq!(settlement.credited_work, "16");
    assert_eq!(settlement.included_height, Some(1));

    let pending = Transaction::new(
        vec![],
        vec![Output::to_address(
            Version::ONE,
            0,
            &address(&[9u8; 32]),
            &[0x55; 32],
        )],
    );
    assert_eq!(
        node.post_json("/transactions", &pending).status(),
        StatusCode::CREATED
    );
    let pending_hash = hex::encode(pending.hash());
    let pending_settlement: TransactionSettlement = node
        .get(&format!("/transactions/{pending_hash}/settlement"))
        .json()
        .expect("pending settlement json");
    assert!(!pending_settlement.canonical);
    assert_eq!(pending_settlement.block_hash, None);
    assert_eq!(pending_settlement.confirmations, 0);
    assert_eq!(pending_settlement.credited_work, "0");
    assert_eq!(pending_settlement.included_height, None);

    // Build a competing equal-work branch and extend it to become heavier.
    let y_sk = [62u8; 32];
    let y_pk = keypair(&y_sk).verifying_key().to_bytes();
    let y1 = signed_block(
        profile.genesis_hash(),
        profile.parameters().initial_mask,
        genesis_lead,
        &y_sk,
        initial_supply - 2_000,
        profile.parameters().initial_mask,
        Output::new_v1(2_000, &y_pk, &[0x22; 32]),
    );
    let y1_hash = y1.header().hash();
    let retained: BlockSubmission = node
        .post_json("/blocks", &y1)
        .json()
        .expect("retained submission json");
    assert_eq!(retained.status, BlockSubmissionStatus::Accepted);
    assert!(!retained.canonical);
    assert_eq!(retained.tip_hash, x1_hash);
    assert_eq!(retained.height, 1);

    let y1_lead = OutputId::new(y1.transactions[0].hash(), 0);
    let y2 = signed_block(
        y1_hash,
        profile.parameters().initial_mask,
        y1_lead,
        &y_sk,
        initial_supply - 3_000,
        profile.parameters().initial_mask,
        Output::new_v1(1_000, &y_pk, &[0x33; 32]),
    );
    let y2_hash = y2.header().hash();
    let switched: BlockSubmission = node
        .post_json("/blocks", &y2)
        .json()
        .expect("switch submission json");
    assert_eq!(switched.status, BlockSubmissionStatus::Accepted);
    assert!(switched.canonical);
    assert_eq!(switched.tip_hash, y2_hash);
    assert_eq!(switched.height, 2);

    let info: NodeInfo = node.get("/info").json().expect("switched info json");
    assert_eq!(info.tip_hash, y2_hash);
    assert_eq!(info.tip_height, 2);
    assert_eq!(info.cumulative_work, "32");
    assert_eq!(info.locked_supply, (initial_supply - 3_000).to_string());
    assert_eq!(info.outside_pool, "3000");
    assert_eq!(info.historical_available_supply, "3000");
    let supply: SupplyInfo = node.get("/supply").json().expect("switched supply json");
    assert_eq!(supply.tip_hash, y2_hash);
    assert_eq!(supply.cumulative_work, "32");
    assert_eq!(supply.locked_supply, (initial_supply - 3_000).to_string());
    assert_eq!(supply.outside_pool, "3000");
    assert_eq!(supply.historical_available_supply, "3000");

    let latest: BlockSummary = node
        .get("/blocks/latest")
        .json()
        .expect("switched latest block json");
    assert_eq!(latest.hash, y2_hash);
    assert_eq!(latest.height, 2);
    assert_eq!(latest.cumulative_work, "32");
    assert_eq!(latest.work_credit, "16");

    let orphaned: TransactionSettlement = node
        .get(&format!("/transactions/{x1_tx_hash}/settlement"))
        .json()
        .expect("orphaned settlement json");
    assert!(!orphaned.canonical);
    assert_eq!(orphaned.block_hash, Some(x1_hash));
    assert_eq!(orphaned.confirmations, 0);
    assert_eq!(orphaned.credited_work, "0");
    assert_eq!(orphaned.included_height, Some(1));

    let y1_tx_hash = hex::encode(y1.transactions[0].hash());
    let canonical_y1: TransactionSettlement = node
        .get(&format!("/transactions/{y1_tx_hash}/settlement"))
        .json()
        .expect("canonical y1 settlement json");
    assert!(canonical_y1.canonical);
    assert_eq!(canonical_y1.block_hash, Some(y1_hash));
    assert_eq!(canonical_y1.confirmations, 2);
    assert_eq!(canonical_y1.credited_work, "32");
    assert_eq!(canonical_y1.included_height, Some(1));

    let pending_after: TransactionSettlement = node
        .get(&format!("/transactions/{pending_hash}/settlement"))
        .json()
        .expect("pending after switch settlement json");
    assert!(!pending_after.canonical);
    assert_eq!(pending_after.block_hash, None);
    assert_eq!(pending_after.credited_work, "0");
}

#[test]
#[ignore = "end-to-end: spawns a helm node"]
fn api_validation_reports_bad_and_empty_transactions() {
    let node = Node::start(false, &[]);

    let empty = Transaction::new(Vec::new(), Vec::new());
    let response = node.post_json("/transactions/validate", &empty);
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let error: serde_json::Value = response.json().expect("validation error json");
    assert_eq!(error["code"], "invalid_transaction");

    let request = serde_json::json!({
        "inputs": [{ "tx_hash": "zz", "index": 0 }],
        "outputs": [],
    });
    let response = node.post_json("/transactions/sighash", &request);
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error: serde_json::Value = response.json().expect("invalid hex json");
    assert_eq!(error["code"], "invalid_request");
}
