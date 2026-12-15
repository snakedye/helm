//! End-to-end wallet API tests.
//!
//! Each test boots its own `helm` node in a temp directory and talks to it over
//! HTTP. Ignored by default because they spawn a real process (and the funded
//! test mines real blocks). Run with:
//!
//! ```sh
//! cargo test -p helm --test api -- --ignored
//! ```

use const_hex as hex;
use helm_core::{
    Hash, Input, Output, SecretKey, Transaction, Version, commitment, keypair, sighash,
};
use helm_net::protocol::{
    AddressSummary, DeriveAddressResponse, FeeEstimate, NodeInfo, NodeStatus, SighashResponse,
    TransactionDetails, TransactionPlan, TransactionStatus,
};
use std::{
    fs::File,
    net::TcpListener,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

struct Node {
    child: Child,
    url: String,
    dir: tempfile::TempDir,
    http: reqwest::blocking::Client,
}

impl Node {
    fn start(difficulty: &str, extra_env: &[(&str, &str)]) -> Self {
        let next_mask = if difficulty == "64" {
            "ff".repeat(32)
        } else {
            "3f00000000000000000000000000000000000000000000000000000000000000".to_string()
        };
        let dir = tempfile::tempdir().expect("create node directory");
        let log = File::create(dir.path().join("node.log")).expect("create node log");
        let port = free_port();

        let mut command = Command::new(env!("CARGO_BIN_EXE_helm"));
        command
            .current_dir(dir.path())
            .env_clear()
            .env("HELM_INDEX_DB_PATH", dir.path().join("index.db"))
            .env("HELM_BLOCK_FILE", dir.path().join("blocks.dat"))
            .env(
                "HELM_NETWORK_NAME",
                format!("helm-api-e2e-{}", std::process::id()),
            )
            .env("HELM_API_PORT", port.to_string())
            .env("HELM_SECRET_KEY", hex::encode([1u8; 32]))
            .env("HELM_MINING_NEXT_MASK", next_mask)
            .env("HELM_API_RATE_LIMIT_PER_MIN", "0")
            .env("HELM_MIN_RELAY_FEE_RATE", "0")
            .stdout(log.try_clone().expect("clone node log"))
            .stderr(log);
        for (key, value) in extra_env {
            command.env(key, value);
        }
        let child = command.spawn().expect("spawn helm node");

        let node = Self {
            child,
            url: format!("http://127.0.0.1:{port}"),
            dir,
            http: reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("build HTTP client"),
        };
        node.wait_until("the HTTP API is up", Duration::from_secs(30), || {
            node.http.get(format!("{}/info", node.url)).send().is_ok()
        });
        node
    }

    fn get(&self, path: &str) -> reqwest::blocking::Response {
        self.http
            .get(format!("{}{path}", self.url))
            .send()
            .expect("send GET")
    }

    fn post_json<B: serde::Serialize>(&self, path: &str, body: &B) -> reqwest::blocking::Response {
        self.http
            .post(format!("{}{path}", self.url))
            .json(body)
            .send()
            .expect("send POST")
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

#[test]
#[ignore = "end-to-end: spawns a helm node"]
fn api_info_version_openapi_and_error_shape() {
    let node = Node::start("64", &[]);

    let info: NodeInfo = node.get("/info").json().expect("info json");
    assert_eq!(info.status, NodeStatus::Ok);
    assert_ne!(info.tip_hash, [0u8; 32]);
    assert_ne!(info.public_key, [0u8; 32]);

    assert_eq!(node.get("/health").status(), reqwest::StatusCode::NOT_FOUND);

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
    assert!(info_schema["properties"]["available_supply"].is_object());
    let status_schema = &openapi["components"]["schemas"]["NodeStatus"];
    assert_eq!(status_schema["enum"][0], "ok");
    assert_eq!(status_schema["enum"].as_array().map(Vec::len), Some(1));

    assert_eq!(node.get("/blocks/latest").status(), reqwest::StatusCode::OK);
    let unknown_block = "bb".repeat(32);
    let response = node.get(&format!("/blocks/{unknown_block}"));
    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
    let body: serde_json::Value = response.json().expect("block error json");
    assert_eq!(body["code"], "block_not_found");

    let unknown = "aa".repeat(32);
    let response = node
        .http
        .get(format!("{}/transactions/{unknown}", node.url))
        .header("x-request-id", "abc")
        .send()
        .expect("GET unknown transaction");
    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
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
    let node = Node::start("64", &[("HELM_API_RATE_LIMIT_PER_MIN", "2")]);

    for _ in 0..5 {
        assert_eq!(node.get("/info").status(), reqwest::StatusCode::OK);
        assert_eq!(node.get("/version").status(), reqwest::StatusCode::OK);
    }

    assert_eq!(node.get("/blocks/latest").status(), reqwest::StatusCode::OK);
    assert_eq!(node.get("/blocks/latest").status(), reqwest::StatusCode::OK);

    let limited = node.get("/blocks/latest");
    assert_eq!(limited.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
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
    let node = Node::start("64", &[("HELM_API_MAX_BODY_BYTES", "1024")]);
    let body = serde_json::json!({
        "inputs": [],
        "outputs": [],
        "pad": "x".repeat(2048),
    });
    let response = node.post_json("/transactions/validate", &body);
    assert_eq!(response.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
    let error: serde_json::Value = response.json().expect("body limit json");
    assert_eq!(error["code"], "payload_too_large");

    // A larger configured limit lets a >2 MiB body reach the handler, proving
    // Axum's default 2 MiB cap was disabled.
    let node = Node::start("64", &[("HELM_API_MAX_BODY_BYTES", "16777216")]);
    let body = serde_json::json!({
        "inputs": [],
        "outputs": [],
        "pad": "x".repeat(3 * 1024 * 1024),
    });
    let response = node.post_json("/transactions/validate", &body);
    assert_ne!(response.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
}

#[test]
#[ignore = "end-to-end: spawns a helm node and mines blocks"]
fn api_plan_and_broadcast_flow() {
    let miner: SecretKey = [1u8; 32];
    let node = Node::start("8", &[]);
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
        assert_eq!(response.status(), reqwest::StatusCode::CREATED);
        let body: Hash = response.json().expect("broadcast returns hash");
        node.wait_confirmed(&hex::encode(body));
    }

    let summary: AddressSummary = node
        .get(&format!("/addresses/{}", hex::encode(miner_address)))
        .json()
        .expect("address summary");
    assert!(
        summary.balance >= 40_000,
        "miner should be funded, has {}",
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
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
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
    assert_eq!(lookup.status(), reqwest::StatusCode::OK);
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
        "64",
        &[
            ("HELM_TEST_SLOW_HANDLER_MS", "2000"),
            ("HELM_API_TIMEOUT_SECS", "1"),
        ],
    );
    let response = node.get("/__test/slow");
    assert_eq!(response.status(), reqwest::StatusCode::REQUEST_TIMEOUT);
    let error: serde_json::Value = response.json().expect("timeout json");
    assert_eq!(error["code"], "request_timeout");
}

#[test]
#[ignore = "end-to-end: spawns a helm node"]
fn api_validation_reports_bad_and_empty_transactions() {
    let node = Node::start("64", &[]);

    let empty = Transaction::new(Vec::new(), Vec::new());
    let response = node.post_json("/transactions/validate", &empty);
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: serde_json::Value = response.json().expect("validation error json");
    assert_eq!(error["code"], "invalid_transaction");

    let request = serde_json::json!({
        "inputs": [{ "tx_hash": "zz", "index": 0 }],
        "outputs": [],
    });
    let response = node.post_json("/transactions/sighash", &request);
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    let error: serde_json::Value = response.json().expect("invalid hex json");
    assert_eq!(error["code"], "invalid_request");
}
