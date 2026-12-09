//! End-to-end tests: each test boots a fresh mining `helm` node and drives one
//! `helm-cli` command (or one multisig workflow) against its HTTP API.
//!
//! Ignored by default because they need the `helm-cli` binary and wait on real
//! block production. Run them with:
//!
//! ```sh
//! cargo build -p helm-cli && cargo test -p helm --test cli -- --ignored
//! ```
//!
//! Tests hold a process-wide lock for their whole body. Nodes on the same host
//! share one mDNS namespace, so concurrent nodes would discover and sync each
//! other's chains even though each runs on its own port and directory.

use const_hex as hex;
use helm_core::{
    Hash, Input, Output, PublicKey, SecretKey, Transaction, commitment, keypair,
    ledger::{OutputEntry, Query},
    multisig::MultisigPolicy,
    sighash,
};
use helm_net::protocol::MempoolEntry;
use std::{
    fs::File,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Output as ProcessOutput},
    sync::{Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};

/// Output data used by single-key wallets, matching `helm-cli`.
const DATA: Hash = [0; 32];

/// Low enough that a 10k-attempt mining batch finds a block almost every round,
/// high enough that the reward after block 1 funds the whole test.
const MINING_DIFFICULTY: &str = "8";

/// The miner sleeps 5 s between rounds, so a confirmation usually takes 5-10 s.
const CONFIRMATION_TIMEOUT: Duration = Duration::from_secs(90);

struct Wallet {
    secret: SecretKey,
    public: PublicKey,
}

impl Wallet {
    /// Deterministic key; every run starts a fresh chain, so reuse is harmless.
    fn new(seed: u8) -> Self {
        let secret = [seed; 32];
        let public = keypair(&secret).verifying_key().to_bytes();
        Self { secret, public }
    }

    fn address(&self) -> Hash {
        commitment(&self.public, Some(DATA.as_slice()))
    }

    fn secret_hex(&self) -> String {
        hex::encode(self.secret)
    }

    fn public_hex(&self) -> String {
        hex::encode(self.public)
    }
}

/// A `helm` node running in its own temp directory, killed on drop.
struct Node {
    child: Child,
    url: String,
    dir: tempfile::TempDir,
    http: reqwest::blocking::Client,
}

impl Node {
    fn start(miner: &Wallet) -> Self {
        Self::start_with_difficulty(miner, MINING_DIFFICULTY)
    }

    /// Start a node whose miner uses `difficulty`. A very high difficulty makes
    /// block production practically impossible, so transactions stay pending.
    fn start_with_difficulty(miner: &Wallet, difficulty: &str) -> Self {
        let dir = tempfile::tempdir().expect("create node directory");
        let log = File::create(dir.path().join("node.log")).expect("create node log");
        let port = free_port();

        // Clear the environment and run from the temp directory so neither the
        // caller's HELM_* variables nor the repo's `.env` reach the node.
        let mut command = Command::new(env!("CARGO_BIN_EXE_helm"));
        command
            .current_dir(dir.path())
            .env_clear()
            .env(
                "HELM_NETWORK_NAME",
                format!("helm-cli-e2e-{}", std::process::id()),
            )
            .env("HELM_API_PORT", port.to_string())
            .env("HELM_SECRET_KEY", miner.secret_hex())
            .env("HELM_MINING_DIFFICULTY", difficulty)
            .env("HELM_API_RATE_LIMIT_PER_MIN", "0")
            .env("HELM_MIN_RELAY_FEE_RATE", "0")
            .stdout(log.try_clone().expect("clone node log"))
            .stderr(log);
        if let Ok(filter) = std::env::var("RUST_LOG") {
            command.env("RUST_LOG", filter);
        }
        let child = command.spawn().expect("spawn helm node");

        let node = Self {
            child,
            url: format!("http://127.0.0.1:{port}"),
            dir,
            http: reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .expect("build HTTP client"),
        };
        node.wait_until("the HTTP API is up", Duration::from_secs(30), || {
            node.http.get(format!("{}/info", node.url)).send().is_ok()
        });
        node
    }

    /// Run `helm-cli <url> <args>` and return stdout, failing the test on a non-zero exit.
    fn cli(&self, args: &[&str]) -> String {
        let output = self.run_cli(args);
        assert!(
            output.status.success(),
            "helm-cli {args:?} failed ({})\n--- stdout ---\n{}\n--- stderr ---\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        String::from_utf8(output.stdout).expect("helm-cli stdout is UTF-8")
    }

    /// [`Node::cli`] with owned arguments, for plans built at runtime.
    fn cli_owned(&self, args: &[String]) -> String {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.cli(&args)
    }

    /// Run `helm-cli <url> <args>` and return stderr, failing the test if it succeeds.
    fn cli_fails(&self, args: &[&str]) -> String {
        let output = self.run_cli(args);
        assert!(
            !output.status.success(),
            "helm-cli {args:?} unexpectedly succeeded\n--- stdout ---\n{}\n--- stderr ---\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    /// [`Node::cli_fails`] with owned arguments, for plans built at runtime.
    fn cli_fails_owned(&self, args: &[String]) -> String {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.cli_fails(&args)
    }

    fn run_cli(&self, args: &[&str]) -> ProcessOutput {
        Command::new(cli_binary())
            .arg(&self.url)
            .args(args)
            .output()
            .expect("run helm-cli")
    }

    fn info(&self) -> serde_json::Value {
        self.http
            .get(format!("{}/info", self.url))
            .send()
            .and_then(|resp| resp.error_for_status())
            .and_then(|resp| resp.json())
            .expect("fetch node info")
    }

    fn mempool(&self) -> Vec<MempoolEntry> {
        self.http
            .get(format!("{}/mempool", self.url))
            .send()
            .and_then(|resp| resp.error_for_status())
            .and_then(|resp| resp.json())
            .expect("fetch mempool")
    }

    fn outputs(&self, address: Hash) -> Vec<OutputEntry> {
        self.http
            .post(format!("{}/outputs/search", self.url))
            .json(&Query::Addresses(vec![address]))
            .send()
            .and_then(|resp| resp.error_for_status())
            .and_then(|resp| resp.json())
            .expect("search outputs")
    }

    fn balance(&self, address: Hash) -> u64 {
        self.outputs(address)
            .iter()
            .map(|entry| entry.output.amount())
            .sum()
    }

    /// Unspent outputs of one transaction, by output index.
    fn outputs_of(&self, tx_hash: &str) -> Vec<OutputEntry> {
        let tx_hash = hex::decode_to_array(tx_hash.trim_start_matches("0x")).expect("tx hash hex");
        let mut entries: Vec<OutputEntry> = self
            .http
            .post(format!("{}/outputs/search", self.url))
            .json(&Query::TransactionID(tx_hash))
            .send()
            .and_then(|resp| resp.error_for_status())
            .and_then(|resp| resp.json())
            .expect("search transaction outputs");
        entries.sort_by_key(|entry| entry.id.index);
        entries
    }

    /// `(address, amount)` of each unspent output of `tx_hash`, by output index.
    fn tx_outputs(&self, tx_hash: &str) -> Vec<(Hash, u64)> {
        self.outputs_of(tx_hash)
            .iter()
            .map(|entry| (*entry.output.address(), entry.output.amount()))
            .collect()
    }

    /// Number of confirmations reported for `tx_hash`. The containing block
    /// counts, so a transaction in the tip block has one confirmation and an
    /// unknown transaction has zero.
    fn confirmations(&self, tx_hash: &str) -> u64 {
        let tx_hash = tx_hash.trim_start_matches("0x");
        let body: serde_json::Value = self
            .http
            .get(format!(
                "{}/transactions/0x{tx_hash}/confirmations",
                self.url
            ))
            .send()
            .and_then(|resp| resp.error_for_status())
            .and_then(|resp| resp.json())
            .expect("fetch confirmations");
        body["confirmations"].as_u64().expect("confirmation count")
    }

    /// Whether `tx_hash` is in a block. A transaction in the tip block has one
    /// confirmation; unknown transactions have zero.
    fn is_included(&self, tx_hash: &str) -> bool {
        self.confirmations(tx_hash) >= 1
    }

    /// Block until `tx_hash` is in a block. Wallets only see confirmed outputs,
    /// so every spend must confirm before the next one is built.
    fn wait_confirmed(&self, tx_hash: &str) {
        self.wait_until(
            &format!("transaction {tx_hash} to confirm"),
            CONFIRMATION_TIMEOUT,
            || self.is_included(tx_hash),
        );
    }

    fn wait_until(&self, what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + timeout;
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(500));
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if thread::panicking() {
            let log = std::fs::read_to_string(self.dir.path().join("node.log")).unwrap_or_default();
            let tail: Vec<&str> = log.lines().rev().take(60).collect();
            eprintln!("--- node.log (last {} lines) ---", tail.len());
            for line in tail.into_iter().rev() {
                eprintln!("{line}");
            }
        }
    }
}

/// `helm-cli` lives in another package, so Cargo does not expose its path to
/// this test. It is built into the same target directory as the node.
fn cli_binary() -> PathBuf {
    let path = Path::new(env!("CARGO_BIN_EXE_helm"))
        .with_file_name(format!("helm-cli{}", std::env::consts::EXE_SUFFIX));
    assert!(
        path.exists(),
        "{} not found; run `cargo build -p helm-cli` with the same profile first",
        path.display()
    );
    path
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .map(|addr| addr.port())
        .expect("reserve a local port")
}

/// Value of the last `│  <key>: <value>` line in `helm-cli` output, without a `0x` prefix.
fn field<'a>(output: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}:");
    output
        .lines()
        .filter_map(|line| line.trim_start_matches('│').trim().strip_prefix(&prefix))
        .last()
        .map(|value| value.trim().trim_start_matches("0x"))
        .unwrap_or_else(|| panic!("no `{key}` field in helm-cli output:\n{output}"))
}

/// Held for the whole body of every test: nodes share the host's mDNS
/// namespace, so two live nodes would sync each other's chains.
static NODE_LOCK: Mutex<()> = Mutex::new(());

fn exclusive_node() -> MutexGuard<'static, ()> {
    // Ignore poisoning so one failing test does not cascade into the rest.
    NODE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The three keys of the 2-of-3 multisig policy used by the spend tests.
fn signers() -> [Wallet; 3] {
    [Wallet::new(4), Wallet::new(5), Wallet::new(6)]
}

/// Start a node and mine the two bootstrap blocks that fund the miner.
///
/// The miner only builds a block when the mempool is non-empty. A zero-amount
/// self-send from an empty wallet is valid (no inputs, zero outputs), so it
/// starts the chain. Block 1 pays the genesis mask's minimum reward; block 2
/// pays the full reward under the configured difficulty.
fn funded_node() -> (Node, Wallet) {
    let miner = Wallet::new(1);
    let node = Node::start(&miner);
    for _ in 0..2 {
        let before = node.info()["tip_height"].as_u64().unwrap_or(0);
        node.cli(&[
            "send-to",
            "--secret-key",
            &miner.secret_hex(),
            "--amount",
            "0",
        ]);
        node.wait_until("the next block", CONFIRMATION_TIMEOUT, || {
            node.info()["tip_height"].as_u64().unwrap_or(0) > before
        });
    }
    let funded = node.balance(miner.address());
    assert!(
        funded >= 100_000,
        "miner should be funded after two blocks, has {funded}"
    );
    (node, miner)
}

/// Send `amount` from `from` to `to` through `helm-cli` and wait for confirmation.
fn send(node: &Node, from: &Wallet, to: &Wallet, amount: u64) -> String {
    let out = node.cli(&[
        "send-to",
        "--secret-key",
        &from.secret_hex(),
        "--address",
        &hex::encode(to.address()),
        "--amount",
        &amount.to_string(),
    ]);
    let hash = field(&out, "Transaction Hash").to_owned();
    node.wait_confirmed(&hash);
    hash
}

/// A 2-of-3 policy created on-chain and worth 50_000.
struct Policy {
    policy: MultisigPolicy,
    address: Hash,
    create_hash: String,
    keys: Vec<String>,
}

/// Run `multisig create` funded from `miner` and wait for it to confirm.
fn create_policy(node: &Node, miner: &Wallet, signers: &[Wallet; 3]) -> Policy {
    let policy = MultisigPolicy::new(2, signers.iter().map(|signer| signer.public).collect())
        .expect("valid 2-of-3 policy");
    let address = policy.script_output(0).address().to_owned();
    let keys: Vec<String> = signers.iter().map(Wallet::public_hex).collect();

    let mut args = vec![
        "multisig".to_owned(),
        "create".to_owned(),
        "--threshold".to_owned(),
        "2".to_owned(),
    ];
    for key in &keys {
        args.push("--key".to_owned());
        args.push(key.clone());
    }
    args.push("--amount".to_owned());
    args.push("50000".to_owned());
    args.push("--secret-key".to_owned());
    args.push(miner.secret_hex());

    let out = node.cli_owned(&args);
    assert_eq!(field(&out, "Address"), hex::encode(address));
    let create_hash = field(&out, "Transaction Hash").to_owned();
    node.wait_confirmed(&create_hash);
    assert_eq!(node.tx_outputs(&create_hash)[0], (address, 50_000));

    Policy {
        policy,
        address,
        create_hash,
        keys,
    }
}

/// Arguments shared by `multisig sign` and `multisig spend`.
fn plan_args(policy: &Policy, amount: u64, recipient: &Wallet, input: Option<&str>) -> Vec<String> {
    let mut args = vec!["--threshold".to_owned(), "2".to_owned()];
    for key in &policy.keys {
        args.push("--key".to_owned());
        args.push(key.clone());
    }
    args.push("--amount".to_owned());
    args.push(amount.to_string());
    args.push("--address".to_owned());
    args.push(hex::encode(recipient.address()));
    if let Some(input) = input {
        args.push("--input".to_owned());
        args.push(input.to_owned());
    }
    args
}

/// Run `multisig sign` and return its `(Entry, Digest)` fields.
fn sign_entry(node: &Node, signer: &Wallet, plan: &[String]) -> (String, String) {
    let mut args = vec!["multisig".to_owned(), "sign".to_owned()];
    args.extend_from_slice(plan);
    args.push("--secret-key".to_owned());
    args.push(signer.secret_hex());
    let out = node.cli_owned(&args);
    (
        field(&out, "Entry").to_owned(),
        field(&out, "Digest").to_owned(),
    )
}

/// Build `multisig spend` arguments from a plan and its signature entries.
fn spend_args(plan: &[String], entries: &[String], digest: &str) -> Vec<String> {
    let mut args = vec!["multisig".to_owned(), "spend".to_owned()];
    args.extend_from_slice(plan);
    for entry in entries {
        args.push("--signature".to_owned());
        args.push(entry.clone());
    }
    args.push("--sighash".to_owned());
    args.push(digest.to_owned());
    args
}

/// Prefix of the signature entry for `signer`: its one-based position in the
/// sorted policy keys.
fn entry_index(policy: &Policy, signer: &Wallet) -> String {
    let position = policy
        .policy
        .keys()
        .iter()
        .position(|key| key == &signer.public)
        .expect("signer is in the policy");
    format!("{}:", position + 1)
}

#[test]
#[ignore = "end-to-end: needs `cargo build -p helm-cli` and mines real blocks"]
fn cli_info_reports_the_node_key() {
    let _guard = exclusive_node();
    let miner = Wallet::new(1);
    let node = Node::start(&miner);

    let out = node.cli(&["info"]);
    assert!(
        out.contains(&miner.public_hex()),
        "info should report the node's public key:\n{out}"
    );
    assert_eq!(node.info()["tip_height"], 0);
}

#[test]
#[ignore = "end-to-end: needs `cargo build -p helm-cli` and mines real blocks"]
fn cli_send_to_self_funds_the_miner() {
    let _guard = exclusive_node();
    let (node, miner) = funded_node();

    let funded = node.balance(miner.address());
    assert!(
        funded >= 100_000,
        "miner should be funded after two blocks, has {funded}"
    );
}

#[test]
#[ignore = "end-to-end: needs `cargo build -p helm-cli` and mines real blocks"]
fn cli_send_to_recipient() {
    let _guard = exclusive_node();
    let (node, miner) = funded_node();
    let bob = Wallet::new(2);

    let send_hash = send(&node, &miner, &bob, 10_000);
    assert_eq!(node.tx_outputs(&send_hash)[0], (bob.address(), 10_000));
    // Address search is not limited to the node's key.
    assert_eq!(node.balance(bob.address()), 10_000);
    // A transaction in the tip block has a confirmation; an unknown hash has none.
    assert!(node.confirmations(&send_hash) >= 1);
    assert_eq!(node.confirmations(&hex::encode([0xAB; 32])), 0);
}

#[test]
#[ignore = "end-to-end: needs `cargo build -p helm-cli` and mines real blocks"]
fn cli_broadcast() {
    let _guard = exclusive_node();
    let (node, miner) = funded_node();
    let bob = Wallet::new(2);
    let alice = Wallet::new(3);
    let send_hash = send(&node, &miner, &bob, 10_000);

    // Build and sign a P2PKH transaction spending Bob's output outside the CLI,
    // then hand it over as JSON.
    let utxos: Vec<OutputEntry> = node
        .outputs_of(&send_hash)
        .into_iter()
        .filter(|entry| entry.id.index == 0)
        .collect();
    let outputs = vec![
        Output::to_address(4_000, &alice.address(), &DATA),
        Output::new_v1(6_000, &bob.public, &DATA),
    ];
    let digest = sighash(utxos.iter().map(|entry| &entry.id), &outputs);
    let inputs = utxos
        .iter()
        .map(|entry| {
            Input::builder()
                .with_output_id(entry.id)
                .sign(&bob.secret, digest)
                .build()
                .expect("sign input")
        })
        .collect();
    let tx = Transaction::new(inputs, outputs);
    let tx_json = serde_json::to_string(&tx).expect("serialize transaction");

    let out = node.cli(&["broadcast", "--tx", &tx_json]);
    assert_eq!(field(&out, "Confirmed Hash"), hex::encode(tx.hash()));
    node.wait_confirmed(&hex::encode(tx.hash()));
    assert_eq!(
        node.tx_outputs(&hex::encode(tx.hash())),
        [(alice.address(), 4_000), (bob.address(), 6_000)]
    );
}

#[test]
#[ignore = "end-to-end: needs `cargo build -p helm-cli` and mines real blocks"]
fn api_mempool_lists_pending_transactions() {
    let _guard = exclusive_node();
    let miner = Wallet::new(1);
    // Practically infeasible difficulty: no block is mined, so a broadcast
    // transaction stays pending for the whole test.
    let node = Node::start_with_difficulty(&miner, "64");

    assert!(
        node.mempool().is_empty(),
        "a fresh node has an empty mempool"
    );

    // A zero-value self-send carries no inputs but creates an output, so it is
    // accepted into the mempool without funding a wallet first.
    let tx = Transaction::new(
        Vec::new(),
        vec![Output::to_address(0, &miner.address(), &DATA)],
    );
    let resp = node
        .http
        .post(format!("{}/transactions", node.url))
        .json(&tx)
        .send()
        .expect("broadcast transaction");
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let broadcast: Hash = resp.json().expect("broadcast returns the transaction hash");
    assert_eq!(broadcast, tx.hash());

    let mempool = node.mempool();
    assert_eq!(mempool.len(), 1, "the broadcast transaction is pending");
    assert_eq!(mempool[0].transaction.hash(), tx.hash());
    assert_eq!(mempool[0].fee, 0);
}

#[test]
#[ignore = "end-to-end: needs `cargo build -p helm-cli` and mines real blocks"]
fn cli_send_to_key_the_node_does_not_own() {
    let _guard = exclusive_node();
    let (node, miner) = funded_node();
    let bob = Wallet::new(2);
    let alice = Wallet::new(3);
    send(&node, &miner, &bob, 10_000);

    // Address search covers every output, so a remote wallet can find and spend
    // its own UTXOs through the node.
    let bob_send_hash = send(&node, &bob, &alice, 6_000);
    assert_eq!(node.tx_outputs(&bob_send_hash)[0], (alice.address(), 6_000));
}

#[test]
#[ignore = "end-to-end: needs `cargo build -p helm-cli` and mines real blocks"]
fn cli_multisig_create() {
    let _guard = exclusive_node();
    let (node, miner) = funded_node();

    let policy = create_policy(&node, &miner, &signers());
    assert_eq!(
        node.tx_outputs(&policy.create_hash)[0],
        (policy.address, 50_000)
    );
}

#[test]
#[ignore = "end-to-end: needs `cargo build -p helm-cli` and mines real blocks"]
fn cli_multisig_sign() {
    let _guard = exclusive_node();
    let (node, miner) = funded_node();
    let signers = signers();
    let policy = create_policy(&node, &miner, &signers);
    let carol = Wallet::new(7);

    let pinned = format!("{}:0", policy.create_hash); // the policy output is output 0
    let plan = plan_args(&policy, 20_000, &carol, Some(&pinned));
    let (entry_1, digest_1) = sign_entry(&node, &signers[0], &plan);
    let (entry_3, digest_3) = sign_entry(&node, &signers[2], &plan);

    // Entries carry the signer's one-based position in the sorted policy keys.
    assert!(
        entry_1.starts_with(&entry_index(&policy, &signers[0])),
        "signer 1 entry: {entry_1}"
    );
    assert!(
        entry_3.starts_with(&entry_index(&policy, &signers[2])),
        "signer 3 entry: {entry_3}"
    );
    assert_eq!(digest_1, digest_3, "both signers must sign the same plan");
}

#[test]
#[ignore = "end-to-end: needs `cargo build -p helm-cli` and mines real blocks"]
fn cli_multisig_spend_below_threshold() {
    let _guard = exclusive_node();
    let (node, miner) = funded_node();
    let signers = signers();
    let policy = create_policy(&node, &miner, &signers);
    let carol = Wallet::new(7);

    let pinned = format!("{}:0", policy.create_hash);
    let plan = plan_args(&policy, 20_000, &carol, Some(&pinned));
    let (entry_1, digest_1) = sign_entry(&node, &signers[0], &plan);

    // Below threshold: the node refuses to assemble the transaction.
    let args = spend_args(&plan, &[entry_1], &digest_1);
    let stderr = node.cli_fails_owned(&args);
    assert!(
        stderr.contains("needs exactly 2 signatures"),
        "below-threshold spend should name the missing signature count:\n{stderr}"
    );
}

#[test]
#[ignore = "end-to-end: needs `cargo build -p helm-cli` and mines real blocks"]
fn cli_multisig_spend() {
    let _guard = exclusive_node();
    let (node, miner) = funded_node();
    let signers = signers();
    let policy = create_policy(&node, &miner, &signers);
    let carol = Wallet::new(7);

    let pinned = format!("{}:0", policy.create_hash);
    let plan = plan_args(&policy, 20_000, &carol, Some(&pinned));
    let (entry_1, digest_1) = sign_entry(&node, &signers[0], &plan);
    let (entry_3, digest_3) = sign_entry(&node, &signers[2], &plan);
    assert_eq!(digest_1, digest_3, "both signers must sign the same plan");

    let args = spend_args(&plan, &[entry_1, entry_3], &digest_1);
    let out = node.cli_owned(&args);
    let spend_hash = field(&out, "Transaction Hash").to_owned();
    node.wait_confirmed(&spend_hash);
    assert_eq!(
        node.tx_outputs(&spend_hash),
        [(carol.address(), 20_000), (policy.address, 30_000)]
    );
}

#[test]
#[ignore = "end-to-end: needs `cargo build -p helm-cli` and mines real blocks"]
fn cli_multisig_spend_without_a_pinned_input() {
    let _guard = exclusive_node();
    let (node, miner) = funded_node();
    let signers = signers();
    let policy = create_policy(&node, &miner, &signers);
    let carol = Wallet::new(7);

    // The node finds the policy's UTXO through address search.
    let plan = plan_args(&policy, 10_000, &carol, None);
    let (entry_1, digest_1) = sign_entry(&node, &signers[0], &plan);
    let (entry_3, digest_3) = sign_entry(&node, &signers[2], &plan);
    assert_eq!(digest_1, digest_3, "both signers must sign the same plan");

    let args = spend_args(&plan, &[entry_1, entry_3], &digest_1);
    let out = node.cli_owned(&args);
    let spend_hash = field(&out, "Transaction Hash").to_owned();
    node.wait_confirmed(&spend_hash);
    assert_eq!(
        node.tx_outputs(&spend_hash),
        [(carol.address(), 10_000), (policy.address, 40_000)]
    );
}
