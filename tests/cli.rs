//! End-to-end test: boot a mining `helm` node and drive every `helm-cli`
//! command against its HTTP API.
//!
//! Ignored by default because it needs the `helm-cli` binary and waits on real
//! block production (about a minute). Run it with:
//!
//! ```sh
//! cargo build -p helm-cli && cargo test -p helm --test cli -- --ignored
//! ```

use const_hex as hex;
use helm_core::{
    Hash, Input, Output, PublicKey, SecretKey, Transaction, commitment, keypair,
    ledger::{OutputEntry, Query},
    multisig::MultisigPolicy,
    sighash,
};
use std::{
    fs::File,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Output as ProcessOutput},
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
            .env("HELM_MINING_DIFFICULTY", MINING_DIFFICULTY)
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

    /// Run `helm-cli <url> <args>` and return stderr, failing the test if it succeeds.
    fn cli_fails(&self, args: &[&str]) -> String {
        let output = self.run_cli(args);
        assert!(
            !output.status.success(),
            "helm-cli {args:?} unexpectedly succeeded\n--- stdout ---\n{}",
            String::from_utf8_lossy(&output.stdout),
        );
        String::from_utf8_lossy(&output.stderr).into_owned()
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

#[test]
#[ignore = "end-to-end: needs `cargo build -p helm-cli` and mines real blocks"]
fn every_cli_command_against_a_live_node() {
    let miner = Wallet::new(1);
    let bob = Wallet::new(2);
    let alice = Wallet::new(3);
    let carol = Wallet::new(7);
    let signers = [Wallet::new(4), Wallet::new(5), Wallet::new(6)];

    cli_binary();
    let node = Node::start(&miner);

    // --- info ---
    let out = node.cli(&["info"]);
    assert!(
        out.contains(&miner.public_hex()),
        "info should report the node's public key:\n{out}"
    );
    assert_eq!(node.info()["tip_height"], 0);

    // --- send-to (self, bootstrap) ---
    // The miner only builds a block when the mempool is non-empty. A zero-amount
    // self-send from an empty wallet is valid (no inputs, zero outputs), so it
    // starts the chain. Block 1 pays the genesis mask's minimum reward; block 2
    // pays the full reward under the configured difficulty.
    for _ in 0..2 {
        let out = node.cli(&[
            "send-to",
            "--secret-key",
            &miner.secret_hex(),
            "--amount",
            "0",
        ]);
        node.wait_confirmed(field(&out, "Transaction Hash"));
    }
    let funded = node.balance(miner.address());
    assert!(
        funded >= 100_000,
        "miner should be funded after two blocks, has {funded}"
    );

    // --- send-to (recipient) ---
    let out = node.cli(&[
        "send-to",
        "--secret-key",
        &miner.secret_hex(),
        "--address",
        &hex::encode(bob.address()),
        "--amount",
        "10000",
    ]);
    let send_hash = field(&out, "Transaction Hash").to_owned();
    node.wait_confirmed(&send_hash);
    let sent = node.tx_outputs(&send_hash);
    assert_eq!(sent[0], (bob.address(), 10_000));
    // Address search is not limited to the node's key.
    assert_eq!(node.balance(bob.address()), 10_000);
    // A transaction in the tip block has a confirmation; an unknown hash has none.
    assert!(node.confirmations(&send_hash) >= 1);
    assert_eq!(node.confirmations(&hex::encode([0xAB; 32])), 0);

    // --- broadcast ---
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

    // --- send-to (key the node does not own) ---
    // Address search covers every output, so a remote wallet can find and spend
    // its own UTXOs through the node.
    let out = node.cli(&[
        "send-to",
        "--secret-key",
        &bob.secret_hex(),
        "--address",
        &hex::encode(alice.address()),
        "--amount",
        "6000",
    ]);
    let bob_send_hash = field(&out, "Transaction Hash").to_owned();
    node.wait_confirmed(&bob_send_hash);
    assert_eq!(node.tx_outputs(&bob_send_hash)[0], (alice.address(), 6_000));

    // --- multisig create ---
    let policy = MultisigPolicy::new(2, signers.iter().map(|s| s.public).collect())
        .expect("valid 2-of-3 policy");
    let policy_address = policy.script_output(0).address().to_owned();
    let keys: Vec<String> = signers.iter().map(Wallet::public_hex).collect();
    let key_args: Vec<&str> = keys
        .iter()
        .flat_map(|key| ["--key", key.as_str()])
        .collect();

    let mut args = vec!["multisig", "create", "--threshold", "2"];
    args.extend(&key_args);
    let miner_secret = miner.secret_hex();
    args.extend(["--amount", "50000", "--secret-key", &miner_secret]);
    let out = node.cli(&args);
    assert_eq!(field(&out, "Address"), hex::encode(policy_address));
    let create_hash = field(&out, "Transaction Hash").to_owned();
    node.wait_confirmed(&create_hash);
    assert_eq!(node.tx_outputs(&create_hash)[0], (policy_address, 50_000));

    // --- multisig sign (keys 1 and 3, independently) ---
    let carol_address = hex::encode(carol.address());
    let pinned = format!("{create_hash}:0"); // the policy output is output 0
    let mut spend_args = vec!["--threshold", "2"];
    spend_args.extend(&key_args);
    spend_args.extend([
        "--amount",
        "20000",
        "--address",
        &carol_address,
        "--input",
        &pinned,
    ]);

    let sign = |signer: &Wallet, spend: &[&str]| {
        let secret = signer.secret_hex();
        let mut args = vec!["multisig", "sign"];
        args.extend(spend);
        args.extend(["--secret-key", &secret]);
        let out = node.cli(&args);
        (
            field(&out, "Entry").to_owned(),
            field(&out, "Digest").to_owned(),
        )
    };
    let (entry_1, digest_1) = sign(&signers[0], &spend_args);
    let (entry_3, digest_3) = sign(&signers[2], &spend_args);
    // Entries carry the signer's one-based position in the sorted policy keys.
    let index_of = |signer: &Wallet| {
        let position = policy.keys().iter().position(|key| key == &signer.public);
        format!("{}:", position.expect("signer is in the policy") + 1)
    };
    assert!(
        entry_1.starts_with(&index_of(&signers[0])),
        "signer 1 entry: {entry_1}"
    );
    assert!(
        entry_3.starts_with(&index_of(&signers[2])),
        "signer 3 entry: {entry_3}"
    );
    assert_eq!(digest_1, digest_3, "both signers must sign the same plan");

    // --- multisig spend ---
    // Below threshold: the node refuses to assemble the transaction.
    let mut args = vec!["multisig", "spend"];
    args.extend(&spend_args);
    args.extend(["--signature", &entry_1, "--sighash", &digest_1]);
    node.cli_fails(&args);

    let mut args = vec!["multisig", "spend"];
    args.extend(&spend_args);
    args.extend([
        "--signature",
        &entry_1,
        "--signature",
        &entry_3,
        "--sighash",
        &digest_1,
    ]);
    let out = node.cli(&args);
    let spend_hash = field(&out, "Transaction Hash").to_owned();
    node.wait_confirmed(&spend_hash);
    assert_eq!(
        node.tx_outputs(&spend_hash),
        [(carol.address(), 20_000), (policy_address, 30_000)]
    );

    // --- multisig spend without a pinned input ---
    // The node finds the policy's change output through address search.
    let mut unpinned_args = vec!["--threshold", "2"];
    unpinned_args.extend(&key_args);
    unpinned_args.extend(["--amount", "10000", "--address", &carol_address]);
    let (entry_1, digest_1) = sign(&signers[0], &unpinned_args);
    let (entry_3, digest_3) = sign(&signers[2], &unpinned_args);
    assert_eq!(digest_1, digest_3, "both signers must sign the same plan");

    let mut args = vec!["multisig", "spend"];
    args.extend(&unpinned_args);
    args.extend([
        "--signature",
        &entry_1,
        "--signature",
        &entry_3,
        "--sighash",
        &digest_1,
    ]);
    let out = node.cli(&args);
    let unpinned_hash = field(&out, "Transaction Hash").to_owned();
    node.wait_confirmed(&unpinned_hash);
    assert_eq!(
        node.tx_outputs(&unpinned_hash),
        [(carol.address(), 10_000), (policy_address, 20_000)]
    );
}
