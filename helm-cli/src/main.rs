use clap::{Parser, Subcommand};
use const_hex as hex;
use helm_core::{
    Hash, Input, Output, Transaction, TransactionHash, commitment, keypair,
    ledger::{OutputEntry, Query},
    multisig::{MultisigPolicy, SpendPlan},
    sighash,
};
use serde::Deserialize;
use std::time::Duration;

// ============================================================================
// CLI STRUCTURES
// ============================================================================

/// A CLI for interacting with the Eupp node via its HTTP REST API.
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Cli {
    /// The base URL of the node's REST API (e.g. http://127.0.0.1:3000).
    peer: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Send a P2PKH transaction to a recipient identified by their public key hash (address).
    SendTo {
        /// The secret key to sign the transaction with (hex-encoded).
        #[arg(long)]
        secret_key: String,

        /// The public key hash (address/commitment) of the recipient (hex-encoded, 32 bytes).
        #[arg(long)]
        address: Option<String>,

        /// The amount to send in the transaction.
        #[arg(long)]
        amount: u64,
    },

    /// Broadcast a ready-made transaction provided as a JSON string.
    Broadcast {
        /// The transaction in JSON format.
        #[arg(long)]
        tx: String,
    },

    /// Create or spend an m-of-n multisig output.
    Multisig {
        #[command(subcommand)]
        command: MultisigCommand,
    },

    /// Fetch and display network information from the node.
    Info,
}

#[derive(clap::Args, Debug)]
struct MultisigSpendArgs {
    /// Number of signatures required (m).
    #[arg(long)]
    threshold: u8,

    /// Public key taking part in the policy (hex, 32 bytes). Repeat for each key.
    #[arg(long = "key", required = true)]
    keys: Vec<String>,

    /// Amount to send to the recipient.
    #[arg(long)]
    amount: u64,

    /// Recipient address (commitment hash, hex, 32 bytes).
    #[arg(long)]
    address: String,

    /// Pin an input as TX_HASH:INDEX. Repeat to spend a subset; defaults to every policy UTXO.
    #[arg(long = "input")]
    inputs: Vec<String>,
}

#[derive(Subcommand, Debug)]
enum MultisigCommand {
    /// Lock funds from a single-key wallet in an m-of-n multisig output.
    Create {
        /// Number of signatures required (m).
        #[arg(long)]
        threshold: u8,

        /// Public key taking part in the policy (hex, 32 bytes). Repeat for each key.
        #[arg(long = "key", required = true)]
        keys: Vec<String>,

        /// Amount to lock in the multisig output.
        #[arg(long)]
        amount: u64,

        /// Secret key funding the transaction (hex, 32 bytes).
        #[arg(long)]
        secret_key: String,
    },

    /// Sign a multisig spend with one key and print its key index and signature.
    Sign {
        #[command(flatten)]
        args: MultisigSpendArgs,

        /// Secret key of one signer in the policy (hex, 32 bytes).
        #[arg(long)]
        secret_key: String,
    },

    /// Aggregate independently created signatures and broadcast the spend.
    Spend {
        #[command(flatten)]
        args: MultisigSpendArgs,

        /// One-based key index and signature as INDEX:HEX. Repeat exactly m times.
        #[arg(long = "signature", required = true)]
        signatures: Vec<String>,

        /// Sighash printed by the `sign` command. Aborts if the rebuilt transaction differs.
        #[arg(long = "sighash")]
        expected_sighash: Option<String>,
    },
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

fn build_client() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("Failed to build HTTP client")
}

fn base_url(peer: &str) -> String {
    peer.trim_end_matches('/').to_string()
}

fn post_json<B, T>(client: &reqwest::blocking::Client, url: String, body: &B, action: &str) -> T
where
    B: serde::Serialize,
    T: serde::de::DeserializeOwned,
{
    let resp = client
        .post(url)
        .json(body)
        .send()
        .unwrap_or_else(|error| panic!("Failed to {action}: {error}"));

    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    if !status.is_success() {
        panic!("Failed to {action}: {text}");
    }

    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("Failed to parse {action} response: {error}: {text}"))
}

fn fetch_outputs(
    client: &reqwest::blocking::Client,
    base: &str,
    query: &Query,
) -> Vec<OutputEntry> {
    post_json(
        client,
        format!("{base}/outputs/search"),
        query,
        "fetch UTXOs",
    )
}

fn broadcast_transaction(
    client: &reqwest::blocking::Client,
    base: &str,
    tx: &Transaction,
) -> TransactionHash {
    post_json(
        client,
        format!("{base}/transactions"),
        tx,
        "broadcast transaction",
    )
}

// ============================================================================
// OUTPUT FORMATTING
// ============================================================================

fn print_section(title: &str) {
    println!("\n╭─ {} ─────────────────────────────────────", title);
}

fn print_entry(key: &str, value: &str) {
    println!("│  {:<25} {}", format!("{}:", key), value);
}

fn print_end_section() {
    println!("╰────────────────────────────────────────────\n");
}

// ============================================================================
// COMMAND HANDLERS
// ============================================================================

fn cmd_send_to(peer: &str, secret_key: &str, address_hex: Option<&String>, amount: u64) {
    let base = base_url(peer);
    let client = build_client();

    // --- Parse credentials ---
    let secret_key = hex::decode_to_array(secret_key).expect("Invalid hex for secret key");
    let signing_key = keypair(&secret_key);
    let public_key = signing_key.verifying_key().to_bytes();
    let data = [0_u8; 32];
    let self_address = commitment(&public_key, Some(data.as_slice()));

    // --- Parse recipient address ---
    let recipient_address: Hash = address_hex
        .map(|hex| hex::decode_to_array(hex).expect("Invalid hex for recipient address"))
        .unwrap_or(self_address);

    // --- Fetch UTXOs ---
    let query = Query::Addresses(vec![self_address]);
    let outputs = fetch_outputs(&client, &base, &query);
    let utxos = outputs.iter().take(255);
    let balance: u64 = utxos.clone().map(|entry| entry.output.amount()).sum();

    print_section("Wallet Information");
    print_entry("Address", &hex::encode_prefixed(self_address));
    print_entry("Spendable Balance", &format!("{} units", balance));
    print_end_section();

    if amount > balance {
        panic!(
            "\n  ❌ Insufficient balance: have {} but trying to send {}",
            balance, amount
        );
    }

    // --- Build transaction ---
    let data: Hash = [0u8; 32];
    let to_remote = Output::to_address(amount, &recipient_address, &data);
    let change = balance.saturating_sub(amount);
    let to_self = Output::new_v1(change, &public_key, &data);
    let new_outputs = vec![to_remote, to_self];

    // --- Sign inputs ---
    let sighash_val = sighash(utxos.clone().map(|entry| &entry.id), &new_outputs);

    let inputs: Vec<Input> = utxos
        .clone()
        .map(|entry| {
            Input::builder()
                .with_output_id(entry.id)
                .sign(signing_key.as_bytes(), sighash_val)
                .build()
                .unwrap()
        })
        .collect();
    let tx = Transaction::new(inputs, new_outputs);

    let tx_hash = tx.hash();
    print_section("Transaction Details");
    print_entry("Hash", &format!("0x{}", hex::encode(tx_hash)));
    print_entry("Amount", &format!("{} units", amount));
    print_entry("Recipient", &hex::encode_prefixed(recipient_address));
    print_entry("Change", &format!("{} units", change));
    print_end_section();

    // --- Broadcast transaction ---
    let broadcasted_hash = broadcast_transaction(&client, &base, &tx);
    print_section("Broadcast Status");
    print_entry("Status", "✓ Success");
    print_entry("Transaction Hash", &hex::encode_prefixed(broadcasted_hash));
    print_end_section();
}

fn cmd_broadcast(peer: &str, tx_json: &str) {
    let base = base_url(peer);
    let client = build_client();

    // --- Parse and display transaction ---
    let tx: Transaction = serde_json::from_str(tx_json).expect("Failed to parse transaction JSON");
    let tx_hash = tx.hash();

    print_section("Transaction Information");
    print_entry("Hash", &hex::encode_prefixed(tx_hash));
    print_end_section();

    // --- Broadcast transaction ---
    let broadcasted_hash = broadcast_transaction(&client, &base, &tx);
    print_section("Broadcast Status");
    print_entry("Status", "✓ Success");
    print_entry("Confirmed Hash", &hex::encode(broadcasted_hash));
    print_end_section();
}

#[derive(Deserialize)]
struct MultisigPlan {
    threshold: u8,
    keys: Vec<String>,
    address: String,
    inputs: Vec<OutputEntry>,
    outputs: Vec<Output>,
    sighash: String,
}

#[derive(Deserialize)]
struct MultisigSignature {
    index: u8,
    signature: String,
}

#[derive(Deserialize)]
struct MultisigSignedSpend {
    plan: MultisigPlan,
    signature: MultisigSignature,
}

fn multisig_policy(threshold: u8, key_hexes: &[String]) -> MultisigPolicy {
    let keys = key_hexes
        .iter()
        .map(|key| hex::decode_to_array(key).expect("Invalid hex for multisig public key"))
        .collect();
    MultisigPolicy::new(threshold, keys).expect("Invalid multisig policy")
}

fn print_plan(plan: &MultisigPlan) {
    print_section("Multisig Policy");
    print_entry(
        "Threshold",
        &format!("{}-of-{}", plan.threshold, plan.keys.len()),
    );
    print_entry("Address", &plan.address);
    for (index, key) in plan.keys.iter().enumerate() {
        print_entry(&format!("Key {}", index + 1), key);
    }
    print_end_section();

    print_section("Inputs");
    let mut total = 0u64;
    for entry in &plan.inputs {
        total = total.saturating_add(entry.output.amount());
        print_entry(
            &format!("{}:{}", hex::encode(entry.id.tx_hash), entry.id.index),
            &format!("{} units", entry.output.amount()),
        );
    }
    print_entry("Total", &format!("{} units", total));
    print_end_section();

    print_section("Outputs");
    for (index, output) in plan.outputs.iter().enumerate() {
        print_entry(
            &format!("Output {}", index),
            &format!(
                "{} units to {}",
                output.amount(),
                hex::encode_prefixed(output.address())
            ),
        );
    }
    print_end_section();

    print_section("Sighash");
    print_entry("Digest", &plan.sighash);
    print_end_section();
}

fn cmd_multisig_create(
    peer: &str,
    threshold: u8,
    key_hexes: &[String],
    amount: u64,
    secret_key_hex: &str,
) {
    let base = base_url(peer);
    let client = build_client();
    let secret_key: [u8; 32] =
        hex::decode_to_array(secret_key_hex).expect("Invalid hex for secret key");
    let signing_key = keypair(&secret_key);
    let public_key = signing_key.verifying_key().to_bytes();
    let policy = multisig_policy(threshold, key_hexes);

    let data = [0u8; 32];
    let funder_address = commitment(&public_key, Some(data.as_slice()));
    let query = Query::Addresses(vec![funder_address]);
    let funding = fetch_outputs(&client, &base, &query);
    let (plan, tx) =
        helm_core::multisig::create_from_outputs(funding, &policy, amount, &secret_key)
            .expect("Failed to build multisig funding transaction");
    let plan = MultisigPlan {
        threshold: plan.policy.threshold(),
        keys: plan.policy.keys().iter().map(hex::encode).collect(),
        address: hex::encode(plan.policy.script_output(0).address()),
        inputs: plan.inputs,
        outputs: plan.outputs,
        sighash: hex::encode(plan.sighash),
    };

    let transaction_hash = broadcast_transaction(&client, &base, &tx);
    print_plan(&plan);
    print_section("Broadcast Status");
    print_entry("Status", "✓ Success");
    print_entry("Transaction Hash", &hex::encode(transaction_hash));
    print_end_section();
}

fn pinned_inputs(inputs: &[String]) -> Vec<serde_json::Value> {
    inputs
        .iter()
        .map(|input| {
            let (tx_hash, index) = input.split_once(':').unwrap_or_else(|| {
                panic!("\n  ❌ Invalid input (expected TX_HASH:INDEX): {input}")
            });
            let index = index
                .parse::<u8>()
                .unwrap_or_else(|_| panic!("\n  ❌ Invalid input index: {index}"));
            let _: [u8; 32] = hex::decode_to_array(tx_hash)
                .unwrap_or_else(|_| panic!("\n  ❌ Invalid input transaction hash: {tx_hash}"));
            serde_json::json!({ "tx_hash": tx_hash, "index": index })
        })
        .collect()
}

fn signature_entries(signatures: &[String]) -> Vec<serde_json::Value> {
    signatures
        .iter()
        .map(|entry| {
            let (index, signature) = entry.split_once(':').unwrap_or_else(|| {
                panic!("\n  ❌ Invalid signature entry (expected INDEX:HEX): {entry}")
            });
            let index = index
                .parse::<u8>()
                .unwrap_or_else(|_| panic!("\n  ❌ Invalid signature index: {index}"));
            let _: [u8; 64] = hex::decode_to_array(signature)
                .unwrap_or_else(|_| panic!("\n  ❌ Invalid signature hex: {signature}"));
            serde_json::json!({ "index": index, "signature": signature })
        })
        .collect()
}

fn multisig_spend_body(args: &MultisigSpendArgs) -> serde_json::Value {
    serde_json::json!({
        "threshold": args.threshold,
        "keys": &args.keys,
        "amount": args.amount,
        "recipient": &args.address,
        "inputs": pinned_inputs(&args.inputs),
    })
}

fn cmd_multisig_sign(peer: &str, args: &MultisigSpendArgs, secret_key: &str) {
    let base = base_url(peer);
    let client = build_client();
    let body = multisig_spend_body(args);
    let plan: MultisigPlan = post_json(
        &client,
        format!("{base}/multisig/plan"),
        &body,
        "build multisig spend plan",
    );

    let digest = sighash(
        plan.inputs.iter().map(|entry| &entry.id),
        plan.outputs.iter(),
    );
    if plan.sighash.trim_start_matches("0x") != hex::encode(digest) {
        panic!("Node returned a multisig plan with an invalid sighash");
    }
    let policy = multisig_policy(args.threshold, &args.keys);
    let spend_plan = SpendPlan {
        policy,
        inputs: plan.inputs.clone(),
        outputs: plan.outputs.clone(),
        sighash: digest,
    };
    let secret_key: [u8; 32] =
        hex::decode_to_array(secret_key).expect("Invalid hex for secret key");
    let (index, signature) =
        helm_core::multisig::sign(&spend_plan, &secret_key).expect("Failed to sign multisig spend");
    let signed = MultisigSignedSpend {
        plan,
        signature: MultisigSignature {
            index,
            signature: hex::encode(signature),
        },
    };

    print_plan(&signed.plan);
    print_section("Signature");
    print_entry("Key Index", &signed.signature.index.to_string());
    print_entry(
        "Entry",
        &format!("{}:{}", signed.signature.index, signed.signature.signature),
    );
    println!("│  Collect m entries, then aggregate and broadcast with:");
    println!(
        "│  multisig spend ... --signature INDEX:HEX --sighash {}",
        signed.plan.sighash
    );
    print_end_section();
}

fn cmd_multisig_spend(
    peer: &str,
    args: &MultisigSpendArgs,
    signatures: &[String],
    expected_sighash: Option<&str>,
) {
    let base = base_url(peer);
    let client = build_client();
    let mut body = multisig_spend_body(args);
    body["signatures"] = serde_json::Value::Array(signature_entries(signatures));
    if let Some(expected) = expected_sighash {
        body["expected_sighash"] = serde_json::Value::String(expected.to_string());
    }
    let tx: Transaction = post_json(
        &client,
        format!("{base}/multisig/spend"),
        &body,
        "build multisig transaction",
    );

    print_section("Multisig Spend");
    print_entry("Transaction Hash", &hex::encode_prefixed(tx.hash()));
    print_entry("Inputs", &tx.inputs.len().to_string());
    print_entry("Outputs", &tx.outputs.len().to_string());
    print_end_section();

    let broadcasted_hash = broadcast_transaction(&client, &base, &tx);
    print_section("Broadcast Status");
    print_entry("Status", "✓ Success");
    print_entry("Transaction Hash", &hex::encode_prefixed(broadcasted_hash));
    print_end_section();
}

fn cmd_info(peer: &str) {
    let base = base_url(peer);
    let client = build_client();

    // --- Fetch network info ---
    let resp = client
        .get(format!("{base}/info"))
        .send()
        .expect("Failed to fetch network info");

    if !resp.status().is_success() {
        panic!("Failed to fetch network info: {}", resp.status());
    }

    let info: serde_json::Value = resp.json().expect("Failed to parse network info response");

    print_section("Network Information");
    println!("{}", serde_json::to_string_pretty(&info).unwrap());
    print_end_section();
}

// ============================================================================
// MAIN ENTRY POINT
// ============================================================================

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Command::SendTo {
            secret_key,
            address,
            amount,
        } => cmd_send_to(&cli.peer, &secret_key, address.as_ref(), amount),
        Command::Broadcast { tx } => cmd_broadcast(&cli.peer, &tx),
        Command::Multisig { command } => match command {
            MultisigCommand::Create {
                threshold,
                keys,
                amount,
                secret_key,
            } => cmd_multisig_create(&cli.peer, threshold, &keys, amount, &secret_key),
            MultisigCommand::Sign { args, secret_key } => {
                cmd_multisig_sign(&cli.peer, &args, &secret_key)
            }
            MultisigCommand::Spend {
                args,
                signatures,
                expected_sighash,
            } => cmd_multisig_spend(&cli.peer, &args, &signatures, expected_sighash.as_deref()),
        },
        Command::Info => cmd_info(&cli.peer),
    }
}
