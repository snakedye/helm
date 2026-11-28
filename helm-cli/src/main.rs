mod multisig;

use clap::{Parser, Subcommand};
use const_hex as hex;
use helm_core::{Hash, MultisigPolicy, SecretKey, TransactionHash, Version, commitment, keypair};
use helm_core::{
    Input, Output, Transaction,
    ledger::{OutputEntry, Query},
    sighash,
};
use multisig::{
    build_create_inputs, build_create_outputs, build_spend_inputs, build_spend_outputs,
    parse_policy, parse_signatures, policy_address, policy_utxos, select_inputs, total_amount,
};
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

    /// Print the exact input set and sighash for offline signing.
    Sighash {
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
    },

    /// Broadcast a multisig spend carrying offline signatures.
    Spend {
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

        /// One-based key index and signature as INDEX:HEX. Repeat exactly m times.
        #[arg(long = "signature", required = true)]
        signatures: Vec<String>,

        /// Sighash printed by the `sighash` command. Aborts if the rebuilt transaction differs.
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

fn fetch_outputs(
    client: &reqwest::blocking::Client,
    base: &str,
    query: &Query,
) -> Vec<OutputEntry> {
    let resp = client
        .post(format!("{base}/outputs/search"))
        .json(query)
        .send()
        .expect("Failed to send UTXO query");

    if !resp.status().is_success() {
        panic!("Failed to fetch UTXOs: {}", resp.status());
    }

    resp.json().expect("Failed to parse outputs response")
}

fn broadcast_transaction(
    client: &reqwest::blocking::Client,
    base: &str,
    tx: &Transaction,
) -> TransactionHash {
    let resp = client
        .post(format!("{base}/transactions"))
        .json(tx)
        .send()
        .expect("Failed to broadcast transaction");

    if !resp.status().is_success() {
        panic!(
            "Failed to broadcast transaction: {:?}",
            resp.text().unwrap_or_default()
        );
    }

    resp.json().expect("Failed to parse broadcast response")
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

fn print_policy(policy: &MultisigPolicy) {
    print_entry(
        "Threshold",
        &format!("{}-of-{}", policy.threshold(), policy.key_count()),
    );
    print_entry("Address", &hex::encode_prefixed(policy_address(policy)));
    for (index, key) in policy.keys().iter().enumerate() {
        print_entry(&format!("Key {}", index + 1), &hex::encode_prefixed(key));
    }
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
    let policy = parse_policy(threshold, key_hexes)
        .unwrap_or_else(|error| panic!("\n  ❌ Invalid multisig policy: {error}"));

    let secret_key: SecretKey =
        hex::decode_to_array(secret_key_hex).expect("Invalid hex for secret key");
    let signing_key = keypair(&secret_key);
    let public_key = signing_key.verifying_key().to_bytes();
    let data = [0u8; 32];
    let funder_address = commitment(&public_key, Some(data.as_slice()));

    let fetched = fetch_outputs(&client, &base, &Query::Addresses(vec![funder_address]));
    let fetched = fetched
        .into_iter()
        .filter(|entry| entry.output.version() == Version::ONE)
        .collect::<Vec<_>>();
    let utxos = select_inputs(fetched, &[]).unwrap_or_else(|error| panic!("\n  ❌ {error}"));
    if utxos.is_empty() {
        panic!(
            "\n  ❌ No unspent outputs found for funding address {}",
            hex::encode_prefixed(funder_address)
        );
    }
    let balance = total_amount(&utxos);

    print_section("Multisig Policy");
    print_policy(&policy);
    print_end_section();

    print_section("Funding Wallet");
    print_entry("Address", &hex::encode_prefixed(funder_address));
    print_entry("Spendable Balance", &format!("{} units", balance));
    print_end_section();

    let outputs = build_create_outputs(&policy, &public_key, amount, balance)
        .unwrap_or_else(|error| panic!("\n  ❌ {error}"));
    let digest = sighash(utxos.iter().map(|entry| &entry.id), outputs.iter());
    let inputs = build_create_inputs(&utxos, &secret_key, digest)
        .unwrap_or_else(|error| panic!("\n  ❌ {error}"));
    let tx = Transaction::new(inputs, outputs);

    print_section("Transaction Details");
    print_entry("Locked Amount", &format!("{} units", amount));
    print_entry(
        "Change",
        &format!("{} units", balance.saturating_sub(amount)),
    );
    print_entry("Inputs", &utxos.len().to_string());
    print_entry("Sighash", &hex::encode_prefixed(digest));
    print_end_section();

    let broadcasted = broadcast_transaction(&client, &base, &tx);
    print_section("Broadcast Status");
    print_entry("Status", "✓ Success");
    print_entry("Transaction Hash", &hex::encode_prefixed(broadcasted));
    print_entry(
        "Multisig Address",
        &hex::encode_prefixed(policy_address(&policy)),
    );
    print_end_section();
}

#[allow(clippy::too_many_arguments)]
fn cmd_multisig_plan(
    peer: &str,
    threshold: u8,
    key_hexes: &[String],
    amount: u64,
    address_hex: &str,
    input_specs: &[String],
    signature_specs: Option<&[String]>,
    expected_sighash: Option<&str>,
) {
    let base = base_url(peer);
    let client = build_client();
    let policy = parse_policy(threshold, key_hexes)
        .unwrap_or_else(|error| panic!("\n  ❌ Invalid multisig policy: {error}"));
    let recipient: Hash =
        hex::decode_to_array(address_hex).expect("Invalid hex for recipient address");
    let policy_address = policy_address(&policy);

    let fetched = fetch_outputs(&client, &base, &Query::Addresses(vec![policy_address]));
    let fetched = policy_utxos(fetched, &policy);
    let utxos =
        select_inputs(fetched, input_specs).unwrap_or_else(|error| panic!("\n  ❌ {error}"));
    if utxos.is_empty() {
        panic!(
            "\n  ❌ No unspent outputs found for multisig address {}",
            hex::encode_prefixed(policy_address)
        );
    }
    let balance = total_amount(&utxos);

    let outputs = build_spend_outputs(&policy, &recipient, amount, balance)
        .unwrap_or_else(|error| panic!("\n  ❌ {error}"));
    let digest = sighash(utxos.iter().map(|entry| &entry.id), outputs.iter());

    print_section("Multisig Policy");
    print_policy(&policy);
    print_end_section();

    print_section("Inputs");
    for entry in &utxos {
        print_entry(
            &format!("{}:{}", hex::encode(entry.id.tx_hash), entry.id.index),
            &format!("{} units", entry.output.amount()),
        );
    }
    print_entry("Total", &format!("{} units", balance));
    print_end_section();

    print_section("Outputs");
    print_entry("Recipient", &hex::encode_prefixed(recipient));
    print_entry("Amount", &format!("{} units", amount));
    print_entry(
        "Change To Policy",
        &format!("{} units", balance.saturating_sub(amount)),
    );
    print_end_section();

    print_section("Sighash");
    print_entry("Digest", &hex::encode_prefixed(digest));
    print_end_section();

    if let Some(expected) = expected_sighash {
        let expected: Hash = hex::decode_to_array(expected).expect("Invalid hex for sighash");
        if expected != digest {
            panic!(
                "\n  ❌ Sighash mismatch: expected {} but rebuilt {}. The input set or outputs changed.",
                hex::encode_prefixed(expected),
                hex::encode_prefixed(digest)
            );
        }
    }

    let Some(signature_specs) = signature_specs else {
        print_section("Offline Signing");
        println!("│  Sign the digest above with each key, then broadcast with:");
        println!("│  multisig spend ... --signature INDEX:HEX");
        print_end_section();
        return;
    };

    let signatures =
        parse_signatures(signature_specs).unwrap_or_else(|error| panic!("\n  ❌ {error}"));
    let witness = policy
        .witness(&signatures)
        .unwrap_or_else(|error| panic!("\n  ❌ Invalid signatures: {error}"));
    let inputs = build_spend_inputs(&utxos, &policy, witness)
        .unwrap_or_else(|error| panic!("\n  ❌ {error}"));
    let tx = Transaction::new(inputs, outputs);

    let broadcasted = broadcast_transaction(&client, &base, &tx);
    print_section("Broadcast Status");
    print_entry("Status", "✓ Success");
    print_entry("Transaction Hash", &hex::encode_prefixed(broadcasted));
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
            MultisigCommand::Sighash {
                threshold,
                keys,
                amount,
                address,
                inputs,
            } => cmd_multisig_plan(
                &cli.peer, threshold, &keys, amount, &address, &inputs, None, None,
            ),
            MultisigCommand::Spend {
                threshold,
                keys,
                amount,
                address,
                inputs,
                signatures,
                expected_sighash,
            } => cmd_multisig_plan(
                &cli.peer,
                threshold,
                &keys,
                amount,
                &address,
                &inputs,
                Some(&signatures),
                expected_sighash.as_deref(),
            ),
        },
        Command::Info => cmd_info(&cli.peer),
    }
}
