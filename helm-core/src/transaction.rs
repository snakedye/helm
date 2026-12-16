/*! Transaction module for blockchain operations.

This module defines the core data structures and logic for representing,
serializing, hashing, and verifying blockchain transactions. It includes
types for transactions, inputs, outputs, output identifiers, and protocol
versions, as well as error types for transaction validation.

The module is designed to be used with a blockchain ledger/indexer and
supports extensible script and witness validation for advanced transaction types.
*/

use crate::{NetworkProfile, Version, validation::verify_transaction_for_mode};

use super::vm::ExecError;
use super::{
    Hash, PublicKey, commitment, deserialize_arr, deserialize_vec, ledger::Indexer,
    serialize_to_hex,
};
use super::{Signature, VirtualSize};
use blake2::{Blake2s256, Digest};
use const_hex as hex;
use ed25519_dalek::{SecretKey, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt};

/// The hash of a transaction.
pub type TransactionHash = Hash;

/// Maximum allowed size for witness data in bytes.
pub(crate) const MAX_WITNESS_SIZE: usize = 1024;

/// Maximum allowed number of inputs or outputs in a transaction.
pub(crate) const MAX_ALLOWED: usize = 256;

/// Error type for transaction validation.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum TransactionError {
    /// The referenced output (UTXO) was not found in the given transaction.
    InvalidOutput(OutputId),
    /// The same output is consumed by more than one input.
    DoubleSpend(OutputId),
    /// Execution error occurred during transaction validation.
    Execution {
        /// The output ID that caused the execution error.
        output_id: OutputId,
        /// The error that occurred during execution.
        error: ExecError,
    },
    /// Total outputs exceed total inputs.
    InvalidBalance { total_input: u64, total_output: u64 },
    /// A referenced output is missing while computing the transaction fee.
    MissingOutput(OutputId),
    /// An amount or total cannot be represented as a `u64`.
    AmountOverflow,
    /// The output's version is invalid.
    InvalidVersion(u8),
    /// Witness script is too large.
    InvalidWitnessSize,
    /// The input has no witness script.
    EmptyWitness,
    /// The transaction has no inputs.
    MissingInputs,
    /// Number of inputs exceeds maximum allowed.
    TooManyInputs,
    /// Number of outputs exceeds maximum allowed.
    TooManyOutputs,
    /// Output Version 0 is reserved for the LUTXO transition, not ordinary use.
    ReservedVersionZero,
    /// A Version 0 Input or Output appeared outside the permitted LUTXO position.
    LutxoPlacement,
    /// The LUTXO Input failed its fixed covenant or Sighash All authorization.
    UnauthorizedLutxo,
}

impl fmt::Display for TransactionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransactionError::InvalidOutput(output_id) => {
                write!(f, "Invalid output {}", output_id)
            }
            TransactionError::DoubleSpend(output_id) => {
                write!(f, "Output {} is spent more than once", output_id)
            }
            TransactionError::Execution { output_id, error } => {
                write!(
                    f,
                    "Execution error occurred for output {}\n\t{}",
                    output_id, error
                )
            }
            TransactionError::InvalidBalance {
                total_input,
                total_output,
            } => {
                write!(
                    f,
                    "The total input amount ({}) is less than total output amount ({})",
                    total_input, total_output
                )
            }
            TransactionError::InvalidWitnessSize => {
                write!(
                    f,
                    "Witness data size exceeds maximum allowed ({} bytes)",
                    MAX_WITNESS_SIZE
                )
            }
            TransactionError::MissingOutput(output_id) => {
                write!(
                    f,
                    "Transaction input references missing output {}",
                    output_id
                )
            }
            TransactionError::AmountOverflow => {
                write!(
                    f,
                    "Transaction amount cannot be represented as a 64-bit value"
                )
            }
            TransactionError::EmptyWitness => {
                write!(f, "Input contains no witness script")
            }
            TransactionError::MissingInputs => {
                write!(f, "Transaction contains no inputs")
            }
            TransactionError::TooManyInputs => {
                write!(
                    f,
                    "Transaction contains too many inputs (max {})",
                    MAX_ALLOWED
                )
            }
            TransactionError::TooManyOutputs => {
                write!(
                    f,
                    "Transaction contains too many outputs (max {})",
                    MAX_ALLOWED
                )
            }
            TransactionError::InvalidVersion(version) => {
                write!(f, "Output version {} is invalid", version)
            }
            TransactionError::ReservedVersionZero => {
                write!(f, "Version 0 output is reserved for the LUTXO transition")
            }
            TransactionError::LutxoPlacement => {
                write!(f, "Version 0 output is misplaced for the LUTXO transition")
            }
            TransactionError::UnauthorizedLutxo => {
                write!(f, "LUTXO spend failed its fixed covenant or signature")
            }
        }
    }
}

/// A blockchain transaction input.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    /// The id of the output being spent.
    pub(crate) output_id: OutputId,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// The public key used to verify the signature.
    pub(crate) public_key: PublicKey,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_vec"
    )]
    /// Witness data for the input.
    pub(crate) witness: Vec<u8>,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// The signature signed by the private key linked to the public key.
    pub(crate) signature: Signature,
}

/// A builder for creating [`Input`].
pub struct InputBuilder(Input);
impl Default for InputBuilder {
    fn default() -> Self {
        Self::new()
    }
}
impl InputBuilder {
    /// Creates a new `InputBuilder` with default values.
    ///
    /// The `output_id` is initialized to a zero hash and index 0.
    /// The `public_key` and `signature` are default (zeroed arrays).
    /// The `witness` is an empty vector.
    pub fn new() -> Self {
        Self(Input {
            output_id: OutputId::new([0; 32], 0),
            public_key: Default::default(),
            witness: vec![],
            signature: [0; 64],
        })
    }
    /// Sets the output ID for the input.
    ///
    /// This specifies which unspent transaction output (UTXO) this input is spending.
    pub fn with_output_id(mut self, output_id: OutputId) -> Self {
        self.0.output_id = output_id;
        self
    }
    /// Sets the public key for the input.
    ///
    /// This public key is used to verify the signature against the transaction's sighash.
    pub fn with_public_key(mut self, public_key: PublicKey) -> Self {
        self.0.public_key = public_key;
        self
    }
    /// Sets the witness data for the input.
    ///
    /// Witness data is used for SegWit-style transactions and typically contains
    /// scripts or other data required for validation.
    pub fn with_witness(mut self, witness: Vec<u8>) -> Self {
        self.0.witness = witness;
        self
    }
    /// Signs the input with the given secret key and transaction sighash.
    ///
    /// This method sets the `public_key` from the `SecretKey` and generates
    /// the `signature` for the provided `sighash`.
    pub fn sign(mut self, sk: &SecretKey, sighash: Hash) -> Self {
        let signing_key = SigningKey::from_bytes(sk);
        self.0.public_key = signing_key.verifying_key().to_bytes();
        self.0.signature = signing_key.sign(&sighash).to_bytes();
        self
    }
    /// Builds the `Input` from the builder.
    ///
    /// Returns `Some(Input)` if the public key has been set (i.e., is not all zeros),
    /// otherwise returns `None`, indicating an incomplete input.
    pub fn build(self) -> Option<Input> {
        if self.0.public_key == [0; 32] {
            None
        } else {
            Some(self.0)
        }
    }
}

impl Input {
    /// Returns a new `InputBuilder` to construct an `Input`.
    pub fn builder() -> InputBuilder {
        InputBuilder::new()
    }
    /// Sets the signature for the input.
    ///
    /// This is typically used when the signature is generated separately
    /// or for modifying an existing input.
    pub fn set_signature(&mut self, signature: Signature) {
        self.signature = signature;
    }
    /// Returns the `OutputId` that this input is spending.
    pub fn output_id(&self) -> OutputId {
        self.output_id
    }
}

impl VirtualSize for Input {
    fn vsize(&self) -> usize {
        // the pk and sig can be pruned after validation
        let witness_len = self.public_key.len() + self.signature.len() + self.witness.len();
        self.output_id.vsize() + witness_len / 2
    }
}

impl fmt::Debug for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Input")
            .field("output_id", &self.output_id)
            .field("public_key", &hex::encode(self.public_key))
            .field("witness", &hex::encode(&self.witness))
            .field("signature", &hex::encode(self.signature))
            .finish()
    }
}

/// An output identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OutputId {
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    pub tx_hash: TransactionHash,
    pub index: u8,
}

impl OutputId {
    pub fn new(tx_hash: TransactionHash, index: u8) -> Self {
        Self { tx_hash, index }
    }
}

impl Ord for OutputId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match self.tx_hash.cmp(&other.tx_hash) {
            std::cmp::Ordering::Equal => self.index.cmp(&other.index),
            other => other,
        }
    }
}

impl PartialOrd for OutputId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl VirtualSize for OutputId {
    fn vsize(&self) -> usize {
        1 + self.tx_hash.len()
    }
}

impl fmt::Debug for OutputId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutputId")
            .field("tx_hash", &hex::encode_prefixed(self.tx_hash))
            .field("index", &self.index)
            .finish()
    }
}

impl fmt::Display for OutputId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}[{}]", hex::encode_prefixed(self.tx_hash), self.index)
    }
}

/// A blockchain transaction output.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Output {
    /// Protocol version used for the output.
    pub(crate) version: Version,
    /// Amount of the output.
    pub(crate) amount: u64,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// Data associated with the output.
    pub(crate) data: Hash,
    #[serde(
        serialize_with = "serialize_to_hex",
        deserialize_with = "deserialize_arr"
    )]
    /// The hash of the public key.
    pub(crate) commitment: Hash,
}

impl VirtualSize for Output {
    fn vsize(&self) -> usize {
        let size = 1 + std::mem::size_of::<u64>() + self.data.len() + self.commitment.len();
        if self.amount > 0 { size } else { size / 2 } // 0 amount outputs can be pruned after validation
    }
}

impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Output")
            .field("version", &self.version.inner())
            .field("amount", &self.amount)
            .field("data", &hex::encode(self.data))
            .field("commitment", &hex::encode(self.commitment))
            .finish()
    }
}

impl Output {
    /// Creates a new ZERO output.
    ///
    /// # Arguments
    ///
    /// * `amount` - The amount for the output.
    /// * `mask` - The mask for the next challenge.
    /// * `nonce` - The solution for the previous challenge.
    pub fn new_v0(amount: u64, mask: &Hash, nonce: &Hash) -> Self {
        Self {
            version: Version::ZERO,
            amount,
            data: *mask,        // The mask for the next challenge
            commitment: *nonce, // The solution for the previous challenge
        }
    }

    /// Creates a new ONE output (P2PKH style).
    ///
    /// # Arguments
    ///
    /// * `amount` - The amount for the output.
    /// * `public_key` - The public key for the output.
    /// * `data` - Associated data for the output.
    pub fn new_v1(amount: u64, public_key: &PublicKey, data: &Hash) -> Self {
        let commitment = commitment(public_key, Some(data.as_slice()));
        Self {
            version: Version::ONE,
            amount,
            data: *data,
            commitment,
        }
    }

    /// Creates an output locked to a pre-computed address (commitment hash).
    ///
    /// Use this when you only have the recipient's address rather than the full
    /// public key or witness script. The output is built verbatim for the given
    /// version: no check is made that the address matches the data or that the
    /// version's spending condition can be satisfied.
    ///
    /// # Arguments
    ///
    /// * `version` - The version of the output to build.
    /// * `amount` - The amount for the output.
    /// * `address` - The recipient's address (commitment hash).
    /// * `data` - Associated data for the output.
    pub fn to_address(version: Version, amount: u64, address: &Hash, data: &Hash) -> Self {
        Self {
            version,
            amount,
            data: *data,
            commitment: *address,
        }
    }

    /// Creates a new V2 output (P2SH style).
    ///
    /// # Arguments
    ///
    /// * `amount` - The amount for the output.
    /// * `public_key` - The public key for the output.
    /// * `script` - The script hash for the output.
    pub fn new_v2(amount: u64, public_key: &PublicKey, script: &Hash) -> Self {
        let commitment = commitment(public_key, Some(script.as_slice()));
        Self {
            version: Version::TWO,
            amount,
            data: *script,
            commitment,
        }
    }

    /// Creates a new V2 output with an explicit script and commitment.
    ///
    /// Use this when the spending condition defines its own commitment rather
    /// than `H(public_key || script)`. The caller is responsible for ensuring
    /// that the script enforces the commitment. This lets a wallet bind, for
    /// example, a sorted list of public keys to a multisig Script Output.
    pub fn new_v2_with_commitment(amount: u64, script: &Hash, commitment: &Hash) -> Self {
        Self {
            version: Version::TWO,
            amount,
            data: *script,
            commitment: *commitment,
        }
    }

    /// Creates a new V3 (Witness) output.
    ///
    /// The **Address** commits to `public_key` and `witness_script` only. The
    /// `data` is retained as the output's parameters but is not bound by the
    /// Address; whoever funds the output chooses it.
    ///
    /// # Arguments
    ///
    /// * `amount` - The amount for the output.
    /// * `public_key` - The public key for the output.
    /// * `data` - Parameters for the witness script.
    /// * `witness_script` - The witness script for the output.
    ///
    /// # Panics
    ///
    /// Panics if `witness_script` is empty: `H(public_key)` would be an
    /// unspendable Address because the spend-time witness check rejects an
    /// empty witness.
    pub fn new_v3(
        amount: u64,
        public_key: &PublicKey,
        data: &[u8; 32],
        witness_script: &[u8],
    ) -> Self {
        assert!(
            !witness_script.is_empty(),
            "witness script must not be empty"
        );
        let commitment = commitment(public_key, [witness_script]);
        Self {
            version: Version::THREE,
            amount,
            data: *data,
            commitment,
        }
    }

    /// Returns the mask for ZERO outputs, or `None` for other versions.
    pub fn mask(&self) -> Option<&Hash> {
        match self.version {
            Version::ZERO => Some(&self.data),
            _ => None,
        }
    }

    /// Returns the nonce for ZERO outputs, or `None` for other versions.
    pub fn nonce(&self) -> Option<&Hash> {
        match self.version {
            Version::ZERO => Some(&self.commitment),
            _ => None,
        }
    }

    /// Returns the address associated with the output.
    pub fn address(&self) -> &Hash {
        &self.commitment
    }

    /// Returns the data associated with the output.
    pub fn data(&self) -> &Hash {
        &self.data
    }

    /// Returns the amount of the output.
    pub fn amount(&self) -> u64 {
        self.amount
    }

    /// Returns the version of the output.
    pub fn version(&self) -> Version {
        self.version
    }
}

/// A blockchain transaction.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
}

impl fmt::Debug for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transaction")
            .field("inputs", &self.inputs)
            .field("outputs", &self.outputs)
            .finish()
    }
}

impl VirtualSize for Transaction {
    fn vsize(&self) -> usize {
        self.inputs.iter().map(|input| input.vsize()).sum::<usize>()
            + self
                .outputs
                .iter()
                .map(|output| output.vsize())
                .sum::<usize>()
    }
}

fn add_amount(total: &mut u128, amount: u64) -> Result<(), TransactionError> {
    *total = total
        .checked_add(amount as u128)
        .ok_or(TransactionError::AmountOverflow)?;
    Ok(())
}

fn sum_amounts(amounts: impl IntoIterator<Item = u64>) -> Result<u128, TransactionError> {
    amounts.into_iter().try_fold(0_u128, |mut total, amount| {
        add_amount(&mut total, amount)?;
        Ok(total)
    })
}

fn amount_u64(total: u128) -> Result<u64, TransactionError> {
    u64::try_from(total).map_err(|_| TransactionError::AmountOverflow)
}

pub(crate) fn ensure_unique_spends<'a>(
    output_ids: impl IntoIterator<Item = &'a OutputId>,
    input_count: usize,
) -> Result<(), TransactionError> {
    let mut ids = output_ids.into_iter();
    let Some(first) = ids.next() else {
        return Ok(());
    };
    let Some(second) = ids.next() else {
        return Ok(());
    };
    // Borrow the IDs for the duration of this check. The common single
    // Input case needs no set at all.
    let mut spent = HashSet::with_capacity(input_count);
    spent.insert(first);
    for output_id in std::iter::once(second).chain(ids) {
        if !spent.insert(output_id) {
            return Err(TransactionError::DoubleSpend(*output_id));
        }
    }
    Ok(())
}

impl Transaction {
    /// Creates a new transaction.
    pub fn new(inputs: Vec<Input>, outputs: Vec<Output>) -> Self {
        Self { inputs, outputs }
    }

    /// Calculates the hash of the transaction.
    pub fn hash(&self) -> TransactionHash {
        self.hash_with_nonce_blinding(false)
    }

    fn hash_with_nonce_blinding(&self, blind_nonce: bool) -> TransactionHash {
        let mut hasher = Blake2s256::new();
        // Fixed-width counts keep the Transaction Hash identical across
        // 32-bit and 64-bit targets.
        hasher.update((self.inputs.len() as u64).to_be_bytes());
        for input in &self.inputs {
            hasher.update(input.output_id.tx_hash);
            hasher.update(input.output_id.index.to_be_bytes());
            hasher.update(&input.witness);
            hasher.update(input.public_key);
        }
        hasher.update((self.outputs.len() as u64).to_be_bytes());
        for (index, output) in self.outputs.iter().enumerate() {
            hasher.update([output.version.inner()]);
            hasher.update(output.amount.to_be_bytes());
            hasher.update(output.data);
            hasher.update(if blind_nonce && index == 0 {
                [0; 32]
            } else {
                output.commitment
            });
        }

        hasher.finalize().into()
    }

    /// Calculates the transaction hash with the lead output's nonce blinded.
    ///
    /// This is leaf 0 of a block's mining tree. Blinding only
    /// `outputs[0].commitment` keeps the nonce search from changing the root.
    pub fn mining_template_hash(&self) -> TransactionHash {
        self.hash_with_nonce_blinding(true)
    }

    pub(crate) fn sighash_all(&self) -> Hash {
        sighash(
            self.inputs.iter().map(|input| &input.output_id),
            &self.outputs,
        )
    }

    /// Verifies the transaction against the canonical view in Ordinary mode.
    ///
    /// Standalone, Mempool, and RPC validation reject every Version 0 Input
    /// spend and Output creation and require outputs not to exceed inputs.
    pub fn verify<L: Indexer>(
        &self,
        indexer: &L,
        profile: &NetworkProfile,
    ) -> Result<(), TransactionError> {
        verify_transaction_for_mode(
            self,
            indexer,
            profile,
            crate::validation::TxValidationMode::Ordinary,
        )
    }

    /// Calculates the transaction fee as sum(inputs) - sum(outputs).
    ///
    /// Returns [`TransactionError::MissingOutput`] when an input references an
    /// output the indexer does not know, and
    /// [`TransactionError::AmountOverflow`] when an input total or the
    /// resulting fee cannot be represented as a `u64`.
    ///
    /// Like the protocol's Fee definition, the result is clamped at zero when
    /// outputs exceed inputs. Validation, not Fee calculation, rejects that
    /// imbalance.
    pub fn fee<L: Indexer>(&self, indexer: &L) -> Result<u64, TransactionError> {
        let mut total_input_amount = 0_u128;
        for input in &self.inputs {
            let output = indexer
                .get_output(&input.output_id)
                .ok_or(TransactionError::MissingOutput(input.output_id))?;
            add_amount(&mut total_input_amount, output.amount)?;
        }
        let total_output_amount = sum_amounts(self.outputs.iter().map(|output| output.amount))?;
        let fee = total_input_amount.saturating_sub(total_output_amount);
        amount_u64(fee)
    }
}

/// Create the sighash for a transaction input
pub fn sighash<'a>(
    inputs: impl IntoIterator<Item = &'a OutputId>,
    outputs: impl IntoIterator<Item = &'a Output>,
) -> Hash {
    let mut hasher = Blake2s256::new();
    // hasher.update(&inputs.len().to_be_bytes());
    for input in inputs {
        hasher.update(input.tx_hash);
        hasher.update(input.index.to_be_bytes());
    }
    // hasher.update(&outputs.len().to_be_bytes());
    for Output {
        version,
        amount,
        data,
        commitment,
    } in outputs
    {
        hasher.update([version.inner()]);
        hasher.update(amount.to_be_bytes());
        hasher.update(data);
        hasher.update(commitment);
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::{
        Hash, PublicKey, Signature,
        block::{Block, BlockError},
        ledger::{BlockMetadata, Indexer, OutputEntry, Query},
        vm::{
            DecodeError, check_sig_script,
            op::r#const::{
                OP_CHECKMULTISIG, OP_CHECKSIG, OP_CLONE, OP_EQUAL, OP_FALSE, OP_LOCK_VERSION,
                OP_OUT_AMT, OP_OUT_COMM, OP_OUT_COUNT, OP_OUT_DATA, OP_PRAGMA, OP_PUSH_BYTE,
                OP_PUSH_BYTES, OP_PUSH_SIG, OP_PUSH_U32, OP_PUSH_WITNESS, OP_RETURN, OP_SELF_DATA,
                OP_SIGHASH_ALL, OP_SIGHASH_OUT, OP_SPLIT, OP_TRUE, OP_VERIFY, OP_VERIFYSIG,
            },
            p2pkh, p2wsh,
        },
    };
    use blake2::Blake2s256;
    use ed25519_dalek::Signer;
    use std::{borrow::Cow, collections::HashMap};

    // A mock indexer for testing transaction logic without a real blockchain.
    #[derive(Default, Clone)]
    struct MockIndexer {
        utxos: HashMap<OutputId, Output>,
        block_meta: Option<BlockMetadata>,
    }

    impl MockIndexer {
        /// Insert a UTXO into the mock.
        fn insert(&mut self, output_id: OutputId, output: Output) {
            self.utxos.insert(output_id, output);
        }

        /// Set block metadata with a specific lead output (for coinbase tests).
        fn with_lead_output(mut self, lead_output: OutputId) -> Self {
            let meta = self.block_meta.get_or_insert(BlockMetadata {
                version: Version::ZERO,
                hash: [0; 32],
                prev_block_hash: [0; 32],
                height: 0,
                outside_pool: 0,
                lead_output,
                cumulative_work: crate::CumulativeWork::ZERO,
                work_credit: crate::CumulativeWork::ZERO,
                solved_difficulty: 0,
                announced_difficulty: 0,
                locked_supply: 0,
                historical_available_supply: 0,
                net_issuance: 0,
                net_replenishment: 0,
                fees: 0,
                ordinary_mining_inputs: 0,
                merkle_root: [0; 32],
                cursor: None,
            });
            meta.lead_output = lead_output;
            self
        }

        /// Set a dummy block metadata so that balance checking is enabled.
        fn with_balance_check(mut self) -> Self {
            self.block_meta = Some(BlockMetadata {
                version: Version::ZERO,
                hash: [0; 32],
                prev_block_hash: [0; 32],
                height: 1,
                outside_pool: 0,
                lead_output: OutputId::new([0xFF; 32], 0), // won't match any real input
                cumulative_work: crate::CumulativeWork::ZERO,
                work_credit: crate::CumulativeWork::ZERO,
                solved_difficulty: 0,
                announced_difficulty: 0,
                locked_supply: 0,
                historical_available_supply: 0,
                net_issuance: 0,
                net_replenishment: 0,
                fees: 0,
                ordinary_mining_inputs: 0,
                merkle_root: [0; 32],
                cursor: None,
            });
            self
        }
    }

    impl Indexer for MockIndexer {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }

        fn get_block_metadata(&'_ self, _hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            self.block_meta.as_ref().map(Cow::Borrowed)
        }

        fn get_output(&self, id: &OutputId) -> Option<Output> {
            self.utxos.get(id).copied()
        }

        fn query_outputs(&self, _query: &Query) -> Vec<OutputEntry> {
            unimplemented!()
        }

        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            self.block_meta.as_ref().map(|meta| meta.hash)
        }

        fn get_tip(&'_ self) -> Option<Hash> {
            None
        }

        fn get_last_block_metadata(&'_ self) -> Option<Cow<'_, BlockMetadata>> {
            self.block_meta.as_ref().map(Cow::Borrowed)
        }
    }

    #[test]
    fn test_sighash_matches_manual_hash() {
        let txid: [u8; 32] = [9u8; 32];
        let output_id = OutputId {
            tx_hash: txid,
            index: 1,
        };

        let pk = [1u8; 32];
        let out1 = Output::new_v1(10, &pk, &[4u8; 32]);
        let out2 = Output::new_v1(20, &pk, &[6u8; 32]);
        let outputs = vec![out1, out2];

        let s1 = sighash(&[output_id], &outputs);

        let mut hasher = Blake2s256::new();
        hasher.update(txid);
        hasher.update(output_id.index.to_be_bytes());
        for o in &outputs {
            hasher.update([o.version.inner()]);
            hasher.update(o.amount.to_be_bytes());
            hasher.update(o.data);
            hasher.update(o.commitment);
        }
        let expected: [u8; 32] = hasher.finalize().as_slice().try_into().unwrap();

        assert_eq!(s1, expected);
    }

    #[test]
    fn test_transaction_hash() {
        let input = Input::builder()
            .with_output_id(OutputId {
                tx_hash: [1u8; 32],
                index: 0,
            })
            .with_public_key([1; 32])
            .build()
            .unwrap();
        let output = Output::new_v1(10, &[0; 32], &[3u8; 32]);
        let tx = Transaction {
            inputs: vec![input.clone()],
            outputs: vec![output],
        };

        let tx_hash = tx.hash();

        let mut hasher = Blake2s256::new();
        hasher.update((tx.inputs.len() as u64).to_be_bytes());
        for inp in &tx.inputs {
            hasher.update(inp.output_id.tx_hash);
            hasher.update(inp.output_id.index.to_be_bytes());
            hasher.update(inp.public_key);
        }
        hasher.update((tx.outputs.len() as u64).to_be_bytes());
        for out in &tx.outputs {
            hasher.update([out.version.inner()]);
            hasher.update(out.amount.to_be_bytes());
            hasher.update(out.data);
            hasher.update(out.commitment);
        }
        let expected: [u8; 32] = hasher.finalize().as_slice().try_into().unwrap();

        assert_eq!(tx_hash, expected);
    }

    #[test]
    fn test_transaction_hash_fixed_width_count_fixtures() {
        // Expected hashes are computed independently with eight-byte
        // big-endian input and output counts. They fail on any host that
        // encodes either count with the pointer width.
        let funding = Transaction::new(vec![], vec![Output::new_v1(10, &[0u8; 32], &[3u8; 32])]);
        assert_eq!(
            hex::encode(funding.hash()),
            "e449b6c82483b94858d0462f9c7791db97a6e4601ef11accdf5b1c81c67e7381"
        );

        let spending = Transaction::new(
            vec![
                Input::builder()
                    .with_output_id(OutputId::new([1u8; 32], 0))
                    .with_public_key([1u8; 32])
                    .build()
                    .unwrap(),
            ],
            vec![Output::new_v1(10, &[0u8; 32], &[3u8; 32])],
        );
        assert_eq!(
            hex::encode(spending.hash()),
            "70bf3188b2cf61bfd78d9510e77e7fe3af5b4d9f61444dddde3274c2593ffd66"
        );
    }

    #[test]
    fn test_mining_template_hash_blinds_only_the_nonce() {
        let input = Input::builder()
            .with_output_id(OutputId::new([1; 32], 0))
            .with_public_key([2; 32])
            .build()
            .unwrap();
        let mut transaction = Transaction::new(
            vec![input],
            vec![
                Output::new_v0(100, &[3; 32], &[4; 32]),
                Output::new_v1(1, &[5; 32], &[6; 32]),
            ],
        );
        let template_hash = transaction.mining_template_hash();

        transaction.outputs[0].commitment = [7; 32];
        assert_eq!(transaction.mining_template_hash(), template_hash);
        assert_ne!(transaction.hash(), template_hash);

        transaction.outputs[0].data = [8; 32];
        assert_ne!(transaction.mining_template_hash(), template_hash);
    }

    #[test]
    fn test_transaction_fee() {
        let data = [12u8; 32];
        let mask = [0u8; 32];
        let utxo_id = OutputId::new([1u8; 32], 0);

        let mut indexer = MockIndexer::default();
        indexer.insert(
            utxo_id,
            Output {
                version: Version::ONE,
                amount: 100,
                data,
                commitment: mask,
            },
        );

        let new_outputs = vec![
            Output::new_v1(60, &mask, &data),
            Output::new_v1(30, &mask, &data),
        ]; // total output: 90
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let sighash = sighash(&[utxo_id], &new_outputs);
        let input = Input::builder()
            .with_output_id(utxo_id)
            .sign(signing_key.verifying_key().as_bytes(), sighash)
            .build()
            .unwrap();

        let spending_tx = Transaction {
            inputs: vec![input],
            outputs: new_outputs,
        };

        assert_eq!(spending_tx.fee(&indexer), Ok(10));
    }

    #[test]
    fn test_transaction_fee_reports_a_missing_output() {
        let missing = OutputId::new([1u8; 32], 0);
        let spending_tx = Transaction::new(
            vec![
                Input::builder()
                    .with_output_id(missing)
                    .with_public_key([1; 32])
                    .build()
                    .unwrap(),
            ],
            vec![],
        );

        assert_eq!(
            spending_tx.fee(&MockIndexer::default()),
            Err(TransactionError::MissingOutput(missing))
        );
    }

    #[test]
    fn test_transaction_fee_reports_an_unrepresentable_value() {
        let first = OutputId::new([1u8; 32], 0);
        let second = OutputId::new([2u8; 32], 0);
        let mut indexer = MockIndexer::default();
        indexer.insert(first, Output::new_v1(u64::MAX, &[0; 32], &[0; 32]));
        indexer.insert(second, Output::new_v1(u64::MAX, &[0; 32], &[0; 32]));

        let spending_tx = Transaction::new(
            vec![
                Input::builder()
                    .with_output_id(first)
                    .with_public_key([1; 32])
                    .build()
                    .unwrap(),
                Input::builder()
                    .with_output_id(second)
                    .with_public_key([1; 32])
                    .build()
                    .unwrap(),
            ],
            vec![],
        );

        assert_eq!(
            spending_tx.fee(&indexer),
            Err(TransactionError::AmountOverflow)
        );
    }

    #[test]
    fn test_transaction_verify_rejects_a_wrapping_output_total() {
        // In a wrapping comparison, u64::MAX + 1 would be 0 and this spend
        // would appear balanced. The widened sum must reject it instead.
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let pubkey = signing_key.verifying_key().to_bytes();
        let utxo_id = OutputId::new([1u8; 32], 0);
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(utxo_id, Output::new_v1(100, &pubkey, &[0; 32]));

        let outputs = vec![
            Output::new_v1(u64::MAX, &[0u8; 32], &[0; 32]),
            Output::new_v1(1, &[0u8; 32], &[0; 32]),
        ];
        let sighash = sighash(&[utxo_id], &outputs);
        let spending_tx = Transaction::new(
            vec![
                Input::builder()
                    .with_output_id(utxo_id)
                    .sign(signing_key.as_bytes(), sighash)
                    .build()
                    .unwrap(),
            ],
            outputs,
        );

        assert_eq!(
            spending_tx.verify(&indexer, &NetworkProfile::pilot()),
            Err(TransactionError::AmountOverflow)
        );
    }

    #[test]
    fn test_transaction_verify_invalid_public_key() {
        // UTXO with an invalid commitment (not a valid public key)
        let utxo_id = OutputId::new([1u8; 32], 0);
        let mut indexer = MockIndexer::default();
        indexer.insert(
            utxo_id,
            Output {
                version: Version::ONE,
                amount: 100,
                data: [12u8; 32],
                commitment: [0u8; 32], // not a valid public key
            },
        );

        let spending_tx = Transaction {
            inputs: vec![
                Input::builder()
                    .with_output_id(utxo_id)
                    .with_public_key([1; 32])
                    .build()
                    .unwrap(),
            ],
            outputs: vec![Output::new_v1(99, &[0u8; 32], &[0u8; 32])],
        };

        match spending_tx.verify(&indexer, &NetworkProfile::pilot()) {
            Err(TransactionError::Execution { .. }) => {}
            other => panic!("Expected Execution error, got: {:?}", other),
        }
    }

    #[test]
    fn test_transaction_verify_unknown_output_version() {
        let utxo_id = OutputId::new([1u8; 32], 0);
        let mut indexer = MockIndexer::default();
        indexer.insert(
            utxo_id,
            Output {
                version: Version(4),
                amount: 100,
                data: [0u8; 32],
                commitment: [0u8; 32],
            },
        );

        let spending_tx = Transaction {
            inputs: vec![
                Input::builder()
                    .with_output_id(utxo_id)
                    .with_public_key([1; 32])
                    .build()
                    .unwrap(),
            ],
            outputs: vec![Output::new_v1(99, &[0u8; 32], &[0u8; 32])],
        };

        match spending_tx.verify(&indexer, &NetworkProfile::pilot()) {
            Err(TransactionError::InvalidVersion(4)) => {}
            other => panic!("Expected InvalidVersion(4), got: {:?}", other),
        }
    }

    #[test]
    fn test_signed_sighash_verification() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let public_key: [u8; 32] = signing_key.verifying_key().to_bytes();

        let output_id = OutputId {
            tx_hash: [9u8; 32],
            index: 1,
        };
        let outputs = vec![Output::new_v1(10, &public_key, &[5u8; 32])];

        let sighash = sighash(&[output_id], &outputs);
        let signature = signing_key.sign(&sighash);

        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&public_key).unwrap();
        assert!(verifying_key.verify_strict(&sighash, &signature).is_ok());
    }

    #[test]
    fn test_transaction_verify_invalid_input_output_totals() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let pubkey = signing_key.verifying_key().to_bytes();
        let data = [12u8; 32];

        let utxo_id = OutputId::new([1u8; 32], 0);
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(utxo_id, Output::new_v1(100, &pubkey, &data));

        // Try to spend 150 from a 100-value UTXO
        let new_outputs = vec![Output::new_v1(150, &data, &[0u8; 32])];
        let sighash = sighash(&[utxo_id], &new_outputs);

        let spending_tx = Transaction {
            inputs: vec![
                Input::builder()
                    .with_output_id(utxo_id)
                    .sign(signing_key.as_bytes(), sighash)
                    .build()
                    .unwrap(),
            ],
            outputs: new_outputs,
        };

        match spending_tx.verify(&indexer, &NetworkProfile::pilot()) {
            Err(TransactionError::InvalidBalance { .. }) => {}
            other => panic!("Expected InvalidBalance error, got: {:?}", other),
        }
    }

    #[test]
    fn test_transaction_verify_rejects_standalone_lutxo_spend_without_tip_exemption() {
        let utxo_id = OutputId::new([1u8; 32], 0);
        let mask = [0u8; 32];
        let amount = 200;

        // Even when the spent Output matches the Tip lead_output, standalone
        // Ordinary validation must reject Version 0.
        let mut indexer = MockIndexer::default().with_lead_output(utxo_id);
        indexer.insert(utxo_id, Output::new_v0(amount, &mask, &[0u8; 32]));

        let new_outputs = vec![Output::new_v1(amount / 2, &[0u8; 32], &[0u8; 32])];
        let sighash = sighash(&[utxo_id], &new_outputs);
        let input = Input::builder()
            .with_output_id(utxo_id)
            .sign(&[11u8; 32], sighash)
            .build()
            .unwrap();
        let spending_tx = Transaction::new(vec![input], new_outputs);

        assert_eq!(
            spending_tx.verify(&indexer, &NetworkProfile::pilot()),
            Err(TransactionError::ReservedVersionZero)
        );
    }

    #[test]
    fn test_transaction_verify_rejects_standalone_version_zero_creation() {
        let utxo_id = OutputId::new([1u8; 32], 0);
        let public_key = crate::keypair(&[11u8; 32]).verifying_key().to_bytes();
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(utxo_id, Output::new_v1(100, &public_key, &[0; 32]));

        let outputs = vec![Output::new_v0(100, &[0; 32], &[0; 32])];
        let input = Input::builder()
            .with_output_id(utxo_id)
            .with_public_key(public_key)
            .build()
            .unwrap();
        let tx = Transaction::new(vec![input], outputs);
        assert_eq!(
            tx.verify(&indexer, &NetworkProfile::pilot()),
            Err(TransactionError::ReservedVersionZero)
        );
    }

    #[test]
    fn test_transaction_verify_v2() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let pubkey = signing_key.verifying_key().to_bytes();

        // Build a V2 UTXO whose data contains a p2pkh script
        let mut script_data = [0u8; 32];
        script_data.as_mut_slice().write_all(p2pkh()).unwrap();

        let utxo_id = OutputId::new([1u8; 32], 0);
        let amount = 50;
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(utxo_id, Output::new_v2(amount, &pubkey, &script_data));

        let new_outputs = vec![Output::new_v1(amount, &[0u8; 32], &script_data)];
        let sighash = sighash(&[utxo_id], &new_outputs);
        let input = Input::builder()
            .with_output_id(utxo_id)
            .sign(signing_key.as_bytes(), sighash)
            .build()
            .unwrap();

        let spending_tx = Transaction {
            inputs: vec![input],
            outputs: new_outputs,
        };

        match spending_tx.verify(&indexer, &NetworkProfile::pilot()) {
            Ok(_) => {}
            other => panic!("Expected Ok, got: {:?}", other),
        }
    }

    // ---- OP_OUT_* index bounds (issue #56) ----
    //
    // These tests use the public verification path: a version 2 Output carries
    // the script, so `Transaction::verify` runs the opcode without any test
    // reaching into the VM internals.

    fn out_index_script(index: u8, opcode: u8) -> Hash {
        let mut script = [0u8; 32];
        script[..3].copy_from_slice(&[OP_PUSH_BYTE, index, opcode]);
        script
    }

    fn out_index_spend() -> Transaction {
        Transaction::new(
            vec![
                Input::builder()
                    .with_output_id(OutputId::new([7u8; 32], 0))
                    .with_public_key([1; 32])
                    .build()
                    .unwrap(),
            ],
            vec![Output::new_v1(50, &[0; 32], &[0; 32])],
        )
    }

    #[test]
    fn test_verify_out_opcodes_reject_out_of_range_index() {
        for opcode in [OP_OUT_AMT, OP_OUT_DATA, OP_OUT_COMM] {
            // The spending transaction has exactly one Output, so index 1
            // (equal to the Output count) and index 2 are both out of range.
            for index in [1, 2] {
                let mut indexer = MockIndexer::default().with_balance_check();
                indexer.insert(
                    OutputId::new([7u8; 32], 0),
                    Output::new_v2_with_commitment(50, &out_index_script(index, opcode), &[0; 32]),
                );
                let spending_tx = out_index_spend();

                let result = spending_tx.verify(&indexer, &NetworkProfile::pilot());
                assert!(
                    matches!(result, Err(TransactionError::Execution { .. })),
                    "opcode {opcode:#x} at index {index} should fail execution, got {result:?}"
                );
            }
        }
    }

    #[test]
    fn test_verify_out_opcodes_accept_in_range_index() {
        for opcode in [OP_OUT_AMT, OP_OUT_DATA, OP_OUT_COMM] {
            let mut indexer = MockIndexer::default().with_balance_check();
            indexer.insert(
                OutputId::new([7u8; 32], 0),
                Output::new_v2_with_commitment(50, &out_index_script(0, opcode), &[0; 32]),
            );
            let spending_tx = out_index_spend();

            assert_eq!(
                spending_tx.verify(&indexer, &NetworkProfile::pilot()),
                Ok(())
            );
        }
    }

    // ---- OP_OUT_COUNT range (issue #70) ----

    fn out_count_script(expected: u32, push_u32: bool) -> Hash {
        let mut script = [0u8; 32];
        let mut index = 0;
        script[index] = OP_OUT_COUNT;
        index += 1;
        if push_u32 {
            script[index] = OP_PUSH_U32;
            index += 1;
            script[index..index + 4].copy_from_slice(&expected.to_le_bytes());
            index += 4;
        } else {
            script[index] = OP_PUSH_BYTE;
            script[index + 1] = expected as u8;
            index += 2;
        }
        script[index] = OP_EQUAL;
        script[index + 1] = OP_VERIFY;
        script[index + 2] = OP_RETURN;
        script
    }

    fn out_count_spend(output_count: usize) -> Transaction {
        let outputs = (0..output_count)
            .map(|_| Output::new_v1(0, &[0; 32], &[0; 32]))
            .collect();
        Transaction::new(
            vec![
                Input::builder()
                    .with_output_id(OutputId::new([7u8; 32], 0))
                    .with_public_key([1; 32])
                    .build()
                    .unwrap(),
            ],
            outputs,
        )
    }

    fn verify_out_count(expected: u32, push_u32: bool, output_count: usize) -> bool {
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(
            OutputId::new([7u8; 32], 0),
            Output::new_v2_with_commitment(50, &out_count_script(expected, push_u32), &[0; 32]),
        );
        out_count_spend(output_count)
            .verify(&indexer, &NetworkProfile::pilot())
            .is_ok()
    }

    #[test]
    fn test_out_count_reports_zero_255_and_256_outputs() {
        for count in [0, 255, 256] {
            assert!(
                verify_out_count(count, true, count as usize),
                "OP_OUT_COUNT should match {count} outputs"
            );
        }
    }

    #[test]
    fn test_out_count_rejects_a_mismatched_count() {
        assert!(!verify_out_count(256, true, 255));
        assert!(!verify_out_count(255, true, 256));
    }

    #[test]
    fn test_out_count_compares_numerically_with_a_byte_operand() {
        // Wider output counts remain equal to the same value pushed as a
        // single byte, preserving comparisons written before the widening.
        assert!(verify_out_count(1, false, 1));
        assert!(!verify_out_count(1, false, 2));
    }

    // ---- OP_LOCK_VERSION covenant ----

    fn lock_version_script(index: u8) -> Hash {
        let mut script = [0u8; 32];
        script[..3].copy_from_slice(&[OP_PUSH_BYTE, index, OP_LOCK_VERSION]);
        script
    }

    fn lock_version_spend(versions: &[Version]) -> Transaction {
        Transaction::new(
            vec![
                Input::builder()
                    .with_output_id(OutputId::new([7u8; 32], 0))
                    .with_public_key([1; 32])
                    .build()
                    .unwrap(),
            ],
            versions
                .iter()
                .map(|&version| Output {
                    version,
                    amount: 10,
                    commitment: [0; 32],
                    data: [0; 32],
                })
                .collect(),
        )
    }

    #[test]
    fn test_lock_version_covenant_pins_output_version() {
        let cases = [
            (0, vec![Version::TWO], true),
            (0, vec![Version::THREE], false),
            (1, vec![Version::THREE, Version::TWO], true),
            (1, vec![Version::TWO, Version::THREE], false),
        ];

        for (index, versions, valid) in cases {
            let mut indexer = MockIndexer::default().with_balance_check();
            indexer.insert(
                OutputId::new([7u8; 32], 0),
                Output::new_v2_with_commitment(50, &lock_version_script(index), &[0; 32]),
            );
            let spending_tx = lock_version_spend(&versions);

            let result = spending_tx.verify(&indexer, &NetworkProfile::pilot());
            if valid {
                assert_eq!(result, Ok(()), "index {index}, outputs {versions:?}");
            } else {
                assert!(
                    matches!(result, Err(TransactionError::Execution { .. })),
                    "index {index}, outputs {versions:?} should fail execution, got {result:?}"
                );
            }
        }
    }

    #[test]
    fn test_transaction_verify_too_many_inputs() {
        let indexer = MockIndexer::default();
        let txid = [1u8; 32];

        let mut inputs = Vec::new();
        for i in 0..=(MAX_ALLOWED + 1) {
            let utxo_id = OutputId {
                tx_hash: txid,
                index: i as u8,
            };
            let sighash = sighash(&[utxo_id], &[]);
            inputs.push(
                Input::builder()
                    .with_output_id(utxo_id)
                    .sign(&[11u8; 32], sighash)
                    .build()
                    .unwrap(),
            );
        }

        let spending_tx = Transaction {
            inputs,
            outputs: vec![Output::new_v1(1, &[0u8; 32], &[0u8; 32])],
        };

        match spending_tx.verify(&indexer, &NetworkProfile::pilot()) {
            Err(TransactionError::TooManyInputs) => {}
            other => panic!("Expected TooManyInputs error, got: {:?}", other),
        }
    }

    #[test]
    fn test_transaction_verify_too_many_outputs() {
        let indexer = MockIndexer::default();

        let outputs: Vec<Output> = (0..=(MAX_ALLOWED + 1))
            .map(|_| Output::new_v1(1, &[0u8; 32], &[0u8; 32]))
            .collect();

        let spending_tx = Transaction {
            inputs: vec![
                Input::builder()
                    .with_output_id(OutputId::new([1u8; 32], 0))
                    .with_public_key([1; 32])
                    .build()
                    .unwrap(),
            ],
            outputs,
        };

        match spending_tx.verify(&indexer, &NetworkProfile::pilot()) {
            Err(TransactionError::TooManyOutputs) => {}
            other => panic!("Expected TooManyOutputs error, got: {:?}", other),
        }
    }

    #[test]
    fn test_new_v3_address_commits_public_key_and_witness_only() {
        let public_key = [7u8; 32];
        let witness = p2pkh().to_vec();
        let first = Output::new_v3(42, &public_key, &[1u8; 32], &witness);
        let second = Output::new_v3(42, &public_key, &[2u8; 32], &witness);

        assert_eq!(first.address(), second.address());
        assert_eq!(
            first.address(),
            &commitment(&public_key, [witness.as_slice()])
        );
        assert_ne!(first.data(), second.data());
    }

    #[test]
    #[should_panic(expected = "witness script must not be empty")]
    fn test_new_v3_rejects_empty_witness_script() {
        Output::new_v3(42, &[7u8; 32], &[1u8; 32], &[]);
    }

    #[test]
    fn test_transaction_verify_v3_invalid_witness_script() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let pubkey = signing_key.verifying_key().to_bytes();

        // The Address commits to the p2pkh script, but the spend supplies a
        // different script. Output Data is no longer part of the Address.
        let witness = p2wsh().to_vec();
        let amount = 42;

        let utxo_id = OutputId::new([1u8; 32], 0);
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(
            utxo_id,
            Output::new_v3(amount, &pubkey, &[0u8; 32], p2pkh()),
        );

        let new_outputs = vec![Output::new_v1(amount, &[0u8; 32], &[0u8; 32])];
        let sighash = sighash(&[utxo_id], &new_outputs);
        let input = Input::builder()
            .with_output_id(utxo_id)
            .with_witness(witness)
            .sign(signing_key.as_bytes(), sighash)
            .build()
            .unwrap();

        let spending_tx = Transaction {
            inputs: vec![input],
            outputs: new_outputs,
        };

        match spending_tx.verify(&indexer, &NetworkProfile::pilot()) {
            Err(TransactionError::Execution { .. }) => {}
            other => panic!("Expected Execution error, got: {:?}", other),
        }
    }

    #[test]
    fn test_transaction_verify_v3_valid_witness() {
        // A witness that starts with `OP_SIGHASH_ALL, OP_VERIFYSIG` restores the
        // pre-ADR 0012 rule: a valid signature by the committed key spends.
        assert_eq!(
            verify_v3_spend(&signature_checking_witness(), Signs::SighashAll),
            Ok(())
        );
    }

    #[test]
    fn test_transaction_verify_v3_invalid_signature() {
        // The same prefixed witness rejects a corrupted signature.
        assert!(matches!(
            verify_v3_spend(&signature_checking_witness(), Signs::CorruptedSighashAll),
            Err(TransactionError::Execution { .. })
        ));
    }

    #[test]
    fn test_transaction_verify_v3_same_address_uses_each_outputs_own_data() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let pubkey = signing_key.verifying_key().to_bytes();
        let amount = 42;

        // The witness script enforces its parameters with OP_SELF_DATA. Both
        // outputs use the same Address but carry different parameters.
        let expected_data = [9u8; 32];
        let mut witness = vec![OP_SELF_DATA, OP_PUSH_BYTES, 32];
        witness.extend_from_slice(&expected_data);
        witness.extend_from_slice(&[OP_EQUAL, OP_VERIFY, OP_RETURN]);

        let matching = Output::new_v3(amount, &pubkey, &expected_data, &witness);
        let mismatched = Output::new_v3(amount, &pubkey, &[8u8; 32], &witness);
        assert_eq!(matching.address(), mismatched.address());
        assert_ne!(matching.data(), mismatched.data());

        let outputs = vec![Output::new_v1(amount, &[0u8; 32], &[0u8; 32])];
        let spend = |utxo_id| {
            let sighash = sighash(&[utxo_id], &outputs);
            Input::builder()
                .with_output_id(utxo_id)
                .with_witness(witness.clone())
                .sign(signing_key.as_bytes(), sighash)
                .build()
                .unwrap()
        };

        let matching_id = OutputId::new([1u8; 32], 0);
        let mismatched_id = OutputId::new([2u8; 32], 0);
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(matching_id, matching);
        indexer.insert(mismatched_id, mismatched);

        let tx = Transaction::new(vec![spend(matching_id)], outputs.clone());
        assert_eq!(tx.verify(&indexer, &NetworkProfile::pilot()), Ok(()));

        let tx = Transaction::new(vec![spend(mismatched_id)], outputs);
        assert!(matches!(
            tx.verify(&indexer, &NetworkProfile::pilot()),
            Err(TransactionError::Execution { .. })
        ));
    }

    #[test]
    fn test_transaction_verify_v3_rejects_empty_witness() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let pubkey = signing_key.verifying_key().to_bytes();
        let witness = p2wsh().to_vec();
        let amount = 42;

        let utxo_id = OutputId::new([1u8; 32], 0);
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(
            utxo_id,
            Output::new_v3(amount, &pubkey, &[0u8; 32], &witness),
        );

        let outputs = vec![Output::new_v1(amount, &[0u8; 32], &[0u8; 32])];
        let sighash = sighash(&[utxo_id], &outputs);
        let input = Input::builder()
            .with_output_id(utxo_id)
            .with_witness(vec![])
            .sign(signing_key.as_bytes(), sighash)
            .build()
            .unwrap();
        let spending_tx = Transaction::new(vec![input], outputs);

        assert_eq!(
            spending_tx.verify(&indexer, &NetworkProfile::pilot()),
            Err(TransactionError::EmptyWitness)
        );
    }

    // ---- Version 3: the witness decides its own signature check ----

    /// What the input of a version 3 spend signs.
    #[derive(Clone, Copy)]
    enum Signs {
        /// Sighash All, as `OP_SIGHASH_ALL` pushes it.
        SighashAll,
        /// Sighash Out, as `OP_SIGHASH_OUT` pushes it.
        SighashOut,
        /// Sighash All with one bit of the signature flipped.
        CorruptedSighashAll,
    }

    /// A witness that requires a valid Sighash All signature by the committed
    /// key: the rule `p2wsh()` enforced before ADR 0012.
    fn signature_checking_witness() -> Vec<u8> {
        check_sig_script().to_vec()
    }

    /// Spends a version 3 output holding `witness` and returns the result of
    /// `Transaction::verify`.
    fn verify_v3_spend(witness: &[u8], signs: Signs) -> Result<(), TransactionError> {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let pubkey = signing_key.verifying_key().to_bytes();
        let amount = 42;

        let utxo_id = OutputId::new([1u8; 32], 0);
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(utxo_id, Output::new_v3(amount, &pubkey, &[0; 32], witness));

        let outputs = vec![Output::new_v1(amount, &[0u8; 32], &[0u8; 32])];
        let digest = match signs {
            Signs::SighashAll | Signs::CorruptedSighashAll => sighash([&utxo_id], &outputs),
            Signs::SighashOut => sighash([], &outputs),
        };
        let mut input = Input::builder()
            .with_output_id(utxo_id)
            .with_witness(witness.to_vec())
            .sign(signing_key.as_bytes(), digest)
            .build()
            .unwrap();
        if let Signs::CorruptedSighashAll = signs {
            input.signature[0] ^= 0xFF;
        }

        Transaction::new(vec![input], outputs).verify(&indexer, &NetworkProfile::pilot())
    }

    #[test]
    fn test_transaction_verify_v3_witness_without_signature_check_ignores_signature() {
        // The Address owner is responsible for the whole spending condition:
        // a witness that never checks `Input.signature` spends with any bytes.
        let witness = [OP_RETURN];

        assert_eq!(
            verify_v3_spend(&witness, Signs::CorruptedSighashAll),
            Ok(())
        );
    }

    #[test]
    fn test_transaction_verify_v3_witness_checks_sighash_out_signature() {
        let witness = [OP_SIGHASH_OUT, OP_VERIFYSIG, OP_RETURN];

        assert_eq!(verify_v3_spend(&witness, Signs::SighashOut), Ok(()));
    }

    #[test]
    fn test_transaction_verify_v3_sighash_out_witness_rejects_sighash_all_signature() {
        let witness = [OP_SIGHASH_OUT, OP_VERIFYSIG, OP_RETURN];

        assert!(matches!(
            verify_v3_spend(&witness, Signs::SighashAll),
            Err(TransactionError::Execution { .. })
        ));
    }

    // ---- OP_CHECKSIG operand lengths (issue #73) ----
    //
    // A Script can supply any bytes as a Public Key. OP_CHECKSIG must reject a
    // key that is not exactly 32 bytes instead of copying it into a fixed
    // buffer.

    fn checksig_public_key_script(public_key: &[u8]) -> Vec<u8> {
        // OP_CHECKSIG pops the Public Key, then the message, then the
        // Signature, so the Script pushes them in reverse order.
        let mut script = vec![
            OP_PUSH_SIG,
            OP_SIGHASH_ALL,
            OP_PUSH_BYTES,
            public_key.len() as u8,
        ];
        script.extend_from_slice(public_key);
        script.push(OP_CHECKSIG);
        script
    }

    fn verify_v2_script(script: &[u8]) -> Result<(), TransactionError> {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let utxo_id = OutputId::new([7u8; 32], 0);
        let amount = 50;
        let mut data = [0u8; 32];
        data[..script.len()].copy_from_slice(script);

        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(
            utxo_id,
            Output::new_v2_with_commitment(amount, &data, &[0; 32]),
        );

        let outputs = vec![Output::new_v1(amount, &[0; 32], &[0; 32])];
        let digest = sighash(&[utxo_id], &outputs);
        let input = Input::builder()
            .with_output_id(utxo_id)
            .sign(signing_key.as_bytes(), digest)
            .build()
            .unwrap();

        Transaction::new(vec![input], outputs).verify(&indexer, &NetworkProfile::pilot())
    }

    #[test]
    fn test_verify_checksig_rejects_empty_public_key() {
        let script = checksig_public_key_script(&[]);

        let result = verify_v2_script(&script);
        assert!(matches!(result, Err(TransactionError::Execution { .. })));
    }

    #[test]
    fn test_verify_checksig_rejects_long_public_key() {
        // A 33-byte key does not fit in a 32-byte Script Output, so exercise
        // the same operand check through a Witness Output.
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let witness = checksig_public_key_script(&[0xAA; 33]);
        let amount = 50;

        let utxo_id = OutputId::new([7u8; 32], 0);
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(
            utxo_id,
            Output::new_v3(amount, &public_key, &[0; 32], &witness),
        );

        let spending_tx = Transaction::new(
            vec![
                Input::builder()
                    .with_output_id(utxo_id)
                    .sign(
                        signing_key.as_bytes(),
                        sighash(&[utxo_id], &[Output::new_v1(amount, &[0; 32], &[0; 32])]),
                    )
                    .with_witness(witness)
                    .build()
                    .unwrap(),
            ],
            vec![Output::new_v1(amount, &[0; 32], &[0; 32])],
        );

        assert!(matches!(
            spending_tx.verify(&indexer, &NetworkProfile::pilot()),
            Err(TransactionError::Execution { .. })
        ));
    }

    // ---- Script decoding (issue #66) ----

    fn execution_decode_error(result: Result<(), TransactionError>) -> Option<DecodeError> {
        match result {
            Err(TransactionError::Execution { error, .. }) => error.decode_error(),
            _ => None,
        }
    }

    #[test]
    fn test_verify_rejects_truncated_script_output() {
        // A Script Output always carries 32 bytes, so put the incomplete
        // immediate at the end of the Data.
        let mut script = [OP_FALSE; 32];
        script[29] = OP_PUSH_U32;
        script[30] = 1;
        script[31] = 2;

        assert_eq!(
            execution_decode_error(verify_v2_script(&script)),
            Some(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_U32
            })
        );
    }

    #[test]
    fn test_verify_rejects_truncated_push_bytes_in_a_script_output() {
        let mut script = [OP_FALSE; 32];
        script[30] = OP_PUSH_BYTES;
        script[31] = 5;

        assert_eq!(
            execution_decode_error(verify_v2_script(&script)),
            Some(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_BYTES
            })
        );
    }

    #[test]
    fn test_verify_rejects_unterminated_macro_in_a_script_output() {
        let mut script = [OP_FALSE; 32];
        script[30] = OP_PRAGMA;
        script[31] = OP_TRUE;

        assert_eq!(
            execution_decode_error(verify_v2_script(&script)),
            Some(DecodeError::UnterminatedMacro)
        );
    }

    #[test]
    fn test_verify_rejects_truncated_witness_output() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let witness = vec![OP_PUSH_BYTES, 4, 0xAA];
        let amount = 50;

        let utxo_id = OutputId::new([7u8; 32], 0);
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(
            utxo_id,
            Output::new_v3(amount, &public_key, &[0; 32], &witness),
        );

        let outputs = vec![Output::new_v1(amount, &[0; 32], &[0; 32])];
        let input = Input::builder()
            .with_output_id(utxo_id)
            .sign(signing_key.as_bytes(), sighash(&[utxo_id], &outputs))
            .with_witness(witness)
            .build()
            .unwrap();

        assert_eq!(
            execution_decode_error(
                Transaction::new(vec![input], outputs).verify(&indexer, &NetworkProfile::pilot())
            ),
            Some(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_BYTES
            })
        );
    }

    // ---- Multisig (issue #47) ----
    //
    // These tests exercise the consensus primitive directly: each fixture
    // builds the ADR 0006 script and key commitment by hand, so no wallet-side
    // policy helper is needed.

    const MS_AMOUNT: u64 = 50;

    fn ms_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn ms_pk(seed: u8) -> PublicKey {
        ms_key(seed).verifying_key().to_bytes()
    }

    fn ms_sorted_keys(seeds: &[u8]) -> Vec<PublicKey> {
        let mut keys: Vec<PublicKey> = seeds.iter().copied().map(ms_pk).collect();
        keys.sort_unstable();
        keys
    }

    fn ms_push_splits(script: &mut Vec<u8>, count: usize, index: u8) {
        match count {
            0 => {}
            1 => script.extend_from_slice(&[OP_SPLIT, index]),
            _ => {
                script.push(OP_CLONE);
                script.push(count as u8);
                script.extend_from_slice(&[OP_SPLIT, index]);
            }
        }
    }

    /// Push the witness, split it into keys and signatures, then verify.
    fn ms_script(threshold: u8, key_count: usize) -> Hash {
        let mut script = Vec::with_capacity(32);
        script.push(OP_SIGHASH_ALL);
        script.push(OP_PUSH_WITNESS);
        ms_push_splits(&mut script, key_count, 32);
        ms_push_splits(&mut script, threshold as usize - 1, 64);
        script.push(OP_CHECKMULTISIG);
        script.push(threshold);
        script.push(key_count as u8);
        script.push(OP_VERIFY);

        let mut data = [0u8; 32];
        data[..script.len()].copy_from_slice(&script);
        data
    }

    fn ms_commitment(keys: &[PublicKey]) -> Hash {
        let mut hasher = Blake2s256::new();
        for key in keys {
            hasher.update(key);
        }
        hasher.finalize().into()
    }

    fn ms_script_output(amount: u64, threshold: u8, keys: &[PublicKey]) -> Output {
        Output::new_v2_with_commitment(
            amount,
            &ms_script(threshold, keys.len()),
            &ms_commitment(keys),
        )
    }

    fn ms_raw_script_output(amount: u64, script: &[u8]) -> Output {
        let mut data = [0u8; 32];
        data[..script.len()].copy_from_slice(script);
        Output {
            version: Version::TWO,
            amount,
            data,
            commitment: [0u8; 32],
        }
    }

    fn ms_outputs(amount: u64) -> Vec<Output> {
        vec![Output::new_v1(amount, &[0u8; 32], &[0u8; 32])]
    }

    fn ms_ordered_keys(seeds: &[u8]) -> Vec<SigningKey> {
        let mut keys: Vec<SigningKey> = seeds.iter().copied().map(ms_key).collect();
        keys.sort_by_key(|key| key.verifying_key().to_bytes());
        keys
    }

    /// Keys followed by signatures, in the order the entries are given.
    fn ms_assemble_witness(keys: &[PublicKey], entries: &[(u8, Signature)]) -> Vec<u8> {
        let mut witness = Vec::new();
        for key in keys {
            witness.extend_from_slice(key);
        }
        for (_, signature) in entries {
            witness.extend_from_slice(signature);
        }
        witness
    }

    fn ms_assert_rejected(result: Result<(), TransactionError>) {
        match result {
            Err(TransactionError::Execution { .. }) => {}
            other => panic!("Expected Execution error, got: {:?}", other),
        }
    }

    /// Shared setup for multisig spending tests: a funded script output plus
    /// its sorted keys, unsigned outputs, and indexer.
    struct MultisigFixture {
        threshold: u8,
        keys: Vec<PublicKey>,
        signers: Vec<SigningKey>,
        utxo_id: OutputId,
        indexer: MockIndexer,
        outputs: Vec<Output>,
    }

    impl MultisigFixture {
        fn new(threshold: u8, seeds: &[u8]) -> Self {
            let keys = ms_sorted_keys(seeds);
            let utxo_id = OutputId::new([7u8; 32], 0);
            let mut indexer = MockIndexer::default().with_balance_check();
            indexer.insert(utxo_id, ms_script_output(MS_AMOUNT, threshold, &keys));
            Self {
                threshold,
                keys,
                signers: ms_ordered_keys(seeds),
                utxo_id,
                indexer,
                outputs: ms_outputs(MS_AMOUNT),
            }
        }

        fn digest(&self) -> Hash {
            sighash(&[self.utxo_id], &self.outputs)
        }

        fn witness(&self, signers: &[(u8, &SigningKey)]) -> Vec<u8> {
            let digest = self.digest();
            let mut entries: Vec<(u8, Signature)> = signers
                .iter()
                .map(|(index, key)| (*index, key.sign(&digest).to_bytes()))
                .collect();
            entries.sort_unstable_by_key(|(index, _)| *index);
            ms_assemble_witness(&self.keys, &entries)
        }

        fn spend(&self, signers: &[(u8, &SigningKey)]) -> Transaction {
            let input = Input::builder()
                .with_output_id(self.utxo_id)
                .with_public_key(self.keys[0])
                .with_witness(self.witness(signers))
                .build()
                .unwrap();
            Transaction::new(vec![input], self.outputs.clone())
        }

        fn reject(&self, witness: Vec<u8>) {
            let mut input = Input::builder()
                .with_output_id(self.utxo_id)
                .with_public_key(self.keys[0])
                .with_witness(witness)
                .build()
                .unwrap();
            input.signature = [0u8; 64];
            let tx = Transaction::new(vec![input], self.outputs.clone());
            ms_assert_rejected(tx.verify(&self.indexer, &NetworkProfile::pilot()));
        }

        fn output(&self) -> Output {
            ms_script_output(MS_AMOUNT, self.threshold, &self.keys)
        }
    }

    #[test]
    fn test_multisig_1_of_1_valid() {
        let fixture = MultisigFixture::new(1, &[11]);
        let key = ms_key(11);
        let tx = fixture.spend(&[(1, &key)]);

        assert!(matches!(
            tx.verify(&fixture.indexer, &NetworkProfile::pilot()),
            Ok(())
        ));
    }

    #[test]
    fn test_multisig_2_of_3_non_adjacent_keys_valid() {
        let fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let tx = fixture.spend(&[(1, &fixture.signers[0]), (3, &fixture.signers[2])]);

        assert!(matches!(
            tx.verify(&fixture.indexer, &NetworkProfile::pilot()),
            Ok(())
        ));
    }

    #[test]
    fn test_multisig_2_of_3_other_pair_valid() {
        let fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let tx = fixture.spend(&[(2, &fixture.signers[1]), (3, &fixture.signers[2])]);

        assert!(matches!(
            tx.verify(&fixture.indexer, &NetworkProfile::pilot()),
            Ok(())
        ));
    }

    #[test]
    fn test_multisig_3_of_3_valid() {
        let fixture = MultisigFixture::new(3, &[1, 2, 3]);
        let tx = fixture.spend(&[
            (1, &fixture.signers[0]),
            (2, &fixture.signers[1]),
            (3, &fixture.signers[2]),
        ]);

        assert!(matches!(
            tx.verify(&fixture.indexer, &NetworkProfile::pilot()),
            Ok(())
        ));
    }

    #[test]
    fn test_multisig_large_threshold_valid() {
        let seeds: Vec<u8> = (1..=12u8).collect();
        let fixture = MultisigFixture::new(10, &seeds);
        let signers: Vec<(u8, &SigningKey)> = fixture
            .signers
            .iter()
            .take(10)
            .enumerate()
            .map(|(i, key)| ((i + 1) as u8, key))
            .collect();
        let tx = fixture.spend(&signers);

        assert!(matches!(
            tx.verify(&fixture.indexer, &NetworkProfile::pilot()),
            Ok(())
        ));
    }

    #[test]
    fn test_multisig_unused_input_signature_is_ignored() {
        let fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let mut tx = fixture.spend(&[(1, &fixture.signers[0]), (2, &fixture.signers[1])]);

        assert_eq!(tx.inputs[0].signature, [0u8; 64]);
        assert!(matches!(
            tx.verify(&fixture.indexer, &NetworkProfile::pilot()),
            Ok(())
        ));

        tx.inputs[0].signature = [0xAB; 64];
        assert!(matches!(
            tx.verify(&fixture.indexer, &NetworkProfile::pilot()),
            Ok(())
        ));
    }

    #[test]
    fn test_multisig_fewer_than_threshold_rejected() {
        let fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let digest = fixture.digest();
        let witness = ms_assemble_witness(
            &fixture.keys,
            &[(1, fixture.signers[0].sign(&digest).to_bytes())],
        );

        fixture.reject(witness);
    }

    #[test]
    fn test_multisig_duplicate_signature_rejected() {
        let fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let digest = fixture.digest();
        let signature = fixture.signers[0].sign(&digest).to_bytes();
        let witness = ms_assemble_witness(&fixture.keys, &[(1, signature), (2, signature)]);

        fixture.reject(witness);
    }

    #[test]
    fn test_multisig_out_of_order_signatures_rejected() {
        let fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let digest = fixture.digest();
        let witness = ms_assemble_witness(
            &fixture.keys,
            &[
                (3, fixture.signers[2].sign(&digest).to_bytes()),
                (1, fixture.signers[0].sign(&digest).to_bytes()),
            ],
        );

        fixture.reject(witness);
    }

    #[test]
    fn test_multisig_duplicate_witness_key_rejected() {
        let fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let digest = fixture.digest();
        let witness = ms_assemble_witness(
            &[fixture.keys[1], fixture.keys[1], fixture.keys[2]],
            &[
                (1, fixture.signers[0].sign(&digest).to_bytes()),
                (2, fixture.signers[1].sign(&digest).to_bytes()),
            ],
        );

        fixture.reject(witness);
    }

    #[test]
    fn test_multisig_unsorted_witness_keys_rejected() {
        let fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let digest = fixture.digest();
        let witness = ms_assemble_witness(
            &[fixture.keys[2], fixture.keys[1], fixture.keys[0]],
            &[
                (1, fixture.signers[0].sign(&digest).to_bytes()),
                (2, fixture.signers[1].sign(&digest).to_bytes()),
            ],
        );

        fixture.reject(witness);
    }

    #[test]
    fn test_multisig_mismatched_commitment_rejected() {
        let mut fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let mut output = fixture.output();
        output.commitment = [0xAA; 32];
        fixture.indexer.insert(fixture.utxo_id, output);

        let tx = fixture.spend(&[(1, &fixture.signers[0]), (2, &fixture.signers[1])]);

        ms_assert_rejected(tx.verify(&fixture.indexer, &NetworkProfile::pilot()));
    }

    #[test]
    fn test_multisig_truncated_witness_rejected() {
        let fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let mut witness = fixture.witness(&[(1, &fixture.signers[0]), (2, &fixture.signers[1])]);
        witness.pop();

        fixture.reject(witness);
    }

    #[test]
    fn test_multisig_trailing_witness_bytes_rejected() {
        let fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let mut witness = fixture.witness(&[(1, &fixture.signers[0]), (2, &fixture.signers[1])]);
        witness.push(0);

        fixture.reject(witness);
    }

    #[test]
    fn test_multisig_wrong_sighash_rejected() {
        let fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let mut tx = fixture.spend(&[(1, &fixture.signers[0]), (2, &fixture.signers[1])]);
        // Change the outputs after signing so the sighash no longer matches.
        tx.outputs = vec![Output::new_v1(MS_AMOUNT, &[1u8; 32], &[2u8; 32])];

        ms_assert_rejected(tx.verify(&fixture.indexer, &NetworkProfile::pilot()));
    }

    #[test]
    fn test_multisig_signature_from_key_outside_policy_rejected() {
        let fixture = MultisigFixture::new(2, &[1, 2, 3]);
        let digest = fixture.digest();
        let outsider = ms_key(9);
        let witness = ms_assemble_witness(
            &fixture.keys,
            &[
                (1, outsider.sign(&digest).to_bytes()),
                (2, fixture.signers[1].sign(&digest).to_bytes()),
            ],
        );

        fixture.reject(witness);
    }

    fn ms_verify_script(script: &[u8]) {
        let utxo_id = OutputId::new([7u8; 32], 0);
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(utxo_id, ms_raw_script_output(MS_AMOUNT, script));

        let input = Input::builder()
            .with_output_id(utxo_id)
            .with_public_key([1u8; 32])
            .build()
            .unwrap();
        let tx = Transaction::new(vec![input], ms_outputs(MS_AMOUNT));

        ms_assert_rejected(tx.verify(&indexer, &NetworkProfile::pilot()));
    }

    #[test]
    fn test_multisig_zero_threshold_opcode_rejected() {
        ms_verify_script(&[OP_SIGHASH_ALL, OP_CHECKMULTISIG, 0, 3]);
    }

    #[test]
    fn test_multisig_zero_key_count_opcode_rejected() {
        ms_verify_script(&[OP_SIGHASH_ALL, OP_CHECKMULTISIG, 1, 0]);
    }

    #[test]
    fn test_multisig_threshold_above_key_count_opcode_rejected() {
        ms_verify_script(&[OP_SIGHASH_ALL, OP_CHECKMULTISIG, 3, 2]);
    }

    #[test]
    fn test_multisig_declared_policy_without_operands_rejected() {
        ms_verify_script(&[OP_SIGHASH_ALL, OP_CHECKMULTISIG, 1, 31]);
    }

    #[test]
    fn test_multisig_without_sighash_rejected() {
        ms_verify_script(&[OP_CHECKMULTISIG, 1, 1]);
    }

    #[test]
    fn test_transaction_verify_rejects_empty_transaction() {
        let indexer = MockIndexer::default().with_balance_check();
        let tx = Transaction::new(vec![], vec![]);

        assert_eq!(
            tx.verify(&indexer, &NetworkProfile::pilot()),
            Err(TransactionError::MissingInputs)
        );
    }

    #[test]
    fn test_transaction_verify_rejects_zero_input_value_creation() {
        // Ordinary validation has no implicit value source: zero-input
        // Transactions may not create Version 0 Outputs or positive balances.
        let indexer = MockIndexer::default();
        let v0 = Transaction::new(vec![], vec![Output::new_v0(1, &[0; 32], &[0; 32])]);
        assert_eq!(
            v0.verify(&indexer, &NetworkProfile::pilot()),
            Err(TransactionError::ReservedVersionZero)
        );

        let v1 = Transaction::new(vec![], vec![Output::new_v1(1, &[0; 32], &[0; 32])]);
        assert!(matches!(
            v1.verify(&indexer, &NetworkProfile::pilot()),
            Err(TransactionError::InvalidBalance { .. })
        ));
    }

    #[test]
    fn test_transaction_verify_rejects_a_repeated_output_id() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let pubkey = signing_key.verifying_key().to_bytes();
        let utxo_id = OutputId::new([1u8; 32], 0);
        let mut indexer = MockIndexer::default().with_balance_check();
        indexer.insert(utxo_id, Output::new_v1(100, &pubkey, &[0; 32]));

        let outputs = vec![Output::new_v1(100, &[0u8; 32], &[0; 32])];
        let digest = sighash([&utxo_id, &utxo_id], &outputs);
        let input = Input::builder()
            .with_output_id(utxo_id)
            .sign(signing_key.as_bytes(), digest)
            .build()
            .unwrap();
        let tx = Transaction::new(vec![input.clone(), input], outputs);

        assert_eq!(
            tx.verify(&indexer, &NetworkProfile::pilot()),
            Err(TransactionError::DoubleSpend(utxo_id))
        );
    }
}
