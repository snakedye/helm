/*!
VM runtime implementing opcode execution.
*/

pub mod op;
mod scanner;
mod stack;

use crate::ledger::Indexer;
use crate::network::SupplySemantics;
use blake2::Digest;
use ed25519_dalek::Verifier;
use op::Op;
use serde::Serialize;
use stack::{Stack, StackTop};
use std::{
    cell::OnceCell,
    sync::{LazyLock, OnceLock},
};

use super::transaction::{Input, Output, Transaction, sighash};

const MAX_VALUE_SIZE: usize = 1024;

/// Maximum number of expanded operations in a Script.
pub const MAX_EXPANDED_OPS: usize = 1048;

/// Maximum nesting depth of macros while decoding a Script.
pub const MAX_MACRO_DEPTH: usize = 32;

/// Returns a standard pay to public key hash script.
pub const fn p2pkh() -> &'static [u8] {
    use op::r#const::*;
    &[
        // Verify signature
        OP_SIGHASH_ALL,
        OP_VERIFYSIG,
        // Verify commitment
        OP_SELF_COMM, // Push the original commitment from the UTXO
        OP_SELF_DATA, // Push the script from the UTXO
        OP_PUSH_PK,   // Push the public key from the UTXO
        OP_CAT,       // Concatenate the script and public key
        OP_HASH_B2,   // Hash the concatenated data (public_key + script)
        OP_EQUAL,     // Compare: HASH(public_key + script) == original_commitment
        OP_VERIFY,    // Fail if they are not equal
        OP_RETURN,    // Succeed
    ]
}

/// Returns a standard pay to witness script hash script.
pub const fn p2wsh() -> &'static [u8] {
    use op::r#const::*;
    &[
        // Verify commitment
        OP_SELF_COMM,
        OP_PUSH_WITNESS,
        OP_PUSH_PK,
        OP_CAT,
        OP_HASH_B2,
        OP_EQUAL,
        OP_VERIFY,
        OP_RETURN,
    ]
}

/// Verifies the signature of a transaction
pub const fn check_sig_script() -> &'static [u8] {
    use op::r#const::*;
    &[OP_SIGHASH_ALL, OP_VERIFYSIG]
}

/// Fixed four-byte LUTXO covenant: `OP_FALSE OP_LOCK_VERSION OP_SIGHASH_ALL OP_VERIFYSIG`.
pub const fn lutxo_covenant() -> &'static [u8] {
    use op::r#const::*;
    &[OP_FALSE, OP_LOCK_VERSION, OP_SIGHASH_ALL, OP_VERIFYSIG]
}

/// Structural classification of a Spending Condition's dependency on the
/// Nonce-dependent Sighash or output-0 Commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceScriptClass {
    /// The Script does not read the Sighash or output-0 Commitment.
    Independent,
    /// The Script ends with the supported single-signature
    /// `OP_SIGHASH_ALL OP_VERIFYSIG` condition.
    SingleSig,
    /// The Script reads the Nonce-dependent Sighash or output-0 Commitment in
    /// a form that cannot be re-signed safely by one miner key.
    UnsupportedNonce,
}

/// Decode a Script and report whether it contains an operation that reads the
/// Nonce-dependent Sighash or output-0 Commitment.
pub fn script_contains_nonce_dependent(code: &[u8]) -> Result<bool, DecodeError> {
    let ops = scanner::decode(code)?;
    Ok(ops
        .iter()
        .any(|op| matches!(op, Op::SighashAll | Op::SighashOut | Op::OutComm)))
}

/// Decode a Script and classify whether a miner may safely re-sign it after
/// Nonce selection. Pushed data bytes are never mistaken for opcodes.
pub fn classify_nonce_script(code: &[u8]) -> Result<NonceScriptClass, DecodeError> {
    let ops = scanner::decode(code)?;
    if ops
        .iter()
        .any(|op| matches!(op, Op::SighashOut | Op::OutComm | Op::CheckMultisig(_, _)))
    {
        return Ok(NonceScriptClass::UnsupportedNonce);
    }
    let sighash_all_count = ops.iter().filter(|op| matches!(op, Op::SighashAll)).count();
    if sighash_all_count == 0 {
        return Ok(NonceScriptClass::Independent);
    }
    let check_sig_count = ops.iter().filter(|op| matches!(op, Op::CheckSig)).count();
    let suffix = [
        Op::SighashAll,
        Op::PushSig,
        Op::Swap,
        Op::PushPk,
        Op::CheckSig,
        Op::PushByte(0),
        Op::Equal,
        Op::If,
        Op::Err,
        Op::EndIf,
    ];
    let has_supported_suffix = ops.len() >= suffix.len()
        && (0..=ops.len() - suffix.len()).any(|start| {
            let matches_suffix = ops[start..start + suffix.len()]
                .iter()
                .zip(suffix.iter())
                .all(|(actual, expected)| actual == expected);
            let trailing_is_safe = ops[start + suffix.len()..]
                .iter()
                .all(|op| matches!(op, Op::PushByte(0) | Op::Return));
            matches_suffix && trailing_is_safe
        });
    if sighash_all_count == 1 && check_sig_count == 1 && has_supported_suffix {
        Ok(NonceScriptClass::SingleSig)
    } else {
        Ok(NonceScriptClass::UnsupportedNonce)
    }
}

/// A structured failure to decode Script bytecode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum DecodeError {
    /// A known instruction ended before its immediate bytes were complete.
    TruncatedImmediate {
        /// The opcode whose operands were incomplete.
        opcode: u8,
    },
    /// The opcode byte is not part of the instruction set.
    UnknownOpcode(u8),
    /// A pragma body ended at end-of-input instead of `OP_ENDPRAGMA`.
    UnterminatedMacro,
    /// `OP_ENDPRAGMA` appeared outside a pragma body.
    UnexpectedMacroEnd,
    /// Macro nesting exceeded [`MAX_MACRO_DEPTH`].
    MacroDepthExceeded {
        /// The configured maximum depth.
        max: usize,
    },
    /// Macro expansion exceeded [`MAX_EXPANDED_OPS`].
    OperationLimitExceeded {
        /// The configured maximum number of expanded operations.
        max: usize,
    },
}

impl DecodeError {
    /// Returns the byte of the instruction that could not be decoded, when
    /// the error identifies one.
    pub fn opcode(&self) -> Option<u8> {
        match self {
            Self::TruncatedImmediate { opcode } | Self::UnknownOpcode(opcode) => Some(*opcode),
            _ => None,
        }
    }
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TruncatedImmediate { opcode } => {
                write!(f, "truncated immediate for opcode 0x{opcode:02x}")
            }
            Self::UnknownOpcode(opcode) => write!(f, "unknown opcode byte: 0x{opcode:02x}"),
            Self::UnterminatedMacro => write!(f, "unterminated macro body"),
            Self::UnexpectedMacroEnd => write!(f, "unexpected end of macro body"),
            Self::MacroDepthExceeded { max } => {
                write!(f, "macro nesting exceeds the maximum depth of {max}")
            }
            Self::OperationLimitExceeded { max } => {
                write!(f, "macro expansion exceeds the maximum of {max} operations")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

/// Why a VM run failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum ExecErrorKind {
    /// A known opcode rejected the values on the stack.
    Execution,
    /// The Script bytecode could not be decoded.
    Decode(DecodeError),
}

/// VM-level execution error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecError {
    pub(self) op: String,
    pub(self) code: u8,
    pub(self) trace: Vec<u8>,
    pub(self) kind: ExecErrorKind,
}

impl ExecError {
    fn new(op: Op, stack: &VmStack, top: StackTop) -> Self {
        let mut trace = Vec::new();
        for value in stack.iter(top) {
            value.with_bytes(|bytes| trace.extend_from_slice(bytes));
        }
        Self {
            op: op.to_string(),
            code: op.into(),
            trace,
            kind: ExecErrorKind::Execution,
        }
    }

    fn decode(error: DecodeError) -> Self {
        Self {
            op: "decode".to_string(),
            code: error.opcode().unwrap_or_default(),
            trace: Vec::new(),
            kind: ExecErrorKind::Decode(error),
        }
    }

    /// The opcode that failed, or `0` when the failure is not tied to one.
    pub fn code(&self) -> u8 {
        self.code
    }

    /// The name of the failing operation, or `"decode"` for a decoding error.
    pub fn op(&self) -> &str {
        &self.op
    }

    /// Why the run failed.
    pub fn kind(&self) -> &ExecErrorKind {
        &self.kind
    }

    /// Returns the decoding failure, if this error came from decoding.
    pub fn decode_error(&self) -> Option<DecodeError> {
        match self.kind {
            ExecErrorKind::Decode(error) => Some(error),
            ExecErrorKind::Execution => None,
        }
    }
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Failed at opcode '{}' (code {}), stack trace: {:?}",
            self.op, self.code, self.trace
        )?;
        if let ExecErrorKind::Decode(error) = &self.kind {
            write!(f, " ({error})")?;
        }
        Ok(())
    }
}

impl std::error::Error for ExecError {}

// Inputs signed by the same key often repeat an identical Sighash All
// check. Retain one successful check per VM, including every operand.
struct VerifiedSignature {
    public_key: crate::PublicKey,
    message: crate::Hash,
    signature: crate::Signature,
}

/// VM runtime holding a reference to an indexer.
pub struct Vm<'a, I> {
    input_index: usize,
    transaction: &'a Transaction,
    indexer: &'a I,
    supply_semantics: SupplySemantics,
    // Both digests depend only on this immutable Transaction, never on the
    // current Input. Each execution still starts with a fresh stack.
    sighash_all: OnceLock<crate::Hash>,
    sighash_out: OnceLock<crate::Hash>,
    verified: OnceLock<VerifiedSignature>,
}

/// Represents a value on the VM stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum StackValue<'a> {
    U8(u8),
    U32(u32),
    U64(u64),
    Bytes(&'a [u8]),
    Stream { bytes: &'a [u8], source: StackTop },
}

/// Represents an owned value on the VM stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedStackValue {
    U8(u8),
    U32(u32),
    U64(u64),
    Bytes(Vec<u8>),
}

impl<'a> From<u64> for StackValue<'a> {
    fn from(value: u64) -> Self {
        StackValue::U64(value)
    }
}

impl<'a> From<u32> for StackValue<'a> {
    fn from(value: u32) -> Self {
        StackValue::U32(value)
    }
}

impl<'a> From<&'a [u8]> for StackValue<'a> {
    fn from(value: &'a [u8]) -> Self {
        StackValue::Bytes(value)
    }
}

impl<'a> From<u8> for StackValue<'a> {
    fn from(value: u8) -> Self {
        StackValue::U8(value)
    }
}

impl<'a> From<bool> for StackValue<'a> {
    fn from(value: bool) -> Self {
        StackValue::U8(value as u8)
    }
}

impl TryInto<u64> for StackValue<'_> {
    type Error = Self;
    fn try_into(self) -> Result<u64, Self> {
        match self {
            StackValue::U8(b) => Ok(b as u64),
            StackValue::U32(int) => Ok(int as u64),
            StackValue::U64(int) => Ok(int),
            _ => Err(self),
        }
    }
}

impl<'a> StackValue<'a> {
    fn clone_value(&self) -> OwnedStackValue {
        match self {
            StackValue::U8(value) => OwnedStackValue::U8(*value),
            StackValue::U32(value) => OwnedStackValue::U32(*value),
            StackValue::U64(value) => OwnedStackValue::U64(*value),
            StackValue::Bytes(bytes) | StackValue::Stream { bytes, .. } => {
                OwnedStackValue::Bytes(bytes.to_vec())
            }
        }
    }

    fn with_bytes<T>(&self, use_bytes: impl FnOnce(&[u8]) -> T) -> T {
        match self {
            StackValue::U8(value) => use_bytes(&[*value]),
            StackValue::U32(value) => use_bytes(&value.to_be_bytes()),
            StackValue::U64(value) => use_bytes(&value.to_be_bytes()),
            StackValue::Bytes(bytes) | StackValue::Stream { bytes, .. } => use_bytes(bytes),
        }
    }

    fn read_prefix<const N: usize>(&self) -> Option<[u8; N]> {
        self.with_bytes(|bytes| bytes.get(..N)?.try_into().ok())
    }
}

impl Default for OwnedStackValue {
    fn default() -> Self {
        Self::U8(0)
    }
}

type VmStack<'a> = Stack<StackValue<'a>>;

impl<'a, I: Indexer> Vm<'a, I> {
    /// Create a VM using the profile's branch-relative supply semantics.
    pub fn with_supply_semantics(
        indexer: &'a I,
        input_index: usize,
        transaction: &'a Transaction,
        supply_semantics: SupplySemantics,
    ) -> Self {
        Vm {
            indexer,
            input_index,
            transaction,
            supply_semantics,
            sighash_all: OnceLock::new(),
            sighash_out: OnceLock::new(),
            verified: OnceLock::new(),
        }
    }

    fn get_input(&self) -> &Input {
        &self.transaction.inputs[self.input_index]
    }

    fn supply_value(&self, metadata: &crate::ledger::BlockMetadata) -> u64 {
        match self.supply_semantics {
            SupplySemantics::OutsideMintPool => metadata.outside_pool,
        }
    }

    fn get_outputs(&self) -> &[Output] {
        &self.transaction.outputs
    }

    fn pop_stack<'s>(
        op: Op<'_>,
        stack: &VmStack<'s>,
        top: StackTop,
    ) -> Result<(StackValue<'s>, StackTop), ExecError> {
        stack.pop(top).ok_or_else(|| ExecError::new(op, stack, top))
    }

    fn indexed_output(
        &self,
        op: Op<'_>,
        stack: &VmStack,
        top: StackTop,
    ) -> Result<(&Output, StackTop), ExecError> {
        let (index, parent) = Self::pop_stack(op, stack, top)?;
        let StackValue::U8(index) = index else {
            return Err(ExecError::new(op, stack, top));
        };
        let output = self
            .get_outputs()
            .get(index as usize)
            .ok_or_else(|| ExecError::new(op, stack, top))?;
        Ok((output, parent))
    }

    /// Decode and execute the provided bytecode slice.
    ///
    /// Returns the top stack value, or zero if the stack is empty.
    pub fn run(&'a self, code: &'a [u8]) -> Result<OwnedStackValue, ExecError> {
        let ops = scanner::decode(code).map_err(ExecError::decode)?;
        let mut result = OwnedStackValue::default();
        self.exec(&ops, None, Some(&mut result))?;
        Ok(result)
    }

    /// Validation already resolved the spent Output. Decode fixed Scripts
    /// once, while still fully decoding user Scripts before execution.
    pub(crate) fn verify_input(
        &mut self,
        index: usize,
        utxo: &Output,
        code: &[u8],
    ) -> Result<(), ExecError> {
        static LUTXO: LazyLock<scanner::Ops<'static>> =
            LazyLock::new(|| scanner::decode(lutxo_covenant()).unwrap());
        static SINGLE_KEY: LazyLock<scanner::Ops<'static>> =
            LazyLock::new(|| scanner::decode(p2pkh()).unwrap());
        static WITNESS: LazyLock<scanner::Ops<'static>> =
            LazyLock::new(|| scanner::decode(p2wsh()).unwrap());
        let decoded;
        let ops: &[Op<'_>] = if code == lutxo_covenant() {
            &LUTXO
        } else if code == p2pkh() {
            &SINGLE_KEY
        } else if code == p2wsh() {
            &WITNESS
        } else {
            decoded = scanner::decode(code).map_err(ExecError::decode)?;
            &decoded
        };
        self.input_index = index;
        // Make room when switching signers, e.g. after the LUTXO Input.
        // OP_CHECKSIG still compares all three actual stack operands.
        if self
            .verified
            .get()
            .is_some_and(|check| check.public_key != self.get_input().public_key)
        {
            self.verified.take();
        }
        self.exec(ops, Some(utxo), None)
    }

    fn exec(
        &self,
        ops: &[Op<'_>],
        utxo: Option<&Output>,
        result: Option<&mut OwnedStackValue>,
    ) -> Result<(), ExecError> {
        let fetched = OnceCell::new();
        let spent_output = |op, stack: &VmStack, top| {
            utxo.or_else(|| {
                fetched
                    .get_or_init(|| self.indexer.get_output(&self.get_input().output_id))
                    .as_ref()
            })
            .ok_or_else(|| ExecError::new(op, stack, top))
        };

        // Only independently created Streams can require source comparison.
        // With one OP_CAT all copies refer to the very same source.
        let mut cats = 0;
        let mut hashes = 0;
        for op in ops {
            match op {
                Op::Cat => cats += 1,
                Op::HashB2 => hashes += 1,
                _ => {}
            }
        }
        // A Single-Key Output needs 64 bytes for OP_CAT and 32 for its
        // digest. Keep those inline and give larger results stable storage
        // until the last stack value or split slice borrowing them is gone.
        let mut scratch = [0u8; 96];
        let mut remaining = scratch.as_mut_slice();
        let mut buffers = smallvec::SmallVec::<[Option<Box<[u8]>>; 2]>::new();
        buffers.resize_with(cats + hashes, || None);
        let mut slots = buffers.iter_mut();
        let mut allocate_bytes = |len| -> &mut [u8] {
            remaining.split_off_mut(..len).unwrap_or_else(|| {
                slots
                    .next()
                    .expect("one slot per byte-producing op")
                    .insert(vec![0; len].into_boxed_slice())
            })
        };

        let mut stack = VmStack::new(cats > 1);
        let mut top = StackTop::default();
        let mut iter = ops.iter().copied();
        while let Some(op) = iter.next() {
            match op {
                // Stack manipulation
                Op::Dup => {
                    let (value, _) = Self::pop_stack(op, &stack, top)?;
                    top = stack.push(top, value);
                }
                Op::Drop => {
                    let (_, parent) = Self::pop_stack(op, &stack, top)?;
                    top = parent;
                }
                Op::Swap => {
                    // swap top two elements
                    let (a, parent1) = Self::pop_stack(op, &stack, top)?;
                    let (b, parent2) = Self::pop_stack(op, &stack, parent1)?;
                    let swapped = stack.push(parent2, a);
                    top = stack.push(swapped, b);
                }

                // Immediate pushes
                Op::PushU32(n) => top = stack.push(top, n.into()),
                Op::PushByte(b) => top = stack.push(top, b.into()),
                Op::PushBytes(bytes) => top = stack.push(top, bytes.into()),

                Op::ReadByte => {
                    let (value, parent) = Self::pop_stack(op, &stack, top)?;
                    let [byte] = value
                        .read_prefix()
                        .ok_or_else(|| ExecError::new(op, &stack, top))?;
                    top = stack.push(parent, byte.into());
                }
                Op::ReadU32 => {
                    let (value, parent) = Self::pop_stack(op, &stack, top)?;
                    let bytes = value
                        .read_prefix()
                        .ok_or_else(|| ExecError::new(op, &stack, top))?;
                    top = stack.push(parent, u32::from_be_bytes(bytes).into());
                }
                Op::ReadU64 => {
                    let (value, parent) = Self::pop_stack(op, &stack, top)?;
                    let bytes = value
                        .read_prefix()
                        .ok_or_else(|| ExecError::new(op, &stack, top))?;
                    top = stack.push(parent, u64::from_be_bytes(bytes).into());
                }

                // Spent output introspection
                Op::SelfAmt => {
                    let utxo = spent_output(op, &stack, top)?;
                    top = stack.push(top, utxo.amount.into());
                }
                Op::SelfData => {
                    let utxo = spent_output(op, &stack, top)?;
                    top = stack.push(top, StackValue::Bytes(&utxo.data));
                }
                Op::SelfComm => {
                    let utxo = spent_output(op, &stack, top)?;
                    top = stack.push(top, StackValue::Bytes(&utxo.commitment));
                }
                Op::SelfVersion => {
                    let utxo = spent_output(op, &stack, top)?;
                    top = stack.push(top, StackValue::U8(utxo.version.inner()));
                }

                // These opcodes pop an index from the stack at runtime and then
                // push data from the referenced output.
                Op::OutAmt => {
                    let (output, parent) = self.indexed_output(op, &stack, top)?;
                    top = stack.push(parent, output.amount.into());
                }
                Op::OutData => {
                    let (output, parent) = self.indexed_output(op, &stack, top)?;
                    top = stack.push(parent, StackValue::Bytes(&output.data));
                }
                Op::OutComm => {
                    let (output, parent) = self.indexed_output(op, &stack, top)?;
                    top = stack.push(parent, StackValue::Bytes(&output.commitment));
                }
                Op::OutVersion => {
                    let (output, parent) = self.indexed_output(op, &stack, top)?;
                    top = stack.push(parent, StackValue::U8(output.version.inner()));
                }
                Op::OutCount => {
                    // Push the number of outputs as a U32 so the full
                    // supported range, including 256, is representable.
                    let count = self.get_outputs().len() as u32;
                    top = stack.push(top, StackValue::U32(count));
                }
                // Chain state. `Height`/`Supply` read the validation context
                // block (candidate parent or canonical Tip); `SelfHeight`/
                // `SelfSupply` read the Block that created the spent Output on
                // the same branch.
                Op::Supply => {
                    let supply = self
                        .indexer
                        .get_last_block_metadata()
                        .map_or(0, |meta| self.supply_value(&meta));
                    top = stack.push(top, supply.into());
                }
                Op::SelfSupply => {
                    let supply = self
                        .indexer
                        .get_block_from_output(&self.get_input().output_id)
                        .and_then(|hash| self.indexer.get_block_metadata(&hash))
                        .map_or(0, |meta| self.supply_value(&meta));
                    top = stack.push(top, supply.into());
                }
                Op::Height => {
                    let height = self
                        .indexer
                        .get_last_block_metadata()
                        .map_or(0, |meta| meta.height);
                    top = stack.push(top, height.into());
                }
                Op::SelfHeight => {
                    let height = self
                        .indexer
                        .get_block_from_output(&self.get_input().output_id)
                        .and_then(|hash| self.indexer.get_block_metadata(&hash))
                        .map_or(0, |meta| meta.height);
                    top = stack.push(top, height.into());
                }

                Op::PushPk => {
                    top = stack.push(top, self.get_input().public_key.as_slice().into());
                }
                Op::PushSig => {
                    top = stack.push(top, self.get_input().signature.as_slice().into());
                }
                Op::PushWitness => {
                    top = stack.push(top, self.get_input().witness.as_slice().into());
                }
                Op::SighashAll => {
                    let hash = self
                        .sighash_all
                        .get_or_init(|| self.transaction.sighash_all());
                    top = stack.push(top, StackValue::Bytes(hash));
                }
                Op::SighashOut => {
                    let hash = self
                        .sighash_out
                        .get_or_init(|| sighash([], &self.transaction.outputs));
                    top = stack.push(top, StackValue::Bytes(hash));
                }

                // Crypto & hashing
                Op::CheckSig => {
                    // Pops pk, message, and sig (top is pk, next is the message, then sig)
                    let (pk_val, parent1) = Self::pop_stack(op, &stack, top)?;
                    let pk = match pk_val {
                        StackValue::Bytes(pk) => pk,
                        _ => return Err(ExecError::new(op, &stack, top)),
                    };

                    let (sighash_val, parent2) = Self::pop_stack(op, &stack, parent1)?;
                    let sighash = match sighash_val {
                        StackValue::Bytes(sighash) => sighash,
                        _ => return Err(ExecError::new(op, &stack, top)),
                    };

                    let (sig_val, parent3) = Self::pop_stack(op, &stack, parent2)?;
                    let sig = match sig_val {
                        StackValue::Bytes(sig) => sig,
                        _ => return Err(ExecError::new(op, &stack, top)),
                    };

                    if let Some(verified) = self.verified.get()
                        && pk == verified.public_key
                        && sighash == verified.message
                        && sig == verified.signature
                    {
                        top = stack.push(parent3, true.into());
                        continue;
                    }

                    let signature = ed25519_dalek::Signature::from_slice(sig)
                        .map_err(|_| ExecError::new(op, &stack, top))?;
                    let pubkey_bytes: [u8; 32] =
                        pk.try_into().map_err(|_| ExecError::new(op, &stack, top))?;
                    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&pubkey_bytes)
                        .map_err(|_| ExecError::new(op, &stack, top))?;

                    let result = verifying_key.verify(sighash, &signature).is_ok();
                    if result && let Ok(message) = sighash.try_into() {
                        self.verified.get_or_init(|| VerifiedSignature {
                            public_key: pubkey_bytes,
                            message,
                            signature: signature.to_bytes(),
                        });
                    }
                    top = stack.push(parent3, result.into());
                }
                Op::CheckMultisig(m, n) => {
                    let m = m as usize;
                    let n = n as usize;
                    if m == 0 || n == 0 || m > n {
                        return Err(ExecError::new(op, &stack, top));
                    }

                    // The script is responsible for supplying every operand. The
                    // stack, from bottom to top, is:
                    //
                    //     sighash, pk_1..pk_n, sig_1..sig_m
                    //
                    // Keys and signatures are ordered by the script.
                    let mut current = top;
                    let mut signatures: Vec<&[u8]> = Vec::with_capacity(m);
                    for _ in 0..m {
                        let (value, parent) = Self::pop_stack(op, &stack, current)?;
                        let signature = match value {
                            StackValue::Bytes(bytes) if bytes.len() == 64 => bytes,
                            _ => return Err(ExecError::new(op, &stack, top)),
                        };
                        signatures.push(signature);
                        current = parent;
                    }
                    signatures.reverse();

                    let mut keys: Vec<[u8; 32]> = Vec::with_capacity(n);
                    for _ in 0..n {
                        let (value, parent) = Self::pop_stack(op, &stack, current)?;
                        let key = match value {
                            StackValue::Bytes(bytes) if bytes.len() == 32 => {
                                let mut key = [0u8; 32];
                                key.copy_from_slice(bytes);
                                key
                            }
                            _ => return Err(ExecError::new(op, &stack, top)),
                        };
                        keys.push(key);
                        current = parent;
                    }
                    keys.reverse();

                    let (sighash_val, parent) = Self::pop_stack(op, &stack, current)?;
                    let sighash = match sighash_val {
                        StackValue::Bytes(bytes) if bytes.len() == 32 => {
                            let mut hash = [0u8; 32];
                            hash.copy_from_slice(bytes);
                            hash
                        }
                        _ => return Err(ExecError::new(op, &stack, top)),
                    };

                    // Distinct, strictly ascending keys keep one signer from
                    // satisfying more than one signature slot.
                    if keys.windows(2).any(|pair| pair[0] >= pair[1]) {
                        return Err(ExecError::new(op, &stack, top));
                    }

                    // The stacked key list must match the key commitment of the
                    // output being spent.
                    let commitment = *spent_output(op, &stack, top)?.address();
                    let mut hasher = blake2::Blake2s256::new();
                    for key in &keys {
                        hasher.update(key);
                    }
                    let supplied: [u8; 32] = hasher.finalize().into();

                    let mut verified = supplied == commitment;
                    if verified {
                        let mut remaining = keys.iter();
                        'signatures: for signature in &signatures {
                            let signature = ed25519_dalek::Signature::from_slice(signature)
                                .map_err(|_| ExecError::new(op, &stack, top))?;
                            for key in remaining.by_ref() {
                                if let Ok(verifying_key) =
                                    ed25519_dalek::VerifyingKey::from_bytes(key)
                                    && verifying_key.verify(&sighash, &signature).is_ok()
                                {
                                    continue 'signatures;
                                }
                            }
                            verified = false;
                            break;
                        }
                    }

                    top = stack.push(parent, verified.into());
                }
                Op::HashB2 => {
                    let (value, parent) = Self::pop_stack(op, &stack, top)?;
                    let hash: [u8; 32] =
                        value.with_bytes(|bytes| blake2::Blake2s256::digest(bytes).into());
                    let bytes = allocate_bytes(hash.len());
                    bytes.copy_from_slice(&hash);
                    top = stack.push(parent, StackValue::Bytes(bytes));
                }

                // Comparisons / arithmetic
                Op::Equal => {
                    let (a, parent1) = Self::pop_stack(op, &stack, top)?;
                    let (b, parent2) = Self::pop_stack(op, &stack, parent1)?;
                    // Integer values compare numerically across their widths,
                    // so widening OP_OUT_COUNT from U8 to U32 does not break
                    // Scripts that compare it with a byte-sized immediate.
                    let numeric = match (a.try_into(), b.try_into()) {
                        (Ok::<u64, _>(a), Ok::<u64, _>(b)) => Some(a == b),
                        _ => None,
                    };
                    let res = numeric.unwrap_or(a == b) as u8;
                    top = stack.push(parent2, res.into());
                }
                // Pops a,b pushes 1 if b>a (consistent with earlier spec)
                Op::Greater => {
                    let (a, parent1) = Self::pop_stack(op, &stack, top)?;
                    let (b, parent2) = Self::pop_stack(op, &stack, parent1)?;
                    match (a.try_into(), b.try_into()) {
                        (Ok(a), Ok::<u64, _>(b)) => {
                            let res = (b > a) as u8;
                            top = stack.push(parent2, res.into());
                        }
                        _ => return Err(ExecError::new(op, &stack, top)),
                    }
                }
                Op::Cat => {
                    let (a, parent1) = Self::pop_stack(op, &stack, top)?;
                    let (b, parent2) = Self::pop_stack(op, &stack, parent1)?;
                    let len = a.with_bytes(|bytes| bytes.len()) + b.with_bytes(|bytes| bytes.len());
                    if len > MAX_VALUE_SIZE {
                        return Err(ExecError::new(op, &stack, top));
                    }
                    let bytes = allocate_bytes(len);
                    let split = a.with_bytes(|value| {
                        bytes[..value.len()].copy_from_slice(value);
                        value.len()
                    });
                    b.with_bytes(|value| bytes[split..].copy_from_slice(value));
                    top = stack.push(parent2, StackValue::Stream { bytes, source: top });
                }
                Op::Split(index) => {
                    let (value, parent) = Self::pop_stack(op, &stack, top)?;
                    let bytes = match value {
                        StackValue::Bytes(bytes) | StackValue::Stream { bytes, .. } => bytes,
                        _ => return Err(ExecError::new(op, &stack, top)),
                    };
                    let (left, right) = bytes
                        .split_at_checked(index as usize)
                        .ok_or_else(|| ExecError::new(op, &stack, top))?;
                    let left = stack.push(parent, left.into());
                    top = stack.push(left, right.into());
                }
                Op::Add => {
                    // Pops a,b pushes b+a
                    let (a, parent1) = Self::pop_stack(op, &stack, top)?;
                    let (b, parent2) = Self::pop_stack(op, &stack, parent1)?;
                    let sum = match (a.try_into(), b.try_into()) {
                        (Ok(a), Ok::<u64, _>(b)) => b.wrapping_add(a),
                        _ => return Err(ExecError::new(op, &stack, top)),
                    };
                    top = stack.push(parent2, sum.into());
                }
                Op::Sub => {
                    // Pops a,b pushes b-a
                    let (a, parent1) = Self::pop_stack(op, &stack, top)?;
                    let (b, parent2) = Self::pop_stack(op, &stack, parent1)?;
                    let diff = match (a.try_into(), b.try_into()) {
                        (Ok(a), Ok::<u64, _>(b)) => b.wrapping_sub(a),
                        _ => return Err(ExecError::new(op, &stack, top)),
                    };
                    top = stack.push(parent2, diff.into());
                }

                // OP_VERIFY expands to OP_ERR on failed verification.
                Op::Err => return Err(ExecError::new(op, &stack, top)),
                Op::Return => break,
                Op::If => {
                    let (cond, parent) = Self::pop_stack(op, &stack, top)?;
                    match cond {
                        StackValue::U32(0) | StackValue::U8(0) => {
                            iter.by_ref().find(|&op| op == Op::EndIf);
                        }
                        StackValue::Bytes(_) => return Err(ExecError::new(op, &stack, top)),
                        _ => top = parent,
                    }
                }
                Op::EndIf => {}
            }
        }
        if let Some(result) = result
            && let Some((value, _)) = stack.pop(top)
        {
            *result = value.clone_value();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Hash, Version,
        block::{Block, BlockError},
        ledger::{BlockMetadata, OutputEntry},
        transaction::{Input, Output, OutputId, TransactionHash},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use op::r#const::*;
    use std::{borrow::Cow, collections::HashMap};

    // A mock indexer for testing purposes.
    #[derive(Default, Clone)]
    struct MockLedger {
        utxos: HashMap<OutputId, Output>,
        block_meta: Option<BlockMetadata>,
        creator_meta: Option<BlockMetadata>,
    }

    impl Indexer for MockLedger {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }

        fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            if let Some(meta) = self
                .block_meta
                .as_ref()
                .filter(|meta| meta.hash == *hash || self.creator_meta.is_none())
            {
                return Some(Cow::Borrowed(meta));
            }
            self.creator_meta
                .as_ref()
                .filter(|meta| meta.hash == *hash)
                .map(Cow::Borrowed)
        }

        fn get_output(&self, id: &OutputId) -> Option<Output> {
            self.utxos.get(id).copied()
        }

        fn query_outputs(&self, _query: &crate::ledger::Query) -> Vec<OutputEntry> {
            unimplemented!()
        }

        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            self.creator_meta
                .as_ref()
                .or(self.block_meta.as_ref())
                .map(|meta| meta.hash)
        }

        fn get_tip(&'_ self) -> Option<Hash> {
            None
        }

        fn get_last_block_metadata(&'_ self) -> Option<Cow<'_, BlockMetadata>> {
            self.block_meta.as_ref().map(Cow::Borrowed)
        }
    }

    fn default_transaction() -> Transaction {
        Transaction {
            inputs: vec![
                Input::builder()
                    .with_output_id(OutputId::new([0; 32], 0))
                    .with_public_key([1; 32])
                    .build()
                    .unwrap(),
            ],
            outputs: vec![],
        }
    }

    fn create_vm<'a, I: Indexer>(
        indexer: &'a I,
        input: usize,
        transaction: &'a Transaction,
    ) -> Vm<'a, I> {
        Vm::with_supply_semantics(
            indexer,
            input,
            transaction,
            SupplySemantics::OutsideMintPool,
        )
    }

    #[test]
    fn input_verification_shares_only_transaction_digests() {
        let indexer = MockLedger::default();
        let mut tx = default_transaction();
        tx.inputs.push(
            Input::builder()
                .with_output_id(OutputId::new([3; 32], 1))
                .with_public_key([2; 32])
                .build()
                .unwrap(),
        );
        tx.outputs.push(Output::new_v1(42, &[1; 32], &[9; 32]));
        let mut vm = create_vm(&indexer, 0, &tx);

        for (index, input) in tx.inputs.iter().enumerate() {
            let utxo = Output::new_v2(1, &[0; 32], &input.public_key);
            vm.verify_input(
                index,
                &utxo,
                &[
                    OP_PUSH_PK,
                    OP_SELF_DATA,
                    OP_EQUAL,
                    OP_VERIFY,
                    OP_SIGHASH_ALL,
                    OP_SIGHASH_OUT,
                ],
            )
            .unwrap();
            // Values left by the preceding Script cannot be popped here.
            assert!(vm.verify_input(index, &utxo, &[OP_DROP]).is_err());
        }
        let all = sighash(tx.inputs.iter().map(|input| &input.output_id), &tx.outputs);
        let out = sighash([], &tx.outputs);
        assert_ne!(all, out);
        assert_eq!(
            vm.run(&[OP_SIGHASH_ALL]),
            Ok(OwnedStackValue::Bytes(all.to_vec()))
        );
        assert_eq!(
            vm.run(&[OP_SIGHASH_OUT]),
            Ok(OwnedStackValue::Bytes(out.to_vec()))
        );
    }

    #[test]
    fn test_op_false() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_FALSE];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(0)));
    }

    #[test]
    fn test_op_true() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_TRUE];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));
    }

    #[test]
    fn test_op_dup() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_PUSH_BYTE, 123, OP_DUP, OP_ADD];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U64(246)));
    }

    #[test]
    fn test_op_drop() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_PUSH_BYTE, 123, OP_PUSH_BYTE, 200, OP_DROP];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(123)));
    }

    #[test]
    fn test_op_swap() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_PUSH_BYTE, 200, OP_PUSH_BYTE, 123, OP_SWAP];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(200)));
    }

    #[test]
    fn test_op_push_u32() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let val = 12345u32.to_le_bytes();
        let code = [OP_PUSH_U32, val[0], val[1], val[2], val[3]];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U32(12345)));
    }

    #[test]
    fn test_op_push_byte() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let val = 100u8;
        let code = [OP_PUSH_BYTE, val];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(val)));
    }

    #[test]
    fn test_op_in_amt() {
        let output_id = OutputId::new(TransactionHash::default(), 0);
        let input = Input::builder()
            .with_output_id(output_id)
            .with_public_key([1; 32])
            .build()
            .unwrap();
        let utxo = Output {
            version: Version::ONE,
            amount: 100,
            commitment: [0; 32],
            data: [0; 32],
        };
        let mut indexer = MockLedger::default();
        indexer.utxos.insert(output_id, utxo);

        let transaction = Transaction::new(vec![input], vec![]);
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_SELF_AMT];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U64(100)));
    }

    #[test]
    fn test_op_in_data() {
        let tx_hash = TransactionHash::default();
        let output_id = OutputId::new(tx_hash, 0);
        let mut data = [0; 32];
        data[0] = 1;
        let utxo = Output {
            version: Version::ONE,
            amount: 100,
            commitment: [0; 32],
            data,
        };
        let input = Input::builder()
            .with_output_id(output_id)
            .with_public_key([1; 32])
            .build()
            .unwrap();
        let mut indexer = MockLedger::default();
        indexer.utxos.insert(output_id, utxo);

        let transaction = Transaction::new(vec![input], vec![]);
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_SELF_DATA, OP_DUP, OP_EQUAL];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));
    }

    #[test]
    fn test_op_in_comm() {
        let tx_hash = TransactionHash::default();
        let output_id = OutputId::new(tx_hash, 0);
        let mut commitment = [0; 32];
        commitment[0] = 1;
        let output = Output {
            version: Version::ONE,
            amount: 100,
            commitment,
            data: [0; 32],
        };
        let input = Input::builder()
            .with_output_id(output_id)
            .with_public_key([1; 32])
            .build()
            .unwrap();
        let mut indexer = MockLedger::default();
        indexer.utxos.insert(output_id, output);

        let new_outputs = vec![output];
        let transaction = Transaction::new(vec![input], new_outputs);
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_SELF_COMM, OP_DUP, OP_EQUAL];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));

        let code_vs_data = [OP_SELF_COMM, OP_SELF_DATA, OP_EQUAL];
        assert_eq!(vm.run(&code_vs_data), Ok(OwnedStackValue::U8(0)));
    }

    #[test]
    fn test_op_self_version() {
        let output_id = OutputId::new(TransactionHash::default(), 0);
        let input = Input::builder()
            .with_output_id(output_id)
            .with_public_key([1; 32])
            .build()
            .unwrap();
        let utxo = Output {
            version: Version::TWO,
            amount: 100,
            commitment: [0; 32],
            data: [0; 32],
        };
        let mut indexer = MockLedger::default();
        indexer.utxos.insert(output_id, utxo);

        let transaction = Transaction::new(vec![input], vec![]);
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_SELF_VERSION];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(2)));
    }

    #[test]
    fn test_op_out_amt() {
        let tx_hash = [1; 32];
        let output_id = OutputId::new(tx_hash, 0);
        let output = Output {
            version: Version::ONE,
            amount: 200,
            commitment: [0; 32],
            data: [0; 32],
        };
        let mut indexer = MockLedger::default();
        indexer.utxos.insert(output_id, output);
        let mut transaction = default_transaction();
        transaction.outputs.push(output);

        let vm = create_vm(&indexer, 0, &transaction);
        // Push index then call the opcode which will pop it at runtime.
        let code = [OP_PUSH_BYTE, 0, OP_OUT_AMT];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U64(200)));
    }

    #[test]
    fn test_op_out_data() {
        let tx_hash = [1; 32];
        let output_id = OutputId::new(tx_hash, 0);
        let mut data = [0; 32];
        data[5] = 5;
        let output = Output {
            version: Version::ONE,
            amount: 200,
            commitment: [0; 32],
            data,
        };
        let mut indexer = MockLedger::default();
        indexer.utxos.insert(output_id, output);
        let mut transaction = default_transaction();
        transaction.outputs.push(output);

        let vm = create_vm(&indexer, 0, &transaction);

        // Push index then call the opcode which will pop it and push the data.
        let code = [OP_PUSH_BYTE, 0, OP_OUT_DATA, OP_DUP, OP_EQUAL];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));
    }

    #[test]
    fn test_op_out_comm() {
        let tx_hash = [1; 32];
        let output_id = OutputId::new(tx_hash, 0);
        let mut commitment = [0; 32];
        commitment[5] = 5;
        let output = Output {
            version: Version::ONE,
            amount: 200,
            commitment,
            data: [0; 32],
        };
        let mut indexer = MockLedger::default();
        indexer.utxos.insert(output_id, output);
        let mut transaction = default_transaction();
        transaction.outputs.push(output);

        let vm = create_vm(&indexer, 0, &transaction);

        // Push index then call the opcode which will pop it and push the commitment.
        let code = [OP_PUSH_BYTE, 0, OP_OUT_COMM, OP_DUP, OP_EQUAL];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));
    }

    #[test]
    fn test_op_out_version() {
        let indexer = MockLedger::default();
        let mut transaction = default_transaction();
        transaction.outputs.push(Output {
            version: Version::THREE,
            amount: 100,
            commitment: [0; 32],
            data: [0; 32],
        });
        transaction.outputs.push(Output {
            version: Version::ONE,
            amount: 200,
            commitment: [0; 32],
            data: [0; 32],
        });

        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_PUSH_BYTE, 0, OP_OUT_VERSION];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(3)));
        let code = [OP_PUSH_BYTE, 1, OP_OUT_VERSION];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));
    }

    #[test]
    fn test_op_out_version_bad_index() {
        let indexer = MockLedger::default();
        let mut transaction = default_transaction();
        transaction.outputs.push(Output {
            version: Version::THREE,
            amount: 100,
            commitment: [0; 32],
            data: [0; 32],
        });
        let vm = create_vm(&indexer, 0, &transaction);

        let out_of_range = [OP_PUSH_BYTE, 1, OP_OUT_VERSION];
        assert!(vm.run(&out_of_range).is_err());
        let not_u8 = [OP_PUSH_U32, 1, 0, 0, 0, OP_OUT_VERSION];
        assert!(vm.run(&not_u8).is_err());
    }

    #[test]
    fn test_op_lock_version() {
        let output_id = OutputId::new(TransactionHash::default(), 0);
        let input = Input::builder()
            .with_output_id(output_id)
            .with_public_key([1; 32])
            .build()
            .unwrap();
        let mut indexer = MockLedger::default();
        indexer.utxos.insert(
            output_id,
            Output {
                version: Version::TWO,
                amount: 100,
                commitment: [0; 32],
                data: [0; 32],
            },
        );
        let mut transaction = Transaction::new(vec![input], vec![]);
        transaction.outputs.push(Output {
            version: Version::TWO,
            amount: 90,
            commitment: [0; 32],
            data: [0; 32],
        });
        transaction.outputs.push(Output {
            version: Version::THREE,
            amount: 10,
            commitment: [0; 32],
            data: [0; 32],
        });
        let vm = create_vm(&indexer, 0, &transaction);

        // Output 0 has the spent UTXO's version (2).
        let code = [OP_PUSH_BYTE, 0, OP_LOCK_VERSION, OP_TRUE];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));

        // Output 1 has version 3, which differs from the spent UTXO's version.
        let code = [OP_PUSH_BYTE, 1, OP_LOCK_VERSION, OP_TRUE];
        assert!(vm.run(&code).is_err());

        // An out-of-range index fails the script.
        let code = [OP_PUSH_BYTE, 5, OP_LOCK_VERSION, OP_TRUE];
        assert!(vm.run(&code).is_err());

        // A non-U8 index fails the script.
        let code = [OP_PUSH_U32, 0, 0, 0, 0, OP_LOCK_VERSION, OP_TRUE];
        assert!(vm.run(&code).is_err());

        // The index is required on the stack.
        let code = [OP_LOCK_VERSION];
        assert!(vm.run(&code).is_err());
    }

    #[test]
    fn test_op_out_count() {
        let tx_hash = [2; 32];
        let output_id = OutputId::new(tx_hash, 0);
        let output_a = Output {
            version: Version::ONE,
            amount: 111,
            commitment: [0; 32],
            data: [0; 32],
        };
        let output_b = Output {
            version: Version::ONE,
            amount: 222,
            commitment: [0; 32],
            data: [0; 32],
        };
        let mut indexer = MockLedger::default();
        indexer.utxos.insert(output_id, output_a);
        // build a transaction with two outputs
        let mut transaction = default_transaction();
        transaction.outputs.push(output_a);
        transaction.outputs.push(output_b);

        let vm = create_vm(&indexer, 0, &transaction);

        // OP_OUT_COUNT should push the number of outputs (2) as a U32.
        let code = [OP_OUT_COUNT];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U32(2)));
    }

    #[test]
    fn test_op_supply_height() {
        let indexer = MockLedger {
            block_meta: Some(BlockMetadata {
                version: Version::ZERO,
                hash: [0; 32],
                prev_block_hash: [0; 32],
                height: 50,
                outside_pool: 100_000,
                merkle_root: [0; 32],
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
                lead_output: OutputId::new([0; 32], 0),
                cursor: None,
            }),
            ..Default::default()
        };
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        let code = [OP_PUSH_SUPPLY];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U64(100_000)));
        let code = [OP_SELF_HEIGHT];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U32(50)));
    }

    #[test]
    fn test_op_supply_height_none() {
        let indexer = MockLedger::default(); // No block_meta
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        let code = [OP_PUSH_SUPPLY];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U64(0)));
        let code = [OP_SELF_HEIGHT];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U32(0)));
    }

    #[test]
    fn test_op_self_supply() {
        let mut indexer = MockLedger {
            block_meta: Some(BlockMetadata {
                version: Version::ZERO,
                hash: [0; 32],
                prev_block_hash: [0; 32],
                height: 50,
                outside_pool: 100_000,
                merkle_root: [0; 32],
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
                lead_output: OutputId::new([0; 32], 0),
                cursor: None,
            }),
            ..Default::default()
        };

        let output_id = OutputId::new(TransactionHash::default(), 0);
        let input = Input::builder()
            .with_output_id(output_id)
            .with_public_key([1; 32])
            .build()
            .unwrap();
        let utxo = Output {
            version: Version::ONE,
            amount: 100,
            commitment: [0; 32],
            data: [0; 32],
        };
        indexer.utxos.insert(output_id, utxo);

        let transaction = Transaction::new(vec![input], vec![]);
        let vm = create_vm(&indexer, 0, &transaction);

        let code = [OP_SELF_SUPPLY];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U64(100_000)));
    }

    #[test]
    fn test_op_supply_height_branch_context_and_recycling_values() {
        let current = BlockMetadata {
            version: Version::ONE,
            hash: [2; 32],
            prev_block_hash: [1; 32],
            height: 7,
            outside_pool: 50_000,
            merkle_root: [0; 32],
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
            lead_output: OutputId::new([0; 32], 0),
            cursor: None,
        };
        let creator = BlockMetadata {
            version: Version::ONE,
            hash: [1; 32],
            prev_block_hash: [0; 32],
            height: 3,
            outside_pool: 12_345,
            merkle_root: [0; 32],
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
            lead_output: OutputId::new([0; 32], 0),
            cursor: None,
        };
        let indexer = MockLedger {
            block_meta: Some(current),
            creator_meta: Some(creator),
            ..Default::default()
        };
        let transaction = default_transaction();

        let vm = create_vm(&indexer, 0, &transaction);
        assert_eq!(vm.run(&[OP_PUSH_SUPPLY]), Ok(OwnedStackValue::U64(50_000)));
        assert_eq!(vm.run(&[OP_SELF_SUPPLY]), Ok(OwnedStackValue::U64(12_345)));
        assert_eq!(vm.run(&[OP_PUSH_HEIGHT]), Ok(OwnedStackValue::U32(7)));
        assert_eq!(vm.run(&[OP_SELF_HEIGHT]), Ok(OwnedStackValue::U32(3)));
    }

    #[test]
    fn test_op_push_pk() {
        let public_key = [0u8; 32];
        let input = Input {
            output_id: OutputId::new([0; 32], 0),
            public_key,
            signature: [0; 64],
            witness: vec![],
        };
        let transaction = Transaction {
            inputs: vec![input],
            outputs: vec![],
        };
        let indexer = MockLedger::default();
        let vm = create_vm(&indexer, 0, &transaction);

        let code = [OP_PUSH_PK, OP_DUP, OP_EQUAL];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));
    }

    #[test]
    fn test_op_push_sig() {
        let mut signature = [0_u8; 64];
        signature[10] = 10;
        let input = Input {
            output_id: OutputId::new([0; 32], 0),
            public_key: [0; 32],
            signature,
            witness: vec![],
        };
        let transaction = Transaction {
            inputs: vec![input],
            outputs: vec![],
        };
        let indexer = MockLedger::default();
        let vm = create_vm(&indexer, 0, &transaction);

        let code = [OP_PUSH_SIG, OP_DUP, OP_EQUAL];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));
    }

    #[test]
    fn test_op_checksig_valid() {
        let signing_key = SigningKey::from_bytes(&[1u8; 32]);

        let tx_hash = [1u8; 32];
        let output_id = OutputId::new(tx_hash, 0);

        let sighash = sighash(&[output_id], []);
        let input = Input::builder()
            .with_output_id(output_id)
            .sign(signing_key.as_bytes(), sighash)
            .build()
            .unwrap();
        let transaction = Transaction {
            inputs: vec![input],
            outputs: vec![],
        };

        let indexer = MockLedger::default();
        let vm = create_vm(&indexer, 0, &transaction);
        let code = check_sig_script();
        assert_eq!(vm.run(code), Ok(OwnedStackValue::U8(0)));
    }

    #[test]
    fn repeated_checksig_requires_all_three_operands_to_match() {
        let ledger = MockLedger::default();
        let tx = default_transaction();
        let vm = create_vm(&ledger, 0, &tx);
        let key = SigningKey::from_bytes(&[1; 32]);
        let pk = key.verifying_key().to_bytes();
        let msg = [7; 32];
        let sig = key.sign(&msg).to_bytes();
        let check = |key: &[u8], message: &[u8], signature: &[u8]| {
            let mut code = Vec::new();
            for operand in [signature, message, key] {
                code.extend([OP_PUSH_BYTES, operand.len() as u8]);
                code.extend(operand);
            }
            code.push(OP_CHECKSIG);
            vm.run(&code)
        };
        assert_eq!(check(&pk, &msg, &sig), Ok(OwnedStackValue::U8(1)));
        assert_eq!(check(&pk, &msg, &sig), Ok(OwnedStackValue::U8(1)));
        let other = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
        assert_eq!(check(&other, &msg, &sig), Ok(OwnedStackValue::U8(0)));
        assert_eq!(check(&pk, &[8; 32], &sig), Ok(OwnedStackValue::U8(0)));
        assert_eq!(check(&pk, &msg, &[0; 64]), Ok(OwnedStackValue::U8(0)));
        assert!(check(&pk, &msg, &sig[..63]).is_err());
    }

    #[test]
    fn test_op_checksig_invalid() {
        let signing_key = SigningKey::from_bytes(&[1u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let other_signing_key = SigningKey::from_bytes(&[2u8; 32]);

        let tx_hash = [1u8; 32];
        let output_id = OutputId::new(tx_hash, 0);

        let sighash = sighash(&[output_id], []);
        let signature = other_signing_key.sign(&sighash); // Signed with wrong key
        let input = Input {
            output_id,
            public_key: verifying_key.to_bytes(),
            signature: signature.to_bytes(),
            witness: vec![],
        };
        let transaction = Transaction {
            inputs: vec![input],
            outputs: vec![],
        };

        let indexer = MockLedger::default();
        let vm = create_vm(&indexer, 0, &transaction);
        let code = check_sig_script();
        assert_eq!(vm.run(code).unwrap_err().code, OP_ERR);
    }

    #[test]
    fn test_op_hash_b2() {
        let tx_hash = TransactionHash::default();
        let output_id = OutputId::new(tx_hash, 0);
        let data = [5u8; 32];
        let commitment = blake2::Blake2s256::digest(data).into();
        let output = Output {
            version: Version::ONE,
            amount: 100,
            commitment,
            data,
        };
        let input = Input::builder()
            .with_output_id(output_id)
            .with_public_key([1; 32])
            .build()
            .unwrap();
        let transaction = Transaction {
            inputs: vec![input],
            outputs: vec![],
        };
        let mut indexer = MockLedger::default();
        indexer.utxos.insert(output_id, output);
        let vm = create_vm(&indexer, 0, &transaction);

        let code = [OP_SELF_DATA, OP_HASH_B2, OP_SELF_COMM, OP_EQUAL];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));
    }

    #[test]
    fn test_op_equal() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_PUSH_BYTE, 123, OP_PUSH_BYTE, 123, OP_EQUAL];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));

        let code = [OP_PUSH_BYTE, 123, OP_PUSH_BYTE, 200, OP_EQUAL];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(0)));

        let code = [OP_PUSH_BYTE, 200, OP_PUSH_BYTE, 123, OP_EQUAL];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(0)));
    }

    #[test]
    fn test_op_greater() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        // b > a -> 456 > 123
        let code = [OP_PUSH_BYTE, 200, OP_PUSH_BYTE, 123, OP_GREATER];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));

        // b > a -> 123 > 456
        let code = [OP_PUSH_BYTE, 123, OP_PUSH_BYTE, 200, OP_GREATER];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(0)));

        // b > a -> 123 > 123
        let code = [OP_PUSH_BYTE, 123, OP_PUSH_BYTE, 123, OP_GREATER];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(0)));
    }

    #[test]
    fn test_op_add() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let val1 = 10u32.to_le_bytes();
        let val2 = 20u32.to_le_bytes();
        let code = [
            OP_PUSH_U32,
            val1[0],
            val1[1],
            val1[2],
            val1[3],
            OP_PUSH_U32,
            val2[0],
            val2[1],
            val2[2],
            val2[3],
            OP_ADD,
        ];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U64(30)));
    }

    #[test]
    fn test_op_sub() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_PUSH_BYTE, 30, OP_PUSH_BYTE, 10, OP_SUB];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U64(20)));
    }

    #[test]
    fn test_op_verify_ok() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_PUSH_BYTE, 1, OP_VERIFY, OP_TRUE];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));
    }

    #[test]
    fn test_op_verify_fail() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_PUSH_BYTE, 0, OP_VERIFY, OP_TRUE];
        assert!(vm.run(&code).is_err());
    }

    #[test]
    fn test_op_err() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        let res = vm.run(&[OP_ERR]);
        assert_eq!(res.unwrap_err().code, OP_ERR);
    }

    #[test]
    fn test_op_return() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);
        let code = [OP_PUSH_BYTE, 200, OP_RETURN, OP_TRUE];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(200)));
    }

    #[test]

    fn test_op_if() {
        let indexer = MockLedger::default();

        let transaction = default_transaction();

        let vm = create_vm(&indexer, 0, &transaction);

        // Condition is 1, so OP_TRUE is executed
        let val = 1u8;

        let code = [OP_PUSH_BYTE, val, OP_IF, OP_TRUE];

        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));

        // Condition is 0, so OP_TRUE is skipped. The next op is... nothing.
        // It should end with an empty stack, which is an error.
        let val = 0u8;
        let code = [OP_PUSH_BYTE, val, OP_IF, OP_TRUE];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(0)));

        // Condition is 0, so OP_TRUE is skipped, OP_FALSE is executed.
        let val = 0u8;
        let code = [OP_PUSH_BYTE, val, OP_IF, OP_TRUE, OP_FALSE];

        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(0)));
    }

    #[test]

    fn test_p2pk_script_valid() {
        let signing_key = SigningKey::from_bytes(&[1u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let tx_hash = [1u8; 32];
        let output_id = OutputId::new(tx_hash, 0);

        let mut indexer = MockLedger::default();
        indexer.utxos.insert(
            output_id,
            Output::new_v1(100, &verifying_key.to_bytes(), &[0; 32]),
        );
        let sighash = sighash(&[output_id], []);
        let input = Input::builder()
            .with_output_id(output_id)
            .sign(signing_key.as_bytes(), sighash)
            .build()
            .unwrap();
        let transaction = Transaction {
            inputs: vec![input],
            outputs: vec![],
        };

        let vm = create_vm(&indexer, 0, &transaction);
        let script = p2pkh();

        assert_eq!(vm.run(script), Ok(OwnedStackValue::U8(0)));
    }

    #[test]
    fn test_p2pk_script_invalid() {
        let indexer = MockLedger::default();
        let signing_key = SigningKey::from_bytes(&[1u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let other_signing_key = SigningKey::from_bytes(&[2u8; 32]);

        let tx_hash = [1u8; 32];
        let output_id = OutputId::new(tx_hash, 0);

        let sighash = sighash(&[output_id], []);
        let signature = other_signing_key.sign(&sighash);

        let input = Input {
            output_id,
            public_key: verifying_key.to_bytes(),
            signature: signature.to_bytes(),
            witness: vec![],
        };
        let transaction = Transaction {
            inputs: vec![input],
            outputs: vec![],
        };

        let vm = create_vm(&indexer, 0, &transaction);
        let script = p2pkh();

        assert_eq!(vm.run(script).unwrap_err().code, OP_ERR);
    }

    #[test]
    fn test_op_cat() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        let code = [
            OP_PUSH_BYTE,
            1,
            OP_PUSH_BYTE,
            2,
            OP_CAT, // Concatenate the top two byte arrays
        ];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::Bytes(vec![2, 1])));
    }

    #[test]
    fn test_op_cat_preserves_stream_comparisons() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        let duplicated = [OP_TRUE, OP_FALSE, OP_CAT, OP_DUP, OP_EQUAL];
        assert_eq!(vm.run(&duplicated), Ok(OwnedStackValue::U8(1)));

        let different_source = [
            OP_TRUE, OP_FALSE, OP_CAT, OP_TRUE, OP_FALSE, OP_CAT, OP_EQUAL,
        ];
        assert_eq!(vm.run(&different_source), Ok(OwnedStackValue::U8(0)));

        let plain_bytes = [OP_TRUE, OP_FALSE, OP_CAT, OP_PUSH_BYTES, 2, 0, 1, OP_EQUAL];
        assert_eq!(vm.run(&plain_bytes), Ok(OwnedStackValue::U8(0)));
    }

    #[test]
    fn stack_slices_survive_inline_and_heap_byte_storage() {
        let indexer = MockLedger::default();
        let tx = default_transaction();
        let vm = create_vm(&indexer, 0, &tx);
        let mut code = vec![OP_PUSH_BYTES, 64];
        code.extend([9; 64]);
        code.extend([
            OP_DUP, OP_CAT, OP_SPLIT, 64, OP_HASH_B2, OP_DUP, OP_HASH_B2, OP_DUP, OP_HASH_B2,
            OP_DUP, OP_HASH_B2, OP_DROP, OP_DROP, OP_DROP, OP_DROP,
        ]);
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::Bytes(vec![9; 64])));
    }

    #[test]
    fn test_op_cat_dos_attack() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        // Create a script that continuously pushes onto the stack and concatenates
        let mut code = vec![];
        code.push(OP_PUSH_SIG);
        for _ in 0..16 {
            code.push(OP_DUP);
            code.push(OP_CAT); // Concatenate with the previous stack value
        }

        // Expect a stack overflow error due to excessive concatenation
        assert_eq!(vm.run(&code).unwrap_err().code, OP_CAT);
    }

    #[test]
    fn test_op_push_witness() {
        let indexer = MockLedger::default();
        let mut transaction = default_transaction();
        let witness_data = [0x01, 0x02, 0x03, 0x04];
        transaction.inputs[0].witness = witness_data.to_vec();
        let vm = create_vm(&indexer, 0, &transaction);

        let result = vm.run(&[OP_PUSH_WITNESS]);
        assert_eq!(result, Ok(OwnedStackValue::Bytes(witness_data.to_vec())));
    }

    #[test]
    fn test_op_split() {
        let indexer = MockLedger::default();
        let mut transaction = default_transaction();
        let witness_data = [0x01, 0x02, 0x03, 0x04];
        transaction.inputs[0].witness = witness_data.to_vec();
        let vm = create_vm(&indexer, 0, &transaction);

        let result = vm.run(&[OP_PUSH_WITNESS, OP_SPLIT, 2]);
        assert_eq!(result, Ok(OwnedStackValue::Bytes(vec![0x03, 0x04])));
    }
    #[test]
    fn test_op_read_u32() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        let data = 12345678u32.to_le_bytes();
        let code = [
            OP_PUSH_BYTE,
            data[0],
            OP_PUSH_BYTE,
            data[1],
            OP_PUSH_BYTE,
            data[2],
            OP_PUSH_BYTE,
            data[3],
            OP_CAT,
            OP_CAT,
            OP_CAT, // Combine bytes into a single slice
            OP_READ_U32,
        ];

        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U32(12345678)));
    }
    #[test]
    fn test_op_read_u64() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        let code = [
            OP_PUSH_U32,
            u8::MAX,
            u8::MAX,
            u8::MAX,
            u8::MAX,
            OP_DUP,
            OP_CAT, // Combine bytes into a single slice
            OP_READ_U64,
        ];

        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U64(u64::MAX)));
    }

    #[test]
    fn test_op_read_byte() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        let data = [0xAB];
        let code = [OP_PUSH_BYTE, data[0], OP_READ_BYTE];

        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(0xAB)));
    }

    #[test]
    fn test_truncated_checkmultisig_fails_execution() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        let missing_n = [OP_SIGHASH_ALL, OP_CHECKMULTISIG, 2];
        let missing_both = [OP_SIGHASH_ALL, OP_CHECKMULTISIG];

        assert!(vm.run(&missing_n).is_err());
        assert!(vm.run(&missing_both).is_err());
    }

    #[test]
    fn test_unknown_opcode_fails_execution() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        // Unknown bytes fail the script rather than ending it successfully.
        assert!(vm.run(&[0x99]).is_err());
        assert!(vm.run(&[OP_TRUE, 0x99, OP_TRUE]).is_err());
        // A decoding failure in a skipped branch still fails the Script.
        assert!(vm.run(&[OP_FALSE, OP_IF, 0x99, OP_ENDIF, OP_TRUE]).is_err());
    }

    #[test]
    fn test_truncated_instruction_returns_a_decode_error() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        let error = vm.run(&[OP_PUSH_U32, 1]).unwrap_err();
        assert_eq!(
            error.decode_error(),
            Some(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_U32
            })
        );
    }

    #[test]
    fn test_truncated_instruction_after_return_is_rejected() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        // Decoding checks the whole Script before execution, so OP_RETURN
        // cannot hide a malformed instruction later in the bytecode.
        let error = vm.run(&[OP_RETURN, OP_PUSH_U32, 1]).unwrap_err();
        assert_eq!(
            error.decode_error(),
            Some(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_U32
            })
        );
    }

    #[test]
    fn test_expansion_budget_at_the_limit_is_accepted() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        // The nested clone expands to 1,020 pushes. The last push is distinct
        // so the test also checks that the 1,048th operation executes.
        let code = [
            OP_CLONE,
            4,
            OP_CLONE,
            255,
            OP_TRUE,
            OP_CLONE,
            27,
            OP_TRUE,
            OP_PUSH_BYTE,
            42,
        ];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(42)));
    }

    #[test]
    fn test_expansion_budget_above_the_limit_returns_a_decode_error() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        // The 1,048 expanded pushes count even after an early return.
        let code = [
            OP_RETURN, OP_CLONE, 4, OP_CLONE, 255, OP_TRUE, OP_CLONE, 28, OP_TRUE,
        ];
        let error = vm.run(&code).unwrap_err();
        assert_eq!(
            error.decode_error(),
            Some(DecodeError::OperationLimitExceeded {
                max: MAX_EXPANDED_OPS
            })
        );
    }
}
