/*!
VM runtime implementing opcode execution.
*/

mod macros;
pub mod op;
mod scanner;
mod stack;

use crate::ledger::Indexer;
use blake2::Digest;
use ed25519_dalek::Verifier;
use op::Op;
use scanner::Scanner;
use serde::Serialize;
use stack::{Stack, TakeStackIter};

use super::transaction::{Input, Output, Transaction, sighash};

const MAX_VALUE_SIZE: usize = 1024;

/// Maximum number of expanded operations a single VM run may execute.
///
/// Execution keeps the allocation-free linked-list stack and therefore recurses
/// once per operation. This bound is chosen to keep that recursion inside a
/// normal thread stack; it is a consensus constant.
pub const MAX_EXPANDED_OPS: usize = 48;

/// Maximum nesting depth of macros while decoding a Script.
pub const MAX_MACRO_DEPTH: usize = 32;

fn expanded_operation_count(code: &[u8]) -> Result<usize, ExecError> {
    let mut count = 0;
    for op in Scanner::new(code).flatten() {
        if let Op::DecodeError(error) = op {
            return Err(ExecError::decode(error));
        }
        count += 1;
        if count > MAX_EXPANDED_OPS {
            return Err(ExecError::decode(DecodeError::OperationLimitExceeded {
                max: MAX_EXPANDED_OPS,
            }));
        }
    }
    Ok(count)
}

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
    fn new(op: Op, trace: &VmStack) -> Self {
        Self {
            op: op.to_string(),
            code: op.into(),
            trace: trace
                .iter()
                .map(|v| v.to_bytes())
                .reduce(|mut a, b| {
                    a.extend_from_slice(&b);
                    a
                })
                .unwrap_or_default(),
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

/// VM runtime holding a reference to a indexer.
pub struct Vm<'a, I> {
    input_index: usize,
    transaction: &'a Transaction,
    indexer: &'a I,
}

/// Represents a value on the VM stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StackValue<'a> {
    U8(u8),
    U32(u32),
    U64(u64),
    Bytes(&'a [u8]),
    Stream(TakeStackIter<'a, StackValue<'a>>),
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
            StackValue::U64(int) => Ok(int as u64),
            _ => Err(self),
        }
    }
}

impl<'a> StackValue<'a> {
    /// Returns the length of the stack value in bytes.
    fn len(&self) -> usize {
        match self {
            StackValue::U8(_) => 1,
            StackValue::U32(_) => 4,
            StackValue::U64(_) => 8,
            StackValue::Bytes(bytes) => bytes.len(),
            StackValue::Stream(iter) => iter.map(|value| value.len()).sum(),
        }
    }
    fn to_owned(&self) -> OwnedStackValue {
        match self {
            StackValue::U8(value) => OwnedStackValue::U8(*value),
            StackValue::U32(value) => OwnedStackValue::U32(*value),
            StackValue::U64(value) => OwnedStackValue::U64(*value),
            StackValue::Bytes(slice) => OwnedStackValue::Bytes(slice.to_vec()),
            StackValue::Stream { .. } => OwnedStackValue::Bytes(self.to_bytes()),
        }
    }
    fn to_bytes(&self) -> Vec<u8> {
        let mut vec = vec![0; self.len()];
        self.copy_from_self(&mut vec);
        vec
    }

    fn copy_from_self(&self, slice: &mut [u8]) -> usize {
        match self {
            StackValue::U8(value) => {
                if slice.len() >= 1 {
                    slice[0] = *value;
                    1
                } else {
                    0
                }
            }
            StackValue::Bytes(bytes) => {
                let len = bytes.len().min(slice.len());
                slice[..len].copy_from_slice(&bytes[..len]);
                len
            }
            StackValue::U32(int) => {
                let bytes = int.to_be_bytes();
                let len = bytes.len().min(slice.len());
                slice[..len].copy_from_slice(&bytes[..len]);
                len
            }
            StackValue::U64(int) => {
                let bytes = int.to_be_bytes();
                let len = bytes.len().min(slice.len());
                slice[..len].copy_from_slice(&bytes[..len]);
                len
            }
            StackValue::Stream(iter) => {
                let mut written = 0;
                for value in *iter {
                    if written >= slice.len() {
                        break;
                    }
                    written += value.copy_from_self(&mut slice[written..]);
                }
                written
            }
        }
    }
}

impl Default for OwnedStackValue {
    fn default() -> Self {
        Self::U8(0)
    }
}

type VmStack<'a, 'b> = Stack<'a, StackValue<'b>>;

impl<'a, I: Indexer> Vm<'a, I> {
    /// Create a VM that references the provided indexer.
    pub fn new(indexer: &'a I, input_index: usize, transaction: &'a Transaction) -> Self {
        Vm {
            indexer,
            input_index,
            transaction,
        }
    }

    fn get_input(&self) -> &Input {
        &self.transaction.inputs[self.input_index]
    }

    fn get_outputs(&self) -> &[Output] {
        &self.transaction.outputs
    }

    fn pop_stack<'s>(
        op: Op<'a>,
        stack: VmStack<'s, 's>,
    ) -> Result<(StackValue<'s>, &'s VmStack<'s, 's>), ExecError> {
        stack.pop().ok_or_else(|| ExecError::new(op, &stack))
    }

    /// Execute the provided bytecode slice.
    ///
    /// Returns a `u128` representing the exit code of the VM stack (top
    /// element first) after execution completes successfully. On error, a
    /// `VmError` is returned.
    pub fn run(&'a self, code: &'a [u8]) -> Result<OwnedStackValue, ExecError> {
        // Count the expanded operations first. This is iterative and also
        // rejects malformed Scripts, including bytes after `OP_RETURN`.
        expanded_operation_count(code)?;

        let scanner = Scanner::new(code);
        // start with an empty persistent stack
        let stack: VmStack = Stack::new();

        // iterate and execute instructions
        let mut iter = scanner.flatten();
        let exit_code = self.exec(&mut iter, stack)?;

        Ok(exit_code)
    }

    /// Execute the provided bytecode.
    // This function needs a huge refactor to make it more readable and maintainable.
    fn exec<'i, S>(&self, iter: &'i mut S, stack: VmStack) -> Result<OwnedStackValue, ExecError>
    where
        S: Iterator<Item = Op<'a>>,
    {
        if let Some(op) = iter.next() {
            return match op {
                Op::DecodeError(error) => Err(ExecError::decode(error)),
                // Stack manipulation
                Op::Dup => {
                    // duplicate top item
                    match stack.get() {
                        Some(&v) => return self.exec(iter, stack.push(v)),
                        None => Err(ExecError::new(op, &stack)),
                    }
                }
                Op::Drop => {
                    // pop top
                    let (_v, parent) = Self::pop_stack(op, stack)?;
                    return self.exec(iter, *parent);
                }
                Op::Swap => {
                    // swap top two elements
                    let (a, parent1) = Self::pop_stack(op, stack)?;
                    let (b, parent2) = Self::pop_stack(op, *parent1)?;
                    return self.exec(iter, parent2.push(a).push(b));
                }

                // Immediate pushes
                Op::PushU32(n) => return self.exec(iter, stack.push(n.into())),
                Op::PushByte(b) => return self.exec(iter, stack.push(b.into())),
                Op::PushBytes(bytes) => return self.exec(iter, stack.push(bytes.into())),

                Op::ReadByte => {
                    let (value, parent) = Self::pop_stack(op, stack)?;
                    let mut buffer = [0u8; 1];
                    let bytes_written = value.copy_from_self(&mut buffer);
                    if bytes_written > 0 {
                        self.exec(iter, parent.push(buffer[0].into()))
                    } else {
                        Err(ExecError::new(op, &stack))
                    }
                }
                Op::ReadU32 => {
                    let (value, parent) = Self::pop_stack(op, stack)?;
                    let mut buffer = [0u8; 4];
                    let bytes_written = value.copy_from_self(&mut buffer);
                    if bytes_written < 4 {
                        Err(ExecError::new(op, &stack))
                    } else {
                        let value = u32::from_be_bytes(buffer);
                        self.exec(iter, parent.push(value.into()))
                    }
                }
                Op::ReadU64 => {
                    let (value, parent) = Self::pop_stack(op, stack)?;
                    let mut buffer = [0u8; 8];
                    let bytes_written = value.copy_from_self(&mut buffer);
                    if bytes_written < 8 {
                        Err(ExecError::new(op, &stack))
                    } else {
                        let value = u64::from_be_bytes(buffer);
                        self.exec(iter, parent.push(value.into()))
                    }
                }

                // Spent output introspection
                Op::SelfAmt => {
                    let utxo = self
                        .indexer
                        .get_output(&self.get_input().output_id)
                        .ok_or(ExecError::new(op, &stack))?;
                    return self.exec(iter, stack.push(utxo.amount.into()));
                }
                Op::SelfData => {
                    let utxo = self
                        .indexer
                        .get_output(&self.get_input().output_id)
                        .ok_or(ExecError::new(op, &stack))?;
                    return self.exec(iter, stack.push(StackValue::Bytes(&utxo.data)));
                }
                Op::SelfComm => {
                    let utxo = self
                        .indexer
                        .get_output(&self.get_input().output_id)
                        .ok_or(ExecError::new(op, &stack))?;
                    return self.exec(iter, stack.push(StackValue::Bytes(&utxo.commitment)));
                }
                Op::SelfVersion => {
                    let utxo = self
                        .indexer
                        .get_output(&self.get_input().output_id)
                        .ok_or(ExecError::new(op, &stack))?;
                    return self.exec(iter, stack.push(StackValue::U8(utxo.version.inner())));
                }

                // These opcodes pop an index from the stack at runtime and then
                // push data from the referenced output.
                Op::OutAmt => {
                    let (idx_val, parent) = Self::pop_stack(op, stack)?;
                    let idx = match idx_val {
                        StackValue::U8(n) => n as usize,
                        _ => return Err(ExecError::new(op, &stack)),
                    };
                    let output = self
                        .get_outputs()
                        .get(idx)
                        .ok_or_else(|| ExecError::new(op, &stack))?;
                    return self.exec(iter, parent.push(output.amount.into()));
                }
                Op::OutData => {
                    let (idx_val, parent) = Self::pop_stack(op, stack)?;
                    let idx = match idx_val {
                        StackValue::U8(n) => n as usize,
                        _ => return Err(ExecError::new(op, &stack)),
                    };
                    let output = self
                        .get_outputs()
                        .get(idx)
                        .ok_or_else(|| ExecError::new(op, &stack))?;
                    return self.exec(iter, parent.push(StackValue::Bytes(&output.data)));
                }
                Op::OutComm => {
                    let (idx_val, parent) = Self::pop_stack(op, stack)?;
                    let idx = match idx_val {
                        StackValue::U8(n) => n as usize,
                        _ => return Err(ExecError::new(op, &stack)),
                    };
                    let output = self
                        .get_outputs()
                        .get(idx)
                        .ok_or_else(|| ExecError::new(op, &stack))?;
                    return self.exec(iter, parent.push(StackValue::Bytes(&output.commitment)));
                }
                Op::OutVersion => {
                    let (idx_val, parent) = Self::pop_stack(op, stack)?;
                    let idx = match idx_val {
                        StackValue::U8(n) => n as usize,
                        _ => return Err(ExecError::new(op, &stack)),
                    };
                    let output = self
                        .get_outputs()
                        .get(idx)
                        .ok_or_else(|| ExecError::new(op, &stack))?;
                    return self.exec(iter, parent.push(StackValue::U8(output.version.inner())));
                }
                Op::OutCount => {
                    // Push the number of outputs as a U32 so the full
                    // supported range, including 256, is representable.
                    let count = self.get_outputs().len() as u32;
                    return self.exec(iter, stack.push(StackValue::U32(count)));
                }
                // Chain state
                Op::Supply => {
                    let supply = self
                        .indexer
                        .get_last_block_metadata()
                        .map_or(0, |meta| meta.available_supply);
                    return self.exec(iter, stack.push(supply.into()));
                }
                Op::SelfSupply => {
                    let supply = self
                        .indexer
                        .get_block_from_output(&self.get_input().output_id)
                        .and_then(|hash| self.indexer.get_block_metadata(&hash))
                        .map_or(0, |meta| meta.available_supply);
                    return self.exec(iter, stack.push(supply.into()));
                }
                Op::Height => {
                    let height = self
                        .indexer
                        .get_last_block_metadata()
                        .map_or(0, |meta| meta.height);
                    return self.exec(iter, stack.push(height.into()));
                }
                Op::SelfHeight => {
                    let height = self
                        .indexer
                        .get_block_from_output(&self.get_input().output_id)
                        .and_then(|hash| self.indexer.get_block_metadata(&hash))
                        .map_or(0, |meta| meta.height);
                    return self.exec(iter, stack.push(height.into()));
                }

                Op::PushPk => {
                    return self.exec(
                        iter,
                        stack.push(self.get_input().public_key.as_slice().into()),
                    );
                }
                Op::PushSig => {
                    return self.exec(
                        iter,
                        stack.push(self.get_input().signature.as_slice().into()),
                    );
                }
                Op::PushWitness => {
                    return self.exec(iter, stack.push(self.get_input().witness.as_slice().into()));
                }
                Op::SighashAll => {
                    let sighash = sighash(
                        self.transaction.inputs.iter().map(|input| &input.output_id),
                        &self.transaction.outputs,
                    );
                    return self.exec(iter, stack.push(sighash.as_slice().into()));
                }
                Op::SighashOut => {
                    let sighash = sighash([], &self.transaction.outputs);
                    return self.exec(iter, stack.push(sighash.as_slice().into()));
                }

                // Crypto & hashing
                Op::CheckSig => {
                    // Pops pk, message, and sig (top is pk, next is the message, then sig)
                    let (pk_val, parent1) = Self::pop_stack(op, stack)?;
                    let pk = match pk_val {
                        StackValue::Bytes(pk) => pk,
                        _ => return Err(ExecError::new(op, &stack)),
                    };

                    let (sighash_val, parent2) = Self::pop_stack(op, *parent1)?;
                    let sighash = match sighash_val {
                        StackValue::Bytes(sighash) => sighash,
                        _ => return Err(ExecError::new(op, &stack)),
                    };

                    let (sig_val, parent3) = Self::pop_stack(op, *parent2)?;
                    let sig = match sig_val {
                        StackValue::Bytes(sig) => sig,
                        _ => return Err(ExecError::new(op, &stack)),
                    };

                    let signature = ed25519_dalek::Signature::from_slice(sig)
                        .map_err(|_| ExecError::new(op, &stack))?;
                    let pubkey_bytes: [u8; 32] =
                        pk.try_into().map_err(|_| ExecError::new(op, &stack))?;
                    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&pubkey_bytes)
                        .map_err(|_| ExecError::new(op, &stack))?;

                    let result = verifying_key.verify(sighash, &signature).is_ok();
                    return self.exec(iter, parent3.push(result.into()));
                }
                Op::CheckMultisig(m, n) => {
                    let m = m as usize;
                    let n = n as usize;
                    if m == 0 || n == 0 || m > n {
                        return Err(ExecError::new(op, &stack));
                    }

                    // The script is responsible for supplying every operand. The
                    // stack, from bottom to top, is:
                    //
                    //     sighash, pk_1..pk_n, sig_1..sig_m
                    //
                    // Keys and signatures are ordered by the script.
                    let mut current = stack;
                    let mut signatures: Vec<&[u8]> = Vec::with_capacity(m);
                    for _ in 0..m {
                        let (value, parent) = Self::pop_stack(op, current)?;
                        let signature = match value {
                            StackValue::Bytes(bytes) if bytes.len() == 64 => bytes,
                            _ => return Err(ExecError::new(op, &stack)),
                        };
                        signatures.push(signature);
                        current = *parent;
                    }
                    signatures.reverse();

                    let mut keys: Vec<[u8; 32]> = Vec::with_capacity(n);
                    for _ in 0..n {
                        let (value, parent) = Self::pop_stack(op, current)?;
                        let key = match value {
                            StackValue::Bytes(bytes) if bytes.len() == 32 => {
                                let mut key = [0u8; 32];
                                key.copy_from_slice(bytes);
                                key
                            }
                            _ => return Err(ExecError::new(op, &stack)),
                        };
                        keys.push(key);
                        current = *parent;
                    }
                    keys.reverse();

                    let (sighash_val, parent) = Self::pop_stack(op, current)?;
                    let sighash = match sighash_val {
                        StackValue::Bytes(bytes) if bytes.len() == 32 => {
                            let mut hash = [0u8; 32];
                            hash.copy_from_slice(bytes);
                            hash
                        }
                        _ => return Err(ExecError::new(op, &stack)),
                    };

                    // Distinct, strictly ascending keys keep one signer from
                    // satisfying more than one signature slot.
                    if keys.windows(2).any(|pair| pair[0] >= pair[1]) {
                        return Err(ExecError::new(op, &stack));
                    }

                    // The stacked key list must match the key commitment of the
                    // output being spent.
                    let commitment = *self
                        .indexer
                        .get_output(&self.get_input().output_id)
                        .ok_or_else(|| ExecError::new(op, &stack))?
                        .address();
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
                                .map_err(|_| ExecError::new(op, &stack))?;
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

                    return self.exec(iter, parent.push(verified.into()));
                }
                Op::HashB2 => {
                    let (value, parent) = Self::pop_stack(op, stack)?;
                    let hash = blake2::Blake2s256::digest(&value.to_bytes());
                    return self.exec(iter, parent.push(StackValue::Bytes(&hash)));
                }

                // Comparisons / arithmetic
                Op::Equal => {
                    let (a, parent1) = Self::pop_stack(op, stack)?;
                    let (b, parent2) = Self::pop_stack(op, *parent1)?;
                    // Integer values compare numerically across their widths,
                    // so widening OP_OUT_COUNT from U8 to U32 does not break
                    // Scripts that compare it with a byte-sized immediate.
                    let numeric = match (a.try_into(), b.try_into()) {
                        (Ok::<u64, _>(a), Ok::<u64, _>(b)) => Some(a == b),
                        _ => None,
                    };
                    let res = numeric.unwrap_or(a == b) as u8;
                    return self.exec(iter, parent2.push(res.into()));
                }
                // Pops a,b pushes 1 if b>a (consistent with earlier spec)
                Op::Greater => {
                    let (a, parent1) = Self::pop_stack(op, stack)?;
                    let (b, parent2) = Self::pop_stack(op, *parent1)?;
                    match (a.try_into(), b.try_into()) {
                        (Ok(a), Ok::<u64, _>(b)) => {
                            let res = (b > a) as u8;
                            return self.exec(iter, parent2.push(res.into()));
                        }
                        _ => return Err(ExecError::new(op, &stack)),
                    }
                }
                Op::Cat => {
                    let (a, parent1) = Self::pop_stack(op, stack)?;
                    let (b, parent2) = Self::pop_stack(op, *parent1)?;
                    // Limit the size of the concatenated stream to DOS attacks
                    if a.len() + b.len() > MAX_VALUE_SIZE {
                        return Err(ExecError::new(op, &stack));
                    }
                    return self.exec(iter, parent2.push(StackValue::Stream(stack.iter().take(2))));
                }
                Op::Split(index) => {
                    let (a, parent) = Self::pop_stack(op, stack)?;
                    let index = index as usize;
                    match a {
                        StackValue::Bytes(bytes) => {
                            if index > bytes.len() {
                                return Err(ExecError::new(op, &stack));
                            }
                            let (left, right) = bytes.split_at(index);
                            return self.exec(iter, parent.push(left.into()).push(right.into()));
                        }
                        StackValue::Stream { .. } => {
                            let bytes = a.to_bytes();
                            if index > bytes.len() {
                                return Err(ExecError::new(op, &stack));
                            }
                            let (left, right) = bytes.split_at(index);
                            return self.exec(iter, parent.push(left.into()).push(right.into()));
                        }
                        _ => Err(ExecError::new(op, &stack)),
                    }
                }
                Op::Add => {
                    // Pops a,b pushes b+a
                    let (a, parent1) = Self::pop_stack(op, stack)?;
                    let (b, parent2) = Self::pop_stack(op, *parent1)?;
                    let sum = match (a.try_into(), b.try_into()) {
                        (Ok(a), Ok::<u64, _>(b)) => b.wrapping_add(a),
                        _ => return Err(ExecError::new(op, &stack)),
                    };
                    return self.exec(iter, parent2.push(sum.into()));
                }
                Op::Sub => {
                    // Pops a,b pushes b-a
                    let (a, parent1) = Self::pop_stack(op, stack)?;
                    let (b, parent2) = Self::pop_stack(op, *parent1)?;
                    let diff = match (a.try_into(), b.try_into()) {
                        (Ok(a), Ok::<u64, _>(b)) => b.wrapping_sub(a),
                        _ => return Err(ExecError::new(op, &stack)),
                    };
                    return self.exec(iter, parent2.push(diff.into()));
                }

                // Flow control / verification
                // `Op::Err` unconditionally fails. `OP_VERIFY` expands to a sequence
                // ending in `OP_ERR`, so a failed verification reports code `OP_ERR`.
                Op::Err => {
                    return Err(ExecError::new(op, &stack));
                }
                Op::Return => Ok(stack.get().map(StackValue::to_owned).unwrap_or_default()),
                Op::If => {
                    let (cond, parent) = Self::pop_stack(op, stack)?;
                    if matches!(cond, StackValue::U32(0) | StackValue::U8(0)) {
                        // Skip the if block and recurse with the parent stack.
                        // A decoding failure in the skipped operations still
                        // fails the Script.
                        while let Some(skipped) = iter.next() {
                            match skipped {
                                Op::EndIf => break,
                                Op::DecodeError(error) => return Err(ExecError::decode(error)),
                                _ => {}
                            }
                        }
                        return self.exec(iter, stack);
                    } else if matches!(cond, StackValue::Bytes(_)) {
                        return Err(ExecError::new(op, &stack));
                    } else {
                        // Recurse with the parent stack.
                        return self.exec(iter, *parent);
                    }
                }
                Op::EndIf => return self.exec(iter, stack),
            };
        } else {
            return Ok(stack.get().map(StackValue::to_owned).unwrap_or_default());
        }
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
    use ethnum::U256;
    use op::r#const::*;
    use std::{borrow::Cow, collections::HashMap, u64};

    // A mock indexer for testing purposes.
    #[derive(Default, Clone)]
    struct MockLedger {
        utxos: HashMap<OutputId, Output>,
        block_meta: Option<BlockMetadata>,
    }

    impl Indexer for MockLedger {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }

        fn get_block_metadata(&'_ self, _hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            self.block_meta.as_ref().map(Cow::Borrowed)
        }

        fn get_output(&self, id: &OutputId) -> Option<Output> {
            self.utxos.get(id).copied()
        }

        fn query_outputs(&self, _query: &crate::ledger::Query) -> Vec<OutputEntry> {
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
        Vm::new(indexer, input, transaction)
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
        let mut indexer = MockLedger::default();
        indexer.block_meta = Some(BlockMetadata {
            version: Version::ZERO,
            hash: [0; 32],
            prev_block_hash: [0; 32],
            height: 50,
            available_supply: 100_000,
            merkle_root: [0; 32],
            cumulative_work: U256::MIN,
            lead_output: OutputId::new([0; 32], 0),
            cursor: None,
        });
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
        let mut indexer = MockLedger::default();
        indexer.block_meta = Some(BlockMetadata {
            version: Version::ZERO,
            hash: [0; 32],
            prev_block_hash: [0; 32],
            height: 50,
            available_supply: 100_000,
            merkle_root: [0; 32],
            cumulative_work: U256::MIN,
            lead_output: OutputId::new([0; 32], 0),
            cursor: None,
        });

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
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(0)));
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
        assert_eq!(vm.run(&code).unwrap_err().code, OP_ERR);
    }

    #[test]
    fn test_op_hash_b2() {
        let tx_hash = TransactionHash::default();
        let output_id = OutputId::new(tx_hash, 0);
        let data = [5u8; 32];
        let commitment = blake2::Blake2s256::digest(data).try_into().unwrap();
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

        assert_eq!(vm.run(&script).unwrap_err().code, OP_ERR);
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

        let code = vec![OP_TRUE; MAX_EXPANDED_OPS];
        assert_eq!(vm.run(&code), Ok(OwnedStackValue::U8(1)));
    }

    #[test]
    fn test_expansion_budget_above_the_limit_returns_a_decode_error() {
        let indexer = MockLedger::default();
        let transaction = default_transaction();
        let vm = create_vm(&indexer, 0, &transaction);

        let code = vec![OP_TRUE; MAX_EXPANDED_OPS + 1];
        let error = vm.run(&code).unwrap_err();
        assert_eq!(
            error.decode_error(),
            Some(DecodeError::OperationLimitExceeded {
                max: MAX_EXPANDED_OPS
            })
        );
    }
}
