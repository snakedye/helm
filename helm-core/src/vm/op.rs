#![allow(clippy::upper_case_acronyms)]
//! Opcode definitions and `Op` enum for the VM.
//!
//! This file places all opcode byte constants in a child `const` module and
//! re-exports them at the module root. The `Op` enum and conversions remain
//! defined here so callers can use `Op` alongside the opcode values.

use super::DecodeError;

/// Opcode constants are collected in this submodule so they are grouped and
/// can be managed independently of the `Op` type.
pub mod r#const {
    //! Raw opcode byte values.

    // Stack Manipulation
    pub const OP_FALSE: u8 = 0x00; // Pushes the byte 0 (decoded as `OP_PUSH_BYTE 0`).
    pub const OP_TRUE: u8 = 0x01; // Pushes the byte 1 (decoded as `OP_PUSH_BYTE 1`).
    pub const OP_DUP: u8 = 0x02; // Duplicates the top item on the stack.
    pub const OP_DROP: u8 = 0x03; // Removes the top item from the stack.
    pub const OP_SWAP: u8 = 0x04; // Swaps the top two items on the stack.

    // Push Operations
    pub const OP_PUSH_U32: u8 = 0x10; // Push a 32-bit unsigned integer (4 bytes follow the opcode, little-endian).
    pub const OP_PUSH_BYTE: u8 = 0x11; // Push a single byte onto the stack.
    pub const OP_PUSH_BYTES: u8 = 0x12; // Push a byte array of length N onto the stack (N bytes follow the opcode).

    // UTXO and Transaction Data
    pub const OP_SELF_AMT: u8 = 0x20; // Pushes the amount of the UTXO being spent.
    pub const OP_SELF_DATA: u8 = 0x21; // Pushes the 32-byte Output Data of the UTXO being spent.
    pub const OP_SELF_COMM: u8 = 0x22; // Pushes the commitment of the UTXO being spent.
    pub const OP_OUT_AMT: u8 = 0x23; // Pops a U8 index, pushes the amount of Output[index].
    pub const OP_OUT_DATA: u8 = 0x24; // Pops a U8 index, pushes the 32-byte Output Data of Output[index].
    pub const OP_OUT_COMM: u8 = 0x25; // Pops a U8 index, pushes the commitment of Output[index].
    pub const OP_OUT_COUNT: u8 = 0x26; // Pushes the number of outputs in the transaction as a U32.
    pub const OP_SELF_VERSION: u8 = 0x27; // Pushes the version of the UTXO being spent as a U8.
    pub const OP_OUT_VERSION: u8 = 0x28; // Pops a U8 index, pushes the version of Output[index] as a U8.
    pub const OP_LOCK_VERSION: u8 = 0x29; // Macro: expands to [OP_OUT_VERSION, OP_SELF_VERSION, OP_EQUAL, OP_VERIFY]. Pops a U8 index; fails unless Output[index] has the spent UTXO's version. Leaves a U8(0) on success.

    // Sighash Operations
    pub const OP_SIGHASH_ALL: u8 = 0x30; // Pushes the sighash for all inputs and outputs onto the stack.
    pub const OP_SIGHASH_OUT: u8 = 0x31; // Pushes the sighash for only the outputs onto the stack.

    // Blockchain State
    pub const OP_PUSH_SUPPLY: u8 = 0x40; // Pushes the available supply recorded at the indexer's tip.
    pub const OP_SELF_SUPPLY: u8 = 0x43; // Push the supply of the UTXO being spent onto the stack.
    pub const OP_PUSH_HEIGHT: u8 = 0x41; // Pushes the height of the indexer's tip, not of the block being validated.
    pub const OP_SELF_HEIGHT: u8 = 0x42; // Pushes the block height of the UTXO onto the stack.

    // Public Key and Signature
    pub const OP_PUSH_PK: u8 = 0x50; // Pushes the 32-byte public key from the input.
    pub const OP_PUSH_SIG: u8 = 0x51; // Pushes the 64-byte signature from the input.
    pub const OP_PUSH_WITNESS: u8 = 0x52; // Pushes the witness data onto the stack.

    // Cryptographic and Comparison Operations
    pub const OP_CHECKSIG: u8 = 0x60; // Pops pk, message, sig (top first). Pushes 1 if sig is a valid Ed25519 signature by pk over message, 0 otherwise.
    pub const OP_CHECKMULTISIG: u8 = 0x89; // Pops m signatures, n keys, sighash (top first); pushes 1 if H(keys) is the spent output's commitment and the signatures verify, 0 otherwise. Immediate operands: m, n.
    pub const OP_HASH_B2: u8 = 0x61; // Pops data, pushes Blake2s256 hash.
    pub const OP_EQUAL: u8 = 0x62; // Pops two items, pushes 1 if equal, 0 otherwise. Integer values compare numerically across widths.
    pub const OP_GREATER: u8 = 0x63; // Pops a, b. Pushes 1 if b > a.

    // Data Manipulation
    pub const OP_CAT: u8 = 0x70; // Pops a (top), b. Pushes a || b, at most 1,024 bytes.
    pub const OP_ADD: u8 = 0x71; // Pops a, b. Pushes a + b as a U64, wrapping on overflow.
    pub const OP_SUB: u8 = 0x72; // Pops a, b. Pushes b − a as a U64, wrapping below zero.
    pub const OP_SPLIT: u8 = 0x73; // Splits the top value at an immediate u8 index; pushes the left part, then the right. Fails if the index exceeds the length.
    pub const OP_READ_U32: u8 = 0x74; // Pops a value, pushes its first 4 bytes as a big-endian u32. Fails if shorter.
    pub const OP_READ_BYTE: u8 = 0x75; // Pops a value, pushes its first byte. Fails if empty.
    pub const OP_READ_U64: u8 = 0x76; // Pops a value, pushes its first 8 bytes as a big-endian u64. Fails if shorter.

    // Control Flow
    pub const OP_VERIFY: u8 = 0x80; // Macro: expands to [OP_FALSE, OP_EQUAL, OP_IF, OP_ERR, OP_ENDIF]. Fails only on U8(0); leaves a U8(0) on success.
    pub const OP_RETURN: u8 = 0x81; // Ends the script successfully.
    pub const OP_IF: u8 = 0x82; // On U8(0) or U32(0), skips to the next OP_ENDIF and keeps the value; otherwise pops it and continues. Fails on a Bytes value. Does not nest.
    pub const OP_ENDIF: u8 = 0x83; // Marks the end of an if block.
    pub const OP_CLONE: u8 = 0x84; // Expands the next decoded opcode into `count` copies.
    pub const OP_VERIFYSIG: u8 = 0x85; // Macro: expands to [OP_PUSH_SIG, OP_SWAP, OP_PUSH_PK, OP_CHECKSIG, OP_VERIFY]; verifies the input's signature over the message already on the stack.
    pub const OP_ERR: u8 = 0x86; // Fails the script.

    pub const OP_PRAGMA: u8 = 0x87; // Delineates the beginning of a macro body.
    pub const OP_ENDPRAGMA: u8 = 0x88; // Delineates the end of a macro body.
}

// Re-export the constants so existing imports like `use crate::core::vm::op::OP_TRUE`
// continue to work.
pub use r#const::*;

/// An operation that can be executed by the `Vm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op<'a> {
    // Stack Manipulation
    /// Duplicates the top item on the stack.
    Dup,
    /// Removes the top item from the stack.
    Drop,
    /// Swaps the top two items on the stack.
    Swap,

    // Push Operations
    /// Pushes a 32-bit unsigned integer (u32) onto the stack.
    ///
    /// Encoding: `[OP_PUSH_U32][u32 le bytes...]`.
    PushU32(u32),
    /// Pushes a single byte onto the stack.
    ///
    /// Encoding: `[OP_PUSH_BYTE][u8 byte...]`.
    PushByte(u8),
    /// Pushes a byte array of length N onto the stack.
    ///
    /// Encoding: `[OP_PUSH_BYTES][N][N bytes...]`.
    PushBytes(&'a [u8]),

    // UTXO and Transaction Data
    /// Pushes the Amount of the UTXO being spent.
    SelfAmt,
    /// Pushes the 32-byte Output Data of the UTXO being spent.
    SelfData,
    /// Pushes the Commitment of the UTXO being spent.
    SelfComm,
    /// Pushes the version of the UTXO being spent as a `U8`.
    SelfVersion,
    /// Pops a `U8` index, pushes Amount of Output[index].
    ///
    /// The index is taken from the stack at runtime; the opcode itself carries
    /// no immediate operand.
    OutAmt,
    /// Pops a `U8` index, pushes the 32-byte Output Data of Output[index].
    ///
    /// The index is taken from the stack at runtime; the opcode itself carries
    /// no immediate operand.
    OutData,
    /// Pops a `U8` index, pushes Commitment of Output[index].
    ///
    /// The index is taken from the stack at runtime; the opcode itself carries
    /// no immediate operand.
    OutComm,
    /// Pops a `U8` index, pushes the version of Output[index] as a `U8`.
    ///
    /// The index is taken from the stack at runtime; the opcode itself carries
    /// no immediate operand.
    OutVersion,
    /// Pushes the number of outputs in the transaction as a `U32`.
    OutCount,
    // `OP_LOCK_VERSION` is a scanner macro, not an `Op`.
    /// Pushes the available supply recorded at the indexer's tip.
    Supply,
    /// Pushes the supply of the UTXO being spent onto the stack.
    SelfSupply,
    /// Pushes the height of the indexer's tip, not of the block being validated.
    Height,
    /// Pushes the height of the UTXO's block onto the stack.
    SelfHeight,

    // Public Key and Signature
    /// Pushes the 32-byte Public Key from the input.
    PushPk,
    /// Pushes the 64-byte Signature from the input.
    PushSig,

    // Cryptographic and Comparison Operations
    /// Pops `pk`, `message`, `sig` (top first). Pushes `1` if `sig` is a valid
    /// Ed25519 signature by `pk` over `message`, `0` otherwise. The message is
    /// any stack value, usually a sighash.
    CheckSig,
    /// Verifies `m` signatures against `n` public keys supplied on the stack.
    ///
    /// The stack, from bottom to top, is `sighash, pk_1..pk_n, sig_1..sig_m`.
    /// Keys must be strictly ascending and signatures must be ordered by the
    /// key that produced them. The hash of the key list must equal the
    /// commitment of the output being spent. On success pushes `1`, otherwise
    /// pushes `0`.
    ///
    /// Encoding: `[OP_CHECKMULTISIG][m][n]`.
    CheckMultisig(u8, u8),
    /// Pops data, pushes Blake2s256 hash.
    HashB2,
    /// Pops two items, pushes 1 if equal, 0 otherwise. Integer values compare
    /// numerically across their widths; other values compare by type and bytes.
    Equal,
    /// Pops a, b. Pushes 1 if b > a.
    Greater,

    // Data Manipulation
    /// Pops `a` (top), `b`. Pushes `a || b`, at most 1,024 bytes.
    Cat,
    /// Pops a, b. Pushes a + b as a `U64`, wrapping on overflow.
    Add,
    /// Pops a, b. Pushes b − a as a `U64`, wrapping below zero.
    Sub,
    /// Splits the top value at an immediate `u8` index and pushes the left
    /// part, then the right. Fails if the index exceeds the length.
    Split(u8),
    /// Pops a value, pushes its first 8 bytes as a big-endian `u64`.
    ReadU64,
    /// Pops a value, pushes its first 4 bytes as a big-endian `u32`.
    ReadU32,
    /// Pops a value, pushes its first byte.
    ReadByte,

    // Control Flow
    // `OP_VERIFY` is a scanner macro, not an `Op`.
    /// Ends the script successfully.
    Return,
    /// On `U8(0)` or `U32(0)`, skips to the next `EndIf` and leaves the value on
    /// the stack. Otherwise pops the value and continues. Fails on a `Bytes`
    /// value.
    /// Blocks do not nest and there is no else branch.
    If,
    /// Mark the end of an if block.
    EndIf,
    /// Fails the script.
    Err,
    /// A decoding failure produced by the scanner. This is never encoded in
    /// Script bytecode.
    DecodeError(DecodeError),

    // Sighash Operations
    /// Pushes the sighash for all inputs and outputs onto the stack.
    SighashAll,
    /// Pushes the sighash for only the outputs onto the stack.
    SighashOut,

    // Witness Data
    /// Pushes the witness data onto the stack.
    PushWitness,
}

/// Error returned when decoding an opcode byte into an `Op`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpDecodeError(pub u8);

impl OpDecodeError {
    /// Returns the unknown opcode byte.
    pub fn unknown_byte(self) -> u8 {
        self.0
    }
}

impl core::fmt::Display for OpDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "unknown opcode byte: 0x{:02x}", self.0)
    }
}

impl std::error::Error for OpDecodeError {}

impl core::convert::TryFrom<u8> for Op<'_> {
    type Error = OpDecodeError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            OP_DUP => Ok(Op::Dup),
            OP_DROP => Ok(Op::Drop),
            OP_SWAP => Ok(Op::Swap),
            OP_PUSH_U32 => Ok(Op::PushU32(0)), // placeholder; Scanner must read 4 bytes after opcode
            OP_PUSH_BYTE => Ok(Op::PushByte(0)), // placeholder; Scanner must read 1 byte after opcode
            OP_PUSH_BYTES => Ok(Op::PushBytes(&[])), // placeholder; Scanner must read a length byte, then that many bytes

            OP_SELF_AMT => Ok(Op::SelfAmt),
            OP_SELF_DATA => Ok(Op::SelfData),
            OP_SELF_COMM => Ok(Op::SelfComm),
            OP_SELF_VERSION => Ok(Op::SelfVersion),
            OP_OUT_AMT => Ok(Op::OutAmt),
            OP_OUT_DATA => Ok(Op::OutData),
            OP_OUT_COMM => Ok(Op::OutComm),
            OP_OUT_VERSION => Ok(Op::OutVersion),
            OP_OUT_COUNT => Ok(Op::OutCount),
            OP_PUSH_SUPPLY => Ok(Op::Supply),
            OP_PUSH_HEIGHT => Ok(Op::Height),
            OP_SELF_HEIGHT => Ok(Op::SelfHeight),
            OP_SELF_SUPPLY => Ok(Op::SelfSupply),

            OP_PUSH_PK => Ok(Op::PushPk),
            OP_PUSH_SIG => Ok(Op::PushSig),

            OP_CHECKSIG => Ok(Op::CheckSig),
            // Opcodes with immediates are decoded by the Scanner, which reads
            // the operand bytes and constructs the real operation. `TryFrom`
            // only sees the opcode byte, so it necessarily returns a
            // zero-operand placeholder here, as it does for other immediate
            // opcodes.
            OP_CHECKMULTISIG => Ok(Op::CheckMultisig(0, 0)),
            OP_HASH_B2 => Ok(Op::HashB2),
            OP_EQUAL => Ok(Op::Equal),
            OP_GREATER => Ok(Op::Greater),
            OP_CAT => Ok(Op::Cat),
            OP_ADD => Ok(Op::Add),
            OP_SUB => Ok(Op::Sub),

            // OP_VERIFY => Ok(Op::Verify),
            OP_RETURN => Ok(Op::Return),
            OP_SIGHASH_ALL => Ok(Op::SighashAll),
            OP_IF => Ok(Op::If),
            OP_SIGHASH_OUT => Ok(Op::SighashOut),
            OP_PUSH_WITNESS => Ok(Op::PushWitness),
            OP_ENDIF => Ok(Op::EndIf),
            OP_ERR => Ok(Op::Err),
            OP_SPLIT => Ok(Op::Split(0)),
            OP_READ_U32 => Ok(Op::ReadU32),
            OP_READ_U64 => Ok(Op::ReadU64),
            OP_READ_BYTE => Ok(Op::ReadByte),

            other => Err(OpDecodeError(other)),
        }
    }
}

impl From<Op<'_>> for u8 {
    fn from(op: Op) -> u8 {
        match op {
            Op::Dup => OP_DUP,
            Op::Drop => OP_DROP,
            Op::Swap => OP_SWAP,
            Op::PushU32(_) => OP_PUSH_U32,
            Op::PushByte(_) => OP_PUSH_BYTE,
            Op::PushBytes(_) => OP_PUSH_BYTES,

            Op::SelfAmt => OP_SELF_AMT,
            Op::SelfData => OP_SELF_DATA,
            Op::SelfComm => OP_SELF_COMM,
            Op::SelfVersion => OP_SELF_VERSION,
            Op::OutAmt => OP_OUT_AMT,
            Op::OutData => OP_OUT_DATA,
            Op::OutComm => OP_OUT_COMM,
            Op::OutVersion => OP_OUT_VERSION,
            Op::OutCount => OP_OUT_COUNT,
            Op::Supply => OP_PUSH_SUPPLY,
            Op::Height => OP_PUSH_HEIGHT,
            Op::SelfHeight => OP_SELF_HEIGHT,
            Op::SelfSupply => OP_SELF_SUPPLY,

            Op::PushPk => OP_PUSH_PK,
            Op::PushSig => OP_PUSH_SIG,

            Op::CheckSig => OP_CHECKSIG,
            Op::CheckMultisig(_, _) => OP_CHECKMULTISIG,
            Op::HashB2 => OP_HASH_B2,
            Op::Equal => OP_EQUAL,
            Op::Greater => OP_GREATER,
            Op::Cat => OP_CAT,
            Op::Add => OP_ADD,
            Op::Sub => OP_SUB,

            Op::Return => OP_RETURN,
            Op::If => OP_IF,
            Op::EndIf => OP_ENDIF,
            Op::Err => OP_ERR,
            Op::DecodeError(_) => OP_ERR,
            Op::SighashAll => OP_SIGHASH_ALL,
            Op::SighashOut => OP_SIGHASH_OUT,
            Op::PushWitness => OP_PUSH_WITNESS,
            Op::Split(_) => OP_SPLIT,
            Op::ReadU64 => OP_READ_U64,
            Op::ReadU32 => OP_READ_U32,
            Op::ReadByte => OP_READ_BYTE,
        }
    }
}

impl<'a> core::fmt::Display for Op<'a> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Op::Dup => write!(f, "Dup"),
            Op::Drop => write!(f, "Drop"),
            Op::Swap => write!(f, "Swap"),
            Op::PushU32(value) => write!(f, "PushU32({})", value),
            Op::PushByte(value) => write!(f, "PushByte({})", value),
            Op::PushBytes(bytes) => write!(f, "PushBytes({:?})", bytes),
            Op::SelfAmt => write!(f, "SelfAmt"),
            Op::SelfData => write!(f, "SelfData"),
            Op::SelfComm => write!(f, "SelfComm"),
            Op::SelfVersion => write!(f, "SelfVersion"),
            Op::OutAmt => write!(f, "OutAmt"),
            Op::OutData => write!(f, "OutData"),
            Op::OutComm => write!(f, "OutComm"),
            Op::OutVersion => write!(f, "OutVersion"),
            Op::OutCount => write!(f, "OutCount"),
            Op::Supply => write!(f, "Supply"),
            Op::Height => write!(f, "Height"),
            Op::SelfHeight => write!(f, "SelfHeight"),
            Op::SelfSupply => write!(f, "SelfSupply"),
            Op::PushPk => write!(f, "PushPk"),
            Op::PushSig => write!(f, "PushSig"),
            Op::CheckSig => write!(f, "CheckSig"),
            Op::CheckMultisig(m, n) => write!(f, "CheckMultisig({}, {})", m, n),
            Op::HashB2 => write!(f, "HashB2"),
            Op::Equal => write!(f, "Equal"),
            Op::Greater => write!(f, "Greater"),
            Op::Cat => write!(f, "Cat"),
            Op::Add => write!(f, "Add"),
            Op::Sub => write!(f, "Sub"),
            Op::Split(index) => write!(f, "Split({})", index),
            Op::ReadU64 => write!(f, "ReadU64"),
            Op::ReadU32 => write!(f, "ReadU32"),
            Op::ReadByte => write!(f, "ReadByte"),
            Op::Return => write!(f, "Return"),
            Op::If => write!(f, "If"),
            Op::EndIf => write!(f, "EndIf"),
            Op::Err => write!(f, "Err"),
            Op::DecodeError(error) => write!(f, "DecodeError({error})"),
            Op::SighashAll => write!(f, "SighashAll"),
            Op::SighashOut => write!(f, "SighashOut"),
            Op::PushWitness => write!(f, "PushWitness"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::TryFrom;

    #[test]
    fn roundtrip_all_simple_ops() {
        let all = [
            Op::Dup,
            Op::Drop,
            Op::Swap,
            Op::PushU32(0),
            Op::SelfAmt,
            Op::SelfData,
            Op::SelfComm,
            Op::SelfVersion,
            Op::OutAmt,
            Op::OutData,
            Op::OutComm,
            Op::OutVersion,
            Op::Supply,
            Op::SelfSupply,
            Op::Height,
            Op::SelfHeight,
            Op::PushPk,
            Op::PushSig,
            Op::CheckSig,
            Op::HashB2,
            Op::Equal,
            Op::Greater,
            Op::Cat,
            Op::Add,
            Op::Sub,
            // Op::Verify,
            Op::Return,
            Op::If,
            Op::EndIf,
            Op::PushByte(0),
            // Op::MulHashB2(0),
            Op::Return,
            Op::If,
            Op::EndIf,
            Op::SighashAll,
            Op::SighashOut,
            Op::PushWitness,
            Op::Split(0),
            Op::ReadU32,
            Op::ReadByte,
            Op::SelfHeight,
        ];

        for &op in &all {
            let b: u8 = op.into();
            let parsed = Op::try_from(b).expect("opcode should parse");
            assert_eq!(parsed, op);
        }
    }

    #[test]
    fn push_u32_into_opcode_byte() {
        let op = Op::PushU32(0x12345678);
        let b: u8 = op.into();
        assert_eq!(b, OP_PUSH_U32);
    }

    #[test]
    fn push_u32_tryfrom_returns_placeholder() {
        // TryFrom only inspects the opcode byte; it cannot read the following
        // 4 payload bytes. We expect a placeholder Push(0).
        let parsed = Op::try_from(OP_PUSH_U32).expect("should parse push opcode");
        assert_eq!(parsed, Op::PushU32(0));
    }

    #[test]
    fn push_byte_tryfrom_returns_placeholder() {
        // TryFrom only inspects the opcode byte; it cannot read the following
        // payload byte. We expect a placeholder PushByte(0).
        let parsed = Op::try_from(OP_PUSH_BYTE).expect("should parse push opcode");
        assert_eq!(parsed, Op::PushByte(0));
    }

    #[test]
    fn supply_height_and_out_ops_bytes() {
        let s: u8 = Op::Supply.into();
        let h: u8 = Op::Height.into();
        // Out opcodes no longer take an immediate index; they are zero-arg opcodes.
        let out_amt: u8 = Op::OutAmt.into();
        let out_data: u8 = Op::OutData.into();
        let out_comm: u8 = Op::OutComm.into();
        let out_count: u8 = Op::OutCount.into();

        assert_eq!(s, OP_PUSH_SUPPLY);
        assert_eq!(out_amt, OP_OUT_AMT);
        assert_eq!(out_data, OP_OUT_DATA);
        assert_eq!(out_comm, OP_OUT_COMM);
        assert_eq!(out_count, OP_OUT_COUNT);

        let ps = Op::try_from(s).unwrap();
        let ph = Op::try_from(h).unwrap();
        let parsed_out_amt = Op::try_from(out_amt).unwrap();
        let parsed_out_data = Op::try_from(out_data).unwrap();
        let parsed_out_comm = Op::try_from(out_comm).unwrap();
        let parsed_out_count = Op::try_from(out_count).unwrap();

        assert_eq!(ps, Op::Supply);
        assert_eq!(parsed_out_amt, Op::OutAmt);
        assert_eq!(parsed_out_data, Op::OutData);
        assert_eq!(parsed_out_comm, Op::OutComm);
        assert_eq!(parsed_out_count, Op::OutCount);
        assert_eq!(ph, Op::Height);
    }
    #[test]
    fn unknown_byte_returns_err() {
        // pick some unused opcode
        let err = Op::try_from(0x99_u8).unwrap_err();
        assert_eq!(err, OpDecodeError(0x99));
    }

    #[test]
    fn checkmultisig_into_opcode_byte() {
        let b: u8 = Op::CheckMultisig(2, 3).into();
        assert_eq!(b, OP_CHECKMULTISIG);
        // TryFrom only inspects the opcode byte; operands are scanner placeholders.
        assert_eq!(
            Op::try_from(b).expect("should parse multisig opcode"),
            Op::CheckMultisig(0, 0)
        );
    }
}
