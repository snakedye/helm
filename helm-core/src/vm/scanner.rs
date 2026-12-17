//! Decode and expand an entire Script before execution.

use super::{
    DecodeError, MAX_EXPANDED_OPS, MAX_MACRO_DEPTH,
    op::{Op, r#const::*},
};

// An unexpanded Script Output has at most 32 Opcodes. Larger expansions
// and Witness Scripts spill to heap storage under the same operation limit.
pub(super) type Ops<'a> = smallvec::SmallVec<[Op<'a>; 32]>;

struct Scanner<'a> {
    bytes: &'a [u8],
}

#[inline]
pub(super) fn decode(code: &[u8]) -> Result<Ops<'_>, DecodeError> {
    let mut ops = Ops::new();
    Scanner { bytes: code }.scan_all(0, &mut ops, true)?;
    Ok(ops)
}

impl<'a> Scanner<'a> {
    fn read_exact(&mut self, len: usize, opcode: u8) -> Result<&'a [u8], DecodeError> {
        let (head, tail) = self
            .bytes
            .split_at_checked(len)
            .ok_or(DecodeError::TruncatedImmediate { opcode })?;
        self.bytes = tail;
        Ok(head)
    }

    fn read_byte(&mut self, opcode: u8) -> Result<u8, DecodeError> {
        Ok(self.read_exact(1, opcode)?[0])
    }

    fn scan_all(&mut self, depth: usize, ops: &mut Ops<'a>, emit: bool) -> Result<(), DecodeError> {
        while let Some((&opcode, rest)) = self.bytes.split_first() {
            self.bytes = rest;
            self.scan_op(opcode, depth, ops, emit)?;
        }
        Ok(())
    }

    fn scan_op(
        &mut self,
        opcode: u8,
        depth: usize,
        ops: &mut Ops<'a>,
        emit: bool,
    ) -> Result<(), DecodeError> {
        let mut expand = |bytes| Scanner { bytes }.scan_all(depth, ops, emit);
        let op = match opcode {
            OP_TRUE => Op::PushByte(1),
            OP_FALSE => Op::PushByte(0),
            OP_PUSH_BYTE => Op::PushByte(self.read_byte(opcode)?),
            OP_PUSH_U32 => {
                let bytes = self.read_exact(4, opcode)?;
                Op::PushU32(u32::from_le_bytes(bytes.try_into().unwrap()))
            }
            OP_PUSH_BYTES => {
                let len = self.read_byte(opcode)? as usize;
                Op::PushBytes(self.read_exact(len, opcode)?)
            }
            OP_SPLIT => Op::Split(self.read_byte(opcode)?),
            OP_CHECKMULTISIG => {
                let bytes = self.read_exact(2, opcode)?;
                Op::CheckMultisig(bytes[0], bytes[1])
            }
            OP_CLONE => {
                let count = self.read_byte(opcode)? as usize;
                let depth = Self::nested_depth(depth)?;
                let operand = self.read_byte(opcode)?;
                let start = ops.len();
                // Validate the operand even when it expands to zero operations.
                self.scan_op(operand, depth, ops, emit && count != 0)?;
                let end = ops.len();
                if start == end {
                    return Ok(());
                }
                let expanded = start + (end - start) * count;
                Self::check_limit(expanded)?;
                ops.reserve(expanded - end);
                if end == start + 1 {
                    let op = ops[start];
                    ops.resize(expanded, op);
                } else {
                    for _ in 1..count {
                        for index in start..end {
                            let op = ops[index];
                            ops.push(op);
                        }
                    }
                }
                return Ok(());
            }
            OP_PRAGMA => {
                let depth = Self::nested_depth(depth)?;
                let end = self
                    .bytes
                    .iter()
                    .position(|&byte| byte == OP_ENDPRAGMA)
                    .ok_or(DecodeError::UnterminatedMacro)?;
                let (body, rest) = self.bytes.split_at(end);
                self.bytes = &rest[1..];
                return Scanner { bytes: body }.scan_all(depth, ops, emit);
            }
            OP_ENDPRAGMA => return Err(DecodeError::UnexpectedMacroEnd),
            OP_VERIFY => return expand(&[OP_FALSE, OP_EQUAL, OP_IF, OP_ERR, OP_ENDIF]),
            OP_VERIFYSIG => {
                return expand(&[OP_PUSH_SIG, OP_SWAP, OP_PUSH_PK, OP_CHECKSIG, OP_VERIFY]);
            }
            OP_LOCK_VERSION => {
                return expand(&[OP_OUT_VERSION, OP_SELF_VERSION, OP_EQUAL, OP_VERIFY]);
            }
            other => Op::try_from(other).map_err(|_| DecodeError::UnknownOpcode(other))?,
        };
        if emit {
            Self::check_limit(ops.len() + 1)?;
            ops.push(op);
        }
        Ok(())
    }

    fn check_limit(expanded_len: usize) -> Result<(), DecodeError> {
        if expanded_len > MAX_EXPANDED_OPS {
            return Err(DecodeError::OperationLimitExceeded {
                max: MAX_EXPANDED_OPS,
            });
        }
        Ok(())
    }

    fn nested_depth(depth: usize) -> Result<usize, DecodeError> {
        if depth == MAX_MACRO_DEPTH {
            return Err(DecodeError::MacroDepthExceeded {
                max: MAX_MACRO_DEPTH,
            });
        }
        Ok(depth + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::{check_sig_script, p2pkh, p2wsh};

    fn scan(bytes: &[u8]) -> Vec<Op<'_>> {
        decode(bytes).unwrap().into_vec()
    }

    #[test]
    fn scan_push_u32() {
        let bytes = [OP_PUSH_U32, 0x78, 0x56, 0x34, 0x12]; // 0x12345678 little-endian
        assert_eq!(scan(&bytes), vec![Op::PushU32(0x12345678)]);
    }

    #[test]
    fn scan_push_byte() {
        let bytes = [OP_PUSH_BYTE, 0x42]; // Push the byte 0x42
        assert_eq!(scan(&bytes), vec![Op::PushByte(0x42)]);
    }

    #[test]
    fn scan_sequence_with_out_ops() {
        let bytes = [
            OP_TRUE,
            OP_PUSH_U32,
            1,
            0,
            0,
            0,
            OP_PUSH_SUPPLY,
            OP_PUSH_HEIGHT,
            OP_FALSE,
            OP_PUSH_BYTE,
            0x01,
            OP_OUT_AMT,
            OP_PUSH_BYTE,
            0x02,
            OP_OUT_DATA,
            OP_PUSH_BYTE,
            0x03,
            OP_OUT_COMM,
            OP_SIGHASH_ALL,
            OP_SPLIT,
            1,
            OP_PUSH_BYTES,
            3,
            0xAA,
            0xBB,
            0xCC,
        ];

        let collected = scan(&bytes);
        assert_eq!(
            collected,
            vec![
                Op::PushByte(1),
                Op::PushU32(1),
                Op::Supply,
                Op::Height,
                Op::PushByte(0),
                Op::PushByte(1),
                Op::OutAmt,
                Op::PushByte(2),
                Op::OutData,
                Op::PushByte(3),
                Op::OutComm,
                Op::SighashAll,
                Op::Split(1),
                Op::PushBytes(&[0xAA, 0xBB, 0xCC])
            ]
        );
    }

    #[test]
    fn scan_self_version() {
        assert_eq!(scan(&[OP_SELF_VERSION]), vec![Op::SelfVersion]);
    }

    #[test]
    fn scan_out_version() {
        assert_eq!(scan(&[OP_OUT_VERSION]), vec![Op::OutVersion]);
    }

    #[test]
    fn scan_lock_version() {
        assert_eq!(
            scan(&[OP_LOCK_VERSION]),
            vec![
                Op::OutVersion,
                Op::SelfVersion,
                Op::Equal,
                Op::PushByte(0),
                Op::Equal,
                Op::If,
                Op::Err,
                Op::EndIf,
            ]
        );
    }

    #[test]
    fn clean_end_of_input_ends_the_script() {
        assert_eq!(scan(&[]), Vec::new());
    }

    #[test]
    fn eof_in_payload_returns_error() {
        let bytes = [OP_PUSH_U32, 1, 2]; // incomplete 4-byte payload
        assert_eq!(
            decode(&bytes),
            Err(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_U32
            })
        );
    }

    #[test]
    fn truncated_push_byte_is_a_decode_error() {
        assert_eq!(
            decode(&[OP_PUSH_BYTE]),
            Err(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_BYTE
            })
        );
    }

    #[test]
    fn truncated_split_is_a_decode_error() {
        assert_eq!(
            decode(&[OP_SPLIT]),
            Err(DecodeError::TruncatedImmediate { opcode: OP_SPLIT })
        );
    }

    #[test]
    fn truncated_push_bytes_length_is_a_decode_error() {
        assert_eq!(
            decode(&[OP_PUSH_BYTES]),
            Err(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_BYTES
            })
        );
    }

    #[test]
    fn truncated_push_bytes_payload_is_a_decode_error() {
        assert_eq!(
            decode(&[OP_PUSH_BYTES, 3, 0xAA]),
            Err(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_BYTES
            })
        );
    }

    #[test]
    fn truncated_clone_count_is_a_decode_error() {
        assert_eq!(
            decode(&[OP_CLONE]),
            Err(DecodeError::TruncatedImmediate { opcode: OP_CLONE })
        );
    }

    #[test]
    fn truncated_clone_operand_is_a_decode_error() {
        assert_eq!(
            decode(&[OP_CLONE, 2]),
            Err(DecodeError::TruncatedImmediate { opcode: OP_CLONE })
        );
    }

    #[test]
    fn unexpected_endpragma_is_a_decode_error() {
        assert_eq!(
            decode(&[OP_ENDPRAGMA]),
            Err(DecodeError::UnexpectedMacroEnd)
        );
    }

    #[test]
    fn unknown_opcode_fails_scan() {
        assert_eq!(
            decode(&[OP_TRUE, 0x99, OP_TRUE]),
            Err(DecodeError::UnknownOpcode(0x99))
        );
    }

    #[test]
    fn unknown_opcode_in_macro_fails_scan() {
        assert_eq!(
            decode(&[OP_CLONE, 2, 0x99u8]),
            Err(DecodeError::UnknownOpcode(0x99))
        );
    }

    #[test]
    fn scan_clone_macro_simple() {
        assert_eq!(
            scan(&[OP_CLONE, 3, OP_TRUE]),
            vec![Op::PushByte(1), Op::PushByte(1), Op::PushByte(1)]
        );
    }

    #[test]
    fn scan_clone_macro_with_payload_op() {
        assert_eq!(
            scan(&[OP_CLONE, 2, OP_PUSH_BYTE, 0x42]),
            vec![Op::PushByte(0x42), Op::PushByte(0x42)]
        );
    }

    #[test]
    fn scan_clone_macro_in_sequence() {
        assert_eq!(
            scan(&[OP_TRUE, OP_CLONE, 2, OP_FALSE, OP_TRUE]),
            vec![
                Op::PushByte(1),
                Op::PushByte(0),
                Op::PushByte(0),
                Op::PushByte(1),
            ]
        );
    }

    #[test]
    fn scan_verifysig_macro() {
        assert_eq!(
            scan(&[OP_VERIFYSIG]),
            vec![
                Op::PushSig,
                Op::Swap,
                Op::PushPk,
                Op::CheckSig,
                Op::PushByte(0),
                Op::Equal,
                Op::If,
                Op::Err,
                Op::EndIf,
            ]
        );
    }

    #[test]
    fn scan_verifysig_macro_in_sequence() {
        assert_eq!(
            scan(&[OP_TRUE, OP_VERIFYSIG, OP_FALSE]),
            vec![
                Op::PushByte(1),
                Op::PushSig,
                Op::Swap,
                Op::PushPk,
                Op::CheckSig,
                Op::PushByte(0),
                Op::Equal,
                Op::If,
                Op::Err,
                Op::EndIf,
                Op::PushByte(0),
            ]
        );
    }

    #[test]
    fn scan_pragma_sequence_macro() {
        assert_eq!(
            scan(&[OP_PRAGMA, OP_TRUE, OP_FALSE, OP_ENDPRAGMA]),
            vec![Op::PushByte(1), Op::PushByte(0)]
        );
    }

    #[test]
    fn scan_pragma_sequence_macro_in_sequence() {
        let bytes = [
            OP_TRUE,
            OP_PRAGMA,
            OP_PUSH_BYTE,
            0x2A,
            OP_ENDPRAGMA,
            OP_FALSE,
        ];
        assert_eq!(
            scan(&bytes),
            vec![Op::PushByte(1), Op::PushByte(0x2A), Op::PushByte(0)]
        );
    }

    #[test]
    fn scan_clone_macro_with_pragma() {
        assert_eq!(
            scan(&[OP_CLONE, 2, OP_PRAGMA, OP_TRUE, OP_FALSE, OP_ENDPRAGMA]),
            vec![
                Op::PushByte(1),
                Op::PushByte(0),
                Op::PushByte(1),
                Op::PushByte(0),
            ]
        );
    }

    #[test]
    fn zero_repetition_still_decodes_the_pragma_operand() {
        assert_eq!(
            decode(&[OP_CLONE, 0, OP_PRAGMA, OP_PUSH_U32, 1, OP_ENDPRAGMA]),
            Err(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_U32
            })
        );
    }

    #[test]
    fn deeply_cloned_empty_expansion_finishes() {
        let mut bytes = [OP_CLONE, 255].repeat(MAX_MACRO_DEPTH - 1);
        bytes.extend_from_slice(&[OP_CLONE, 0, OP_TRUE, OP_TRUE]);
        assert_eq!(scan(&bytes), vec![Op::PushByte(1)]);
    }

    #[test]
    fn scan_pragma_without_end_returns_error() {
        assert_eq!(
            decode(&[OP_PRAGMA, OP_TRUE]),
            Err(DecodeError::UnterminatedMacro)
        );
    }

    #[test]
    fn scan_checkmultisig_immediates() {
        assert_eq!(
            scan(&[OP_SIGHASH_ALL, OP_CHECKMULTISIG, 2, 3, OP_RETURN]),
            vec![Op::SighashAll, Op::CheckMultisig(2, 3), Op::Return]
        );
    }

    #[test]
    fn truncated_checkmultisig_missing_n_is_a_decode_error() {
        assert_eq!(
            decode(&[OP_CHECKMULTISIG, 2]),
            Err(DecodeError::TruncatedImmediate {
                opcode: OP_CHECKMULTISIG
            })
        );
    }

    #[test]
    fn truncated_checkmultisig_missing_m_and_n_is_a_decode_error() {
        assert_eq!(
            decode(&[OP_CHECKMULTISIG]),
            Err(DecodeError::TruncatedImmediate {
                opcode: OP_CHECKMULTISIG
            })
        );
    }

    #[test]
    fn macro_depth_at_the_limit_is_accepted() {
        let mut bytes = vec![OP_TRUE];
        for _ in 0..MAX_MACRO_DEPTH {
            bytes.splice(0..0, [OP_CLONE, 1]);
        }
        assert_eq!(scan(&bytes), vec![Op::PushByte(1)]);
    }

    #[test]
    fn macro_depth_above_the_limit_is_rejected() {
        let mut bytes = vec![OP_TRUE];
        for _ in 0..=MAX_MACRO_DEPTH {
            bytes.splice(0..0, [OP_CLONE, 1]);
        }
        assert_eq!(
            decode(&bytes),
            Err(DecodeError::MacroDepthExceeded {
                max: MAX_MACRO_DEPTH
            })
        );
    }

    #[test]
    fn standard_scripts_fit_the_expansion_budget() {
        for script in [p2pkh(), p2wsh(), check_sig_script()] {
            assert!(
                scan(script).len() <= MAX_EXPANDED_OPS,
                "standard script should fit the expansion budget"
            );
        }
    }
}
