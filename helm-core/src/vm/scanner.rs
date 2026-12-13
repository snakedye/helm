/*! Scanner for VM bytecode

`Scanner` is an iterator over a byte slice (`&[u8]`) that yields fully-decoded
`Op` instances from `op.rs`. It consumes any payload bytes that follow opcodes
that require them (e.g. `OP_PUSH_BYTE`, `OP_PUSH_U32`).

Macros stay lazy: `Expr::Iter` expands them only as the VM pulls operations, so
a normal Script allocates no intermediate operation list. Malformed input
produces an `Op::DecodeError` instead of ending the Script successfully.
*/

use crate::vm::{
    DecodeError, MAX_MACRO_DEPTH,
    macros::Expr,
    op::{OP_ENDIF, OP_EQUAL, OP_ERR, OP_FALSE, OP_IF, OP_TRUE},
};

use super::op::{
    OP_CHECKMULTISIG, OP_CHECKSIG, OP_CLONE, OP_ENDPRAGMA, OP_LOCK_VERSION, OP_OUT_AMT,
    OP_OUT_COMM, OP_OUT_DATA, OP_OUT_VERSION, OP_PRAGMA, OP_PUSH_BYTE, OP_PUSH_BYTES, OP_PUSH_PK,
    OP_PUSH_SIG, OP_PUSH_U32, OP_SELF_VERSION, OP_SPLIT, OP_SWAP, OP_VERIFY, OP_VERIFYSIG, Op,
};

#[derive(Clone, Copy, PartialEq)]
/// An iterator that reads opcodes (and their payloads) from a byte slice.
pub struct Scanner<'a> {
    bytes: &'a [u8],
    depth: usize,
}

impl<'a> Scanner<'a> {
    /// Create a new scanner over the provided byte slice.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self::with_depth(bytes, 0)
    }

    fn with_depth(bytes: &'a [u8], depth: usize) -> Self {
        Scanner { bytes, depth }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let (b, rest) = self.bytes.split_first()?;
        self.bytes = rest;
        Some(*b)
    }

    fn read_exact(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.bytes.len() < n {
            return None;
        }
        let (head, tail) = self.bytes.split_at(n);
        self.bytes = tail;
        Some(head)
    }

    fn read_u32_le(&mut self) -> Option<u32> {
        let bytes: [u8; 4] = self.read_exact(4)?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    /// Fail decoding: yield `Op::DecodeError` and drop the remaining bytes, so
    /// that nothing after the offending instruction is ever executed.
    fn fail(&mut self, error: DecodeError) -> Option<Expr<'a>> {
        self.bytes = &[];
        Some(Op::DecodeError(error).into())
    }

    fn truncated(&mut self, opcode: u8) -> Option<Expr<'a>> {
        self.fail(DecodeError::TruncatedImmediate { opcode })
    }

    fn nested_depth(&self) -> Option<usize> {
        let depth = self.depth.checked_add(1)?;
        (depth <= MAX_MACRO_DEPTH).then_some(depth)
    }

    fn depth_error(&mut self) -> Option<Expr<'a>> {
        self.fail(DecodeError::MacroDepthExceeded {
            max: MAX_MACRO_DEPTH,
        })
    }

    fn read_pragma_body(&mut self) -> Option<&'a [u8]> {
        let end = self.bytes.iter().position(|b| *b == OP_ENDPRAGMA)?;
        let (body, rest) = self.bytes.split_at(end);
        self.bytes = rest.split_first()?.1;
        Some(body)
    }
}

impl<'a> std::fmt::Debug for Scanner<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.into_iter()).finish()
    }
}

impl<'a> Iterator for Scanner<'a> {
    type Item = Expr<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        // Read next byte (opcode)
        let b = self.read_u8()?;

        // Handle opcodes that carry payloads first, so we can consume payload
        // bytes and return fully-formed `Op` variants.
        match b {
            OP_TRUE => Some(Op::PushByte(1).into()),
            OP_FALSE => Some(Op::PushByte(0).into()),
            OP_CLONE => {
                let Some(count) = self.read_u8() else {
                    return self.truncated(OP_CLONE);
                };
                let Some(depth) = self.nested_depth() else {
                    return self.depth_error();
                };
                let saved = self.depth;
                self.depth = depth;
                let expression = self.next();
                self.depth = saved;
                let Some(expression) = expression else {
                    return self.truncated(OP_CLONE);
                };
                // A malformed operand stays a decoding failure even when the
                // clone count is zero.
                if let Expr::Op(Some(Op::DecodeError(error))) = &expression {
                    return self.fail(*error);
                }
                Some(Expr::iter(
                    std::iter::repeat_n(expression, count as usize).flatten(),
                ))
            }

            OP_PUSH_U32 => match self.read_u32_le() {
                Some(v) => Some(Op::PushU32(v).into()),
                None => self.truncated(OP_PUSH_U32),
            },
            OP_PUSH_BYTE => match self.read_u8() {
                Some(v) => Some(Op::PushByte(v).into()),
                None => self.truncated(OP_PUSH_BYTE),
            },
            OP_OUT_AMT => Some(Op::OutAmt.into()),
            OP_OUT_DATA => Some(Op::OutData.into()),
            OP_OUT_COMM => Some(Op::OutComm.into()),
            OP_SPLIT => match self.read_u8() {
                Some(v) => Some(Op::Split(v).into()),
                None => self.truncated(OP_SPLIT),
            },
            OP_CHECKMULTISIG => match (self.read_u8(), self.read_u8()) {
                (Some(m), Some(n)) => Some(Op::CheckMultisig(m, n).into()),
                _ => self.truncated(OP_CHECKMULTISIG),
            },
            OP_PUSH_BYTES => match self.read_u8() {
                Some(n) => match self.read_exact(n as usize) {
                    Some(slice) => Some(Op::PushBytes(slice).into()),
                    None => self.truncated(OP_PUSH_BYTES),
                },
                None => self.truncated(OP_PUSH_BYTES),
            },
            OP_VERIFYSIG => Some(Expr::iter(
                Scanner::new(&[OP_PUSH_SIG, OP_SWAP, OP_PUSH_PK, OP_CHECKSIG, OP_VERIFY]).flatten(),
            )),
            OP_VERIFY => Some(Expr::iter(
                Scanner::new(&[OP_FALSE, OP_EQUAL, OP_IF, OP_ERR, OP_ENDIF]).flatten(),
            )),
            OP_LOCK_VERSION => Some(Expr::iter(
                Scanner::new(&[OP_OUT_VERSION, OP_SELF_VERSION, OP_EQUAL, OP_VERIFY]).flatten(),
            )),
            OP_PRAGMA => {
                let Some(depth) = self.nested_depth() else {
                    return self.depth_error();
                };
                match self.read_pragma_body() {
                    Some(body) => Some(Expr::iter(Scanner::with_depth(body, depth).flatten())),
                    None => self.fail(DecodeError::UnterminatedMacro),
                }
            }
            OP_ENDPRAGMA => self.fail(DecodeError::UnexpectedMacroEnd),
            other => match Op::try_from(other) {
                Ok(op) => Some(Expr::from(op)),
                Err(_) => self.fail(DecodeError::UnknownOpcode(other)),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::op::r#const::*;
    use super::*;
    use crate::vm::{MAX_EXPANDED_OPS, check_sig_script, p2pkh, p2wsh};

    fn scan(bytes: &[u8]) -> Vec<Op<'_>> {
        Scanner::new(bytes).flatten().collect()
    }

    fn decode_error<'a>(error: DecodeError) -> Vec<Op<'a>> {
        vec![Op::DecodeError(error)]
    }

    #[test]
    fn scan_push_u32() {
        let bytes = [OP_PUSH_U32, 0x78, 0x56, 0x34, 0x12]; // 0x12345678 little-endian
        let mut s = Scanner::new(&bytes);
        let got = s.next().unwrap();
        assert_eq!(Op::PushU32(0x12345678), got.try_into().unwrap());
        assert!(s.next().is_none());
    }

    #[test]
    fn scan_push_byte() {
        let bytes = [OP_PUSH_BYTE, 0x42]; // Push the byte 0x42
        let mut s = Scanner::new(&bytes);
        let got = s.next().unwrap();
        assert_eq!(Op::PushByte(0x42), got.try_into().unwrap());
        assert!(s.next().is_none());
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

        let collected: Vec<Op> = Scanner::new(&bytes).flatten().collect();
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
        let mut s = Scanner::new(&bytes);
        let mut expression = s
            .next()
            .expect("truncated immediate should decode to an error");
        let collected: Vec<Op> = expression.by_ref().collect();
        assert_eq!(
            collected,
            decode_error(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_U32
            })
        );
        // after an error, iterator should continue from end (no more bytes)
        assert!(s.next().is_none());
    }

    #[test]
    fn truncated_push_byte_is_a_decode_error() {
        assert_eq!(
            scan(&[OP_PUSH_BYTE]),
            decode_error(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_BYTE
            })
        );
    }

    #[test]
    fn truncated_split_is_a_decode_error() {
        assert_eq!(
            scan(&[OP_SPLIT]),
            decode_error(DecodeError::TruncatedImmediate { opcode: OP_SPLIT })
        );
    }

    #[test]
    fn truncated_push_bytes_length_is_a_decode_error() {
        assert_eq!(
            scan(&[OP_PUSH_BYTES]),
            decode_error(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_BYTES
            })
        );
    }

    #[test]
    fn truncated_push_bytes_payload_is_a_decode_error() {
        assert_eq!(
            scan(&[OP_PUSH_BYTES, 3, 0xAA]),
            decode_error(DecodeError::TruncatedImmediate {
                opcode: OP_PUSH_BYTES
            })
        );
    }

    #[test]
    fn truncated_clone_count_is_a_decode_error() {
        assert_eq!(
            scan(&[OP_CLONE]),
            decode_error(DecodeError::TruncatedImmediate { opcode: OP_CLONE })
        );
    }

    #[test]
    fn truncated_clone_operand_is_a_decode_error() {
        assert_eq!(
            scan(&[OP_CLONE, 2]),
            decode_error(DecodeError::TruncatedImmediate { opcode: OP_CLONE })
        );
    }

    #[test]
    fn unexpected_endpragma_is_a_decode_error() {
        assert_eq!(
            scan(&[OP_ENDPRAGMA]),
            decode_error(DecodeError::UnexpectedMacroEnd)
        );
    }

    #[test]
    fn unknown_opcode_fails_scan() {
        // An unknown byte fails the script and drops everything after it.
        assert_eq!(
            scan(&[OP_TRUE, 0x99u8, OP_TRUE]),
            vec![
                Op::PushByte(1),
                Op::DecodeError(DecodeError::UnknownOpcode(0x99))
            ]
        );
    }

    #[test]
    fn unknown_opcode_in_macro_fails_scan() {
        assert_eq!(
            scan(&[OP_CLONE, 2, 0x99u8]),
            decode_error(DecodeError::UnknownOpcode(0x99))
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
    fn scan_pragma_without_end_returns_error() {
        assert_eq!(
            scan(&[OP_PRAGMA, OP_TRUE]),
            decode_error(DecodeError::UnterminatedMacro)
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
            scan(&[OP_CHECKMULTISIG, 2]),
            decode_error(DecodeError::TruncatedImmediate {
                opcode: OP_CHECKMULTISIG
            })
        );
    }

    #[test]
    fn truncated_checkmultisig_missing_m_and_n_is_a_decode_error() {
        assert_eq!(
            scan(&[OP_CHECKMULTISIG]),
            decode_error(DecodeError::TruncatedImmediate {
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
            scan(&bytes),
            decode_error(DecodeError::MacroDepthExceeded {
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
