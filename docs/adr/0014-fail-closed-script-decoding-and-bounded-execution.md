# Fail closed on truncated Scripts and bound VM execution

## Status

accepted

## Context

The scanner treated end-of-input and an incomplete immediate as the same state.
A Script ending in `OP_PUSH_U32` with three of its four bytes could therefore
reach a successful end-of-script. A lazy scan also stopped at `OP_RETURN`, so
bytes after it could go unchecked. [Issue #66](https://github.com/snakedye/helm/issues/66)

The Block size limit counts encoded bytes. `OP_CLONE` can repeat an expression
and a pragma expands its body inline. Recursive VM execution used one native
stack frame for each executed Opcode. [Issue #63](https://github.com/snakedye/helm/issues/63)

## Decision

- Decode the full Script into a list of expanded Opcodes before execution. Count
  every expanded Opcode, including those in skipped branches and after
  `OP_RETURN`. A Script may contain up to **1,048 expanded operations**
  (`MAX_EXPANDED_OPS`).
- Limit Macro nesting to **32** (`MAX_MACRO_DEPTH`). `OP_CLONE` operands and
  pragma bodies each add one level. A zero-count clone contributes zero
  operations and its operand still undergoes decoding and depth validation.
- Return a structured `DecodeError` for a truncated immediate, unknown Opcode,
  unterminated pragma body, misplaced `OP_ENDPRAGMA`, or exceeded limit.
  `ExecError::decode_error()` exposes the cause. For Script Outputs and Witness
  Outputs, `Transaction::verify` returns `TransactionError::Execution`.
- Execute the decoded Opcodes iteratively. Keep stack snapshots in indexed
  storage for the duration of the run so `OP_CAT` values retain the source
  stack used by `OP_EQUAL`. Materialize concatenated bytes within the existing
  1,024-byte limit.

## Consequences

- The rules take effect immediately in upgraded nodes, with no activation
  height. Upgrading validators requires coordination because the operation
  ceiling and rejection of malformed bytecode change which Scripts can spend.
- The 1,048-operation ceiling replaces the 48-operation ceiling chosen for
  recursive execution. Standard single-key and Witness Scripts and tested
  multisig spends fit within the new limit.
