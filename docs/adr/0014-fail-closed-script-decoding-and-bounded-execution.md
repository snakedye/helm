# Fail closed on truncated Scripts and bound VM execution

A Script is scanned completely and within a fixed budget before any opcode
executes. Truncated instructions and malformed macros are decoding errors. The
scanner, macro expansion, and the linked-list stack stay as they are, so
ordinary execution performs no per-operation allocation.

## Status

accepted

## Context

The scanner treated end-of-input and an incomplete immediate as the same state.
A Script ending in `OP_PUSH_U32` with three of its four bytes could therefore
reach a successful end-of-script. Unknown opcodes already failed, but the other
malformed forms did not share that path. A lazy scan also stopped at
`OP_RETURN`, so bytes after it were never checked. [Issue #66](https://github.com/snakedye/helm/issues/66)

Macros make encoded size a poor proxy for execution cost: `OP_CLONE` can repeat
an expression, and a pragma body is expanded inline. The linked-list `Stack`
also makes execution recursive, with one native frame per opcode. [Issue #63](https://github.com/snakedye/helm/issues/63)

The Block size limit counts encoded bytes, so it bounds neither concern.

## Decision

- Keep `Scanner` as a lazy `Iterator<Item = Expr>` and keep `Expr::Iter`
  expanding macros only as the VM pulls operations. No intermediate operation
  list is allocated.
- Before execution, run an iterative counting pass over the whole lazy
  expansion. It rejects decoding errors anywhere in the Script, including after
  `OP_RETURN` and inside a branch execution would skip.
- Limit a single VM run to **48 expanded operations** (`MAX_EXPANDED_OPS`).
  Every expanded operation counts, whether or not it performs a signature
  check.
- Limit macro nesting to **32** (`MAX_MACRO_DEPTH`). `OP_CLONE` operands and
  pragma bodies each add one level.
- Return `DecodeError` for a truncated immediate, an unknown opcode, an
  unterminated pragma body, a misplaced `OP_ENDPRAGMA`, and either exceeded
  limit. The scanner carries it through the lazy stream as `Op::DecodeError`;
  `ExecError` exposes it as `ExecErrorKind::Decode`.
- `Transaction::verify` returns `TransactionError::Execution` for every such
  malformed Script Output or Witness Output. A clean end-of-input is still a
  successful scan.
- Keep the linked-list `Stack` and its borrow-based `Stream` value. Execution
  remains recursive within the 48-operation budget, which keeps it inside a
  normal thread stack without adding an execution-thread dependency.

Standard single-key (`p2pkh`, 22 operations), Witness (`p2wsh`, 12), signature
checking (10), and the tested multisig policies fit inside 48 operations. The
boundary test executes a full-budget Script without exhausting the caller's
stack.

## Consequences

- **Consensus tightening.** A Script that previously ended in an incomplete
  instruction now fails validation. Unknown and truncated instructions are
  rejected even in a branch execution would not take or after `OP_RETURN`.
  These are coordinated-upgrade changes with no activation height.
- **Lower operation ceiling.** The parent hardening specification suggested
  1,024 expanded operations for the witness-size analogy. Recursive execution
  on the zero-allocation linked stack overflows a 2 MB thread at roughly 80
  operations, so this decision sets the consensus limit to 48. Scripts between
  49 and 1,024 operations that were previously accepted are now rejected. This
  is a deliberate consensus change to preserve the existing allocation model.
- **Bounded work.** The counting pass pulls at most 49 operations before it
  stops, and macro nesting is capped at 32.
- **Allocation model preserved.** Scanning remains lazy, `OP_CAT` still streams
  over existing stack nodes, and no execution thread or owned operation list is
  introduced.
- **Diagnostics.** The failing opcode or byte position is available through
  `ExecError::decode_error()` and `DecodeError`.
