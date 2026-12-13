# Represent the full output count in Scripts

`OP_OUT_COUNT` pushes a `U32`, so a Transaction with 256 Outputs reports 256
instead of truncating to zero. Integer equality compares by numeric value so
existing byte-sized comparisons keep working.

## Status

accepted

## Context

A Transaction may carry up to 256 Outputs. `OP_OUT_COUNT` pushed the count in a
`U8`, so 256 became 0 and a Script checking the Output count could not
distinguish a full Transaction from an empty one. [Issue #70](https://github.com/snakedye/helm/issues/70)

The output index is a `U8`, so 255 is the largest addressable Output. The count
still needs to represent 256.

## Decision

- `OP_OUT_COUNT` pushes a `U32`.
- `OP_EQUAL` compares two integer stack values numerically across `U8`, `U32`,
  and `U64` widths. Byte values still compare by exact bytes, and a byte value
  never equals an integer value.
- A Script that compares the count with `OP_PUSH_BYTE` continues to match the
  same number; a Script that needs 256 uses `OP_PUSH_U32`.
- The existing `OP_GREATER` behaviour already converts integer operands to
  `u64`, so count guards such as `OP_OUT_COUNT OP_PUSH_BYTE 1 OP_GREATER` keep
  their meaning.

## Consequences

- **Consensus-visible.** A Script can now observe 256. The widened equality
  also makes `U8(1)` and `U32(1)` compare equal under `OP_EQUAL`.
- **Coordinated upgrade.** The change applies in place with no activation
  height, following the repository's convention for consensus corrections.
- **Coverage.** Validation tests exercise zero, 255, and 256 Outputs, a
  mismatched count, and a count compared with a byte-sized immediate.
