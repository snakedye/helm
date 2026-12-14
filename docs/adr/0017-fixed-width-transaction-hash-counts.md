# Encode Transaction Hash counts as fixed-width integers

`Transaction::hash` encodes the Input and Output counts as eight-byte
big-endian `u64` values, matching the existing 64-bit encoding.

## Status

accepted

## Context

The counts used Rust's pointer-sized `usize::to_be_bytes`, so each field was
four bytes on 32-bit targets and eight bytes on 64-bit targets. The same
Transaction could therefore have different Transaction Hashes, Output IDs, and
Merkle commitments across architectures. [Issue #64](https://github.com/snakedye/helm/issues/64)

## Decision

- Cast each count to `u64` and encode its big-endian bytes, always eight bytes.
- Pin the encoding with literal Transaction Hash fixtures for a funding
  Transaction and a spending Transaction, independent of host architecture.

## Consequences

- **64-bit hashes unchanged.** Existing 64-bit Transaction Hashes, Output IDs,
  and Merkle commitments remain valid.
- **32-bit corrected.** A 32-bit node now derives the same Transaction Hash as a
  64-bit node. This is consensus-visible and applies without an activation
  height.
- **Fixtures catch width regressions.** The literal hashes fail if either count
  returns to pointer-width encoding on any target.
