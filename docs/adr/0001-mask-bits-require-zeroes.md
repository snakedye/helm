# Mask bits require zeroes in the mining solution

HELM's whitepaper originally stated the proof-of-work check as `hash(H(B_{n-1}), pk, nonce) ∧ M = M`, which would require every bit set in the mask to be set in the solution. The implementation does the opposite: `matches_mask` accepts a candidate when `(candidate & mask) == 0`, so a set mask bit constrains the corresponding solution bit to zero. We adopt the implementation as normative and have corrected the whitepaper. A mask is a *bit-clearance* mask, not a target.

## Status

accepted

## Considered options

- **Change the code to match the whitepaper.** Rejected: the code defines the live consensus rules, `mask_difficulty` and the reward curve only count constrained bits (so rewards are unaffected by polarity), and the existing tests explicitly assert the zero-bit convention.
- **Correct the whitepaper.** Done. Its equation now reads `hash(...) & M = 0` and it states that set mask bits require zero bits in the solution.

## Consequences

- An implementation written against the pre-correction whitepaper equation would reject every HELM block.
- Conversely, a mask with `n` set bits still means difficulty `n`; only the direction of the constraint changes.
- Any future protocol text, SDK, or hardware miner must describe masks as constraints that force zero bits, not as targets that force one bits.
