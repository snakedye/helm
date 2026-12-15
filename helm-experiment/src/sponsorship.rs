//! Version 2 sponsorship Script fixtures from #92 used by the experiment
//! controller (no consensus changes).

use helm_core::{Hash, Output, vm::op::r#const::*};

pub const EXACT_MASK_OFFER_AMOUNT: u64 = 7;
pub const POOL_BALANCE_OFFER_AMOUNT: u64 = 7;

/// Appendix B exact-Mask Script padded to 32 bytes.
pub fn exact_mask_script() -> Hash {
    let mut script = vec![
        OP_FALSE,
        OP_OUT_VERSION,
        OP_FALSE,
        OP_EQUAL,
        OP_VERIFY,
        OP_FALSE,
        OP_OUT_DATA,
        OP_SELF_COMM,
        OP_EQUAL,
        OP_VERIFY,
        OP_RETURN,
    ];
    script.resize(32, OP_FALSE);
    script.try_into().unwrap()
}

/// Pool-balance Script padded to 32 bytes.
pub fn pool_balance_script() -> Hash {
    let mut script = vec![
        OP_FALSE,
        OP_OUT_VERSION,
        OP_FALSE,
        OP_EQUAL,
        OP_VERIFY,
        OP_FALSE,
        OP_OUT_AMT,
        OP_SELF_COMM,
        OP_READ_U64,
        OP_EQUAL,
        OP_VERIFY,
        OP_RETURN,
    ];
    script.resize(32, OP_FALSE);
    script.try_into().unwrap()
}

pub fn pool_commitment(amount: u64) -> Hash {
    let mut commitment = [0u8; 32];
    commitment[..8].copy_from_slice(&amount.to_be_bytes());
    commitment
}

pub fn exact_offer(amount: u64, requested_mask: &Hash) -> Output {
    Output::new_v2_with_commitment(amount, &exact_mask_script(), requested_mask)
}

pub fn pool_offer(amount: u64, requested_pool: u64) -> Output {
    Output::new_v2_with_commitment(
        amount,
        &pool_balance_script(),
        &pool_commitment(requested_pool),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sponsorship_scripts_match_published_vectors() {
        assert_eq!(
            exact_mask_script(),
            [
                0x00, 0x28, 0x00, 0x62, 0x80, 0x00, 0x24, 0x22, 0x62, 0x80, 0x81, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
            ]
        );
        assert_eq!(
            pool_balance_script(),
            [
                0x00, 0x28, 0x00, 0x62, 0x80, 0x00, 0x23, 0x22, 0x76, 0x62, 0x80, 0x81, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
            ]
        );
        let mut expected_commitment = [0u8; 32];
        expected_commitment[..8].copy_from_slice(&950_000u64.to_be_bytes());
        assert_eq!(pool_commitment(950_000), expected_commitment);
    }
}
