// SPDX-License-Identifier: AGPL-3.0-or-later
//! Policy-only receipt for the laboratory tUSDC -> tBTC strategy route.
//!
//! This guest proves arithmetic policy compliance for a supplied, canonical
//! receipt. It does *not* prove Move VM execution, transaction authenticity,
//! or a complete Aptos state transition. The 32-byte evidence digest is a
//! binding commitment supplied by the coordinator to its canonical signed
//! transaction, ledger pre/post roots, and execution output evidence.

#![no_main]

sp1_zkvm::entrypoint!(main);

const PUBLIC_BYTES: usize = 32 + 15 * 8;
const USDC_BASE_UNITS: u64 = 1_000_000;
const BTC_BASE_UNITS: u64 = 100_000_000;
const REFERENCE_USDC_PER_BTC: u64 = 80_000;
const BPS_DENOMINATOR: u64 = 10_000;
const MAX_SLIPPAGE_BPS: u64 = 500;

pub fn main() {
    let receipt = sp1_zkvm::io::read_vec();
    assert_eq!(receipt.len(), PUBLIC_BYTES, "invalid policy receipt length");
    validate(&receipt);
    sp1_zkvm::io::commit_slice(&receipt);
}

fn validate(receipt: &[u8]) {
    let pre_usdc = field(receipt, 0);
    let post_usdc = field(receipt, 1);
    let pre_btc = field(receipt, 2);
    let post_btc = field(receipt, 3);
    let pre_used = field(receipt, 4);
    let post_used = field(receipt, 5);
    let budget = field(receipt, 6);
    let cap = field(receipt, 7);
    let slippage_bps = field(receipt, 8);
    let expires_at = field(receipt, 9);
    let executed_at = field(receipt, 10);
    let pre_action_nonce = field(receipt, 11);
    let post_action_nonce = field(receipt, 12);
    let amount_in = field(receipt, 13);
    let amount_out = field(receipt, 14);

    assert!(amount_in > 0, "zero input is not an action");
    assert!(amount_out > 0, "zero output is not an accepted swap");
    assert!(
        slippage_bps <= MAX_SLIPPAGE_BPS,
        "slippage exceeds policy maximum"
    );
    assert!(executed_at < expires_at, "mandate expired");
    assert_eq!(amount_in % USDC_BASE_UNITS, 0, "input is not whole tUSDC");

    let spent_whole = amount_in / USDC_BASE_UNITS;
    assert!(cap > 0, "per-action cap is zero");
    assert!(cap <= budget, "per-action cap exceeds budget");
    assert!(spent_whole <= cap, "per-action cap exceeded");
    assert_eq!(
        post_used,
        pre_used.checked_add(spent_whole).expect("used overflow")
    );
    assert!(post_used <= budget, "mandate budget exceeded");
    assert_eq!(
        post_usdc,
        pre_usdc.checked_sub(amount_in).expect("insufficient tUSDC")
    );
    assert_eq!(
        post_btc,
        pre_btc.checked_add(amount_out).expect("tBTC overflow")
    );
    assert_eq!(
        post_action_nonce,
        pre_action_nonce.checked_add(1).expect("nonce overflow")
    );

    // ceil(amount_in * 1e8 * (10000 - bps) /
    //      (80000 * 1e6 * 10000)). All intermediate arithmetic is u128.
    let numerator = (amount_in as u128)
        .checked_mul(BTC_BASE_UNITS as u128)
        .expect("min_out overflow")
        .checked_mul((BPS_DENOMINATOR - slippage_bps) as u128)
        .expect("min_out overflow");
    let denominator = (REFERENCE_USDC_PER_BTC as u128)
        .checked_mul(USDC_BASE_UNITS as u128)
        .expect("min_out denominator overflow")
        .checked_mul(BPS_DENOMINATOR as u128)
        .expect("min_out denominator overflow");
    let min_out = numerator
        .checked_add(denominator - 1)
        .expect("min_out rounding overflow")
        / denominator;
    assert!((amount_out as u128) >= min_out, "slippage floor not met");
}

fn field(receipt: &[u8], index: usize) -> u64 {
    let start = 32 + index * 8;
    u64::from_be_bytes(
        receipt[start..start + 8]
            .try_into()
            .expect("fixed receipt field"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receipt(amount_out: u64) -> Vec<u8> {
        let mut bytes = vec![0x42; 32];
        for value in [
            200_000_000,
            100_000_000,
            0,
            amount_out,
            0,
            100,
            1_000,
            100,
            50,
            2_000,
            1_000,
            8,
            9,
            100_000_000,
            amount_out,
        ] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        bytes
    }

    #[test]
    fn accepts_the_documented_100_tusdc_fill() {
        validate(&receipt(124_375));
    }

    #[test]
    #[should_panic(expected = "slippage floor")]
    fn rejects_one_satoshi_below_the_floor() {
        validate(&receipt(124_374));
    }
}
