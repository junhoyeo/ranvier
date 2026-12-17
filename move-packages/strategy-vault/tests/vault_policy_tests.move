// SPDX-License-Identifier: AGPL-3.0-or-later
module strategy::vault_policy_tests {
    use strategy::vault;

    #[test]
    fun reference_price_floor_is_ceiled() {
        // 100 tUSDC (100_000_000 micro units) at 80,000 USDC/BTC is
        // 125,000 sats gross. A 50 bps policy floor is exactly 124,375 sats.
        assert!(vault::min_output(100_000_000, 50) == 124_375, 1);
        // A fractional sat must be rounded up, never down.
        assert!(vault::min_output(1, 0) == 1, 2);
    }

    #[test]
    fun maximum_slippage_can_zero_floor_but_not_underflow() {
        assert!(vault::min_output(100_000_000, 10_000) == 0, 3);
    }

    #[test]
    #[expected_failure(abort_code = 11, location = strategy::vault)]
    fun slippage_above_bps_denominator_is_rejected() {
        vault::min_output(1, 10_001);
    }
}
