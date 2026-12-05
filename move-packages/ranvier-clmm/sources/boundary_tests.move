// SPDX-License-Identifier: AGPL-3.0-or-later
#[test_only]
module flowx_clmm::boundary_tests {
    use flowx_clmm::math_u256;
    use flowx_clmm::sqrt_price_math;
    use flowx_clmm::tick_math;
    use flowx_clmm::i32;

    #[test]
    fun checked_shift_boundary() {
        let boundary = 1u256 << 192;
        let (value, overflow) = math_u256::checked_shlw(boundary - 1);
        assert!(!overflow && value == ((boundary - 1) << 64), 0);
        let (value, overflow) = math_u256::checked_shlw(boundary);
        assert!(overflow && value == 0, 1);
        let (_, overflow) = math_u256::checked_shlw(boundary + 1);
        assert!(overflow, 2);
    }

    #[test]
    #[expected_failure(abort_code = 0, location = flowx_clmm::sqrt_price_math)]
    fun amount_x_product_overflow() {
        sqrt_price_math::get_amount_x_delta(tick_math::min_sqrt_price(), tick_math::max_sqrt_price(), 0xffffffffffffffffffffffffffffffff, true);
    }

    #[test]
    #[expected_failure(abort_code = 0, location = flowx_clmm::sqrt_price_math)]
    fun next_price_product_overflow() {
        sqrt_price_math::get_next_sqrt_price_from_amount_x_rouding_up(tick_math::max_sqrt_price(), 0xffffffffffffffffffffffffffffffff, 1, true);
    }

    #[test]
    fun tick_bounds() {
        assert!(tick_math::get_sqrt_price_at_tick(i32::neg_from(443636)) == 4295048016, 0);
        assert!(tick_math::get_sqrt_price_at_tick(i32::from(443636)) == 79226673515401279992447579061, 1);
    }
}
