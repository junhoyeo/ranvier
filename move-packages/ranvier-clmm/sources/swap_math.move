// SPDX-License-Identifier: MIT
// Adapted from FlowX clmm-contracts, revision 95441b22ca9d5d7420a6e527afcfc1a2639fcc39.
module flowx_clmm::swap_math {
    use flowx_clmm::constants;
    use flowx_clmm::full_math_u64;
    use flowx_clmm::sqrt_price_math;
    
    /// Computes the result of swapping some amount in, or amount out, given the parameters of the swap
    /// @param sqrt_ratio_current The current sqrt price of the pool
    /// @param sqrt_ratio_target The price that cannot be exceeded, from which the direction of the swap is inferred
    /// @param liquidity The usable liquidity
    /// @param amount_remaining How much input or output amount is remaining to be swapped in/out
    /// @param fee_rate The fee taken from the input amount, expressed in hundredths of a bip
    /// @param exact_in Whether the input is exactly swapped
    /// @return sqrt_ratio_next_x64 The price after swapping the amount in/out, not to exceed the price target
    /// @return The amount to be swapped in, of either token0 or token1, based on the direction of the swap
    /// @return The amount to be received, of either token0 or token1, based on the direction of the swap
    /// @return The amount of input that will be taken as a fee
    #[allow(unused_assignment)]
    public fun compute_swap_step(
        sqrt_ratio_current: u128,
        sqrt_ratio_target: u128,
        liquidity: u128,
        amount_remaining: u64,
        fee_rate: u64,
        exact_in: bool
    ): (u128, u64, u64, u64) {
        let x_for_y = sqrt_ratio_current >= sqrt_ratio_target;
        
        let amount_in = 0;
        let amount_out = 0;
        let fee_amount = 0;
        let sqrt_ratio_next = 0;
        let target_selected = false;
        if (exact_in) {
            let amount_remaining_less_fee = full_math_u64::mul_div_floor(
                amount_remaining,
                constants::get_fee_rate_denominator_value() - fee_rate,
                constants::get_fee_rate_denominator_value()
            );
            let target_amount_in = if (x_for_y) {
                sqrt_price_math::get_amount_x_delta_wide(sqrt_ratio_target, sqrt_ratio_current, liquidity, true)
            } else {
                sqrt_price_math::get_amount_y_delta_wide(sqrt_ratio_current, sqrt_ratio_target, liquidity, true)
            };
            sqrt_ratio_next = if ((amount_remaining_less_fee as u256) >= target_amount_in) {
                target_selected = true;
                amount_in = (target_amount_in as u64);
                sqrt_ratio_target
            } else {
                sqrt_price_math::get_next_sqrt_price_from_input(
                    sqrt_ratio_current,
                    liquidity,
                    amount_remaining_less_fee,
                    x_for_y
                )
            };
        } else {
            let target_amount_out = if (x_for_y) {
                sqrt_price_math::get_amount_y_delta_wide(sqrt_ratio_target, sqrt_ratio_current, liquidity, false)
            } else {
                sqrt_price_math::get_amount_x_delta_wide(sqrt_ratio_current, sqrt_ratio_target, liquidity, false)
            };

            sqrt_ratio_next = if ((amount_remaining as u256) >= target_amount_out) {
                sqrt_ratio_target
            } else {
                sqrt_price_math::get_next_sqrt_price_from_output(
                    sqrt_ratio_current,
                    liquidity,
                    amount_remaining,
                    x_for_y
                )
            };
        };

        if (x_for_y) {
            amount_in = if (target_selected && exact_in) {
                amount_in
            } else {
                sqrt_price_math::get_amount_x_delta(sqrt_ratio_next, sqrt_ratio_current, liquidity, true)
            };
            let output_wide = sqrt_price_math::get_amount_y_delta_wide(sqrt_ratio_next, sqrt_ratio_current, liquidity, false);
            amount_out = if (!exact_in && output_wide > (amount_remaining as u256)) {
                amount_remaining
            } else {
                (output_wide as u64)
            };
        } else {
            amount_in = if (target_selected && exact_in) {
                amount_in
            } else {
                sqrt_price_math::get_amount_y_delta(sqrt_ratio_current, sqrt_ratio_next, liquidity, true)
            };
            let output_wide = sqrt_price_math::get_amount_x_delta_wide(sqrt_ratio_current, sqrt_ratio_next, liquidity, false);
            amount_out = if (!exact_in && output_wide > (amount_remaining as u256)) {
                amount_remaining
            } else {
                (output_wide as u64)
            };
        };

        fee_amount = if (exact_in && !target_selected) {
            amount_remaining - amount_in
        } else {
            full_math_u64::mul_div_ceil(amount_in, fee_rate, constants::get_fee_rate_denominator_value() - fee_rate)
        };

        (sqrt_ratio_next, amount_in, amount_out, fee_amount)
    }

    #[test]
    fun exact_out_rounding_can_reach_target_and_caps_wide_output() {
        let q = constants::get_q64();
        let (price, input, output, fee) = compute_swap_step(q, q - 1, q * 2, 1, 3000, false);
        assert!(price == q - 1 && input == 3 && output == 1 && fee == 1, 0);
        let (price, input, output, fee) = compute_swap_step(q, q + 1, q * 3, 1, 3000, false);
        assert!(price == q + 1 && input == 3 && output == 1 && fee == 1, 1);
        let (price, input, output, fee) = compute_swap_step(q / 2, q / 2 + 1, 1u128 << 127, 1, 0, false);
        assert!(price == q / 2 + 1 && input == (1u64 << 63) && output == 1 && fee == 0, 2);
    }

    #[test]
    fun distant_target_quotes_do_not_narrow_before_partial_swap() {
        let q = constants::get_q64();
        let liquidity = 1u128 << 65;
        let (_, input, output, fee) = compute_swap_step(q, q / 2, liquidity, 1000000, 3000, true);
        assert!(input + fee == 1000000 && output > 0, 0);
        let (_, input, output, _) = compute_swap_step(q, q / 2, liquidity, 1000000, 3000, false);
        assert!(input > 0 && output == 1000000, 1);
        let (_, input, output, fee) = compute_swap_step(q, q * 2, liquidity, 1000000, 3000, true);
        assert!(input + fee == 1000000 && output > 0, 2);
        let (_, input, output, _) = compute_swap_step(q, q * 2, liquidity, 1000000, 3000, false);
        assert!(input > 0 && output == 1000000, 3);
    }

    #[test]
    fun fractional_target_fees_round_up() {
        let price = constants::get_q64();
        let (_, input, _, fee) = compute_swap_step(price, price + 1, 1, 10, 1, true);
        assert!(input == 1 && fee == 1, 0);
        let (_, input, _, fee) = compute_swap_step(price, price + 1, 1, 10, 1, false);
        assert!(input == 1 && fee == 1, 1);
        let (_, input, _, fee) = compute_swap_step(price, price + 1, 1, 10, 400000, true);
        assert!(input == 1 && fee == 1, 2);
        let (_, input, _, fee) = compute_swap_step(price, price + 1, 1, 10, 400000, false);
        assert!(input == 1 && fee == 1, 3);
    }

    #[test]
    public fun test_compute_swap_step() {
        use flowx_clmm::test_utils;
        use flowx_clmm::sqrt_price_math;

        //exact amount in that gets capped at price target in one for zero
        let price = test_utils::encode_sqrt_price(1, 1);
        let price_target = test_utils::encode_sqrt_price(101, 100);
        let liquidity = test_utils::expand_to_9_decimals(2);
        let amount = test_utils::expand_to_9_decimals(1);
        let fee = 600;
        let x_for_y = false;
        let exact_in = true;

        let (sqrt_price_next, amount_in, amount_out, fee_amount) = compute_swap_step(
            price,
            price_target,
            (liquidity as u128),
            amount,
            fee,
            exact_in
        );
        assert!(amount_in == 9975125, 0);
        assert!(fee_amount == 5989, 0);
        assert!(amount_out == 9925619, 0);
        assert!(amount_in + fee_amount < amount, 0);
        let price_after = sqrt_price_math::get_next_sqrt_price_from_input(
            price,
            (liquidity as u128),
            amount,
            x_for_y
        );
        assert!(sqrt_price_next == price_target, 0);
        assert!(sqrt_price_next < price_after, 0);

        //exact amount out that gets capped at price target in one for zero
        let price = test_utils::encode_sqrt_price(1, 1);
        let price_target = test_utils::encode_sqrt_price(101, 100);
        let liquidity = test_utils::expand_to_9_decimals(2);
        let amount = test_utils::expand_to_9_decimals(1);
        let fee = 600;
        let x_for_y = false;
        let exact_in = false;

        let (sqrt_price_next, amount_in, amount_out, fee_amount) = compute_swap_step(
            price,
            price_target,
            (liquidity as u128),
            amount,
            fee,
            exact_in
        );
        assert!(amount_in == 9975125, 0);
        assert!(fee_amount == 5989, 0);
        assert!(amount_out == 9925619, 0);
        assert!(amount_out < amount, 0);
        let price_after = sqrt_price_math::get_next_sqrt_price_from_input(
            price,
            (liquidity as u128),
            amount,
            x_for_y
        );
        assert!(sqrt_price_next == price_target, 0);
        assert!(sqrt_price_next < price_after, 0);

        //exact amount in that is fully spent in one for zero
        let price = test_utils::encode_sqrt_price(1, 1);
        let price_target = test_utils::encode_sqrt_price(1000, 100);
        let liquidity = test_utils::expand_to_9_decimals(2);
        let amount = test_utils::expand_to_9_decimals(1);
        let fee = 600;
        let x_for_y = false;
        let exact_in = true;

        let (sqrt_price_next, amount_in, amount_out, fee_amount) = compute_swap_step(
            price,
            price_target,
            (liquidity as u128),
            amount,
            fee,
            exact_in
        );
        assert!(amount_in == 999400000, 0);
        assert!(fee_amount == 600000, 0);
        assert!(amount_out == 666399946, 0);
        assert!(amount_in + fee_amount == amount, 0);
        let price_after = sqrt_price_math::get_next_sqrt_price_from_input(
            price,
            (liquidity as u128),
            amount - fee_amount,
            x_for_y
        );
        assert!(sqrt_price_next < price_target, 0);
        assert!(sqrt_price_next == price_after, 0);

        //amount out is capped at the desired amount out
        let (sqrt_price_next, amount_in, amount_out, fee_amount) = compute_swap_step(
            97167715013977308122856,
            338272718368148901,
            8638091619,
            1,
            1,
            false
        );
        assert!(amount_in == 1, 0);
        assert!(fee_amount == 1, 0);
        assert!(amount_out == 1, 0);
        assert!(sqrt_price_next == 97167715013975172611346, 0);

        //handles intermediate insufficient liquidity in zero for one exact output case
        let price = 4722366482869645213696;
        let price_target = price * 11 / 10;
        let (sqrt_price_next, amount_in, amount_out, fee_amount) = compute_swap_step(
            price,
            price_target,
            1024,
            4,
            3000,
            false
        );
        assert!(amount_in == 26215, 0);
        assert!(fee_amount == 79, 0);
        assert!(amount_out == 0, 0);
        assert!(sqrt_price_next == price_target, 0);

        //handles intermediate insufficient liquidity in zero for one exact output case
        let price = 4722366482869645213696;
        let price_target = price * 9 / 10;
        let (sqrt_price_next, amount_in, amount_out, fee_amount) = compute_swap_step(
            price,
            price_target,
            1024,
            263000,
            3000,
            false
        );
        assert!(amount_in == 1, 0);
        assert!(fee_amount == 1, 0);
        assert!(amount_out == 26214, 0);
        assert!(sqrt_price_next == price_target, 0);
    }
}