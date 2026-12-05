// SPDX-License-Identifier: MIT
// Accounting adapted from FlowX clmm-contracts, revision 95441b22ca9d5d7420a6e527afcfc1a2639fcc39.
module flowx_clmm::position_accounting {
    use std::vector;
    use flowx_clmm::i128::{Self, I128};
    use flowx_clmm::full_math_u128;
    use flowx_clmm::full_math_u64;
    use flowx_clmm::liquidity_math;
    use flowx_clmm::constants;

    const E_EMPTY_POSITION: u64 = 0;
    const E_COINS_OWED_OVERFLOW: u64 = 1;

    struct State has store, drop {
        liquidity: u128,
        fee_growth_inside_x_last: u128,
        fee_growth_inside_y_last: u128,
        coins_owed_x: u64,
        coins_owed_y: u64,
        reward_infos: vector<RewardInfo>
    }
    struct RewardInfo has copy, store, drop {
        reward_growth_inside_last: u128,
        coins_owed_reward: u64,
    }
    public fun new(): State {
        State { liquidity: 0, fee_growth_inside_x_last: 0, fee_growth_inside_y_last: 0,
            coins_owed_x: 0, coins_owed_y: 0, reward_infos: vector::empty() }
    }
    #[test_only]
    public fun test_checkpoint(self: &State): (u128, u128, u64, u64) {
        (self.fee_growth_inside_x_last, self.fee_growth_inside_y_last, self.coins_owed_x, self.coins_owed_y)
    }

    public fun liquidity(self: &State): u128 { self.liquidity }
    public fun coins_owed(self: &State): (u64, u64) { (self.coins_owed_x, self.coins_owed_y) }

    public fun add_principal(self: &mut State, x: u64, y: u64) {
        assert!(full_math_u64::add_check(self.coins_owed_x, x) && full_math_u64::add_check(self.coins_owed_y, y), E_COINS_OWED_OVERFLOW);
        self.coins_owed_x = self.coins_owed_x + x;
        self.coins_owed_y = self.coins_owed_y + y;
    }

    public fun collect(self: &mut State, max_x: u64, max_y: u64): (u64, u64) {
        let x = if (max_x < self.coins_owed_x) { max_x } else { self.coins_owed_x };
        let y = if (max_y < self.coins_owed_y) { max_y } else { self.coins_owed_y };
        self.coins_owed_x = self.coins_owed_x - x;
        self.coins_owed_y = self.coins_owed_y - y;
        (x, y)
    }
    fun try_borrow_mut_reward_info(self: &mut State, i: u64): &mut RewardInfo {
        if (i >= vector::length(&self.reward_infos)) {
            vector::push_back(&mut self.reward_infos, RewardInfo { reward_growth_inside_last: 0, coins_owed_reward: 0 });
        };
        vector::borrow_mut(&mut self.reward_infos, i)
    }
    public fun update(
        self: &mut State,
        liquidity_delta: I128,
        fee_growth_inside_x: u128,
        fee_growth_inside_y: u128,
        reward_growths_inside: vector<u128>
    ) {
        let liquidity_next = if (i128::eq(liquidity_delta, i128::zero())) {
            if (self.liquidity == 0) {
                abort E_EMPTY_POSITION
            };
            self.liquidity
        } else {
            liquidity_math::add_delta(self.liquidity, liquidity_delta)
        };

        let coins_owed_x = full_math_u128::mul_div_floor(
            full_math_u128::wrapping_sub(fee_growth_inside_x, self.fee_growth_inside_x_last),
            self.liquidity,
            constants::get_q64()
        );
        let coins_owed_y = full_math_u128::mul_div_floor(
            full_math_u128::wrapping_sub(fee_growth_inside_y, self.fee_growth_inside_y_last),
            self.liquidity,
            constants::get_q64()
        );

        if (coins_owed_x > (constants::get_max_u64() as u128) || coins_owed_y > (constants::get_max_u64() as u128)) {
            abort E_COINS_OWED_OVERFLOW
        };

        if (
            !full_math_u64::add_check(self.coins_owed_x, (coins_owed_x as u64)) ||
            !full_math_u64::add_check(self.coins_owed_y, (coins_owed_y as u64))
        ) {
            abort E_COINS_OWED_OVERFLOW
        };

        update_reward_infos(self, reward_growths_inside);
        self.liquidity = liquidity_next;
        self.fee_growth_inside_x_last = fee_growth_inside_x;
        self.fee_growth_inside_y_last = fee_growth_inside_y;
        self.coins_owed_x = self.coins_owed_x + (coins_owed_x as u64);
        self.coins_owed_y = self.coins_owed_y + (coins_owed_y as u64);
    }

    /// Update the reward information for a position based on the current reward growths inside the position range
    /// This function calculates the coins owed for each reward based on the current reward growths and the position's liquidity
    /// @param self The position object to update
    /// @param reward_growths_inside Vector of current reward growths inside the position range for each reward token
    fun update_reward_infos(
        self: &mut State,
        reward_growths_inside: vector<u128>
    ) {
        let (i, num_rewards) = (0, vector::length(&reward_growths_inside));
        while(i < num_rewards) {
            let liquidity = self.liquidity;
            let reward_growth_inside = *vector::borrow(&reward_growths_inside, i);
            let reward_info = try_borrow_mut_reward_info(self, i);
            let coins_owed_reward = full_math_u128::mul_div_floor(
                full_math_u128::wrapping_sub(reward_growth_inside, reward_info.reward_growth_inside_last),
                liquidity,
                constants::get_q64()
            );

            if (
                coins_owed_reward > (constants::get_max_u64() as u128) ||
                !full_math_u64::add_check(reward_info.coins_owed_reward, (coins_owed_reward as u64))
            ) {
                abort E_COINS_OWED_OVERFLOW
            };

            reward_info.reward_growth_inside_last = reward_growth_inside;
            reward_info.coins_owed_reward = reward_info.coins_owed_reward + (coins_owed_reward as u64);
            i = i + 1;
        };
    }


    #[test]
    fun fee_growth_accrues_before_liquidity_changes() {
        let state = new();
        update(&mut state, i128::from(100), 0, 0, vector::empty());
        update(&mut state, i128::neg_from(40), constants::get_q64(), constants::get_q64() / 2, vector::empty());
        assert!(liquidity(&state) == 60, 0);
        let (x, y) = coins_owed(&state);
        assert!(x == 100 && y == 50, 1);
    }
    #[test]
    fun collect_is_capped_and_preserves_uncollected_debt() {
        let state = new();
        add_principal(&mut state, 100, 50);
        let (x, y) = collect(&mut state, 30, 100);
        assert!(x == 30 && y == 50, 0);
        let (x, y) = coins_owed(&state);
        assert!(x == 70 && y == 0, 1);
    }
    #[test]
    fun fee_growth_wraps() {
        let state = new();
        update(&mut state, i128::from(1), 0xffffffffffffffffffffffffffffffff - constants::get_q64() + 1, 0, vector::empty());
        update(&mut state, i128::zero(), 0, 0, vector::empty());
        let (x, _) = coins_owed(&state);
        assert!(x == 1, 0);
    }
    #[test]
    #[expected_failure(abort_code = 0, location = flowx_clmm::position_accounting)]
    fun empty_position_cannot_accrue() {
        let state = new();
        update(&mut state, i128::zero(), 0, 0, vector::empty());
    }
}
