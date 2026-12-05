// SPDX-License-Identifier: AGPL-3.0-or-later
module flowx_clmm::router {
    use aptos_framework::object::Object;
    use aptos_framework::timestamp;
    use flowx_clmm::pool::{Self, Pool, Position};

    const E_EXPIRED: u64 = 0;
    const E_PRICE_MOVED: u64 = 1;

    public entry fun increase_liquidity(
        owner: &signer, pool: Object<Pool>, position: Object<Position>, amount: u128,
        max_x: u64, max_y: u64, min_sqrt_price: u128, max_sqrt_price: u128, deadline: u64,
    ) {
        assert!(timestamp::now_seconds() <= deadline, E_EXPIRED);
        let price = pool::sqrt_price(pool);
        assert!(price >= min_sqrt_price && price <= max_sqrt_price, E_PRICE_MOVED);
        pool::modify_liquidity(owner, pool, position, amount, true, max_x, max_y);
    }

    public entry fun decrease_liquidity(
        owner: &signer, pool: Object<Pool>, position: Object<Position>, amount: u128,
        min_x: u64, min_y: u64, deadline: u64,
    ) {
        assert!(timestamp::now_seconds() <= deadline, E_EXPIRED);
        pool::modify_liquidity(owner, pool, position, amount, false, min_x, min_y);
    }

    public entry fun collect(
        owner: &signer, pool: Object<Pool>, position: Object<Position>, max_x: u64, max_y: u64, deadline: u64,
    ) {
        assert!(timestamp::now_seconds() <= deadline, E_EXPIRED);
        pool::collect(owner, pool, position, max_x, max_y);
    }

    public entry fun swap_exact_in(
        user: &signer, pool: Object<Pool>, x_for_y: bool, amount_in: u64,
        sqrt_price_limit: u128, min_output: u64, deadline: u64,
    ) {
        assert!(timestamp::now_seconds() <= deadline, E_EXPIRED);
        pool::swap(user, pool, x_for_y, true, amount_in, sqrt_price_limit, min_output);
    }

    public entry fun swap_exact_out(
        user: &signer, pool: Object<Pool>, x_for_y: bool, amount_out: u64,
        sqrt_price_limit: u128, max_input: u64, deadline: u64,
    ) {
        assert!(timestamp::now_seconds() <= deadline, E_EXPIRED);
        pool::swap(user, pool, x_for_y, false, amount_out, sqrt_price_limit, max_input);
    }
}
