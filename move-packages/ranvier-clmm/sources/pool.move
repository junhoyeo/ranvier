// SPDX-License-Identifier: Apache-2.0
module flowx_clmm::pool {
    use std::signer;
    use std::vector;
    use aptos_framework::fungible_asset::Metadata;
    use aptos_framework::object::{Self, ExtendRef, Object};
    use aptos_framework::timestamp;
    use aptos_framework::primary_fungible_store;
    use aptos_std::table::{Self, Table};
    use flowx_clmm::constants;
    use flowx_clmm::i128;
    use flowx_clmm::liquidity_math;
    use flowx_clmm::position_accounting::{Self, State};
    use flowx_clmm::tick_bitmap;
    use flowx_clmm::i32::{Self, I32};
    use flowx_clmm::oracle::{Self, Observation};
    use flowx_clmm::tick::{Self, TickInfo};
    use flowx_clmm::tick_math;

    const E_DUPLICATE_ASSET: u64 = 1;
    const E_INVALID_FEE: u64 = 2;
    const E_INVALID_SPACING: u64 = 3;
    const E_INVALID_PRICE: u64 = 4;
    const E_NOT_POSITION_OWNER: u64 = 5;
    const E_WRONG_POOL: u64 = 6;
    const E_ZERO_LIQUIDITY: u64 = 7;
    const E_SLIPPAGE: u64 = 8;

    struct Position has key {
        pool: address,
        lower: I32,
        upper: I32,
        accounting: State,
    }

    struct Pool has key {
        signer_ref: ExtendRef,
        asset_x: Object<Metadata>,
        asset_y: Object<Metadata>,
        fee_rate: u64,
        tick_spacing: u32,
        max_liquidity_per_tick: u128,
        sqrt_price: u128,
        tick: I32,
        liquidity: u128,
        fee_growth_x: u128,
        fee_growth_y: u128,
        ticks: Table<I32, TickInfo>,
        bitmap: Table<I32, u256>,
        observations: vector<Observation>,
        observation_index: u64,
        observation_cardinality: u64,
        observation_cardinality_next: u64,
    }

    public fun create(
        creator: &signer, asset_x: Object<Metadata>, asset_y: Object<Metadata>,
        fee_rate: u64, tick_spacing: u32, sqrt_price: u128,
    ): Object<Pool> {
        assert!(object::object_address(&asset_x) != object::object_address(&asset_y), E_DUPLICATE_ASSET);
        assert!(fee_rate < constants::get_fee_rate_denominator_value(), E_INVALID_FEE);
        assert!(tick_spacing > 0 && tick_spacing <= tick_math::tick_bound(), E_INVALID_SPACING);
        assert!(sqrt_price >= tick_math::min_sqrt_price() && sqrt_price < tick_math::max_sqrt_price(), E_INVALID_PRICE);
        let tick = tick_math::get_tick_at_sqrt_price(sqrt_price);
        let constructor = object::create_object(signer::address_of(creator));
        let pool_signer = object::generate_signer(&constructor);
        let signer_ref = object::generate_extend_ref(&constructor);
        let observations = vector::empty<Observation>();
        let (cardinality, cardinality_next) = oracle::initialize(&mut observations, timestamp::now_seconds());
        move_to(&pool_signer, Pool {
            signer_ref, asset_x, asset_y, fee_rate, tick_spacing,
            max_liquidity_per_tick: tick::tick_spacing_to_max_liquidity_per_tick(tick_spacing),
            sqrt_price, tick, liquidity: 0, fee_growth_x: 0, fee_growth_y: 0,
            ticks: table::new(), bitmap: table::new(), observations,
            observation_index: 0, observation_cardinality: cardinality,
            observation_cardinality_next: cardinality_next,
        });
        object::object_from_constructor_ref<Pool>(&constructor)
    }

    public fun open_position(owner: &signer, pool: Object<Pool>, lower: I32, upper: I32): Object<Position> acquires Pool {
        let pool_address = object::object_address(&pool);
        let state = borrow_global<Pool>(pool_address);
        tick::check_ticks(lower, upper, state.tick_spacing);
        let constructor = object::create_object(signer::address_of(owner));
        let position_signer = object::generate_signer(&constructor);
        move_to(&position_signer, Position { pool: pool_address, lower, upper, accounting: position_accounting::new() });
        object::object_from_constructor_ref<Position>(&constructor)
    }

    public fun modify_liquidity(
        owner: &signer, pool: Object<Pool>, position: Object<Position>, amount: u128,
        add: bool, limit_x: u64, limit_y: u64,
    ): (u64, u64) acquires Pool, Position {
        assert!(object::is_owner(position, signer::address_of(owner)), E_NOT_POSITION_OWNER);
        assert!(amount > 0, E_ZERO_LIQUIDITY);
        let pool_address = object::object_address(&pool);
        let pos = borrow_global_mut<Position>(object::object_address(&position));
        assert!(pos.pool == pool_address, E_WRONG_POOL);
        let state = borrow_global_mut<Pool>(pool_address);
        let delta = if (add) { i128::from(amount) } else { i128::neg_from(amount) };
        let timestamp_s = timestamp::now_seconds();
        let (tick_cumulative, seconds_per_liquidity) = oracle::observe_single(
            &state.observations, timestamp_s, 0, state.tick, state.observation_index,
            state.liquidity, state.observation_cardinality,
        );
        let flipped_lower = tick::update(
            &mut state.ticks, pos.lower, state.tick, delta, state.fee_growth_x, state.fee_growth_y,
            vector::empty(), seconds_per_liquidity, tick_cumulative, timestamp_s, false, state.max_liquidity_per_tick,
        );
        let flipped_upper = tick::update(
            &mut state.ticks, pos.upper, state.tick, delta, state.fee_growth_x, state.fee_growth_y,
            vector::empty(), seconds_per_liquidity, tick_cumulative, timestamp_s, true, state.max_liquidity_per_tick,
        );
        if (flipped_lower) { tick_bitmap::flip_tick(&mut state.bitmap, pos.lower, state.tick_spacing); };
        if (flipped_upper) { tick_bitmap::flip_tick(&mut state.bitmap, pos.upper, state.tick_spacing); };
        let (growth_x, growth_y, _) = tick::get_fee_and_reward_growths_inside(
            &state.ticks, pos.lower, pos.upper, state.tick, state.fee_growth_x, state.fee_growth_y, vector::empty(),
        );
        position_accounting::update(&mut pos.accounting, delta, growth_x, growth_y, vector::empty());
        if (!add && flipped_lower) { tick::clear(&mut state.ticks, pos.lower); };
        if (!add && flipped_upper) { tick::clear(&mut state.ticks, pos.upper); };
        let (x, y) = liquidity_math::get_amounts_for_liquidity(
            state.sqrt_price, tick_math::get_sqrt_price_at_tick(pos.lower),
            tick_math::get_sqrt_price_at_tick(pos.upper), amount, add,
        );
        if (i32::gte(state.tick, pos.lower) && i32::lt(state.tick, pos.upper)) {
            let (index, cardinality) = oracle::write(
                &mut state.observations, state.observation_index, timestamp_s, state.tick,
                state.liquidity, state.observation_cardinality, state.observation_cardinality_next,
            );
            state.observation_index = index;
            state.observation_cardinality = cardinality;
            state.liquidity = liquidity_math::add_delta(state.liquidity, delta);
        };
        if (add) {
            assert!(x <= limit_x && y <= limit_y, E_SLIPPAGE);
            primary_fungible_store::deposit(pool_address, primary_fungible_store::withdraw(owner, state.asset_x, x));
            primary_fungible_store::deposit(pool_address, primary_fungible_store::withdraw(owner, state.asset_y, y));
        } else {
            assert!(x >= limit_x && y >= limit_y, E_SLIPPAGE);
            position_accounting::add_principal(&mut pos.accounting, x, y);
        };
        (x, y)
    }

    public fun collect(owner: &signer, pool: Object<Pool>, position: Object<Position>, max_x: u64, max_y: u64): (u64, u64) acquires Pool, Position {
        assert!(object::is_owner(position, signer::address_of(owner)), E_NOT_POSITION_OWNER);
        let pool_address = object::object_address(&pool);
        let pos = borrow_global_mut<Position>(object::object_address(&position));
        assert!(pos.pool == pool_address, E_WRONG_POOL);
        let state = borrow_global<Pool>(pool_address);
        if (position_accounting::liquidity(&pos.accounting) > 0) {
            let (growth_x, growth_y, _) = tick::get_fee_and_reward_growths_inside(
                &state.ticks, pos.lower, pos.upper, state.tick, state.fee_growth_x, state.fee_growth_y, vector::empty(),
            );
            position_accounting::update(&mut pos.accounting, i128::zero(), growth_x, growth_y, vector::empty());
        };
        let (x, y) = position_accounting::collect(&mut pos.accounting, max_x, max_y);
        let pool_signer = object::generate_signer_for_extending(&state.signer_ref);
        primary_fungible_store::deposit(signer::address_of(owner), primary_fungible_store::withdraw(&pool_signer, state.asset_x, x));
        primary_fungible_store::deposit(signer::address_of(owner), primary_fungible_store::withdraw(&pool_signer, state.asset_y, y));
        (x, y)
    }

    public fun sqrt_price(pool: Object<Pool>): u128 acquires Pool {
        borrow_global<Pool>(object::object_address(&pool)).sqrt_price
    }
    public fun assets(pool: Object<Pool>): (Object<Metadata>, Object<Metadata>) acquires Pool {
        let pool = borrow_global<Pool>(object::object_address(&pool));
        (pool.asset_x, pool.asset_y)
    }
}
