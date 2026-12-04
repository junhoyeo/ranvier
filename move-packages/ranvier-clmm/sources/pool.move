// SPDX-License-Identifier: MIT
// Pool accounting adapted from FlowX clmm-contracts, revision 95441b22ca9d5d7420a6e527afcfc1a2639fcc39.
module flowx_clmm::pool {
    use std::signer;
    use std::vector;
    use std::bcs;
    use aptos_framework::account;
    use aptos_framework::fungible_asset::{Self, Metadata};
    use aptos_framework::object::{Self, ExtendRef, Object};
    use aptos_framework::timestamp;
    use aptos_framework::primary_fungible_store;
    use aptos_framework::permissioned_signer;
    use aptos_std::table::{Self, Table};
    use flowx_clmm::constants;
    use flowx_clmm::i128;
    use flowx_clmm::liquidity_math;
    use flowx_clmm::position_accounting::{Self, State};
    use flowx_clmm::tick_bitmap;
    use flowx_clmm::i32::{Self, I32};
    use flowx_clmm::i64::I64;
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
    const E_DISPATCHABLE_ASSET: u64 = 11;
    const E_BALANCE_MISMATCH: u64 = 12;
    const E_NOT_LISTED: u64 = 13;
    const E_NOT_ADMIN: u64 = 14;

    struct AssetPolicy has key { approved: vector<address> }

    fun init_module(admin: &signer) {
        move_to(admin, AssetPolicy { approved: vector::empty() });
    }

    #[test_only]
    public fun initialize_policy_for_test(admin: &signer) {
        assert!(signer::address_of(admin) == @flowx_clmm, E_NOT_ADMIN);
        init_module(admin);
    }

    public fun approve_asset(admin: &signer, asset: Object<Metadata>) acquires AssetPolicy {
        assert!(signer::address_of(admin) == @flowx_clmm && !permissioned_signer::is_permissioned_signer(admin), E_NOT_ADMIN);
        let approved = &mut borrow_global_mut<AssetPolicy>(@flowx_clmm).approved;
        let address = object::object_address(&asset);
        if (!vector::contains(approved, &address)) { vector::push_back(approved, address); };
    }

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
    ): Object<Pool> acquires AssetPolicy {
        assert!(object::object_address(&asset_x) != object::object_address(&asset_y), E_DUPLICATE_ASSET);
        let approved = &borrow_global<AssetPolicy>(@flowx_clmm).approved;
        assert!(vector::contains(approved, &object::object_address(&asset_x)) && vector::contains(approved, &object::object_address(&asset_y)), E_NOT_LISTED);
        assert!(fee_rate < constants::get_fee_rate_denominator_value(), E_INVALID_FEE);
        assert!(tick_spacing > 0 && tick_spacing <= tick_math::tick_bound(), E_INVALID_SPACING);
        assert!(sqrt_price >= tick_math::min_sqrt_price() && sqrt_price < tick_math::max_sqrt_price(), E_INVALID_PRICE);
        let tick = tick_math::get_tick_at_sqrt_price(sqrt_price);
        let constructor = object::create_object(signer::address_of(creator));
        let pool_address = object::address_from_constructor_ref(&constructor);
        let (reserve_owner, _capability) = account::create_resource_account(creator, bcs::to_bytes(&pool_address));
        let transfer_ref = object::generate_transfer_ref(&constructor);
        let linear_ref = object::generate_linear_transfer_ref(&transfer_ref);
        object::transfer_with_ref(linear_ref, signer::address_of(&reserve_owner));
        object::disable_ungated_transfer(&transfer_ref);
        let store_x = primary_fungible_store::ensure_primary_store_exists(pool_address, asset_x);
        let store_y = primary_fungible_store::ensure_primary_store_exists(pool_address, asset_y);
        assert!(!fungible_asset::is_store_dispatchable(store_x) && !fungible_asset::is_store_dispatchable(store_y), E_DISPATCHABLE_ASSET);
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
            transfer_exact(owner, pool_address, state.asset_x, x);
            transfer_exact(owner, pool_address, state.asset_y, y);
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
        transfer_exact(&pool_signer, signer::address_of(owner), state.asset_x, x);
        transfer_exact(&pool_signer, signer::address_of(owner), state.asset_y, y);
        (x, y)
    }

    fun transfer_exact(from: &signer, to: address, asset: Object<Metadata>, amount: u64) {
        if (amount == 0) { return };
        let source = primary_fungible_store::ensure_primary_store_exists(signer::address_of(from), asset);
        let destination = primary_fungible_store::ensure_primary_store_exists(to, asset);
        assert!(!fungible_asset::is_store_dispatchable(source) && !fungible_asset::is_store_dispatchable(destination), E_DISPATCHABLE_ASSET);
        let before = fungible_asset::balance(destination);
        fungible_asset::deposit(destination, fungible_asset::withdraw(from, source, amount));
        assert!(fungible_asset::balance(destination) - before == amount, E_BALANCE_MISMATCH);
    }

    public fun grow_observations(pool: Object<Pool>, next: u64) acquires Pool {
        let state = borrow_global_mut<Pool>(object::object_address(&pool));
        state.observation_cardinality_next = oracle::grow(&mut state.observations, state.observation_cardinality_next, next);
    }

    public fun observe(pool: Object<Pool>, seconds_agos: vector<u64>): (vector<I64>, vector<u256>) acquires Pool {
        let state = borrow_global<Pool>(object::object_address(&pool));
        oracle::observe(&state.observations, timestamp::now_seconds(), seconds_agos, state.tick,
            state.observation_index, state.liquidity, state.observation_cardinality)
    }

    public fun sqrt_price(pool: Object<Pool>): u128 acquires Pool {
        borrow_global<Pool>(object::object_address(&pool)).sqrt_price
    }
    public fun assets(pool: Object<Pool>): (Object<Metadata>, Object<Metadata>) acquires Pool {
        let pool = borrow_global<Pool>(object::object_address(&pool));
        (pool.asset_x, pool.asset_y)
    }
}
