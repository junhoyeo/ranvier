// SPDX-License-Identifier: MIT
// Pool accounting adapted from FlowX clmm-contracts, revision 95441b22ca9d5d7420a6e527afcfc1a2639fcc39.
module flowx_clmm::pool {
    use std::signer;
    use std::vector;
    use std::bcs;
    use std::option::{Self, Option};
    use aptos_framework::account;
    use aptos_framework::fungible_asset::{Self, Metadata};
    use aptos_framework::object::{Self, ExtendRef, Object};
    use aptos_framework::timestamp;
    use aptos_framework::primary_fungible_store;
    use aptos_framework::permissioned_signer;
    use aptos_std::table::{Self, Table};
    use flowx_clmm::constants;
    use flowx_clmm::comparator;
    use flowx_clmm::i128;
    use flowx_clmm::liquidity_math;
    use flowx_clmm::full_math_u128;
    use flowx_clmm::swap_math;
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
    const E_PRICE_LIMIT: u64 = 9;
    const E_PARTIAL_FILL: u64 = 10;
    const E_DISPATCHABLE_ASSET: u64 = 11;
    const E_BALANCE_MISMATCH: u64 = 12;
    const E_NOT_LISTED: u64 = 13;
    const E_NOT_ADMIN: u64 = 14;
    const E_NON_CANONICAL_PAIR: u64 = 15;
    const E_PROTECTED_POOL: u64 = 16;

    struct AssetPolicy has key { approved: vector<address>, registry_cap: account::SignerCapability }

    fun init_module(admin: &signer) {
        let (_registry, registry_cap) = account::create_resource_account(admin, b"ranvier-clmm-pool-registry");
        move_to(admin, AssetPolicy { approved: vector::empty(), registry_cap });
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
        protected: bool,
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
        // `some(address)` denotes the single resource-account signer which
        // may create, modify, or collect the sole protected seed position.
        // Ordinary pools retain `none()` and their original public behavior.
        protected_owner: Option<address>,
        protected_swappers: vector<address>,
    }

    public fun create(
        creator: &signer, asset_x: Object<Metadata>, asset_y: Object<Metadata>,
        fee_rate: u64, tick_spacing: u32, sqrt_price: u128,
    ): Object<Pool> acquires AssetPolicy {
        create_inner(creator, asset_x, asset_y, fee_rate, tick_spacing, sqrt_price, option::none(), timestamp::now_seconds())
    }

    /// Create a pool whose LP surface is available only to `protected_owner`.
    /// The address must be a resource account with no externally-held key.
    /// This is deliberately a separate opt-in constructor: legacy FlowX mode
    /// stays permissionless and its ABI stays unchanged.
    public fun create_protected(
        creator: &signer, asset_x: Object<Metadata>, asset_y: Object<Metadata>,
        fee_rate: u64, tick_spacing: u32, sqrt_price: u128, protected_owner: address,
    ): Object<Pool> acquires AssetPolicy {
        assert!(signer::address_of(creator) == protected_owner, E_PROTECTED_POOL);
        create_inner(creator, asset_x, asset_y, fee_rate, tick_spacing, sqrt_price, option::some(protected_owner), timestamp::now_seconds())
    }

    /// Explicit-clock counterpart used by a proven native execution profile.
    /// Its caller owns the protected resource account, so no wall-clock value
    /// can influence a protected market transition.
    public fun create_protected_at(
        creator: &signer, asset_x: Object<Metadata>, asset_y: Object<Metadata>, fee_rate: u64,
        tick_spacing: u32, sqrt_price: u128, protected_owner: address, timestamp_s: u64,
    ): Object<Pool> acquires AssetPolicy {
        assert!(signer::address_of(creator) == protected_owner, E_PROTECTED_POOL);
        create_inner(creator, asset_x, asset_y, fee_rate, tick_spacing, sqrt_price, option::some(protected_owner), timestamp_s)
    }

    fun create_inner(
        creator: &signer, asset_x: Object<Metadata>, asset_y: Object<Metadata>,
        fee_rate: u64, tick_spacing: u32, sqrt_price: u128, protected_owner: Option<address>, timestamp_s: u64,
    ): Object<Pool> acquires AssetPolicy {
        let expected_spacing = validate_pair_and_tier(asset_x, asset_y, fee_rate);
        let x_address = object::object_address(&asset_x);
        let y_address = object::object_address(&asset_y);
        assert!(tick_spacing == expected_spacing, E_INVALID_SPACING);
        assert!(sqrt_price >= tick_math::min_sqrt_price() && sqrt_price < tick_math::max_sqrt_price(), E_INVALID_PRICE);
        let tick = tick_math::get_tick_at_sqrt_price(sqrt_price);
        let registry = account::create_signer_with_capability(&borrow_global<AssetPolicy>(@flowx_clmm).registry_cap);
        let constructor = object::create_named_object(&registry, pool_seed(x_address, y_address, fee_rate));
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
        let (cardinality, cardinality_next) = oracle::initialize(&mut observations, timestamp_s);
        move_to(&pool_signer, Pool {
            signer_ref, asset_x, asset_y, fee_rate, tick_spacing,
            max_liquidity_per_tick: tick::tick_spacing_to_max_liquidity_per_tick(tick_spacing),
            sqrt_price, tick, liquidity: 0, fee_growth_x: 0, fee_growth_y: 0,
            ticks: table::new(), bitmap: table::new(), observations,
            observation_index: 0, observation_cardinality: cardinality,
            observation_cardinality_next: cardinality_next,
            protected_owner,
            protected_swappers: vector::empty(),
        });
        object::object_from_constructor_ref<Pool>(&constructor)
    }

    fun validate_pair_and_tier(asset_x: Object<Metadata>, asset_y: Object<Metadata>, fee_rate: u64): u32 acquires AssetPolicy {
        let x_address = object::object_address(&asset_x);
        let y_address = object::object_address(&asset_y);
        assert!(x_address != y_address, E_DUPLICATE_ASSET);
        let approved = &borrow_global<AssetPolicy>(@flowx_clmm).approved;
        assert!(vector::contains(approved, &x_address) && vector::contains(approved, &y_address), E_NOT_LISTED);
        assert!(comparator::is_greater_than(&comparator::compare(&x_address, &y_address)), E_NON_CANONICAL_PAIR);
        if (fee_rate == 100) { 2 }
        else if (fee_rate == 500) { 10 }
        else if (fee_rate == 3000) { 60 }
        else if (fee_rate == 10000) { 200 }
        else { abort E_INVALID_FEE }
    }

    fun pool_seed(x_address: address, y_address: address, fee_rate: u64): vector<u8> {
        let seed = bcs::to_bytes(&x_address);
        vector::append(&mut seed, bcs::to_bytes(&y_address));
        vector::append(&mut seed, bcs::to_bytes(&fee_rate));
        seed
    }

    public fun pool_address(asset_x: Object<Metadata>, asset_y: Object<Metadata>, fee_rate: u64): address acquires AssetPolicy {
        validate_pair_and_tier(asset_x, asset_y, fee_rate);
        let registry = account::get_signer_capability_address(&borrow_global<AssetPolicy>(@flowx_clmm).registry_cap);
        object::create_object_address(&registry, pool_seed(object::object_address(&asset_x), object::object_address(&asset_y), fee_rate))
    }

    public fun pool_exists(asset_x: Object<Metadata>, asset_y: Object<Metadata>, fee_rate: u64): bool acquires AssetPolicy {
        exists<Pool>(pool_address(asset_x, asset_y, fee_rate))
    }

    public fun open_position(owner: &signer, pool: Object<Pool>, lower: I32, upper: I32): Object<Position> acquires Pool {
        assert!(option::is_none(&borrow_global<Pool>(object::object_address(&pool)).protected_owner), E_PROTECTED_POOL);
        open_position_inner(owner, pool, lower, upper, false)
    }

    /// The protected constructor is atomic with its transfer lock. Direct
    /// callers cannot open a second position once a protected pool exists.
    public fun open_protected_position(owner: &signer, pool: Object<Pool>, lower: I32, upper: I32): Object<Position> acquires Pool {
        let protected_owner = &borrow_global<Pool>(object::object_address(&pool)).protected_owner;
        assert!(option::is_some(protected_owner) && *option::borrow(protected_owner) == signer::address_of(owner), E_PROTECTED_POOL);
        open_position_inner(owner, pool, lower, upper, true)
    }

    /// Only the protected market account can register its deterministic vault
    /// accounts as swap callers. There is no public removal/replacement path.
    public fun authorize_protected_swapper(owner: &signer, pool: Object<Pool>, swapper: address) acquires Pool {
        let state = borrow_global_mut<Pool>(object::object_address(&pool));
        assert!(option::is_some(&state.protected_owner) && *option::borrow(&state.protected_owner) == signer::address_of(owner), E_PROTECTED_POOL);
        assert!(!vector::contains(&state.protected_swappers, &swapper), E_PROTECTED_POOL);
        vector::push_back(&mut state.protected_swappers, swapper);
    }

    fun open_position_inner(owner: &signer, pool: Object<Pool>, lower: I32, upper: I32, protected: bool): Object<Position> acquires Pool {
        let pool_address = object::object_address(&pool);
        let state = borrow_global<Pool>(pool_address);
        tick::check_ticks(lower, upper, state.tick_spacing);
        let constructor = object::create_object(signer::address_of(owner));
        let position_signer = object::generate_signer(&constructor);
        if (protected) {
            let transfer_ref = object::generate_transfer_ref(&constructor);
            object::disable_ungated_transfer(&transfer_ref);
        };
        move_to(&position_signer, Position { pool: pool_address, lower, upper, accounting: position_accounting::new(), protected });
        object::object_from_constructor_ref<Position>(&constructor)
    }

    public fun modify_liquidity(
        owner: &signer, pool: Object<Pool>, position: Object<Position>, amount: u128,
        add: bool, limit_x: u64, limit_y: u64,
    ): (u64, u64) acquires Pool, Position {
        modify_liquidity_inner(owner, pool, position, amount, add, limit_x, limit_y, timestamp::now_seconds())
    }

    /// Explicit-clock liquidity mutation for the single protected seed. This
    /// keeps every protected CLMM observation on the L1-bound timeline.
    public fun modify_protected_liquidity_at(
        owner: &signer, pool: Object<Pool>, position: Object<Position>, amount: u128,
        add: bool, limit_x: u64, limit_y: u64, timestamp_s: u64,
    ): (u64, u64) acquires Pool, Position {
        assert!(option::is_some(&borrow_global<Pool>(object::object_address(&pool)).protected_owner), E_PROTECTED_POOL);
        modify_liquidity_inner(owner, pool, position, amount, add, limit_x, limit_y, timestamp_s)
    }

    fun modify_liquidity_inner(
        owner: &signer, pool: Object<Pool>, position: Object<Position>, amount: u128,
        add: bool, limit_x: u64, limit_y: u64, timestamp_s: u64,
    ): (u64, u64) acquires Pool, Position {
        assert!(is_authorized_position_owner(owner, pool, position), E_NOT_POSITION_OWNER);
        assert!(amount > 0, E_ZERO_LIQUIDITY);
        let pool_address = object::object_address(&pool);
        let pos = borrow_global_mut<Position>(object::object_address(&position));
        assert!(pos.pool == pool_address, E_WRONG_POOL);
        let state = borrow_global_mut<Pool>(pool_address);
        let delta = if (add) { i128::from(amount) } else { i128::neg_from(amount) };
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
        assert!(is_authorized_position_owner(owner, pool, position), E_NOT_POSITION_OWNER);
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

    fun is_authorized_position_owner(owner: &signer, pool: Object<Pool>, position: Object<Position>): bool acquires Pool, Position {
        let address = signer::address_of(owner);
        let pos = borrow_global<Position>(object::object_address(&position));
        let protected_owner = &borrow_global<Pool>(object::object_address(&pool)).protected_owner;
        if (pos.protected) {
            option::is_some(protected_owner) && *option::borrow(protected_owner) == address
        } else {
            option::is_none(protected_owner) && object::is_owner(position, address) && !permissioned_signer::is_permissioned_signer(owner)
        }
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

    public fun swap(
        user: &signer, pool: Object<Pool>, x_for_y: bool, exact_in: bool,
        amount: u64, sqrt_price_limit: u128, amount_limit: u64,
    ): (u64, u64) acquires Pool {
        swap_inner(user, pool, x_for_y, exact_in, amount, sqrt_price_limit, amount_limit, timestamp::now_seconds(), false)
    }

    /// Exact swap used by protected markets. It binds the CLMM observation
    /// to the externally authenticated execution clock. The native-market
    /// module gates its callers to registered vaults before reaching here;
    /// LP authority stays exclusively with `protected_owner`.
    public fun swap_protected_at(
        user: &signer, pool: Object<Pool>, x_for_y: bool, exact_in: bool, amount: u64,
        sqrt_price_limit: u128, amount_limit: u64, timestamp_s: u64,
    ): (u64, u64) acquires Pool {
        swap_inner(user, pool, x_for_y, exact_in, amount, sqrt_price_limit, amount_limit, timestamp_s, true)
    }

    fun swap_inner(
        user: &signer, pool: Object<Pool>, x_for_y: bool, exact_in: bool, amount: u64,
        sqrt_price_limit: u128, amount_limit: u64, timestamp_s: u64, require_protected: bool,
    ): (u64, u64) acquires Pool {
        assert!(amount > 0, E_ZERO_LIQUIDITY);
        let address = object::object_address(&pool);
        let state = borrow_global_mut<Pool>(address);
        if (require_protected) {
            assert!(option::is_some(&state.protected_owner) && vector::contains(&state.protected_swappers, &signer::address_of(user)), E_PROTECTED_POOL);
        } else {
            assert!(option::is_none(&state.protected_owner), E_PROTECTED_POOL);
        };
        if (x_for_y) {
            assert!(sqrt_price_limit < state.sqrt_price && sqrt_price_limit > tick_math::min_sqrt_price(), E_PRICE_LIMIT);
        } else {
            assert!(sqrt_price_limit > state.sqrt_price && sqrt_price_limit < tick_math::max_sqrt_price(), E_PRICE_LIMIT);
        };
        let (tick_cumulative, seconds_per_liquidity) = oracle::observe_single(
            &state.observations, timestamp_s, 0, state.tick, state.observation_index,
            state.liquidity, state.observation_cardinality,
        );
        let old_tick = state.tick;
        let old_liquidity = state.liquidity;
        let remaining = amount;
        let calculated = 0u64;
        let sqrt_price = state.sqrt_price;
        let current_tick = state.tick;
        let liquidity = state.liquidity;
        let growth = if (x_for_y) { state.fee_growth_x } else { state.fee_growth_y };
        while (remaining > 0 && sqrt_price != sqrt_price_limit) {
            let start_price = sqrt_price;
            let (next_tick, initialized) = tick_bitmap::next_initialized_tick_within_one_word(
                &state.bitmap, current_tick, state.tick_spacing, x_for_y,
            );
            if (i32::lt(next_tick, tick_math::min_tick())) { next_tick = tick_math::min_tick(); }
            else if (i32::gt(next_tick, tick_math::max_tick())) { next_tick = tick_math::max_tick(); };
            let next_price = tick_math::get_sqrt_price_at_tick(next_tick);
            let target = if (x_for_y) { full_math_u128::max(next_price, sqrt_price_limit) }
                else { full_math_u128::min(next_price, sqrt_price_limit) };
            let (updated_price, amount_in, amount_out, fee) = swap_math::compute_swap_step(
                sqrt_price, target, liquidity, remaining, state.fee_rate, exact_in,
            );
            sqrt_price = updated_price;
            if (exact_in) {
                remaining = remaining - amount_in - fee;
                calculated = calculated + amount_out;
            } else {
                remaining = remaining - amount_out;
                calculated = calculated + amount_in + fee;
            };
            if (liquidity > 0) {
                growth = full_math_u128::wrapping_add(growth, full_math_u128::mul_div_floor(
                    (fee as u128), constants::get_q64(), liquidity,
                ));
            };
            if (sqrt_price == next_price) {
                if (initialized) {
                    let gx = if (x_for_y) { growth } else { state.fee_growth_x };
                    let gy = if (x_for_y) { state.fee_growth_y } else { growth };
                    let net = tick::cross(&mut state.ticks, next_tick, gx, gy, vector::empty(),
                        seconds_per_liquidity, tick_cumulative, timestamp_s);
                    if (x_for_y) { net = i128::neg(net); };
                    liquidity = liquidity_math::add_delta(liquidity, net);
                };
                current_tick = if (x_for_y) { i32::sub(next_tick, i32::from(1)) } else { next_tick };
            } else if (sqrt_price != start_price) {
                current_tick = tick_math::get_tick_at_sqrt_price(sqrt_price);
            };
        };
        assert!(remaining == 0, E_PARTIAL_FILL);
        let (input, output) = if (exact_in) { (amount, calculated) } else { (calculated, amount) };
        if (exact_in) { assert!(output >= amount_limit, E_SLIPPAGE); }
        else { assert!(input <= amount_limit, E_SLIPPAGE); };
        if (!i32::eq(current_tick, old_tick)) {
            let (index, cardinality) = oracle::write(&mut state.observations, state.observation_index,
                timestamp_s, old_tick, old_liquidity, state.observation_cardinality, state.observation_cardinality_next);
            state.observation_index = index;
            state.observation_cardinality = cardinality;
        };
        state.sqrt_price = sqrt_price;
        state.tick = current_tick;
        state.liquidity = liquidity;
        if (x_for_y) { state.fee_growth_x = growth; } else { state.fee_growth_y = growth; };
        let (in_asset, out_asset) = if (x_for_y) { (state.asset_x, state.asset_y) } else { (state.asset_y, state.asset_x) };
        transfer_exact(user, address, in_asset, input);
        let pool_signer = object::generate_signer_for_extending(&state.signer_ref);
        transfer_exact(&pool_signer, signer::address_of(user), out_asset, output);
        (input, output)
    }

    public fun current_tick(pool: Object<Pool>): I32 acquires Pool {
        borrow_global<Pool>(object::object_address(&pool)).tick
    }

    #[test_only]
    public fun test_pool_state(pool: Object<Pool>): (u128, I32, u128, u128, u128) acquires Pool {
        let state = borrow_global<Pool>(object::object_address(&pool));
        (state.sqrt_price, state.tick, state.liquidity, state.fee_growth_x, state.fee_growth_y)
    }

    #[test_only]
    public fun test_position_state(position: Object<Position>): (u128, u128, u128, u64, u64) acquires Position {
        let pos = borrow_global<Position>(object::object_address(&position));
        let (growth_x, growth_y, owed_x, owed_y) = position_accounting::test_checkpoint(&pos.accounting);
        (position_accounting::liquidity(&pos.accounting), growth_x, growth_y, owed_x, owed_y)
    }

    #[test_only]
    public fun test_tick_state(pool: Object<Pool>, tick_index: I32): (bool, u128, i128::I128, u128, u128) acquires Pool {
        let state = borrow_global<Pool>(object::object_address(&pool));
        let (outside_x, outside_y, _) = tick::get_fee_and_reward_growths_outside(&state.ticks, tick_index);
        (tick::is_initialized(&state.ticks, tick_index), tick::get_liquidity_gross(&state.ticks, tick_index), tick::get_liquidity_net(&state.ticks, tick_index), outside_x, outside_y)
    }

    #[test_only]
    public fun test_invariants(pool: Object<Pool>, positions: vector<Object<Position>>, candidates: vector<I32>) acquires Pool, Position {
        let address = object::object_address(&pool);
        let state = borrow_global<Pool>(address);
        assert!(state.sqrt_price >= tick_math::min_sqrt_price() && state.sqrt_price < tick_math::max_sqrt_price(), 100);
        let price_tick = tick_math::get_tick_at_sqrt_price(state.sqrt_price);
        assert!(i32::eq(state.tick, price_tick) ||
            (i32::eq(state.tick, i32::sub(price_tick, i32::from(1))) && state.sqrt_price == tick_math::get_sqrt_price_at_tick(price_tick)), 111);
        let active = 0u128;
        let total_owed_x = 0u256;
        let total_owed_y = 0u256;
        let i = 0;
        while (i < vector::length(&positions)) {
            let pos = borrow_global<Position>(object::object_address(vector::borrow(&positions, i)));
            assert!(pos.pool == address, 101);
            let liquidity = position_accounting::liquidity(&pos.accounting);
            let (last_x, last_y, owed_x, owed_y) = position_accounting::test_checkpoint(&pos.accounting);
            total_owed_x = total_owed_x + (owed_x as u256);
            total_owed_y = total_owed_y + (owed_y as u256);
            if (liquidity > 0) {
                let (principal_x, principal_y) = liquidity_math::get_amounts_for_liquidity(
                    state.sqrt_price, tick_math::get_sqrt_price_at_tick(pos.lower),
                    tick_math::get_sqrt_price_at_tick(pos.upper), liquidity, false,
                );
                total_owed_x = total_owed_x + (principal_x as u256);
                total_owed_y = total_owed_y + (principal_y as u256);
                let (growth_x, growth_y, _) = tick::get_fee_and_reward_growths_inside(
                    &state.ticks, pos.lower, pos.upper, state.tick, state.fee_growth_x, state.fee_growth_y, vector::empty(),
                );
                total_owed_x = total_owed_x + (full_math_u128::mul_div_floor(full_math_u128::wrapping_sub(growth_x, last_x), liquidity, constants::get_q64()) as u256);
                total_owed_y = total_owed_y + (full_math_u128::mul_div_floor(full_math_u128::wrapping_sub(growth_y, last_y), liquidity, constants::get_q64()) as u256);
                if (i32::gte(state.tick, pos.lower) && i32::lt(state.tick, pos.upper)) { active = active + liquidity; };
            };
            i = i + 1;
        };
        assert!(active == state.liquidity, 102);
        assert!((primary_fungible_store::balance(address, state.asset_x) as u256) >= total_owed_x, 103);
        assert!((primary_fungible_store::balance(address, state.asset_y) as u256) >= total_owed_y, 104);
        let net = i128::zero();
        let checked_words = vector::empty<I32>();
        let j = 0;
        while (j < vector::length(&candidates)) {
            let index = *vector::borrow(&candidates, j);
            let exists = tick::is_initialized(&state.ticks, index);
            let (nearest, initialized) = tick_bitmap::next_initialized_tick_within_one_word(&state.bitmap, index, state.tick_spacing, true);
            assert!(exists == (initialized && i32::eq(nearest, index)), 105);
            let expected_gross = 0u128;
            let expected_net = i128::zero();
            let k = 0;
            while (k < vector::length(&positions)) {
                let pos = borrow_global<Position>(object::object_address(vector::borrow(&positions, k)));
                let liquidity = position_accounting::liquidity(&pos.accounting);
                if (i32::eq(pos.lower, index)) {
                    expected_gross = expected_gross + liquidity;
                    expected_net = i128::add(expected_net, i128::from(liquidity));
                };
                if (i32::eq(pos.upper, index)) {
                    expected_gross = expected_gross + liquidity;
                    expected_net = i128::sub(expected_net, i128::from(liquidity));
                };
                k = k + 1;
            };
            assert!(exists == (expected_gross > 0), 107);
            assert!(tick::get_liquidity_gross(&state.ticks, index) == expected_gross, 108);
            assert!(i128::eq(tick::get_liquidity_net(&state.ticks, index), expected_net), 109);
            let (word, _) = tick_bitmap::test_word_position(index, state.tick_spacing);
            let expected_word = 0u256;
            let n = 0;
            while (n < vector::length(&candidates)) {
                let other = *vector::borrow(&candidates, n);
                let (other_word, bit) = tick_bitmap::test_word_position(other, state.tick_spacing);
                if (i32::eq(word, other_word) && tick::is_initialized(&state.ticks, other)) {
                    expected_word = expected_word | (1u256 << bit);
                };
                n = n + 1;
            };
            assert!(tick_bitmap::test_word(&state.bitmap, word) == expected_word, 110);
            if (!vector::contains(&checked_words, &word)) {
                vector::push_back(&mut checked_words, word);
                let slot = 0u32;
                while (slot < 256) {
                    let compressed = i32::add(i32::shl(word, 8), i32::from(slot));
                    let index = i32::mul(compressed, i32::from(state.tick_spacing));
                    let bit_set = (expected_word & (1u256 << (slot as u8))) != 0;
                    assert!(tick::is_initialized(&state.ticks, index) == bit_set, 112);
                    slot = slot + 1;
                };
            };
            if (exists) { net = i128::add(net, tick::get_liquidity_net(&state.ticks, index)); };
            j = j + 1;
        };
        assert!(i128::eq(net, i128::zero()), 106);
    }

    public fun sqrt_price(pool: Object<Pool>): u128 acquires Pool {
        borrow_global<Pool>(object::object_address(&pool)).sqrt_price
    }
    public fun assets(pool: Object<Pool>): (Object<Metadata>, Object<Metadata>) acquires Pool {
        let pool = borrow_global<Pool>(object::object_address(&pool));
        (pool.asset_x, pool.asset_y)
    }
}
