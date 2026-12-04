// SPDX-License-Identifier: Apache-2.0
module flowx_clmm::pool {
    use std::signer;
    use std::vector;
    use aptos_framework::fungible_asset::Metadata;
    use aptos_framework::object::{Self, ExtendRef, Object};
    use aptos_framework::timestamp;
    use aptos_std::table::{Self, Table};
    use flowx_clmm::constants;
    use flowx_clmm::i32::I32;
    use flowx_clmm::oracle::{Self, Observation};
    use flowx_clmm::tick::{Self, TickInfo};
    use flowx_clmm::tick_math;

    const E_DUPLICATE_ASSET: u64 = 1;
    const E_INVALID_FEE: u64 = 2;
    const E_INVALID_SPACING: u64 = 3;
    const E_INVALID_PRICE: u64 = 4;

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
        let (index, cardinality) = oracle::initialize(&mut observations, timestamp::now_seconds());
        move_to(&pool_signer, Pool {
            signer_ref, asset_x, asset_y, fee_rate, tick_spacing,
            max_liquidity_per_tick: tick::tick_spacing_to_max_liquidity_per_tick(tick_spacing),
            sqrt_price, tick, liquidity: 0, fee_growth_x: 0, fee_growth_y: 0,
            ticks: table::new(), bitmap: table::new(), observations,
            observation_index: index, observation_cardinality: cardinality,
            observation_cardinality_next: cardinality,
        });
        object::object_from_constructor_ref<Pool>(&constructor)
    }

    public fun sqrt_price(pool: Object<Pool>): u128 acquires Pool {
        borrow_global<Pool>(object::object_address(&pool)).sqrt_price
    }
    public fun assets(pool: Object<Pool>): (Object<Metadata>, Object<Metadata>) acquires Pool {
        let pool = borrow_global<Pool>(object::object_address(&pool));
        (pool.asset_x, pool.asset_y)
    }
}
