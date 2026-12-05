// SPDX-License-Identifier: AGPL-3.0-or-later
// Local VM rollback fixture. Never publish to a public network.
module rollback_fixture::fixture {
    use std::option;
    use std::signer;
    use std::string;
    use std::vector;
    use aptos_framework::fungible_asset::{Self, Metadata, MintRef, TransferRef};
    use aptos_framework::object::{Self, Object};
    use aptos_framework::primary_fungible_store;
    use defi_local::assets;
    use flowx_clmm::pool::{Self, Pool, Position};
    use flowx_clmm::i32;
    use flowx_clmm::tick_math;

    struct Fixture has key { y: Object<Metadata>, mint: MintRef, transfer: TransferRef, pool: vector<Object<Pool>>, position: vector<Object<Position>> }
    fun init_module(admin: &signer) {
        let c = object::create_named_object(admin, b"rollback-output");
        primary_fungible_store::create_primary_store_enabled_fungible_asset(&c, option::none(),
            string::utf8(b"Rollback Output"), string::utf8(b"OUT"), 6, string::utf8(b""), string::utf8(b""));
        move_to(admin, Fixture { y: object::object_from_constructor_ref(&c),
            mint: fungible_asset::generate_mint_ref(&c), transfer: fungible_asset::generate_transfer_ref(&c), pool: vector[], position: vector[] });
    }
    public entry fun approve(admin: &signer) acquires Fixture {
        pool::approve_asset(admin, assets::usdc());
        pool::approve_asset(admin, borrow_global<Fixture>(@rollback_fixture).y);
    }
    public entry fun mint_y(admin: &signer, to: address, amount: u64) acquires Fixture {
        assert!(signer::address_of(admin) == @rollback_fixture, 1);
        primary_fungible_store::deposit(to, fungible_asset::mint(&borrow_global<Fixture>(@rollback_fixture).mint, amount));
    }
    public entry fun setup_pool(user: &signer) acquires Fixture {
        let f = borrow_global_mut<Fixture>(@rollback_fixture);
        assert!(vector::is_empty(&f.pool), 2);
        let p = pool::create(user, assets::usdc(), f.y, 3000, 60, 18446744073709551616);
        vector::push_back(&mut f.pool, p);
    }
    public entry fun open_first_position(user: &signer) acquires Fixture {
        let f = borrow_global_mut<Fixture>(@rollback_fixture);
        let p = *vector::borrow(&f.pool, 0);
        assert!(vector::is_empty(&f.position), 2);
        let pos = pool::open_position(user, p, i32::neg_from(60), i32::from(60));
        vector::push_back(&mut f.position, pos);
    }
    public entry fun setup(user: &signer) acquires Fixture {
        let f = borrow_global_mut<Fixture>(@rollback_fixture);
        assert!(vector::is_empty(&f.pool), 2);
        let p = pool::create(user, assets::usdc(), f.y, 3000, 60, 18446744073709551616);
        let pos = pool::open_position(user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(user, p, pos, 1000000, true, 1000000, 1000000);
        vector::push_back(&mut f.pool, p);
        vector::push_back(&mut f.position, pos);
    }
    public entry fun add_crossing_ranges(user: &signer) acquires Fixture {
        let f = borrow_global_mut<Fixture>(@rollback_fixture);
        let p = *vector::borrow(&f.pool, 0);
        let b = pool::open_position(user, p, i32::neg_from(120), i32::neg_from(60));
        let c = pool::open_position(user, p, i32::neg_from(180), i32::neg_from(120));
        pool::modify_liquidity(user, p, b, 2000000, true, 1000000, 1000000);
        pool::modify_liquidity(user, p, c, 3000000, true, 1000000, 1000000);
        vector::push_back(&mut f.position, b);
        vector::push_back(&mut f.position, c);
    }
    public entry fun one_cross_swap(user: &signer) acquires Fixture {
        let p = *vector::borrow(&borrow_global<Fixture>(@rollback_fixture).pool, 0);
        pool::swap(user, p, true, true, 4000, tick_math::get_sqrt_price_at_tick(i32::neg_from(119)), 1);
    }
    public entry fun cross_swap(user: &signer) acquires Fixture {
        let p = *vector::borrow(&borrow_global<Fixture>(@rollback_fixture).pool, 0);
        pool::swap(user, p, true, true, 13000, tick_math::get_sqrt_price_at_tick(i32::neg_from(179)), 1);
    }
    public entry fun set_frozen(admin: &signer, user: address, frozen: bool) acquires Fixture {
        assert!(signer::address_of(admin) == @rollback_fixture, 1);
        let f = borrow_global<Fixture>(@rollback_fixture);
        fungible_asset::set_frozen_flag(&f.transfer, primary_fungible_store::primary_store(user, f.y), frozen);
    }
    public entry fun swap(user: &signer) acquires Fixture {
        let p = *vector::borrow(&borrow_global<Fixture>(@rollback_fixture).pool, 0);
        pool::swap(user, p, true, true, 100, tick_math::get_sqrt_price_at_tick(i32::neg_from(59)), 1);
    }
    #[view]
    public fun snapshot(user: address): (address, u64, u64, u64, u64) acquires Fixture {
        let f = borrow_global<Fixture>(@rollback_fixture);
        let p = object::object_address(vector::borrow(&f.pool, 0));
        (p, primary_fungible_store::balance(p, assets::usdc()), primary_fungible_store::balance(p, f.y),
         primary_fungible_store::balance(user, assets::usdc()), primary_fungible_store::balance(user, f.y))
    }
    #[view]
    public fun pool(): address acquires Fixture {
        object::object_address(vector::borrow(&borrow_global<Fixture>(@rollback_fixture).pool, 0))
    }
    #[view]
    public fun position(): address acquires Fixture {
        object::object_address(vector::borrow(&borrow_global<Fixture>(@rollback_fixture).position, 0))
    }
    #[view]
    public fun positions(): vector<address> acquires Fixture {
        let positions = &borrow_global<Fixture>(@rollback_fixture).position;
        let result = vector[];
        let i = 0;
        while (i < vector::length(positions)) {
            vector::push_back(&mut result, object::object_address(vector::borrow(positions, i)));
            i = i + 1;
        };
        result
    }
    #[view]
    public fun price_limit(): u128 { tick_math::get_sqrt_price_at_tick(i32::neg_from(59)) }
    #[view]
    public fun x(): address { object::object_address(&assets::usdc()) }
}
