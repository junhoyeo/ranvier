// SPDX-License-Identifier: AGPL-3.0-or-later
// Local VM only. This market has its own test assets and no protected pool.
module native_liquidity::market {
    use std::option;
    use std::signer;
    use std::string;
    use std::vector;
    use aptos_framework::fungible_asset::{Self, Metadata, MintRef};
    use aptos_framework::object::{Self, Object};
    use aptos_framework::primary_fungible_store;
    use flowx_clmm::i32;
    use flowx_clmm::pool::{Self, Pool, Position};

    const MAKER: address = @0x52;
    const MAX: u64 = 18446744073709551615;
    const E_ADMIN: u64 = 101;
    const E_POSITION: u64 = 102;
    const E_LIMIT: u64 = 103;
    const E_EMPTY: u64 = 104;
    const E_QUOTE: u64 = 105;

    struct Assets has key {
        x: Object<Metadata>, y: Object<Metadata>, mint_x: MintRef, mint_y: MintRef,
    }
    struct Funded has key {}
    // Track removed principal separately because CLMM combines it with fees
    // in the debt checkpoint. Only collect-all can reset these counters.
    struct Entry has store {
        position: Object<Position>, removed_x: u64, removed_y: u64,
    }
    struct Market has key {
        pool: Object<Pool>, entries: vector<Entry>, last_fee: u64,
    }

    fun asset(admin: &signer, symbol: vector<u8>, decimals: u8): (Object<Metadata>, MintRef) {
        let c = object::create_named_object(admin, symbol);
        primary_fungible_store::create_primary_store_enabled_fungible_asset(
            &c, option::none(), string::utf8(symbol), string::utf8(symbol), decimals,
            string::utf8(b""), string::utf8(b""),
        );
        (object::object_from_constructor_ref(&c), fungible_asset::generate_mint_ref(&c))
    }

    fun init_module(admin: &signer) {
        let (x, mint_x) = asset(admin, b"tUSDC", 6);
        let (y, mint_y) = asset(admin, b"tBTC", 8);
        move_to(admin, Assets { x, y, mint_x, mint_y });
    }

    public entry fun approve(admin: &signer) acquires Assets {
        let assets = borrow_global<Assets>(@native_liquidity);
        pool::approve_asset(admin, assets.x);
        pool::approve_asset(admin, assets.y);
    }

    public entry fun fund(owner: &signer) acquires Assets {
        let address = signer::address_of(owner);
        move_to(owner, Funded {});
        let assets = borrow_global<Assets>(@native_liquidity);
        let (x, y) = if (address == MAKER) { (1000000000000, 1000000000) }
            else { (100000000000, 200000000) };
        primary_fungible_store::deposit(address, fungible_asset::mint(&assets.mint_x, x));
        primary_fungible_store::deposit(address, fungible_asset::mint(&assets.mint_y, y));
    }

    public entry fun seed(maker: &signer) acquires Assets {
        assert!(signer::address_of(maker) == MAKER, E_ADMIN);
        let assets = borrow_global<Assets>(@native_liquidity);
        // floor(2^64 * sqrt(10^8 / (45_000 * 10^6))).
        let pool = pool::create(maker, assets.x, assets.y, 3000, 60, 869587855022185480);
        let position = pool::open_position(maker, pool, i32::neg_from(68040), i32::neg_from(54240));
        pool::modify_liquidity(maker, pool, position, 60000000000, true, MAX, MAX);
        let entries = vector[Entry { position, removed_x: 0, removed_y: 0 }];
        move_to(maker, Market { pool, entries, last_fee: 0 });
    }

    fun owned(entries: &mut vector<Entry>, id: u64, owner: &signer): &mut Entry {
        assert!(id > 0 && id <= vector::length(entries), E_POSITION);
        let entry = vector::borrow_mut(entries, id - 1);
        assert!(object::is_owner(entry.position, signer::address_of(owner)), E_POSITION);
        entry
    }

    public entry fun add(
        owner: &signer, id: u64, lower: u32, upper: u32, liquidity: u64, max_x: u64, max_y: u64,
    ) acquires Market {
        let market = borrow_global_mut<Market>(MAKER);
        let pool = market.pool;
        if (id == 0) {
            let n = vector::length(&market.entries);
            assert!(n < 128, E_LIMIT);
            let count = 0;
            let i = 0;
            while (i < n) {
                if (object::is_owner(vector::borrow(&market.entries, i).position, signer::address_of(owner)))
                    count = count + 1;
                i = i + 1;
            };
            assert!(count < 16, E_LIMIT);
            let position = pool::open_position(owner, pool, i32::from_u32(lower), i32::from_u32(upper));
            vector::push_back(&mut market.entries, Entry { position, removed_x: 0, removed_y: 0 });
            id = n + 1;
        };
        let position = owned(&mut market.entries, id, owner).position;
        let (lo, hi, current) = pool::local_range(position);
        assert!((lower == 0 && upper == 0) || (lo == lower && hi == upper), E_POSITION);
        assert!(current + (liquidity as u128) <= 60000000000000, E_LIMIT);
        pool::modify_liquidity(owner, pool, position, (liquidity as u128), true, max_x, max_y);
    }

    public entry fun remove(owner: &signer, id: u64, liquidity: u64, min_x: u64, min_y: u64) acquires Market {
        let market = borrow_global_mut<Market>(MAKER);
        let pool = market.pool;
        let entry = owned(&mut market.entries, id, owner);
        let (x, y) = pool::modify_liquidity(owner, pool, entry.position, (liquidity as u128), false, min_x, min_y);
        entry.removed_x = entry.removed_x + x;
        entry.removed_y = entry.removed_y + y;
    }

    public entry fun collect(owner: &signer, id: u64) acquires Market {
        let market = borrow_global_mut<Market>(MAKER);
        let pool = market.pool;
        let entry = owned(&mut market.entries, id, owner);
        let (x, y) = pool::collect(owner, pool, entry.position, MAX, MAX);
        assert!(x > 0 || y > 0, E_EMPTY);
        entry.removed_x = 0;
        entry.removed_y = 0;
    }

    public entry fun swap(owner: &signer, amount: u64, min_y: u64) acquires Market {
        let market = borrow_global_mut<Market>(MAKER);
        let limit = flowx_clmm::tick_math::min_sqrt_price() + 1;
        let (price, output, fee) = pool::local_quote(market.pool, amount, limit);
        let (_, received) = pool::swap(owner, market.pool, true, true, amount, limit, min_y);
        assert!(received > 0 && received == output && price == pool::sqrt_price(market.pool), E_QUOTE);
        market.last_fee = fee;
    }

    struct Range has drop, copy { lower: u32, upper: u32, liquidity: u128 }
    struct Detail has drop {
        id: u64, position: address, range: Range,
        principal_x: u64, principal_y: u64, owed_x: u64, owed_y: u64, fees_x: u64, fees_y: u64,
    }
    struct Snapshot has drop {
        pool: address, asset_x: address, asset_y: address, fee_rate: u64, spacing: u32,
        price: u128, tick: u32, liquidity: u128, reserve_x: u64, reserve_y: u64,
        balance_x: u64, balance_y: u64, ranges: vector<Range>, positions: vector<Detail>, last_fee: u64,
    }

    #[view]
    public fun snapshot(user: address): Snapshot acquires Market {
        let market = borrow_global<Market>(MAKER);
        let pool = object::object_address(&market.pool);
        let (x, y) = pool::assets(market.pool);
        let (fee_rate, spacing, price, tick, liquidity) = pool::local_state(market.pool);
        let ranges = vector[];
        let positions = vector[];
        let i = 0;
        while (i < vector::length(&market.entries)) {
            let entry = vector::borrow(&market.entries, i);
            let (lower, upper, size) = pool::local_range(entry.position);
            let range = Range { lower, upper, liquidity: size };
            vector::push_back(&mut ranges, range);
            if (object::is_owner(entry.position, user)) {
                let (principal_x, principal_y, owed_x, owed_y) = pool::local_amounts(entry.position);
                vector::push_back(&mut positions, Detail {
                    id: i + 1, position: object::object_address(&entry.position), range,
                    principal_x, principal_y, owed_x, owed_y,
                    fees_x: owed_x - entry.removed_x, fees_y: owed_y - entry.removed_y,
                });
            };
            i = i + 1;
        };
        Snapshot {
            pool, asset_x: object::object_address(&x), asset_y: object::object_address(&y),
            fee_rate, spacing, price, tick, liquidity,
            reserve_x: primary_fungible_store::balance(pool, x), reserve_y: primary_fungible_store::balance(pool, y),
            balance_x: primary_fungible_store::balance(user, x), balance_y: primary_fungible_store::balance(user, y),
            ranges, positions, last_fee: market.last_fee,
        }
    }
}
