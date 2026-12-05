// SPDX-License-Identifier: AGPL-3.0-or-later
module defi_local::local_oracle {
    use std::signer;
    use aptos_std::table::{Self, Table};
    use aptos_framework::timestamp;
    use defi_local::price::{Self, Price};
    const E_NOT_ADMIN: u64 = 1;
    const E_STALE: u64 = 2;
    struct Feed has key { prices: Table<address, Price> }
    fun init_module(admin: &signer) { move_to(admin, Feed { prices: table::new() }); }
    public entry fun set(admin: &signer, asset: address, value: u64, decimals: u8) acquires Feed {
        assert!(signer::address_of(admin) == @defi_local, E_NOT_ADMIN);
        let prices = &mut borrow_global_mut<Feed>(@defi_local).prices;
        table::upsert(prices, asset, price::new(value, decimals, timestamp::now_seconds()));
    }
    public fun read(asset: address): Price acquires Feed { *table::borrow(&borrow_global<Feed>(@defi_local).prices, asset) }
    public fun read_fresh(asset: address, max_age: u64): Price acquires Feed {
        let p = read(asset);
        assert!(!price::is_stale(&p, timestamp::now_seconds(), max_age), E_STALE);
        p
    }
    #[test(admin = @defi_local, framework = @0x1)]
    fun set_and_read(admin: signer, framework: signer) acquires Feed {
        timestamp::set_time_has_started_for_testing(&framework);
        init_module(&admin);
        set(&admin, @0x42, 123, 6);
        let p = read_fresh(@0x42, 0);
        assert!(price::value(&p) == 123 && price::decimals(&p) == 6, 10);
        set(&admin, @0x42, 456, 8);
        let p = read(@0x42);
        assert!(price::value(&p) == 456 && price::decimals(&p) == 8, 11);
    }
    #[test(admin = @defi_local, user = @0x42)]
    #[expected_failure(abort_code = E_NOT_ADMIN)]
    fun unauthorized_set(admin: signer, user: signer) acquires Feed {
        init_module(&admin);
        set(&user, @0x42, 1, 6);
    }
}
