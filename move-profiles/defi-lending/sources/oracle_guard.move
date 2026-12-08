// SPDX-License-Identifier: AGPL-3.0-or-later
/// Local oracle policy for the lending coordinator.
///
/// This is the on-chain half of `ranvier_core::lending::read_fresh`. The
/// consumer pins one policy per market instead of reading it from the
/// transaction: a stale, zero, future-dated, or over-precise price aborts the
/// entry call before any balance moves.
///
/// The feed here is a local admin fixture. It is not a signed feed, a TWAP, or
/// a risk control, and it must not be published for real-value use.
module defi_lending::oracle_guard {
    use std::signer;
    use aptos_std::table::{Self, Table};
    use aptos_framework::timestamp;

    public const E_NOT_ADMIN: u64 = 1;
    public const E_UNKNOWN_ASSET: u64 = 2;
    public const E_STALE: u64 = 3;
    public const E_FUTURE: u64 = 4;
    public const E_ZERO_PRICE: u64 = 5;
    public const E_DECIMALS: u64 = 6;

    /// Oldest acceptable observation, inclusive, in seconds.
    public const MAX_AGE_SECS: u64 = 60;

    /// Above this many decimals a price is unusable for the u128 math here.
    public const MAX_DECIMALS: u8 = 6;

    struct Price has copy, drop, store {
        value: u128,
        decimals: u8,
        last_update: u64,
    }

    struct Oracle has key {
        admin: address,
        prices: Table<address, Price>,
    }

    public entry fun initialize(admin: &signer) {
        let addr = signer::address_of(admin);
        assert!(!exists<Oracle>(addr), E_NOT_ADMIN);
        move_to(admin, Oracle { admin: addr, prices: table::new() });
    }

    /// Publish a local test observation. Only the initializing account may.
    public entry fun set_price(
        admin: &signer,
        asset: address,
        value: u128,
        decimals: u8,
    ) acquires Oracle {
        let oracle = borrow_global_mut<Oracle>(@defi_lending);
        assert!(signer::address_of(admin) == oracle.admin, E_NOT_ADMIN);
        table::upsert(
            &mut oracle.prices,
            asset,
            Price { value, decimals, last_update: timestamp::now_seconds() },
        );
    }

    /// The pinned policy, exposed so a verifier can assert it off chain.
    public fun policy(): (u64, u8) {
        (MAX_AGE_SECS, MAX_DECIMALS)
    }

    /// Fresh value or abort. `now` must come from the frame, never the caller.
    public fun read_fresh(asset: address, now: u64): u128 acquires Oracle {
        let oracle = borrow_global<Oracle>(@defi_lending);
        assert!(table::contains(&oracle.prices, asset), E_UNKNOWN_ASSET);
        let price = *table::borrow(&oracle.prices, asset);
        assert!(price.value > 0, E_ZERO_PRICE);
        assert!(price.last_update <= now, E_FUTURE);
        assert!(now - price.last_update <= MAX_AGE_SECS, E_STALE);
        assert!(price.decimals <= MAX_DECIMALS, E_DECIMALS);
        price.value
    }

    public fun decimals_of(asset: address): u8 acquires Oracle {
        let oracle = borrow_global<Oracle>(@defi_lending);
        assert!(table::contains(&oracle.prices, asset), E_UNKNOWN_ASSET);
        table::borrow(&oracle.prices, asset).decimals
    }

    #[test_only]
    public fun set_price_for_test(admin: &signer, asset: address, value: u128, decimals: u8, at: u64) acquires Oracle {
        let oracle = borrow_global_mut<Oracle>(@defi_lending);
        assert!(signer::address_of(admin) == oracle.admin, E_NOT_ADMIN);
        table::upsert(&mut oracle.prices, asset, Price { value, decimals, last_update: at });
    }
}
