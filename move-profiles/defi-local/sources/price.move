// SPDX-License-Identifier: AGPL-3.0-or-later
module defi_local::price {
    const E_ZERO_PRICE: u64 = 1;
    struct Price has copy, drop, store { value: u64, decimals: u8, last_update: u64 }
    public fun new(value: u64, decimals: u8, last_update: u64): Price {
        assert!(value > 0, E_ZERO_PRICE);
        Price { value, decimals, last_update }
    }
    public fun value(price: &Price): u64 { price.value }
    public fun decimals(price: &Price): u8 { price.decimals }
    public fun last_update(price: &Price): u64 { price.last_update }
    public fun is_stale(price: &Price, now: u64, max_age: u64): bool {
        price.last_update > now || now - price.last_update > max_age
    }
    #[test]
    fun freshness() {
        let p = new(123, 6, 100);
        assert!(!is_stale(&p, 110, 10), 10);
        assert!(is_stale(&p, 111, 10), 11);
        assert!(is_stale(&p, 99, 10), 12);
    }
}
