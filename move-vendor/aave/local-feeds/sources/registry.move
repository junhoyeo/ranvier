/// Locally administered prices for tests only. Not a production price feed.
module data_feeds::registry {
    use std::signer;
    use std::string::String;
    use aptos_std::smart_table::{Self, SmartTable};

    struct Benchmark has copy, drop, store { value: u256, timestamp: u256 }
    struct Feeds has key { values: SmartTable<vector<u8>, Benchmark> }

    fun init_module(admin: &signer) { move_to(admin, Feeds { values: smart_table::new() }); }

    /// The account holding the local feed controls updates.
    public entry fun set_price(admin: &signer, id: vector<u8>, value: u256, timestamp: u256) acquires Feeds {
        assert!(signer::address_of(admin) == @data_feeds, 1);
        assert!(value > 0, 2);
        smart_table::upsert(&mut borrow_global_mut<Feeds>(@data_feeds).values, id, Benchmark { value, timestamp });
    }
    public fun get(id: vector<u8>): Benchmark acquires Feeds {
        *smart_table::borrow(&borrow_global<Feeds>(@data_feeds).values, id)
    }
    public fun get_benchmark_value(benchmark: &Benchmark): u256 { benchmark.value }
    public fun get_benchmark_timestamp(benchmark: &Benchmark): u256 { benchmark.timestamp }

    #[test_only] public fun set_up_test(admin: &signer, _platform: &signer) { init_module(admin) }
    #[test_only] public fun set_feed_for_test(_id: vector<u8>, _description: String, _config: vector<u8>) { }
    #[test_only] public fun get_feeds_len(): u64 acquires Feeds { smart_table::length(&borrow_global<Feeds>(@data_feeds).values) }
    #[test_only] public fun perform_update_for_test(id: vector<u8>, timestamp: u256, value: u256, _extra: vector<u8>) acquires Feeds {
        smart_table::upsert(&mut borrow_global_mut<Feeds>(@data_feeds).values, id, Benchmark { value, timestamp });
    }
}
