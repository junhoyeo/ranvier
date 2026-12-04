/// Local adapter for tests only; this is not a production oracle.
module data_feeds::router {
    use std::vector;
    use data_feeds::registry::{Self, Benchmark};
    public fun get_benchmarks(_caller: &signer, ids: vector<vector<u8>>, _extra: vector<u8>): vector<Benchmark> {
        vector::map(ids, |id| registry::get(id))
    }
    #[test_only] public fun init_module_for_testing(_admin: &signer) { }
}
