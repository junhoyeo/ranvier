// SPDX-License-Identifier: Apache-2.0
#[test_only]
module flowx_clmm::fixture_tests {
    use std::signer;
    use aptos_framework::object;
    use aptos_framework::primary_fungible_store;
    use aptos_framework::timestamp;
    use defi_local::assets;
    use flowx_clmm::pool;

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun pool_initializes_with_local_assets(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        let x = assets::usdc();
        let y = assets::btc();
        let p = pool::create(&user, x, y, 3000, 60, 18446744073709551616);
        let (actual_x, actual_y) = pool::assets(p);
        assert!(object::object_address(&actual_x) == object::object_address(&x), 0);
        assert!(object::object_address(&actual_y) == object::object_address(&y), 1);
        assert!(pool::sqrt_price(p) == 18446744073709551616, 2);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 1, location = flowx_clmm::pool)]
    fun pool_rejects_duplicate_asset(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        let x = assets::usdc();
        pool::create(&user, x, x, 3000, 60, 18446744073709551616);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 4, location = flowx_clmm::pool)]
    fun pool_rejects_out_of_range_price(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        pool::create(&user, assets::usdc(), assets::btc(), 3000, 60, 0);
    }

    #[test(admin = @defi_local, user = @0x42)]
    fun local_assets_are_available(admin: signer, user: signer) {
        assets::initialize_for_test(&admin);
        let asset = assets::usdc();
        assets::mint(&admin, object::object_address(&asset), signer::address_of(&user), 100);
        assert!(primary_fungible_store::balance(signer::address_of(&user), asset) == 100, 0);
    }
}
