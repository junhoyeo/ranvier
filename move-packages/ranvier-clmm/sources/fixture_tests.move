// SPDX-License-Identifier: Apache-2.0
#[test_only]
module flowx_clmm::fixture_tests {
    use std::signer;
    use aptos_framework::object;
    use aptos_framework::primary_fungible_store;
    use aptos_framework::timestamp;
    use defi_local::assets;
    use flowx_clmm::pool;
    use flowx_clmm::i32;

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun mint_burn_collect_uses_real_assets(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        let x = assets::usdc();
        let y = assets::btc();
        let user_address = signer::address_of(&user);
        assets::mint(&admin, object::object_address(&x), user_address, 1000000);
        assets::mint(&admin, object::object_address(&y), user_address, 1000000);
        let p = pool::create(&user, x, y, 3000, 60, 18446744073709551616);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        let (paid_x, paid_y) = pool::modify_liquidity(&user, p, position, 100000, true, 1000000, 1000000);
        assert!(paid_x > 0 && paid_y > 0, 0);
        timestamp::update_global_time_for_test_secs(1);
        let (burn_x, burn_y) = pool::modify_liquidity(&user, p, position, 100000, false, 0, 0);
        let (collected_x, collected_y) = pool::collect(&user, p, position, 1000000, 1000000);
        assert!(collected_x == burn_x && collected_y == burn_y, 1);
        assert!(primary_fungible_store::balance(user_address, x) == 1000000 - paid_x + collected_x, 2);
        assert!(primary_fungible_store::balance(user_address, y) == 1000000 - paid_y + collected_y, 3);
        assert!(primary_fungible_store::balance(object::object_address(&p), x) == paid_x - collected_x, 4);
        assert!(primary_fungible_store::balance(object::object_address(&p), y) == paid_y - collected_y, 5);
    }

    #[test(admin = @defi_local, user = @0x42, attacker = @0x43, framework = @0x1)]
    #[expected_failure(abort_code = 5, location = flowx_clmm::pool)]
    fun position_rejects_non_owner(admin: signer, user: signer, attacker: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        let p = pool::create(&user, assets::usdc(), assets::btc(), 3000, 60, 18446744073709551616);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(&attacker, p, position, 100000, true, 1000000, 1000000);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 8, location = flowx_clmm::pool)]
    fun mint_rejects_slippage(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        let p = pool::create(&user, assets::usdc(), assets::btc(), 3000, 60, 18446744073709551616);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(&user, p, position, 100000, true, 0, 0);
    }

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
