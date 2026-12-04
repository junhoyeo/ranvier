// SPDX-License-Identifier: Apache-2.0
#[test_only]
module flowx_clmm::fixture_tests {
    use std::signer;
    use std::bcs;
    use std::vector;
    use std::string;
    use std::option;
    use std::features;
    use aptos_framework::account;
    use aptos_framework::permissioned_signer;
    use aptos_framework::dispatchable_fungible_asset;
    use aptos_framework::fungible_asset;
    use aptos_framework::function_info;
    use aptos_framework::object;
    use aptos_framework::primary_fungible_store;
    use aptos_framework::timestamp;
    use defi_local::assets;
    use flowx_clmm::pool;
    use flowx_clmm::i32;

    public fun failing_withdraw_hook<T: key>(
        _store: object::Object<T>, _amount: u64, _transfer_ref: &fungible_asset::TransferRef,
    ): fungible_asset::FungibleAsset { abort 999 }

    fun register_hook(constructor: &object::ConstructorRef) {
        let package_admin = account::create_signer_for_test(@flowx_clmm);
        let hook = function_info::new_function_info(&package_admin, string::utf8(b"fixture_tests"), string::utf8(b"failing_withdraw_hook"));
        dispatchable_fungible_asset::register_dispatch_functions(constructor, option::some(hook), option::none(), option::none());
    }

    fun initialize_policy() {
        let package_admin = account::create_signer_for_test(@flowx_clmm);
        pool::initialize_policy_for_test(&package_admin);
        pool::approve_asset(&package_admin, assets::usdc());
        pool::approve_asset(&package_admin, assets::btc());
    }

    #[test(admin = @defi_local, user = @0x42, attacker = @0x43, framework = @0x1)]
    fun pool_owner_is_uncontrolled_resource_account(admin: signer, user: signer, attacker: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let p = pool::create(&user, assets::usdc(), assets::btc(), 3000, 60, 18446744073709551616);
        let owner = object::owner(p);
        assert!(!object::owns(p, signer::address_of(&user)), 0);
        assert!(!object::owns(p, signer::address_of(&attacker)), 1);
        assert!(!object::ungated_transfer_allowed(p), 2);
        assert!(owner == account::create_resource_address(&signer::address_of(&user), bcs::to_bytes(&object::object_address(&p))), 4);
        assert!(account::get_signer_capability_offer_for(owner) == owner, 5);
        let zeros = vector::empty<u8>();
        let i = 0;
        while (i < 32) { vector::push_back(&mut zeros, 0); i = i + 1; };
        assert!(account::get_authentication_key(owner) == zeros, 3);
    }

    #[test(admin = @defi_local, user = @0x42, attacker = @0x43, framework = @0x1)]
    #[expected_failure(abort_code = 327688, location = aptos_framework::fungible_asset)]
    fun creator_cannot_withdraw_pool_reserve(admin: signer, user: signer, attacker: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let x = assets::usdc();
        let p = pool::create(&user, x, assets::btc(), 3000, 60, 18446744073709551616);
        assets::mint(&admin, object::object_address(&x), object::object_address(&p), 1);
        let store = primary_fungible_store::primary_store(object::object_address(&p), x);
        let stolen = fungible_asset::withdraw(&user, store, 1);
        primary_fungible_store::deposit(signer::address_of(&attacker), stolen);
    }

    #[test(admin = @defi_local, user = @0x42, attacker = @0x43, framework = @0x1)]
    #[expected_failure(abort_code = 327688, location = aptos_framework::fungible_asset)]
    fun unrelated_signer_cannot_withdraw_pool_reserve(admin: signer, user: signer, attacker: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let x = assets::usdc();
        let p = pool::create(&user, x, assets::btc(), 3000, 60, 18446744073709551616);
        assets::mint(&admin, object::object_address(&x), object::object_address(&p), 1);
        let store = primary_fungible_store::primary_store(object::object_address(&p), x);
        let stolen = fungible_asset::withdraw(&attacker, store, 1);
        primary_fungible_store::deposit(signer::address_of(&attacker), stolen);
    }

    #[test(admin = @defi_local, framework = @0x1)]
    #[expected_failure(abort_code = 14, location = flowx_clmm::pool)]
    fun restricted_package_signer_cannot_approve_asset(admin: signer, framework: signer) {
        assets::initialize_for_test(&admin);
        initialize_policy();
        features::change_feature_flags_for_testing(&framework, vector[features::get_permissioned_signer_feature()], vector[]);
        let master = account::create_signer_for_test(@flowx_clmm);
        let handle = permissioned_signer::create_permissioned_handle(&master);
        let restricted = permissioned_signer::signer_from_permissioned_handle(&handle);
        pool::approve_asset(&restricted, assets::usdc());
        permissioned_signer::destroy_permissioned_handle(handle);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 13, location = flowx_clmm::pool)]
    fun pool_rejects_unlisted_asset(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let constructor = object::create_named_object(&admin, b"unlisted-test");
        primary_fungible_store::create_primary_store_enabled_fungible_asset(&constructor, option::none(),
            string::utf8(b"Unlisted"), string::utf8(b"NO"), 6, string::utf8(b""), string::utf8(b""));
        let unlisted = object::object_from_constructor_ref<fungible_asset::Metadata>(&constructor);
        pool::create(&user, assets::usdc(), unlisted, 3000, 60, 18446744073709551616);
    }

    #[test(admin = @defi_local, user = @0x42)]
    #[expected_failure(abort_code = 14, location = flowx_clmm::pool)]
    fun non_admin_cannot_approve_asset(admin: signer, user: signer) {
        assets::initialize_for_test(&admin);
        initialize_policy();
        pool::approve_asset(&user, assets::usdc());
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 11, location = flowx_clmm::pool)]
    fun pool_rejects_dispatchable_asset(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let constructor = object::create_named_object(&admin, b"dispatchable-test");
        primary_fungible_store::create_primary_store_enabled_fungible_asset(&constructor, option::none(),
            string::utf8(b"Dispatch Test"), string::utf8(b"HOOK"), 6, string::utf8(b""), string::utf8(b""));
        register_hook(&constructor);
        let hook_asset = object::object_from_constructor_ref<fungible_asset::Metadata>(&constructor);
        let package_admin = account::create_signer_for_test(@flowx_clmm);
        pool::approve_asset(&package_admin, hook_asset);
        pool::create(&user, assets::usdc(), hook_asset, 3000, 60, 18446744073709551616);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 11, location = flowx_clmm::pool)]
    fun late_registered_hook_rejects_nonzero_movement(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let constructor = object::create_named_object(&admin, b"late-hook");
        primary_fungible_store::create_primary_store_enabled_fungible_asset(&constructor, option::none(),
            string::utf8(b"Late Hook"), string::utf8(b"LATE"), 6, string::utf8(b""), string::utf8(b""));
        let mint_ref = fungible_asset::generate_mint_ref(&constructor);
        let asset = object::object_from_constructor_ref<fungible_asset::Metadata>(&constructor);
        let package_admin = account::create_signer_for_test(@flowx_clmm);
        pool::approve_asset(&package_admin, asset);
        let p = pool::create(&user, asset, assets::usdc(), 3000, 60, 18446744073709551616);
        primary_fungible_store::deposit(signer::address_of(&user), fungible_asset::mint(&mint_ref, 100000));
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        register_hook(&constructor);
        pool::modify_liquidity(&user, p, position, 100000, true, 100000, 100000);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun frozen_x_does_not_block_y_only_collection(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let constructor = object::create_named_object(&admin, b"freeze-test");
        primary_fungible_store::create_primary_store_enabled_fungible_asset(&constructor, option::none(),
            string::utf8(b"Freeze Test"), string::utf8(b"FROZEN"), 6, string::utf8(b""), string::utf8(b""));
        let mint_ref = fungible_asset::generate_mint_ref(&constructor);
        let transfer_ref = fungible_asset::generate_transfer_ref(&constructor);
        let x = object::object_from_constructor_ref<fungible_asset::Metadata>(&constructor);
        let y = assets::usdc();
        let package_admin = account::create_signer_for_test(@flowx_clmm);
        pool::approve_asset(&package_admin, x);
        primary_fungible_store::deposit(signer::address_of(&user), fungible_asset::mint(&mint_ref, 100000));
        assets::mint(&admin, object::object_address(&y), signer::address_of(&user), 100000);
        let p = pool::create(&user, x, y, 3000, 60, 18446744073709551616);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(&user, p, position, 100000, true, 100000, 100000);
        let (_, owed_y) = pool::modify_liquidity(&user, p, position, 100000, false, 0, 0);
        let store = primary_fungible_store::primary_store(object::object_address(&p), x);
        fungible_asset::set_frozen_flag(&transfer_ref, store, true);
        let (collected_x, collected_y) = pool::collect(&user, p, position, 0, 100000);
        assert!(collected_x == 0 && collected_y == owed_y && collected_y > 0, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun oracle_grows_and_interpolates(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let x = assets::usdc(); let y = assets::btc();
        assets::mint(&admin, object::object_address(&x), signer::address_of(&user), 1000000);
        assets::mint(&admin, object::object_address(&y), signer::address_of(&user), 1000000);
        let p = pool::create(&user, x, y, 3000, 60, 18446744073709551616);
        pool::grow_observations(p, 2);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        timestamp::update_global_time_for_test_secs(10);
        pool::modify_liquidity(&user, p, position, 100000, true, 1000000, 1000000);
        timestamp::update_global_time_for_test_secs(20);
        pool::modify_liquidity(&user, p, position, 100000, false, 0, 0);
        let (_, seconds) = pool::observe(p, vector[5]);
        let expected = (10u256 << 128) + (((10u256 << 128) / 100000) * 5 / 10);
        assert!(*vector::borrow(&seconds, 0) == expected, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 1, location = flowx_clmm::oracle)]
    fun oracle_rejects_older_than_history(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let x = assets::usdc(); let y = assets::btc();
        assets::mint(&admin, object::object_address(&x), signer::address_of(&user), 1000000);
        assets::mint(&admin, object::object_address(&y), signer::address_of(&user), 1000000);
        let p = pool::create(&user, x, y, 3000, 60, 18446744073709551616);
        pool::grow_observations(p, 2);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        timestamp::update_global_time_for_test_secs(10);
        pool::modify_liquidity(&user, p, position, 100000, true, 1000000, 1000000);
        timestamp::update_global_time_for_test_secs(20);
        pool::modify_liquidity(&user, p, position, 100000, false, 0, 0);
        pool::observe(p, vector[11]);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun mint_burn_collect_uses_real_assets(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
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
        initialize_policy();
        let p = pool::create(&user, assets::usdc(), assets::btc(), 3000, 60, 18446744073709551616);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(&attacker, p, position, 100000, true, 1000000, 1000000);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 8, location = flowx_clmm::pool)]
    fun mint_rejects_slippage(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let p = pool::create(&user, assets::usdc(), assets::btc(), 3000, 60, 18446744073709551616);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(&user, p, position, 100000, true, 0, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun pool_initializes_with_local_assets(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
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
        initialize_policy();
        let x = assets::usdc();
        pool::create(&user, x, x, 3000, 60, 18446744073709551616);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 4, location = flowx_clmm::pool)]
    fun pool_rejects_out_of_range_price(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        pool::create(&user, assets::usdc(), assets::btc(), 3000, 60, 0);
    }

    #[test(admin = @defi_local, user = @0x42)]
    fun local_assets_are_available(admin: signer, user: signer) {
        assets::initialize_for_test(&admin);
        initialize_policy();
        let asset = assets::usdc();
        assets::mint(&admin, object::object_address(&asset), signer::address_of(&user), 100);
        assert!(primary_fungible_store::balance(signer::address_of(&user), asset) == 100, 0);
    }
}
