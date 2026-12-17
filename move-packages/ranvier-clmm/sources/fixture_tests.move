// SPDX-License-Identifier: AGPL-3.0-or-later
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
    use flowx_clmm::router;
    use flowx_clmm::i32;
    use flowx_clmm::i64;
    use flowx_clmm::comparator;
    use flowx_clmm::tick_math;
    use flowx_clmm::swap_math;
    use flowx_clmm::liquidity_math;

    public fun failing_withdraw_hook<T: key>(
        _store: object::Object<T>, _amount: u64, _transfer_ref: &fungible_asset::TransferRef,
    ): fungible_asset::FungibleAsset { abort 999 }

    fun register_hook(constructor: &object::ConstructorRef) {
        let package_admin = account::create_signer_for_test(@flowx_clmm);
        let hook = function_info::new_function_info(&package_admin, string::utf8(b"fixture_tests"), string::utf8(b"failing_withdraw_hook"));
        dispatchable_fungible_asset::register_dispatch_functions(constructor, option::some(hook), option::none(), option::none());
    }

    fun fixture_x(): object::Object<fungible_asset::Metadata> {
        let a = assets::btc(); let b = assets::usdc();
        let aa = object::object_address(&a); let bb = object::object_address(&b);
        if (comparator::is_greater_than(&comparator::compare(&aa, &bb))) { a } else { b }
    }

    fun fixture_y(): object::Object<fungible_asset::Metadata> {
        let a = assets::btc(); let b = assets::usdc();
        let aa = object::object_address(&a); let bb = object::object_address(&b);
        if (comparator::is_greater_than(&comparator::compare(&aa, &bb))) { b } else { a }
    }

    fun initialize_policy() {
        let package_admin = account::create_signer_for_test(@flowx_clmm);
        pool::initialize_policy_for_test(&package_admin);
        pool::approve_asset(&package_admin, fixture_x());
        pool::approve_asset(&package_admin, fixture_y());
    }

    fun protected_pool(owner: &signer): (signer, object::Object<pool::Pool>) {
        let seed = b"protected-test-owner";
        let (market, _) = account::create_resource_account(owner, seed);
        let p = pool::create_protected_at(
            &market, fixture_x(), fixture_y(), 500, 10,
            18446744073709551616, signer::address_of(&market), 1,
        );
        (market, p)
    }

    #[test(admin = @defi_local, owner = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 16, location = flowx_clmm::pool)]
    fun protected_pool_rejects_public_position_creation(admin: signer, owner: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let (_, p) = protected_pool(&owner);
        pool::open_position(&owner, p, i32::neg_from(100), i32::from(100));
    }

    #[test(admin = @defi_local, owner = @0x42, attacker = @0x43, framework = @0x1)]
    #[expected_failure(abort_code = 16, location = flowx_clmm::pool)]
    fun protected_pool_rejects_extra_lp_even_for_attacker(admin: signer, owner: signer, attacker: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let (_, p) = protected_pool(&owner);
        pool::open_protected_position(&attacker, p, i32::neg_from(100), i32::from(100));
    }

    #[test(admin = @defi_local, owner = @0x42, attacker = @0x43, framework = @0x1)]
    #[expected_failure(abort_code = 16, location = flowx_clmm::pool)]
    fun protected_pool_rejects_unregistered_swapper(admin: signer, owner: signer, attacker: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let (_, p) = protected_pool(&owner);
        pool::swap_protected_at(
            &attacker, p, true, true, 1,
            tick_math::min_sqrt_price() + 1, 0, 1,
        );
    }

    #[test(admin = @defi_local, user = @0x42, attacker = @0x43, framework = @0x1)]
    fun pool_owner_is_uncontrolled_resource_account(admin: signer, user: signer, attacker: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let p = pool::create(&user, fixture_x(), fixture_y(), 3000, 60, 18446744073709551616);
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
        let x = fixture_x();
        let p = pool::create(&user, x, fixture_y(), 3000, 60, 18446744073709551616);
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
        let x = fixture_x();
        let p = pool::create(&user, x, fixture_y(), 3000, 60, 18446744073709551616);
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
        pool::approve_asset(&restricted, fixture_x());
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
        pool::create(&user, fixture_x(), unlisted, 3000, 60, 18446744073709551616);
    }

    #[test(admin = @defi_local, user = @0x42)]
    #[expected_failure(abort_code = 14, location = flowx_clmm::pool)]
    fun non_admin_cannot_approve_asset(admin: signer, user: signer) {
        assets::initialize_for_test(&admin);
        initialize_policy();
        pool::approve_asset(&user, fixture_x());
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
        pool::create(&user, fixture_x(), hook_asset, 3000, 60, 18446744073709551616);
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
        let p = pool::create(&user, fixture_x(), asset, 3000, 60, 18446744073709551616);
        assets::mint(&admin, object::object_address(&fixture_x()), signer::address_of(&user), 100000);
        primary_fungible_store::deposit(signer::address_of(&user), fungible_asset::mint(&mint_ref, 100000));
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        register_hook(&constructor);
        pool::modify_liquidity(&user, p, position, 100000, true, 100000, 100000);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 327683, location = aptos_framework::fungible_asset)]
    fun swap_aborts_if_second_transfer_is_frozen(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let constructor = object::create_named_object(&admin, b"frozen-output");
        primary_fungible_store::create_primary_store_enabled_fungible_asset(&constructor, option::none(),
            string::utf8(b"Frozen Output"), string::utf8(b"OUT"), 6, string::utf8(b""), string::utf8(b""));
        let mint_ref = fungible_asset::generate_mint_ref(&constructor);
        let transfer_ref = fungible_asset::generate_transfer_ref(&constructor);
        let y = object::object_from_constructor_ref<fungible_asset::Metadata>(&constructor);
        let x = fixture_x();
        let package_admin = account::create_signer_for_test(@flowx_clmm);
        pool::approve_asset(&package_admin, y);
        primary_fungible_store::deposit(signer::address_of(&user), fungible_asset::mint(&mint_ref, 1000000));
        assets::mint(&admin, object::object_address(&x), signer::address_of(&user), 1000000);
        let p = pool::create(&user, x, y, 3000, 60, 18446744073709551616);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(&user, p, position, 1000000, true, 1000000, 1000000);
        let store = primary_fungible_store::primary_store(object::object_address(&p), y);
        fungible_asset::set_frozen_flag(&transfer_ref, store, true);
        pool::swap(&user, p, true, true, 100, tick_math::get_sqrt_price_at_tick(i32::neg_from(59)), 1);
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
        let y = fixture_x();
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
        let x = fixture_x(); let y = fixture_y();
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
        let x = fixture_x(); let y = fixture_y();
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

    #[test]
    fun unequal_liquidity_swap_step_reference() {
        let q = 18446744073709551616u128;
        let t60 = tick_math::get_sqrt_price_at_tick(i32::neg_from(60));
        let t120 = tick_math::get_sqrt_price_at_tick(i32::neg_from(120));
        let t179 = tick_math::get_sqrt_price_at_tick(i32::neg_from(179));
        let (price, input, output, fee) = swap_math::compute_swap_step(q, t60, 1000000, 13000, 3000, true);
        assert!(price == t60 && input == 3005 && fee == 10 && output == 2995, 0);
        let (price, input, output, fee) = swap_math::compute_swap_step(price, t120, 2000000, 9985, 3000, true);
        assert!(price == t120 && input == 6027 && fee == 19 && output == 5972, 1);
        let (price, input, output, fee) = swap_math::compute_swap_step(price, t179, 3000000, 3939, 3000, true);
        assert!(price == 18312572719614527194 && input == 3927 && fee == 12 && output == 3875, 2);
        let (price, input, output, fee) = swap_math::compute_swap_step(price, t120, 3000000, 4000, 3000, false);
        assert!(price == t120 && input == 3876 && fee == 12 && output == 3926, 3);
        let (price, input, output, fee) = swap_math::compute_swap_step(price, tick_math::get_sqrt_price_at_tick(i32::neg_from(61)), 2000000, 74, 3000, false);
        assert!(price == 18337074901456525096 && input == 74 && fee == 1 && output == 74, 4);
    }

    #[test(admin = @defi_local, a = @0x44, b = @0x45, c = @0x46, trader = @0x47, framework = @0x1)]
    fun unequal_liquidity_crossings_distribute_fees(admin: signer, a: signer, b: signer, c: signer, trader: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let x = fixture_x(); let y = fixture_y();
        let recipients = vector[signer::address_of(&a), signer::address_of(&b), signer::address_of(&c), signer::address_of(&trader)];
        let i = 0;
        while (i < 4) {
            let owner = *vector::borrow(&recipients, i);
            assets::mint(&admin, object::object_address(&x), owner, 1000000);
            assets::mint(&admin, object::object_address(&y), owner, 1000000);
            i = i + 1;
        };
        let p = pool::create(&a, x, y, 3000, 60, 18446744073709551616);
        let pa = pool::open_position(&a, p, i32::neg_from(60), i32::from(60));
        let pb = pool::open_position(&b, p, i32::neg_from(120), i32::neg_from(60));
        let pc = pool::open_position(&c, p, i32::neg_from(180), i32::neg_from(120));
        let (ax, ay) = pool::modify_liquidity(&a, p, pa, 1000000, true, 1000000, 1000000);
        let (bx, by) = pool::modify_liquidity(&b, p, pb, 2000000, true, 1000000, 1000000);
        let (cx, cy) = pool::modify_liquidity(&c, p, pc, 3000000, true, 1000000, 1000000);
        assert!(ax == 2996 && ay == 2996 && bx == 0 && by == 5973 && cx == 0 && cy == 8933, 0);
        let (input, output) = pool::swap(&trader, p, true, true, 13000, tick_math::get_sqrt_price_at_tick(i32::neg_from(179)), 1);
        assert!(input == 13000 && output == 12842 && pool::sqrt_price(p) == 18312572719614527194 && i32::eq(pool::current_tick(p), i32::neg_from(147)), 1);
        let (input, output) = pool::swap(&trader, p, false, false, 4000, tick_math::get_sqrt_price_at_tick(i32::neg_from(61)), 10000);
        assert!(input == 3963 && output == 4000 && pool::sqrt_price(p) == 18337074901456525096 && i32::eq(pool::current_tick(p), i32::neg_from(120)), 2);
        let (ax, ay) = pool::collect(&a, p, pa, 1000000, 1000000);
        let (bx, by) = pool::collect(&b, p, pb, 1000000, 1000000);
        let (cx, cy) = pool::collect(&c, p, pc, 1000000, 1000000);
        assert!(ax == 9 && ay == 0 && bx == 18 && by == 0 && cx == 11 && cy == 11, 3);
        let (ax, ay) = pool::modify_liquidity(&a, p, pa, 1000000, false, 0, 0);
        let (bx, by) = pool::modify_liquidity(&b, p, pb, 2000000, false, 0, 0);
        let (cx, cy) = pool::modify_liquidity(&c, p, pc, 3000000, false, 0, 0);
        assert!(ax == 5999 && ay == 0 && bx == 5952 && by == 73 && cx == 0 && cy == 8932, 4);
        pool::collect(&a, p, pa, 1000000, 1000000);
        pool::collect(&b, p, pb, 1000000, 1000000);
        pool::collect(&c, p, pc, 1000000, 1000000);
        assert!(primary_fungible_store::balance(object::object_address(&p), x) == 7, 5);
        assert!(primary_fungible_store::balance(object::object_address(&p), y) == 7, 6);
        assert!(primary_fungible_store::balance(signer::address_of(&a), x) == 1003012 && primary_fungible_store::balance(signer::address_of(&a), y) == 997004, 7);
        assert!(primary_fungible_store::balance(signer::address_of(&b), x) == 1005970 && primary_fungible_store::balance(signer::address_of(&b), y) == 994100, 8);
        assert!(primary_fungible_store::balance(signer::address_of(&c), x) == 1000011 && primary_fungible_store::balance(signer::address_of(&c), y) == 1000010, 9);
        assert!(primary_fungible_store::balance(signer::address_of(&trader), x) == 991000 && primary_fungible_store::balance(signer::address_of(&trader), y) == 1008879, 10);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun swap_crosses_initialized_tick_and_collects_fees(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let x = fixture_x();
        let y = fixture_y();
        let user_address = signer::address_of(&user);
        assets::mint(&admin, object::object_address(&x), user_address, 1000000);
        assets::mint(&admin, object::object_address(&y), user_address, 1000000);
        let p = pool::create(&user, x, y, 3000, 60, 18446744073709551616);
        let a = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        let b = pool::open_position(&user, p, i32::neg_from(120), i32::neg_from(60));
        let c = pool::open_position(&user, p, i32::neg_from(180), i32::neg_from(120));
        pool::modify_liquidity(&user, p, a, 1000000, true, 1000000, 1000000);
        pool::modify_liquidity(&user, p, b, 1000000, true, 1000000, 1000000);
        pool::modify_liquidity(&user, p, c, 1000000, true, 1000000, 1000000);
        let (input, output) = pool::swap(&user, p, true, true, 8000, tick_math::get_sqrt_price_at_tick(i32::neg_from(179)), 1);
        assert!(input == 8000 && output == 7908, 0);
        assert!(pool::sqrt_price(p) < tick_math::get_sqrt_price_at_tick(i32::neg_from(120)), 1);
        let (reverse_input, reverse_output) = pool::swap(&user, p, false, false, 2000, tick_math::get_sqrt_price_at_tick(i32::neg_from(61)), 5000);
        assert!(reverse_input == 1981 && reverse_output == 2000, 6);
        let (fee_ax, fee_ay) = pool::collect(&user, p, a, 1000000, 1000000);
        let (fee_bx, fee_by) = pool::collect(&user, p, b, 1000000, 1000000);
        let (fee_cx, fee_cy) = pool::collect(&user, p, c, 1000000, 1000000);
        assert!(fee_ax == 9 && fee_ay == 0, 2);
        assert!(fee_bx == 9 && fee_by == 0, 7);
        assert!(fee_cx == 5 && fee_cy == 5, 8);
        pool::modify_liquidity(&user, p, a, 1000000, false, 0, 0);
        pool::modify_liquidity(&user, p, b, 1000000, false, 0, 0);
        pool::modify_liquidity(&user, p, c, 1000000, false, 0, 0);
        pool::collect(&user, p, a, 1000000, 1000000);
        pool::collect(&user, p, b, 1000000, 1000000);
        pool::collect(&user, p, c, 1000000, 1000000);
        assert!(primary_fungible_store::balance(user_address, x) + primary_fungible_store::balance(object::object_address(&p), x) == 1000000, 3);
        assert!(primary_fungible_store::balance(user_address, y) + primary_fungible_store::balance(object::object_address(&p), y) == 1000000, 4);
        assert!(primary_fungible_store::balance(object::object_address(&p), x) == 7, 9);
        assert!(primary_fungible_store::balance(object::object_address(&p), y) == 7, 10);
    }

    fun setup_unseeded(admin: &signer, user: &signer): object::Object<pool::Pool> {
        assets::initialize_for_test(admin);
        initialize_policy();
        let x = fixture_x(); let y = fixture_y();
        assets::mint(admin, object::object_address(&x), signer::address_of(user), 1000000);
        assets::mint(admin, object::object_address(&y), signer::address_of(user), 1000000);
        pool::create(user, x, y, 3000, 60, 18446744073709551616)
    }

    fun setup_single_range(admin: &signer, user: &signer): object::Object<pool::Pool> {
        let p = setup_unseeded(admin, user);
        let position = pool::open_position(user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(user, p, position, 1000000, true, 1000000, 1000000);
        p
    }

    fun setup_gap(admin: &signer, user: &signer): object::Object<pool::Pool> {
        assets::initialize_for_test(admin);
        initialize_policy();
        let x = fixture_x(); let y = fixture_y();
        assets::mint(admin, object::object_address(&x), signer::address_of(user), 1000000);
        assets::mint(admin, object::object_address(&y), signer::address_of(user), 1000000);
        let p = pool::create(user, x, y, 3000, 60, 18446744073709551616);
        let a = pool::open_position(user, p, i32::neg_from(60), i32::from(60));
        let b = pool::open_position(user, p, i32::neg_from(180), i32::neg_from(120));
        pool::modify_liquidity(user, p, a, 1000000, true, 1000000, 1000000);
        pool::modify_liquidity(user, p, b, 1000000, true, 1000000, 1000000);
        p
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun swap_crosses_empty_gap_without_charging_gap_fee(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let x = fixture_x(); let y = fixture_y();
        assets::mint(&admin, object::object_address(&x), signer::address_of(&user), 1000000);
        assets::mint(&admin, object::object_address(&y), signer::address_of(&user), 1000000);
        let p = pool::create(&user, x, y, 3000, 60, 18446744073709551616);
        let a = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        let c = pool::open_position(&user, p, i32::neg_from(180), i32::neg_from(120));
        let (ax, ay) = pool::modify_liquidity(&user, p, a, 1000000, true, 1000000, 1000000);
        let (cx, cy) = pool::modify_liquidity(&user, p, c, 1000000, true, 1000000, 1000000);
        assert!(ax == 2996 && ay == 2996 && cx == 0 && cy == 2978, 0);
        let t60 = tick_math::get_sqrt_price_at_tick(i32::neg_from(60));
        let t120 = tick_math::get_sqrt_price_at_tick(i32::neg_from(120));
        let (price, input, output, fee) = swap_math::compute_swap_step(18446744073709551616, t60, 1000000, 4500, 3000, true);
        assert!(price == t60 && input == 3005 && output == 2995 && fee == 10, 7);
        let (gap_price, gap_input, gap_output, gap_fee) = swap_math::compute_swap_step(t60, t120, 0, 1485, 3000, true);
        assert!(gap_price == t120 && gap_input == 0 && gap_output == 0 && gap_fee == 0, 1);
        let (price, input, output, fee) = swap_math::compute_swap_step(t120, tick_math::get_sqrt_price_at_tick(i32::neg_from(179)), 1000000, 1485, 3000, true);
        assert!(price == 18309464573731373716 && input == 1480 && output == 1460 && fee == 5, 8);
        let (input, output) = pool::swap(&user, p, true, true, 4500, tick_math::get_sqrt_price_at_tick(i32::neg_from(179)), 1);
        assert!(input == 4500 && output == 4455 && pool::sqrt_price(p) == 18309464573731373716 && i32::eq(pool::current_tick(p), i32::neg_from(150)), 2);
        assert!(primary_fungible_store::balance(object::object_address(&p), x) == 7496 && primary_fungible_store::balance(object::object_address(&p), y) == 1519, 9);
        let (ax, ay) = pool::collect(&user, p, a, 1000000, 1000000);
        let (cx, cy) = pool::collect(&user, p, c, 1000000, 1000000);
        assert!(ax == 9 && ay == 0 && cx == 4 && cy == 0, 3);
        let (ax, ay) = pool::modify_liquidity(&user, p, a, 1000000, false, 0, 0);
        let (cx, cy) = pool::modify_liquidity(&user, p, c, 1000000, false, 0, 0);
        assert!(ax == 5999 && ay == 0 && cx == 1479 && cy == 1517, 4);
        pool::collect(&user, p, a, 1000000, 1000000);
        pool::collect(&user, p, c, 1000000, 1000000);
        assert!(primary_fungible_store::balance(object::object_address(&p), x) == 5, 5);
        assert!(primary_fungible_store::balance(object::object_address(&p), y) == 2, 6);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 10, location = flowx_clmm::pool)]
    fun exact_in_gap_price_limit_aborts(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_gap(&admin, &user);
        pool::swap(&user, p, true, true, 100000, tick_math::get_sqrt_price_at_tick(i32::neg_from(100)), 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 10, location = flowx_clmm::pool)]
    fun exact_out_gap_price_limit_aborts(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_gap(&admin, &user);
        pool::swap(&user, p, true, false, 100000, tick_math::get_sqrt_price_at_tick(i32::neg_from(100)), 1000000);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun swaps_write_oracle_once_per_timestamp(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        pool::grow_observations(p, 2);
        timestamp::update_global_time_for_test_secs(10);
        let limit = tick_math::get_sqrt_price_at_tick(i32::neg_from(59));
        pool::swap(&user, p, true, true, 100, limit, 0);
        pool::swap(&user, p, true, true, 100, limit, 0);
        let tick = pool::current_tick(p);
        assert!(i32::is_neg(tick), 0);
        timestamp::update_global_time_for_test_secs(20);
        let (ticks, seconds) = pool::observe(p, vector[15, 10, 0]);
        assert!(i64::eq(*vector::borrow(&ticks, 0), i64::zero()), 1);
        assert!(*vector::borrow(&seconds, 0) == (((10u256 << 128) / 1000000) * 5 / 10), 3);
        assert!(i64::eq(*vector::borrow(&ticks, 1), i64::zero()), 4);
        assert!(i64::eq(*vector::borrow(&ticks, 2), i64::neg_from((i32::abs_u32(tick) as u64) * 10)), 2);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun exact_tick_boundary_reverses_direction(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        let boundary = tick_math::get_sqrt_price_at_tick(i32::neg_from(60));
        pool::swap(&user, p, true, true, 3015, tick_math::get_sqrt_price_at_tick(i32::neg_from(119)), 0);
        assert!(pool::sqrt_price(p) == boundary && i32::eq(pool::current_tick(p), i32::neg_from(61)), 0);
        pool::swap(&user, p, false, true, 10, tick_math::get_sqrt_price_at_tick(i32::neg_from(59)), 0);
        assert!(pool::sqrt_price(p) > boundary && i32::eq(pool::current_tick(p), i32::neg_from(60)), 1);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun router_liquidity_lifecycle(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_unseeded(&admin, &user);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        let q = 18446744073709551616;
        let before_x = primary_fungible_store::balance(signer::address_of(&user), fixture_x());
        let before_y = primary_fungible_store::balance(signer::address_of(&user), fixture_y());
        router::increase_liquidity(&user, p, position, 1000000, 1000000, 1000000, q, q, 0);
        pool::test_invariants(p, vector[position], vector[i32::neg_from(60), i32::from(60)]);
        router::decrease_liquidity(&user, p, position, 1000000, 0, 0, 0);
        pool::test_invariants(p, vector[position], vector[i32::neg_from(60), i32::from(60)]);
        router::collect(&user, p, position, 1, 0, 0);
        assert!(primary_fungible_store::balance(signer::address_of(&user), fixture_x()) == before_x - 2995, 2);
        assert!(primary_fungible_store::balance(signer::address_of(&user), fixture_y()) == before_y - 2996, 3);
        router::collect(&user, p, position, 1000000, 1000000, 0);
        assert!(primary_fungible_store::balance(signer::address_of(&user), fixture_x()) == before_x - 1, 0);
        assert!(primary_fungible_store::balance(signer::address_of(&user), fixture_y()) == before_y - 1, 1);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun router_forwards_one_sided_mint_and_burn_limits(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_unseeded(&admin, &user);
        let lower = i32::from(60); let upper = i32::from(120);
        let position = pool::open_position(&user, p, lower, upper);
        let q = 18446744073709551616;
        let lower_price = tick_math::get_sqrt_price_at_tick(lower);
        let upper_price = tick_math::get_sqrt_price_at_tick(upper);
        let (mint_x, mint_y) = liquidity_math::get_amounts_for_liquidity(q, lower_price, upper_price, 1000000, true);
        assert!(mint_x > 0 && mint_y == 0, 0);
        router::increase_liquidity(&user, p, position, 1000000, mint_x, 0, q, q, 0);
        let (burn_x, burn_y) = liquidity_math::get_amounts_for_liquidity(q, lower_price, upper_price, 1000000, false);
        assert!(burn_x > 0 && burn_y == 0, 1);
        router::decrease_liquidity(&user, p, position, 1000000, burn_x, 0, 0);
        let lower = i32::neg_from(120); let upper = i32::neg_from(60);
        let position = pool::open_position(&user, p, lower, upper);
        let lower_price = tick_math::get_sqrt_price_at_tick(lower);
        let upper_price = tick_math::get_sqrt_price_at_tick(upper);
        let (mint_x, mint_y) = liquidity_math::get_amounts_for_liquidity(q, lower_price, upper_price, 1000000, true);
        assert!(mint_x == 0 && mint_y > 0, 2);
        router::increase_liquidity(&user, p, position, 1000000, 0, mint_y, q, q, 0);
        let (burn_x, burn_y) = liquidity_math::get_amounts_for_liquidity(q, lower_price, upper_price, 1000000, false);
        assert!(burn_x == 0 && burn_y > 0, 3);
        router::decrease_liquidity(&user, p, position, 1000000, 0, burn_y, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 1, location = flowx_clmm::router)]
    fun router_rejects_unexpected_first_mint_price(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_unseeded(&admin, &user);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        router::increase_liquidity(&user, p, position, 100, 1000, 1000, 18446744073709551617, 18446744073709551618, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 1, location = flowx_clmm::router)]
    fun router_rejects_price_above_upper_bound(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_unseeded(&admin, &user);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        router::increase_liquidity(&user, p, position, 100, 1000, 1000, 18446744073709551614, 18446744073709551615, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 8, location = flowx_clmm::pool)]
    fun router_rejects_asymmetric_mint_limits(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_unseeded(&admin, &user);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        router::increase_liquidity(&user, p, position, 1000000, 2995, 1000000, 18446744073709551616, 18446744073709551616, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 0, location = flowx_clmm::router)]
    fun router_rejects_expired_liquidity(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        timestamp::update_global_time_for_test_secs(1);
        router::increase_liquidity(&user, p, position, 100, 1000, 1000, 0, 0xffffffffffffffffffffffffffffffff, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 0, location = flowx_clmm::router)]
    fun router_rejects_expired_decrease(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        timestamp::update_global_time_for_test_secs(1);
        router::decrease_liquidity(&user, p, position, 100, 0, 0, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 0, location = flowx_clmm::router)]
    fun router_rejects_expired_collect(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        timestamp::update_global_time_for_test_secs(1);
        router::collect(&user, p, position, 100, 100, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun router_swaps_both_modes(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        let start = pool::sqrt_price(p);
        router::swap_exact_in(&user, p, true, 100, tick_math::get_sqrt_price_at_tick(i32::neg_from(59)), 98, 0);
        let after_in = pool::sqrt_price(p);
        assert!(after_in == 18444918026824895952, 0);
        assert!(primary_fungible_store::balance(signer::address_of(&user), fixture_x()) == 996904, 2);
        assert!(primary_fungible_store::balance(signer::address_of(&user), fixture_y()) == 997102, 3);
        router::swap_exact_out(&user, p, false, 10, start, 11, 0);
        assert!(pool::sqrt_price(p) == 18445102459590648050, 1);
        assert!(primary_fungible_store::balance(signer::address_of(&user), fixture_x()) == 996914, 4);
        assert!(primary_fungible_store::balance(signer::address_of(&user), fixture_y()) == 997091, 5);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 8, location = flowx_clmm::pool)]
    fun router_exact_in_rejects_minimum_above_output(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        router::swap_exact_in(&user, p, true, 100, tick_math::get_sqrt_price_at_tick(i32::neg_from(59)), 99, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 8, location = flowx_clmm::pool)]
    fun router_exact_out_rejects_insufficient_maximum(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        let start = pool::sqrt_price(p);
        router::swap_exact_in(&user, p, true, 100, tick_math::get_sqrt_price_at_tick(i32::neg_from(59)), 98, 0);
        router::swap_exact_out(&user, p, false, 10, start, 10, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 0, location = flowx_clmm::router)]
    fun router_rejects_expired_exact_out(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        timestamp::update_global_time_for_test_secs(1);
        router::swap_exact_out(&user, p, true, 10, tick_math::get_sqrt_price_at_tick(i32::neg_from(59)), 100, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 0, location = flowx_clmm::router)]
    fun router_rejects_expired_swap(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        timestamp::update_global_time_for_test_secs(1);
        router::swap_exact_in(&user, p, true, 100, tick_math::get_sqrt_price_at_tick(i32::neg_from(59)), 1, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 8, location = flowx_clmm::pool)]
    fun exact_in_rejects_min_output(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        pool::swap(&user, p, true, true, 100, tick_math::get_sqrt_price_at_tick(i32::neg_from(59)), 1000);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 8, location = flowx_clmm::pool)]
    fun exact_out_rejects_max_input(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        pool::swap(&user, p, true, false, 100, tick_math::get_sqrt_price_at_tick(i32::neg_from(59)), 1);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 10, location = flowx_clmm::pool)]
    fun exact_out_rejects_partial_fill_at_limit(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        pool::swap(&user, p, true, false, 100000, tick_math::get_sqrt_price_at_tick(i32::neg_from(1)), 1000000);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 9, location = flowx_clmm::pool)]
    fun swap_rejects_wrong_price_limit(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let p = pool::create(&user, fixture_x(), fixture_y(), 3000, 60, 18446744073709551616);
        pool::swap(&user, p, true, true, 1, 18446744073709551616, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 9, location = flowx_clmm::pool)]
    fun swap_rejects_limit_on_wrong_side_x(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        pool::swap(&user, p, true, true, 1, tick_math::get_sqrt_price_at_tick(i32::from(1)), 0);
    }
    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 9, location = flowx_clmm::pool)]
    fun swap_rejects_limit_on_wrong_side_y(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        pool::swap(&user, p, false, true, 1, tick_math::get_sqrt_price_at_tick(i32::neg_from(1)), 0);
    }
    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 9, location = flowx_clmm::pool)]
    fun swap_rejects_min_endpoint(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        pool::swap(&user, p, true, true, 1, tick_math::min_sqrt_price(), 0);
    }
    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 9, location = flowx_clmm::pool)]
    fun swap_rejects_max_endpoint(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_single_range(&admin, &user);
        pool::swap(&user, p, false, true, 1, tick_math::max_sqrt_price(), 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 10, location = flowx_clmm::pool)]
    fun swap_rejects_partial_fill_at_price_limit(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let x = fixture_x(); let y = fixture_y();
        assets::mint(&admin, object::object_address(&x), signer::address_of(&user), 1000000);
        assets::mint(&admin, object::object_address(&y), signer::address_of(&user), 1000000);
        let p = pool::create(&user, x, y, 3000, 60, 18446744073709551616);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(&user, p, position, 1000000, true, 1000000, 1000000);
        pool::swap(&user, p, true, true, 100000, tick_math::get_sqrt_price_at_tick(i32::neg_from(1)), 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun mint_burn_collect_uses_real_assets(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let x = fixture_x();
        let y = fixture_y();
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

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 5, location = flowx_clmm::pool)]
    fun restricted_position_owner_cannot_modify(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_unseeded(&admin, &user);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        features::change_feature_flags_for_testing(&framework, vector[features::get_permissioned_signer_feature()], vector[]);
        let handle = permissioned_signer::create_permissioned_handle(&user);
        let restricted = permissioned_signer::signer_from_permissioned_handle(&handle);
        pool::modify_liquidity(&restricted, p, position, 1, true, 100, 100);
        permissioned_signer::destroy_permissioned_handle(handle);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 5, location = flowx_clmm::pool)]
    fun restricted_position_owner_cannot_collect(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_unseeded(&admin, &user);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        features::change_feature_flags_for_testing(&framework, vector[features::get_permissioned_signer_feature()], vector[]);
        let handle = permissioned_signer::create_permissioned_handle(&user);
        let restricted = permissioned_signer::signer_from_permissioned_handle(&handle);
        pool::collect(&restricted, p, position, 1, 1);
        permissioned_signer::destroy_permissioned_handle(handle);
    }

    #[test(admin = @defi_local, user = @0x42, recipient = @0x43, framework = @0x1)]
    fun transferred_position_allows_new_owner(admin: signer, user: signer, recipient: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_unseeded(&admin, &user);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        object::transfer(&user, position, signer::address_of(&recipient));
        pool::collect(&recipient, p, position, 0, 0);
    }

    #[test(admin = @defi_local, user = @0x42, recipient = @0x43, framework = @0x1)]
    #[expected_failure(abort_code = 5, location = flowx_clmm::pool)]
    fun transferred_position_rejects_old_owner(admin: signer, user: signer, recipient: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_unseeded(&admin, &user);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        object::transfer(&user, position, signer::address_of(&recipient));
        pool::collect(&user, p, position, 0, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 6, location = flowx_clmm::pool)]
    fun position_rejects_wrong_pool(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_unseeded(&admin, &user);
        let other = pool::create(&user, fixture_x(), fixture_y(), 500, 10, 18446744073709551616);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(&user, other, position, 1, true, 100, 100);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun position_can_remint_after_last_burn(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let p = setup_unseeded(&admin, &user);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(&user, p, position, 1000000, true, 1000000, 1000000);
        pool::modify_liquidity(&user, p, position, 1000000, false, 0, 0);
        pool::collect(&user, p, position, 1000000, 1000000);
        pool::modify_liquidity(&user, p, position, 1000000, true, 1000000, 1000000);
        let (input, output) = pool::swap(&user, p, true, true, 100, tick_math::get_sqrt_price_at_tick(i32::neg_from(59)), 1);
        assert!(input == 100 && output == 98, 0);
    }

    #[test(admin = @defi_local, user = @0x42, attacker = @0x43, framework = @0x1)]
    #[expected_failure(abort_code = 5, location = flowx_clmm::pool)]
    fun position_rejects_non_owner(admin: signer, user: signer, attacker: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let p = pool::create(&user, fixture_x(), fixture_y(), 3000, 60, 18446744073709551616);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(&attacker, p, position, 100000, true, 1000000, 1000000);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 8, location = flowx_clmm::pool)]
    fun mint_rejects_slippage(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let p = pool::create(&user, fixture_x(), fixture_y(), 3000, 60, 18446744073709551616);
        let position = pool::open_position(&user, p, i32::neg_from(60), i32::from(60));
        pool::modify_liquidity(&user, p, position, 100000, true, 0, 0);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun pool_initializes_with_local_assets(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let x = fixture_x();
        let y = fixture_y();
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
        let x = fixture_x();
        pool::create(&user, x, x, 3000, 60, 18446744073709551616);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    fun pool_addresses_are_deterministic_and_tier_specific(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let x = fixture_x(); let y = fixture_y();
        let expected = pool::pool_address(x, y, 100);
        assert!(!pool::pool_exists(x, y, 100), 3);
        let a = pool::create(&user, x, y, 100, 2, 18446744073709551616);
        let b = pool::create(&user, x, y, 500, 10, 18446744073709551616);
        let c = pool::create(&user, x, y, 3000, 60, 18446744073709551616);
        let d = pool::create(&user, x, y, 10000, 200, 18446744073709551616);
        assert!(object::object_address(&a) == expected && pool::pool_exists(x, y, 100), 0);
        assert!(object::object_address(&c) == @0x6efffb4a4ecf6b71c133867c613acb166ba04e087cfb104515b48ad6c329e419, 2);
        assert!(object::object_address(&a) != object::object_address(&b) && object::object_address(&b) != object::object_address(&c) && object::object_address(&c) != object::object_address(&d), 1);
    }

    #[test(admin = @defi_local, user = @0x42, other = @0x43, framework = @0x1)]
    #[expected_failure(abort_code = 524289, location = aptos_framework::object)]
    fun duplicate_pool_pair_and_tier_is_rejected(admin: signer, user: signer, other: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        let x = fixture_x(); let y = fixture_y();
        pool::create(&user, x, y, 3000, 60, 18446744073709551616);
        pool::create(&other, x, y, 3000, 60, 18446744073709551616);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 3, location = flowx_clmm::pool)]
    fun low_fee_tier_rejects_spacing_one(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        pool::create(&user, fixture_x(), fixture_y(), 100, 1, 18446744073709551616);
    }

    #[test(admin = @defi_local)]
    #[expected_failure(abort_code = 15, location = flowx_clmm::pool)]
    fun pool_prediction_rejects_noncanonical_pair(admin: signer) {
        assets::initialize_for_test(&admin);
        initialize_policy();
        pool::pool_address(fixture_y(), fixture_x(), 3000);
    }

    #[test(admin = @defi_local)]
    #[expected_failure(abort_code = 2, location = flowx_clmm::pool)]
    fun pool_prediction_rejects_unknown_tier(admin: signer) {
        assets::initialize_for_test(&admin);
        initialize_policy();
        pool::pool_address(fixture_x(), fixture_y(), 42);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 15, location = flowx_clmm::pool)]
    fun pool_rejects_noncanonical_pair(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        pool::create(&user, fixture_y(), fixture_x(), 3000, 60, 18446744073709551616);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 2, location = flowx_clmm::pool)]
    fun pool_rejects_unknown_fee_tier(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        pool::create(&user, fixture_x(), fixture_y(), 42, 60, 18446744073709551616);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 3, location = flowx_clmm::pool)]
    fun pool_rejects_wrong_fee_spacing(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        pool::create(&user, fixture_x(), fixture_y(), 3000, 10, 18446744073709551616);
    }

    #[test(admin = @defi_local, user = @0x42, framework = @0x1)]
    #[expected_failure(abort_code = 4, location = flowx_clmm::pool)]
    fun pool_rejects_out_of_range_price(admin: signer, user: signer, framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        assets::initialize_for_test(&admin);
        initialize_policy();
        pool::create(&user, fixture_x(), fixture_y(), 3000, 60, 0);
    }

    #[test(admin = @defi_local, user = @0x42)]
    fun local_assets_are_available(admin: signer, user: signer) {
        assets::initialize_for_test(&admin);
        initialize_policy();
        let asset = fixture_x();
        assets::mint(&admin, object::object_address(&asset), signer::address_of(&user), 100);
        assert!(primary_fungible_store::balance(signer::address_of(&user), asset) == 100, 0);
    }
}
