// SPDX-License-Identifier: AGPL-3.0-or-later
// Local lifecycle tests for the lending coordinator.
#[test_only]
module defi_lending::lending_tests {
    use std::signer;
    use std::string::utf8;
    use aptos_framework::coin;
    use aptos_framework::timestamp;
    use defi_lending::coordinator;
    use defi_lending::lending;
    use defi_lending::oracle_guard;
    use defi_lending::receipt_vectors;

    const DEADLINE: u64 = 5000;
    const ASSET: address = @0xdecaf;

    struct TestCoin has key {}

    fun setup(framework: &signer, admin: &signer, user: &signer, now: u64) {
        timestamp::set_time_has_started_for_testing(framework);
        timestamp::update_global_time_for_test_secs(now);
        coin::create_coin_conversion_map(framework);
        oracle_guard::initialize(admin);
        coordinator::initialize(admin);
        // `coin::initialize` registers the publisher's store, which is the
        // protocol account here, so `lending::initialize` is not needed.
        let (burn_cap, freeze_cap, mint_cap) =
            coin::initialize<TestCoin>(admin, utf8(b"Test Coin"), utf8(b"TST"), 6, true);
        coin::create_pairing<TestCoin>(framework);
        coin::register<TestCoin>(user);
        coin::deposit<TestCoin>(
            signer::address_of(user),
            coin::mint<TestCoin>(100_000_000, &mint_cap),
        );
        coin::destroy_burn_cap(burn_cap);
        coin::destroy_freeze_cap(freeze_cap);
        coin::destroy_mint_cap(mint_cap);
    }


    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    fun full_lifecycle(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);

        coordinator::open(&user, DEADLINE);

        lending::supply<TestCoin>(&user, ASSET, 5_000_000, entry);
        assert!(coordinator::current_digest(signer::address_of(&user)) == receipt_vectors::expected(0, 1), 12);
        let (collateral, debt, fees, count) = coordinator::totals(signer::address_of(&user));
        assert!(collateral == 5_000_000, 1);
        assert!(debt == 0, 2);
        assert!(fees == (entry as u128), 3);
        assert!(count == 1, 4);

        timestamp::update_global_time_for_test_secs(110);
        lending::borrow<TestCoin>(&user, ASSET, 3_000_000, entry);
        assert!(coordinator::current_digest(signer::address_of(&user)) == receipt_vectors::expected(0, 2), 13);
        let (_, debt, _, count) = coordinator::totals(signer::address_of(&user));
        assert!(debt == 3_000_000, 5);
        assert!(count == 2, 6);

        timestamp::update_global_time_for_test_secs(120);
        // Input is deliberately larger than debt; receipt records applied debt.
        lending::repay<TestCoin>(&user, ASSET, 9_000_000, entry);
        assert!(coordinator::current_digest(signer::address_of(&user)) == receipt_vectors::expected(0, 3), 14);
        let (_, debt, _, _) = coordinator::totals(signer::address_of(&user));
        assert!(debt == 0, 7);

        timestamp::update_global_time_for_test_secs(130);
        lending::withdraw<TestCoin>(&user, ASSET, 5_000_000, entry);
        assert!(coordinator::current_digest(signer::address_of(&user)) == receipt_vectors::expected(0, 4), 15);
        let (collateral, _, _, count) = coordinator::totals(signer::address_of(&user));
        assert!(collateral == 0, 8);
        assert!(count == 4, 9);

        timestamp::update_global_time_for_test_secs(140);
        lending::close<TestCoin>(&user, entry);
        assert!(coordinator::current_digest(signer::address_of(&user)) == receipt_vectors::expected(0, 5), 16);
        assert!(coordinator::phase_of(signer::address_of(&user)) == 3, 10);
        assert!(lending::fee_balance<TestCoin>() == entry * 5, 11);
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = 3, location = defi_lending::oracle_guard)]
    fun stale_price_aborts(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 0);
        timestamp::update_global_time_for_test_secs(1000);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 1_000, lending::entry_fee());
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = 6, location = defi_lending::oracle_guard)]
    fun seven_decimal_price_aborts(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        // Six decimals is accepted by every successful scenario; seven is not.
        oracle_guard::set_price_for_test(&admin, ASSET, 10_000_000, 7, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 1_000, lending::entry_fee());
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = 7, location = defi_lending::coordinator)]
    fun borrow_over_ltv_aborts(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 5_000_000, entry);
        // 75% of 5_000_000 is 3_750_000.
        lending::borrow<TestCoin>(&user, ASSET, 3_750_001, entry);
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = 1, location = defi_lending::lending)]
    fun fee_below_minimum_aborts(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 1_000, lending::entry_fee() - 1);
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = 1, location = defi_lending::lending)]
    fun fee_waived_in_coin_aborts(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 1_000, 0);
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = 3, location = defi_lending::coordinator)]
    fun expired_coordinator_aborts(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, 200);
        timestamp::update_global_time_for_test_secs(200);
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 200);
        lending::supply<TestCoin>(&user, ASSET, 1_000, lending::entry_fee());
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = 8, location = defi_lending::coordinator)]
    fun liquidating_a_healthy_position_aborts(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 5_000_000, entry);
        lending::borrow<TestCoin>(&user, ASSET, 3_000_000, entry);
        lending::liquidate<TestCoin>(&user, signer::address_of(&user), ASSET, 1_000, entry);
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    fun liquidation_after_a_price_drop(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 5_000_000, entry);
        assert!(coordinator::current_digest(signer::address_of(&user)) == receipt_vectors::expected(1, 1), 23);
        timestamp::update_global_time_for_test_secs(101);
        lending::borrow<TestCoin>(&user, ASSET, 3_000_000, entry);
        assert!(coordinator::current_digest(signer::address_of(&user)) == receipt_vectors::expected(1, 2), 24);

        timestamp::update_global_time_for_test_secs(104);
        oracle_guard::set_price_for_test(&admin, ASSET, 600_000, 6, 103);
        lending::liquidate<TestCoin>(&user, signer::address_of(&user), ASSET, 1_000_000, entry);
        assert!(coordinator::current_digest(signer::address_of(&user)) == receipt_vectors::expected(1, 3), 25);
        let (collateral, debt, _, count) = coordinator::totals(signer::address_of(&user));
        assert!(debt == 2_000_000, 20);
        // 1_000_000 debt units at 0.6 are 1_666_667 collateral units; the 5%
        // bonus lifts the seizure to 1_750_000, not the debt-denominated
        // 1_050_000.
        assert!(collateral == 3_250_000, 21);
        assert!(count == 3, 22);
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    fun liquidation_at_e18_scale_converts_debt_to_collateral(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 1_000_000_000_000_000_000, entry);
        lending::borrow<TestCoin>(&user, ASSET, 500_000_000_000_000_000, entry);

        // A 40% drop leaves health at 0.8 * 0.6 / 0.5 = 0.96.
        timestamp::update_global_time_for_test_secs(110);
        oracle_guard::set_price_for_test(&admin, ASSET, 600_000, 6, 110);
        lending::liquidate<TestCoin>(
            &user, signer::address_of(&user), ASSET, 100_000_000_000_000_000, entry
        );
        let (collateral, debt, _, count) = coordinator::totals(signer::address_of(&user));
        // 10^17 debt at 0.6 seizes 1.75 * 10^17 collateral units. The health
        // check above it multiplies 6 * 10^17 by 8000 * 10^18, which only fits
        // in the u256 path.
        assert!(collateral == 825_000_000_000_000_000, 30);
        assert!(debt == 400_000_000_000_000_000, 31);
        assert!(count == 3, 32);
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = 8, location = defi_lending::coordinator)]
    fun e18_healthy_position_aborts_liquidation(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 1_000_000_000_000_000_000, entry);
        lending::borrow<TestCoin>(&user, ASSET, 500_000_000_000_000_000, entry);
        // Health is 1.6 at 10^18 scale; the saturated u128 product used to run
        // out of range and report this position as liquidatable.
        lending::liquidate<TestCoin>(&user, signer::address_of(&user), ASSET, 1, entry);
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    fun liquidation_caps_the_repayment_at_the_available_collateral(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 1_000_000, entry);
        lending::borrow<TestCoin>(&user, ASSET, 750_000, entry);

        // At 0.1 the collateral covers 100_000 debt units, so the 1_000_000 the
        // liquidator asks for is capped at floor(100_000 * 10_000 / 10_500).
        timestamp::update_global_time_for_test_secs(110);
        oracle_guard::set_price_for_test(&admin, ASSET, 100_000, 6, 110);
        lending::liquidate<TestCoin>(&user, signer::address_of(&user), ASSET, 1_000_000, entry);
        let (collateral, debt, _, _) = coordinator::totals(signer::address_of(&user));
        assert!(debt == 654_762, 40);
        assert!(collateral == 10, 41);
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = 5, location = defi_lending::coordinator)]
    fun closing_with_debt_aborts(framework: signer, admin: signer, user: signer) {
        setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 5_000_000, entry);
        lending::borrow<TestCoin>(&user, ASSET, 1_000_000, entry);
        lending::close<TestCoin>(&user, entry);
    }
}
