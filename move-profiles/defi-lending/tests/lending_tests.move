// SPDX-License-Identifier: AGPL-3.0-or-later
/// Local lifecycle tests for the lending coordinator.
///
/// These mirror `crates/ranvier-core/tests/lending_lifecycle.rs`. Run with
/// `aptos move test` inside the materialized Ranvier framework profile; the
/// sandbox that produced this branch had no Move toolchain, so they are checked
/// for structure only.
#[test_only]
module defi_lending::lending_tests {
    use std::signer;
    use std::string::utf8;
    use aptos_framework::coin::{Self, BurnCapability, FreezeCapability, MintCapability};
    use aptos_framework::timestamp;
    use defi_lending::coordinator;
    use defi_lending::lending;
    use defi_lending::oracle_guard;

    const DEADLINE: u64 = 5000;
    const ASSET: address = @0xdecaf;

    struct TestCoin has key {}

    fun setup(framework: &signer, admin: &signer, user: &signer, now: u64): (CoinHandles) {
        timestamp::set_time_has_started_for_testing(framework);
        timestamp::update_global_time_for_test_secs(now);
        oracle_guard::initialize(admin);
        coordinator::initialize(admin);
        // `coin::initialize` registers the publisher's store, which is the
        // protocol account here, so `lending::initialize` is not needed.
        let (burn_cap, freeze_cap, mint_cap) =
            coin::initialize<TestCoin>(admin, utf8(b"Test Coin"), utf8(b"TST"), 6, true);
        coin::register<TestCoin>(user);
        CoinHandles { burn_cap, freeze_cap, mint_cap }
    }

    struct CoinHandles has store {
        burn_cap: BurnCapability<TestCoin>,
        freeze_cap: FreezeCapability<TestCoin>,
        mint_cap: MintCapability<TestCoin>,
    }

    fun fee(h: &CoinHandles, amount: u128): coin::Coin<TestCoin> {
        coin::mint<TestCoin>(amount, &h.mint_cap)
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    fun full_lifecycle(framework: signer, admin: signer, user: signer) {
        let h = setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);

        coordinator::open(&user, DEADLINE);

        lending::supply<TestCoin>(&user, ASSET, 5_000_000, fee(&h, entry));
        let (collateral, debt, fees, count) = coordinator::totals(signer::address_of(&user));
        assert!(collateral == 5_000_000, 1);
        assert!(debt == 0, 2);
        assert!(fees == entry, 3);
        assert!(count == 1, 4);

        lending::borrow<TestCoin>(&user, ASSET, 3_000_000, fee(&h, entry));
        let (_, debt, _, count) = coordinator::totals(signer::address_of(&user));
        assert!(debt == 3_000_000, 5);
        assert!(count == 2, 6);

        lending::repay<TestCoin>(&user, ASSET, 3_000_000, fee(&h, entry));
        let (_, debt, _, _) = coordinator::totals(signer::address_of(&user));
        assert!(debt == 0, 7);

        lending::withdraw<TestCoin>(&user, ASSET, 5_000_000, fee(&h, entry));
        let (collateral, _, _, count) = coordinator::totals(signer::address_of(&user));
        assert!(collateral == 0, 8);
        assert!(count == 4, 9);

        lending::close<TestCoin>(&user, fee(&h, entry));
        assert!(coordinator::phase_of(signer::address_of(&user)) == 3, 10);
        assert!(lending::fee_balance<TestCoin>() == entry * 5, 11);
        coin::destroy_burn_cap(h.burn_cap);
        coin::destroy_freeze_cap(h.freeze_cap);
        coin::destroy_mint_cap(h.mint_cap);
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = defi_lending::oracle_guard::E_STALE)]
    fun stale_price_aborts(framework: signer, admin: signer, user: signer) {
        let h = setup(&framework, &admin, &user, 100);
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 0);
        timestamp::update_global_time_for_test_secs(1000);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 1_000, fee(&h, lending::entry_fee()));
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = defi_lending::coordinator::E_COLLATERAL)]
    fun borrow_over_ltv_aborts(framework: signer, admin: signer, user: signer) {
        let h = setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 5_000_000, fee(&h, entry));
        // 75% of 5_000_000 is 3_750_000.
        lending::borrow<TestCoin>(&user, ASSET, 3_750_001, fee(&h, entry));
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = defi_lending::coordinator::E_FEE)]
    fun fee_below_minimum_aborts(framework: signer, admin: signer, user: signer) {
        let h = setup(&framework, &admin, &user, 100);
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 1_000, fee(&h, lending::entry_fee() - 1));
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = defi_lending::lending::E_FEE_REQUIRED)]
    fun fee_waived_in_coin_aborts(framework: signer, admin: signer, user: signer) {
        let _h = setup(&framework, &admin, &user, 100);
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 1_000, fee(&_h, 0));
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = defi_lending::coordinator::E_DEADLINE)]
    fun expired_coordinator_aborts(framework: signer, admin: signer, user: signer) {
        let h = setup(&framework, &admin, &user, 100);
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, 200);
        timestamp::update_global_time_for_test_secs(200);
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 200);
        lending::supply<TestCoin>(&user, ASSET, 1_000, fee(&h, lending::entry_fee()));
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = defi_lending::coordinator::E_HEALTHY)]
    fun liquidating_a_healthy_position_aborts(framework: signer, admin: signer, user: signer) {
        let h = setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 5_000_000, fee(&h, entry));
        lending::borrow<TestCoin>(&user, ASSET, 3_000_000, fee(&h, entry));
        lending::liquidate<TestCoin>(&user, signer::address_of(&user), ASSET, 1_000, fee(&h, entry));
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    fun liquidation_after_a_price_drop(framework: signer, admin: signer, user: signer) {
        let h = setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 5_000_000, fee(&h, entry));
        lending::borrow<TestCoin>(&user, ASSET, 3_000_000, fee(&h, entry));

        timestamp::update_global_time_for_test_secs(110);
        oracle_guard::set_price_for_test(&admin, ASSET, 600_000, 6, 110);
        lending::liquidate<TestCoin>(&user, signer::address_of(&user), ASSET, 1_000_000, fee(&h, entry));
        let (collateral, debt, _, count) = coordinator::totals(signer::address_of(&user));
        assert!(debt == 2_000_000, 20);
        // 1_000_000 debt repaid seizes 1_050_000 collateral at the 5% bonus.
        assert!(collateral == 3_950_000, 21);
        assert!(count == 3, 22);
    }

    #[test(framework = @0x1, admin = @defi_lending, user = @0x1234)]
    #[expected_failure(abort_code = defi_lending::coordinator::E_DEBT)]
    fun closing_with_debt_aborts(framework: signer, admin: signer, user: signer) {
        let h = setup(&framework, &admin, &user, 100);
        let entry = lending::entry_fee();
        oracle_guard::set_price_for_test(&admin, ASSET, 1_000_000, 6, 100);
        coordinator::open(&user, DEADLINE);
        lending::supply<TestCoin>(&user, ASSET, 5_000_000, fee(&h, entry));
        lending::borrow<TestCoin>(&user, ASSET, 1_000_000, fee(&h, entry));
        lending::close<TestCoin>(&user, fee(&h, entry));
    }
}
