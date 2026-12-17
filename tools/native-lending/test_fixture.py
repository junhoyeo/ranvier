#!/usr/bin/env python3
"""Run the native-lending wrapper in an isolated copy of the Aave fixture."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
VENDOR = ROOT / "move-vendor" / "aave"
PROFILE = ROOT / "move-profiles" / "native-lending"


TEST = r"""#[test_only]
module native_lending::vault_integration_tests {
    use std::signer;
    use std::string::utf8;
    use aptos_framework::account::create_account_for_test;
    use aptos_framework::aptos_coin::AptosCoin;
    use aptos_framework::coin;
    use aptos_framework::primary_fungible_store;
    use aave_acl::acl_manage;
    use aave_pool::borrow_logic;
    use aave_pool::pool_configurator;
    use aave_pool::token_helper::init_reserves;
    use aave_mock_underlyings::mock_underlying_token_factory;
    use native_lending::vault;

    const OK: u64 = 1;
    const E_NOT_AGENT: u64 = 3;
    const E_REVOKED: u64 = 9;
    const E_CAP: u64 = 11;
    const E_EXPIRED: u64 = 10;

    #[test(aave_pool = @0x48, aave_role_super_admin = @0x44, aave_std = @0x1,
           underlying_tokens_admin = @0x49, owner = @0x51, agent = @0x52)]
    fun supply_and_recover(
        aave_pool: &signer, aave_role_super_admin: &signer, aave_std: &signer,
        underlying_tokens_admin: &signer, owner: &signer, agent: &signer
    ) {
        let owner_address = signer::address_of(owner);
        create_account_for_test(owner_address);
        create_account_for_test(signer::address_of(agent));
        init_reserves(aave_pool, aave_role_super_admin, aave_std, underlying_tokens_admin);
        let asset = mock_underlying_token_factory::token_address(utf8(b"U_0"));
        acl_manage::add_risk_admin(aave_role_super_admin, signer::address_of(aave_pool));
        pool_configurator::set_apt_fee(aave_pool, asset, 3);
        mock_underlying_token_factory::mint(underlying_tokens_admin, owner_address, 1_000, asset);
        aptos_framework::aptos_coin_tests::mint_apt_fa_to_primary_fungible_store_for_test(owner_address, 9);

        pool_configurator::set_reserve_borrowing(aave_pool, asset, false);
        vault::create(owner, signer::address_of(agent), asset, 400, 1_000);
        vault::fund(owner, 500, 9);
        let vault_address = vault::vault_address(owner_address);
        let metadata = mock_underlying_token_factory::get_metadata_by_symbol(utf8(b"U_0"));
        assert!(primary_fungible_store::balance(vault_address, metadata) == 500, OK);
        vault::supply_from_vault(agent, owner_address, 400);
        assert!(vault::receipt_balance(owner_address) == 400, OK);
        assert!(coin::balance<AptosCoin>(vault_address) == 6, OK);
        vault::withdraw_to_vault(agent, owner_address, 250);
        assert!(vault::receipt_balance(owner_address) == 150, OK);
        assert!(primary_fungible_store::balance(vault_address, metadata) == 350, OK);
        assert!(coin::balance<AptosCoin>(vault_address) == 3, OK);
        let (_, cap, used, fees, _, active) = vault::policy(owner_address);
        assert!(cap == 400 && used == 400 && fees == 6 && active, OK);
        vault::revoke(owner);
        assert!(coin::balance<AptosCoin>(vault_address) == 3, OK);
        vault::emergency_withdraw_to_vault(owner, 150, 0);
        assert!(vault::receipt_balance(owner_address) == 0, OK);
        assert!(coin::balance<AptosCoin>(vault_address) == 0, OK);
        vault::redeem_to_owner(owner, 350);
        assert!(primary_fungible_store::balance(owner_address, metadata) == 850, OK);
    }

    #[test(aave_pool = @0x48, aave_role_super_admin = @0x44, aave_std = @0x1,
           underlying_tokens_admin = @0x49, owner = @0x53, agent = @0x54),
     expected_failure(abort_code = E_NOT_AGENT, location = native_lending::vault)]
    fun owner_is_not_an_implicit_agent(
        aave_pool: &signer, aave_role_super_admin: &signer, aave_std: &signer,
        underlying_tokens_admin: &signer, owner: &signer, agent: &signer
    ) {
        let owner_address = signer::address_of(owner);
        create_account_for_test(owner_address);
        create_account_for_test(signer::address_of(agent));
        init_reserves(aave_pool, aave_role_super_admin, aave_std, underlying_tokens_admin);
        let asset = mock_underlying_token_factory::token_address(utf8(b"U_0"));
        mock_underlying_token_factory::mint(underlying_tokens_admin, owner_address, 1, asset);
        pool_configurator::set_reserve_borrowing(aave_pool, asset, false);
        vault::create(owner, signer::address_of(agent), asset, 1, 1_000);
        vault::fund(owner, 1, 0);
        vault::supply_from_vault(owner, owner_address, 1);
    }

    #[test(aave_pool = @0x48, aave_role_super_admin = @0x44, aave_std = @0x1,
           underlying_tokens_admin = @0x49, owner = @0x55, agent = @0x56),
     expected_failure(abort_code = E_CAP, location = native_lending::vault)]
    fun cumulative_cap_rejects_second_supply(
        aave_pool: &signer, aave_role_super_admin: &signer, aave_std: &signer,
        underlying_tokens_admin: &signer, owner: &signer, agent: &signer
    ) {
        let owner_address = signer::address_of(owner);
        create_account_for_test(owner_address); create_account_for_test(signer::address_of(agent));
        init_reserves(aave_pool, aave_role_super_admin, aave_std, underlying_tokens_admin);
        let asset = mock_underlying_token_factory::token_address(utf8(b"U_0"));
        pool_configurator::set_reserve_borrowing(aave_pool, asset, false);
        mock_underlying_token_factory::mint(underlying_tokens_admin, owner_address, 2, asset);
        vault::create(owner, signer::address_of(agent), asset, 1, 1_000);
        vault::fund(owner, 2, 0);
        vault::supply_from_vault(agent, owner_address, 1);
        vault::supply_from_vault(agent, owner_address, 1);
    }

    #[test(aave_pool = @0x48, aave_role_super_admin = @0x44, aave_std = @0x1,
           underlying_tokens_admin = @0x49, owner = @0x57, agent = @0x58),
     expected_failure(abort_code = E_REVOKED, location = native_lending::vault)]
    fun revocation_stops_agent_but_not_owner_recovery(
        aave_pool: &signer, aave_role_super_admin: &signer, aave_std: &signer,
        underlying_tokens_admin: &signer, owner: &signer, agent: &signer
    ) {
        let owner_address = signer::address_of(owner);
        create_account_for_test(owner_address); create_account_for_test(signer::address_of(agent));
        init_reserves(aave_pool, aave_role_super_admin, aave_std, underlying_tokens_admin);
        let asset = mock_underlying_token_factory::token_address(utf8(b"U_0"));
        pool_configurator::set_reserve_borrowing(aave_pool, asset, false);
        mock_underlying_token_factory::mint(underlying_tokens_admin, owner_address, 1, asset);
        vault::create(owner, signer::address_of(agent), asset, 1, 1_000);
        vault::fund(owner, 1, 0); vault::revoke(owner);
        vault::supply_from_vault(agent, owner_address, 1);
    }

    #[test(aave_pool = @0x48, aave_role_super_admin = @0x44, aave_std = @0x1,
           underlying_tokens_admin = @0x49, owner = @0x5b, agent = @0x5c),
     expected_failure(abort_code = E_EXPIRED, location = native_lending::vault)]
    fun expiry_stops_agent(
        aave_pool: &signer, aave_role_super_admin: &signer, aave_std: &signer,
        underlying_tokens_admin: &signer, owner: &signer, agent: &signer
    ) {
        let owner_address = signer::address_of(owner);
        create_account_for_test(owner_address); create_account_for_test(signer::address_of(agent));
        init_reserves(aave_pool, aave_role_super_admin, aave_std, underlying_tokens_admin);
        let asset = mock_underlying_token_factory::token_address(utf8(b"U_0"));
        pool_configurator::set_reserve_borrowing(aave_pool, asset, false);
        mock_underlying_token_factory::mint(underlying_tokens_admin, owner_address, 1, asset);
        vault::create(owner, signer::address_of(agent), asset, 1, 1);
        vault::fund(owner, 1, 0);
        aptos_framework::timestamp::update_global_time_for_test_secs(1);
        vault::supply_from_vault(agent, owner_address, 1);
    }

    #[test(aave_pool = @0x48, aave_role_super_admin = @0x44, aave_std = @0x1,
           underlying_tokens_admin = @0x49, borrower = @0x59, owner = @0x5a),
     expected_failure(abort_code = 30, location = aave_pool::validation_logic)]
    fun market_configuration_rejects_debt(
        aave_pool: &signer, aave_role_super_admin: &signer, aave_std: &signer,
        underlying_tokens_admin: &signer, borrower: &signer, owner: &signer
    ) {
        let borrower_address = signer::address_of(borrower);
        create_account_for_test(borrower_address); create_account_for_test(signer::address_of(owner));
        init_reserves(aave_pool, aave_role_super_admin, aave_std, underlying_tokens_admin);
        let asset = mock_underlying_token_factory::token_address(utf8(b"U_0"));
        pool_configurator::set_reserve_borrowing(aave_pool, asset, false);
        borrow_logic::borrow(borrower, asset, 1, 2, 0, borrower_address);
    }
}
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aptos", default="aptos")
    aptos = parser.parse_args().aptos
    if "7.11.1" not in subprocess.check_output([aptos, "--version"], text=True):
        parser.error("Use --aptos to select Aptos CLI 7.11.1")
    with tempfile.TemporaryDirectory(prefix="ranvier-native-lending-") as tmp:
        stage = Path(tmp) / "aave"
        shutil.copytree(VENDOR, stage, ignore=shutil.ignore_patterns("build"))
        pool = stage / "aave-pool"
        shutil.copy2(PROFILE / "sources" / "vault.move", pool / "sources" / "native_vault.move")
        (pool / "tests" / "native_vault_integration_tests.move").write_text(TEST)
        manifest = pool / "Move.toml"
        text = manifest.read_text()
        text = text.replace(
            "[addresses]\naave_pool = '_'", "[addresses]\naave_pool = '_'\nnative_lending = '0x50'"
        )
        manifest.write_text(text)
        command = [
            aptos,
            "move",
            "test",
            "--package-dir",
            str(pool),
            "--skip-fetch-latest-git-deps",
            "--filter",
            "vault_integration_tests",
            "--named-addresses",
            "aave_config=0x42,aave_math=0x43,aave_acl=0x44,aave_oracle=0x45,"
            "data_feeds=0x46,platform=0x47,aave_pool=0x48,"
            "aave_mock_underlyings=0x49,native_lending=0x50",
        ]
        return subprocess.run(command, cwd=ROOT, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
