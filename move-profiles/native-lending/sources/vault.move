// SPDX-License-Identifier: AGPL-3.0-or-later
/// Test-only Aave supply vault.
///
/// This package intentionally exposes no borrow, repay, collateral-toggle,
/// flash-loan, reward, arbitrary-call, or arbitrary-recipient entry point.
/// The only Aave receipts are minted to the deterministic vault resource
/// account and an Aave withdrawal always returns underlying to that account.
module native_lending::vault {
    use std::signer;
    use aptos_framework::account::{Self, SignerCapability};
    use aptos_framework::aptos_account;
    use aptos_framework::aptos_coin::AptosCoin;
    use aptos_framework::coin;
    use aptos_framework::event;
    use aptos_framework::fungible_asset::Metadata;
    use aptos_framework::object;
    use aptos_framework::primary_fungible_store;
    use aptos_framework::timestamp;
    use aave_config::reserve_config;
    use aave_pool::a_token_factory;
    use aave_pool::pool;
    use aave_pool::pool_fee_manager;
    use aave_pool::supply_logic;

    const E_ALREADY_EXISTS: u64 = 1;
    const E_NOT_OWNER: u64 = 2;
    const E_NOT_AGENT: u64 = 3;
    const E_ASSET: u64 = 4;
    const E_ZERO: u64 = 5;
    const E_FEE_BUFFER: u64 = 6;
    const E_RECEIPT_DELTA: u64 = 7;
    const E_UNDERLYING_DELTA: u64 = 8;
    const E_REVOKED: u64 = 9;
    const E_EXPIRED: u64 = 10;
    const E_CAP: u64 = 11;
    const E_BORROWING_ENABLED: u64 = 12;
    const E_FEE_DELTA: u64 = 13;

    struct Vault has key {
        owner: address,
        agent: address,
        asset: address,
        cumulative_cap: u64,
        cumulative_supplied: u64,
        fee_spent: u64,
        expires_at: u64,
        active: bool,
        signer_cap: SignerCapability,
    }

    #[event]
    struct Supplied has drop, store {
        vault: address,
        asset: address,
        amount: u64,
        a_token_balance_after: u256,
    }

    #[event]
    struct WithdrawnToVault has drop, store {
        vault: address,
        asset: address,
        amount: u64,
        a_token_balance_after: u256,
    }

    #[event]
    struct RedeemedToOwner has drop, store {
        vault: address,
        owner: address,
        asset: address,
        amount: u64,
    }

    /// The owner chooses one listed reserve and one delegated operator.  A
    /// fresh vault uses a deterministic owner-scoped resource account.
    public entry fun create(
        owner: &signer, agent: address, asset: address, cumulative_cap: u64, expires_at: u64
    ) {
        let owner_address = signer::address_of(owner);
        let vault_address = vault_address(owner_address);
        assert!(!exists<Vault>(vault_address), E_ALREADY_EXISTS);
        assert!(cumulative_cap > 0, E_CAP);
        assert!(expires_at > timestamp::now_seconds(), E_EXPIRED);
        // A listed reserve and its aToken must exist before a vault is made.
        let _reserve = pool::get_reserve_data(asset);
        assert_supply_only_reserve(asset);
        let (vault, signer_cap) = account::create_resource_account(owner, b"ranvier-native-lending-v1");
        move_to(&vault, Vault {
            owner: owner_address, agent, asset, cumulative_cap, cumulative_supplied: 0,
            fee_spent: 0, expires_at, active: true, signer_cap
        });
    }

    /// Move principal and a separate APT fee buffer into the vault. The APT
    /// buffer is never taken from principal and is consumed by Aave itself.
    public entry fun fund(owner: &signer, amount: u64, apt_fee_buffer: u64) acquires Vault {
        let owner_address = signer::address_of(owner);
        let vault_address = vault_address(owner_address);
        let v = borrow_global<Vault>(vault_address);
        assert!(v.owner == owner_address, E_NOT_OWNER);
        assert!(amount > 0, E_ZERO);
        let asset = object::address_to_object<Metadata>(v.asset);
        primary_fungible_store::transfer(owner, asset, vault_address, amount);
        if (apt_fee_buffer > 0) {
            aptos_account::transfer_coins<AptosCoin>(owner, vault_address, apt_fee_buffer);
        };
    }

    /// The delegated operator may only supply the configured asset, from the
    /// vault, with receipt ownership fixed to the vault itself.
    public entry fun supply_from_vault(agent: &signer, owner: address, amount: u64) acquires Vault {
        let vault_address = vault_address(owner);
        let v = borrow_global_mut<Vault>(vault_address);
        assert!(signer::address_of(agent) == v.agent, E_NOT_AGENT);
        assert!(v.active, E_REVOKED);
        assert!(timestamp::now_seconds() < v.expires_at, E_EXPIRED);
        assert!(amount > 0, E_ZERO);
        assert!(amount <= v.cumulative_cap - v.cumulative_supplied, E_CAP);
        assert_supply_only_reserve(v.asset);
        assert!(coin::balance<AptosCoin>(vault_address) >= pool_fee_manager::get_apt_fee(v.asset), E_FEE_BUFFER);
        let a_token = pool::get_reserve_a_token_address(pool::get_reserve_data(v.asset));
        let before = a_token_factory::balance_of(vault_address, a_token);
        let fee_before = coin::balance<AptosCoin>(vault_address);
        let expected_fee = pool_fee_manager::get_apt_fee(v.asset);
        let vault = account::create_signer_with_capability(&v.signer_cap);
        supply_logic::supply(&vault, v.asset, (amount as u256), vault_address, 0);
        let after = a_token_factory::balance_of(vault_address, a_token);
        let fee_after = coin::balance<AptosCoin>(vault_address);
        assert!(after - before == (amount as u256), E_RECEIPT_DELTA);
        assert!(fee_before - fee_after == expected_fee, E_FEE_DELTA);
        v.cumulative_supplied = v.cumulative_supplied + amount;
        v.fee_spent = v.fee_spent + expected_fee;
        event::emit(Supplied { vault: vault_address, asset: v.asset, amount, a_token_balance_after: after });
    }

    /// Burn vault-owned aTokens and force the underlying back into the same
    /// vault. No caller can select a third-party Aave withdrawal recipient.
    public entry fun withdraw_to_vault(agent: &signer, owner: address, amount: u64) acquires Vault {
        let vault_address = vault_address(owner);
        let v = borrow_global_mut<Vault>(vault_address);
        assert!(signer::address_of(agent) == v.agent, E_NOT_AGENT);
        assert!(v.active, E_REVOKED);
        assert!(timestamp::now_seconds() < v.expires_at, E_EXPIRED);
        assert!(amount > 0, E_ZERO);
        assert_supply_only_reserve(v.asset);
        assert!(coin::balance<AptosCoin>(vault_address) >= pool_fee_manager::get_apt_fee(v.asset), E_FEE_BUFFER);
        let asset = object::address_to_object<Metadata>(v.asset);
        let a_token = pool::get_reserve_a_token_address(pool::get_reserve_data(v.asset));
        let before_receipts = a_token_factory::balance_of(vault_address, a_token);
        let before_underlying = primary_fungible_store::balance(vault_address, asset);
        let fee_before = coin::balance<AptosCoin>(vault_address);
        let expected_fee = pool_fee_manager::get_apt_fee(v.asset);
        let vault = account::create_signer_with_capability(&v.signer_cap);
        supply_logic::withdraw(&vault, v.asset, (amount as u256), vault_address);
        let after_receipts = a_token_factory::balance_of(vault_address, a_token);
        let after_underlying = primary_fungible_store::balance(vault_address, asset);
        let fee_after = coin::balance<AptosCoin>(vault_address);
        assert!(before_receipts - after_receipts == (amount as u256), E_RECEIPT_DELTA);
        assert!(after_underlying - before_underlying == amount, E_UNDERLYING_DELTA);
        assert!(fee_before - fee_after == expected_fee, E_FEE_DELTA);
        v.fee_spent = v.fee_spent + expected_fee;
        event::emit(WithdrawnToVault { vault: vault_address, asset: v.asset, amount, a_token_balance_after: after_receipts });
    }

    /// Only the fixed vault owner can exit recovered underlying; `owner` is
    /// not an argument and therefore cannot be replaced by an operator.
    public entry fun redeem_to_owner(owner: &signer, amount: u64) acquires Vault {
        let owner_address = signer::address_of(owner);
        let vault_address = vault_address(owner_address);
        let v = borrow_global<Vault>(vault_address);
        assert!(v.owner == owner_address, E_NOT_OWNER);
        assert!(amount > 0, E_ZERO);
        let asset = object::address_to_object<Metadata>(v.asset);
        let vault = account::create_signer_with_capability(&v.signer_cap);
        primary_fungible_store::transfer(&vault, asset, owner_address, amount);
        event::emit(RedeemedToOwner { vault: vault_address, owner: owner_address, asset: v.asset, amount });
    }

    /// Stop delegated actions immediately. Revocation never removes the
    /// owner's emergency recovery path below.
    public entry fun revoke(owner: &signer) acquires Vault {
        let owner_address = signer::address_of(owner);
        let v = borrow_global_mut<Vault>(vault_address(owner_address));
        assert!(v.owner == owner_address, E_NOT_OWNER);
        v.active = false;
    }

    /// Owner-only unwind. An optional top-up makes recovery possible even if
    /// the pre-funded APT buffer is exhausted; no third party can receive the
    /// withdrawn underlying.
    public entry fun emergency_withdraw_to_vault(
        owner: &signer, amount: u64, apt_fee_topup: u64
    ) acquires Vault {
        let owner_address = signer::address_of(owner);
        let vault_address = vault_address(owner_address);
        let v = borrow_global_mut<Vault>(vault_address);
        assert!(v.owner == owner_address, E_NOT_OWNER);
        assert!(amount > 0, E_ZERO);
        assert_supply_only_reserve(v.asset);
        if (apt_fee_topup > 0) {
            aptos_account::transfer_coins<AptosCoin>(owner, vault_address, apt_fee_topup);
        };
        assert!(coin::balance<AptosCoin>(vault_address) >= pool_fee_manager::get_apt_fee(v.asset), E_FEE_BUFFER);
        let asset = object::address_to_object<Metadata>(v.asset);
        let a_token = pool::get_reserve_a_token_address(pool::get_reserve_data(v.asset));
        let before_receipts = a_token_factory::balance_of(vault_address, a_token);
        let before_underlying = primary_fungible_store::balance(vault_address, asset);
        let fee_before = coin::balance<AptosCoin>(vault_address);
        let expected_fee = pool_fee_manager::get_apt_fee(v.asset);
        let vault = account::create_signer_with_capability(&v.signer_cap);
        supply_logic::withdraw(&vault, v.asset, (amount as u256), vault_address);
        let after_receipts = a_token_factory::balance_of(vault_address, a_token);
        let after_underlying = primary_fungible_store::balance(vault_address, asset);
        let fee_after = coin::balance<AptosCoin>(vault_address);
        assert!(before_receipts - after_receipts == (amount as u256), E_RECEIPT_DELTA);
        assert!(after_underlying - before_underlying == amount, E_UNDERLYING_DELTA);
        assert!(fee_before - fee_after == expected_fee, E_FEE_DELTA);
        v.fee_spent = v.fee_spent + expected_fee;
        event::emit(WithdrawnToVault { vault: vault_address, asset: v.asset, amount, a_token_balance_after: after_receipts });
    }

    #[view]
    public fun vault_address(owner: address): address {
        account::create_resource_address(&owner, b"ranvier-native-lending-v1")
    }

    #[view]
    public fun receipt_balance(owner: address): u256 {
        let v = borrow_global<Vault>(vault_address(owner));
        let a_token = pool::get_reserve_a_token_address(pool::get_reserve_data(v.asset));
        a_token_factory::balance_of(vault_address(owner), a_token)
    }

    #[view]
    public fun configured_asset(owner: address): address acquires Vault {
        borrow_global<Vault>(vault_address(owner)).asset
    }

    // Read-only local ledger balances for the fixed underlying and fee
    // buffer. This is intentionally not an entry point and exposes no
    // transfer authority.
    #[view]
    public fun balances(owner: address): (u64, u64, u64) acquires Vault {
        let v = borrow_global<Vault>(vault_address(owner));
        let asset = object::address_to_object<Metadata>(v.asset);
        (
            primary_fungible_store::balance(owner, asset),
            primary_fungible_store::balance(vault_address(owner), asset),
            coin::balance<AptosCoin>(vault_address(owner)),
        )
    }

    #[view]
    public fun policy(owner: address): (address, u64, u64, u64, u64, bool) acquires Vault {
        let v = borrow_global<Vault>(vault_address(owner));
        (v.agent, v.cumulative_cap, v.cumulative_supplied, v.fee_spent, v.expires_at, v.active)
    }

    fun assert_supply_only_reserve(asset: address) {
        let config = pool::get_reserve_configuration(asset);
        assert!(!reserve_config::get_borrowing_enabled(&config), E_BORROWING_ENABLED);
    }
}
