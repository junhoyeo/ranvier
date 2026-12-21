// SPDX-License-Identifier: AGPL-3.0-or-later
/// Local strategy vault.  Assets can only be swapped from tUSDC to tBTC in
/// the pinned laboratory CLMM pool; this module deliberately exposes no
/// generic transfer or arbitrary-call entry point.
module strategy::vault {
    use std::option;
    use std::signer;
    use std::vector;
    use aptos_framework::account::{Self, SignerCapability};
    use aptos_framework::event;
    use aptos_framework::object::{Self, Object};
    use aptos_framework::primary_fungible_store;
    use aptos_framework::timestamp;
    use defi_local::assets;
    use flowx_clmm::comparator;
    use flowx_clmm::i32;
    use flowx_clmm::pool::{Self, Pool};
    use flowx_clmm::tick_math;
    use strategy::mandate;

    const E_BAD_INSTANCE: u64 = 1;
    const E_BAD_OWNER: u64 = 2;
    const E_AGENT: u64 = 5;
    const E_REVOKED: u64 = 6;
    const E_EXPIRED: u64 = 7;
    const E_NONCE: u64 = 8;
    const E_CAP: u64 = 9;
    const E_BUDGET: u64 = 10;
    const E_SLIPPAGE: u64 = 11;
    const E_DEADLINE: u64 = 12;
    const E_ZERO: u64 = 13;
    const E_OVERFLOW: u64 = 14;
    const E_ALREADY_BOOTSTRAPPED: u64 = 15;
    const E_NOT_STRATEGY: u64 = 16;
    const E_NOT_FLOWX: u64 = 17;
    const E_EPOCH: u64 = 18;
    const E_ACTION_NONCE: u64 = 19;
    const E_OPERATION: u64 = 20;
    const E_RECIPIENT: u64 = 21;

    const USDC_SCALE: u64 = 1_000_000;
    const BPS: u128 = 10_000;
    // 80,000 tUSDC / tBTC, expressed in native base units: 1 sat / 800 micro-USDC.
    const USDC_PER_SAT: u128 = 800;
    const PRICE_USDC_X_BTC_Y: u128 = 652190891266639104;
    const PRICE_BTC_X_USDC_Y: u128 = 521752713013311307776;

    struct Factory has key {
        authority: SignerCapability,
        instance: vector<u8>,
        market: option::Option<Market>,
    }

    struct Market has copy, drop, store {
        pool: Object<Pool>,
        usdc_is_x: bool,
    }

    struct Vault has key {
        owner_evm: vector<u8>,
        agent: address,
        per_trade: u64,
        budget: u64,
        spent: u64,
        slippage_bps: u64,
        expires_at: u64,
        grant_nonce: u64,
        action_nonce: u64,
        epoch: u64,
        active: bool,
        signer_cap: SignerCapability,
    }

    #[event]
    struct ExecutionReceipt has drop, store {
        vault: address,
        agent: address,
        epoch: u64,
        action_nonce: u64,
        amount_in: u64,
        amount_out: u64,
        min_output: u64,
        spent_after: u64,
    }

    fun init_module(admin: &signer) {
        assert!(signer::address_of(admin) == @strategy, E_NOT_STRATEGY);
        let (factory, authority) = account::create_resource_account(admin, b"ranvier-strategy-factory-v1");
        move_to(&factory, Factory { authority, instance: vector::empty(), market: option::none() });
    }

    /// One-time immutable 32-byte EIP-712 domain salt.  The deployment signer
    /// is not a vault owner and never receives a vault signer capability.
    public entry fun initialize(admin: &signer, instance: vector<u8>) acquires Factory {
        assert!(signer::address_of(admin) == @strategy, E_NOT_STRATEGY);
        assert!(vector::length(&instance) == 32, E_BAD_INSTANCE);
        let f = borrow_global_mut<Factory>(factory_address());
        assert!(vector::is_empty(&f.instance), E_BAD_INSTANCE);
        f.instance = instance;
    }

    /// Must be submitted by the local @flowx_clmm account once before market setup.
    public entry fun approve_lab_assets(flowx: &signer) {
        assert!(signer::address_of(flowx) == @flowx_clmm, E_NOT_FLOWX);
        pool::approve_asset(flowx, assets::usdc());
        pool::approve_asset(flowx, assets::btc());
    }

    /// Creates the sole permitted pool (500 ppm, 5 bps) and a wide local LP position.
    /// The harness must initialize defi_local assets and mint both assets to
    /// @strategy before this call.
    public entry fun bootstrap_lab_market(admin: &signer, liquidity: u128, max_x: u64, max_y: u64) acquires Factory {
        assert!(signer::address_of(admin) == @strategy, E_NOT_STRATEGY);
        let f = borrow_global_mut<Factory>(factory_address());
        assert!(option::is_none(&f.market), E_ALREADY_BOOTSTRAPPED);
        let usdc_is_x = comparator::is_greater_than(&comparator::compare(&object::object_address(&assets::usdc()), &object::object_address(&assets::btc())));
        let price = if (usdc_is_x) { PRICE_USDC_X_BTC_Y } else { PRICE_BTC_X_USDC_Y };
        let (x, y) = if (usdc_is_x) { (assets::usdc(), assets::btc()) } else { (assets::btc(), assets::usdc()) };
        let p = pool::create(admin, x, y, 500, 10, price);
        let pos = pool::open_position(admin, p, i32::neg_from(100000), i32::from(100000));
        pool::modify_liquidity(admin, p, pos, liquidity, true, max_x, max_y);
        f.market = option::some(Market { pool: p, usdc_is_x });
    }

    /// Register or replace a mandate.  The EVM signature binds every policy
    /// field; an Aptos transaction signer cannot forge owner authority.
    public entry fun grant(
        _relayer: &signer, owner_evm: vector<u8>, agent: address, budget_whole: u64,
        cap_whole: u64, slippage_bps: u64, expires_at: u64, nonce: u64, signature: vector<u8>,
    ) acquires Factory, Vault {
        assert!(vector::length(&owner_evm) == 20, E_BAD_OWNER);
        assert!(budget_whole > 0 && cap_whole > 0 && cap_whole <= budget_whole && slippage_bps <= 500, E_CAP);
        assert!(expires_at > timestamp::now_seconds(), E_EXPIRED);
        let f = borrow_global<Factory>(factory_address());
        assert!(!vector::is_empty(&f.instance), E_BAD_INSTANCE);
        let instance = clone_bytes(&f.instance);
        mandate::verify(instance, copy owner_evm, agent, false, budget_whole, cap_whole, slippage_bps, expires_at, nonce, signature);
        let address = vault_address_for(&owner_evm);
        if (!exists<Vault>(address)) {
            assert!(nonce == 0, E_NONCE);
            let seed = b"ranvier-vault-v1";
            vector::append(&mut seed, copy owner_evm);
            let factory = account::create_signer_with_capability(&f.authority);
            let (vault_signer, signer_cap) = account::create_resource_account(&factory, seed);
            move_to(&vault_signer, Vault { owner_evm, agent, per_trade: checked_scale(cap_whole), budget: checked_scale(budget_whole), spent: 0, slippage_bps, expires_at, grant_nonce: nonce, action_nonce: 0, epoch: 1, active: true, signer_cap });
        } else {
            let v = borrow_global_mut<Vault>(address);
            assert!(v.owner_evm == owner_evm, E_BAD_OWNER);
            assert!(nonce == v.grant_nonce + 1, E_NONCE);
            v.agent = agent; v.per_trade = checked_scale(cap_whole); v.budget = checked_scale(budget_whole);
            v.spent = 0; v.slippage_bps = slippage_bps; v.expires_at = expires_at; v.grant_nonce = nonce;
            v.action_nonce = 0; v.epoch = v.epoch + 1; v.active = true;
        };
    }

    /// Revocation has the same EIP-712 authorization path as grants.
    public entry fun revoke(
        _relayer: &signer, owner_evm: vector<u8>, agent: address, budget_whole: u64,
        cap_whole: u64, slippage_bps: u64, expires_at: u64, nonce: u64, signature: vector<u8>,
    ) acquires Factory, Vault {
        assert!(vector::length(&owner_evm) == 20, E_BAD_OWNER);
        let f = borrow_global<Factory>(factory_address());
        let instance = clone_bytes(&f.instance);
        mandate::verify(instance, copy owner_evm, agent, true, budget_whole, cap_whole, slippage_bps, expires_at, nonce, signature);
        let v = borrow_global_mut<Vault>(vault_address_for(&owner_evm));
        assert!(v.owner_evm == owner_evm && v.agent == agent, E_AGENT);
        assert!(expires_at > timestamp::now_seconds(), E_EXPIRED);
        assert!(nonce == v.grant_nonce + 1, E_NONCE);
        v.grant_nonce = nonce; v.epoch = v.epoch + 1; v.active = false;
    }

    /// Agent-only, exact-in tUSDC -> tBTC execution.  `min_output` must meet
    /// the signed maximum-slippage floor, and both pre/post balance deltas are
    /// asserted around the CLMM call.
    public entry fun execute_swap(
        agent: &signer, owner_evm: vector<u8>, expected_epoch: u64, expected_action_nonce: u64,
        operation: u8, recipient: address, amount_in: u64, min_output: u64, deadline: u64,
    ) acquires Factory, Vault {
        assert!(amount_in > 0, E_ZERO);
        assert!(operation == 1, E_OPERATION);
        let address = vault_address_for(&owner_evm);
        let v = borrow_global_mut<Vault>(address);
        assert!(v.active, E_REVOKED);
        assert!(signer::address_of(agent) == v.agent, E_AGENT);
        assert!(expected_epoch == v.epoch, E_EPOCH);
        assert!(expected_action_nonce == v.action_nonce, E_ACTION_NONCE);
        assert!(recipient == address, E_RECIPIENT);
        assert!(timestamp::now_seconds() < v.expires_at, E_EXPIRED);
        assert!(deadline >= timestamp::now_seconds() && deadline <= v.expires_at, E_DEADLINE);
        assert!(amount_in <= v.per_trade, E_CAP);
        assert!(amount_in <= v.budget - v.spent, E_BUDGET);
        let floor = minimum_output(amount_in, v.slippage_bps);
        assert!(min_output >= floor, E_SLIPPAGE);
        let f = borrow_global<Factory>(factory_address());
        assert!(option::is_some(&f.market), E_ALREADY_BOOTSTRAPPED);
        let m = option::borrow(&f.market);
        let vault = account::create_signer_with_capability(&v.signer_cap);
        let before_in = primary_fungible_store::balance(address, assets::usdc());
        let before_out = primary_fungible_store::balance(address, assets::btc());
        assert!(before_in >= amount_in, E_BUDGET);
        let limit = if (m.usdc_is_x) { tick_math::min_sqrt_price() + 1 } else { tick_math::max_sqrt_price() - 1 };
        let (_input, output) = pool::swap(&vault, m.pool, m.usdc_is_x, true, amount_in, limit, min_output);
        let after_in = primary_fungible_store::balance(address, assets::usdc());
        let after_out = primary_fungible_store::balance(address, assets::btc());
        assert!(before_in - after_in == amount_in && after_out - before_out == output, E_SLIPPAGE);
        v.spent = v.spent + amount_in;
        v.action_nonce = v.action_nonce + 1;
        event::emit(ExecutionReceipt { vault: address, agent: signer::address_of(agent), epoch: v.epoch, action_nonce: expected_action_nonce, amount_in, amount_out: output, min_output, spent_after: v.spent });
    }

    #[view] public fun vault_address(owner_evm: vector<u8>): address { vault_address_for(&owner_evm) }
    #[view] public fun market_address(): address acquires Factory { object::object_address(&option::borrow(&borrow_global<Factory>(factory_address()).market).pool) }
    #[view] public fun policy(owner_evm: vector<u8>): (address, u64, u64, u64, u64, u64, u64, u64, bool) acquires Vault {
        let v = borrow_global<Vault>(vault_address_for(&owner_evm));
        (v.agent, v.per_trade, v.budget, v.spent, v.slippage_bps, v.expires_at, v.epoch, v.action_nonce, v.active)
    }
    #[view] public fun balances(owner_evm: vector<u8>): (u64, u64) { let a = vault_address_for(&owner_evm); (primary_fungible_store::balance(a, assets::usdc()), primary_fungible_store::balance(a, assets::btc())) }
    #[view] public fun min_output(amount_in: u64, slippage_bps: u64): u64 { minimum_output(amount_in, slippage_bps) }

    fun factory_address(): address { account::create_resource_address(&@strategy, b"ranvier-strategy-factory-v1") }
    fun vault_address_for(owner: &vector<u8>): address { let seed = b"ranvier-vault-v1"; vector::append(&mut seed, clone_bytes(owner)); account::create_resource_address(&factory_address(), seed) }
    fun checked_scale(whole: u64): u64 { assert!(whole <= 18446744073709, E_OVERFLOW); whole * USDC_SCALE }
    fun clone_bytes(source: &vector<u8>): vector<u8> {
        let result = vector::empty<u8>();
        let i = 0;
        while (i < vector::length(source)) { vector::push_back(&mut result, *vector::borrow(source, i)); i = i + 1; };
        result
    }
    fun minimum_output(amount_in: u64, slippage_bps: u64): u64 {
        assert!(slippage_bps <= 10_000, E_SLIPPAGE);
        let numerator = (amount_in as u128) * (BPS - (slippage_bps as u128));
        // Ceiling division makes a user supplied floor never weaker due to truncation.
        ((numerator + (USDC_PER_SAT * BPS) - 1) / (USDC_PER_SAT * BPS)) as u64
    }
}
