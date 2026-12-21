// SPDX-License-Identifier: AGPL-3.0-or-later
/// One protected, shared tUSDC/tBTC market.  Asset issuance, LP custody and
/// policy state live in this module so no external account obtains a mint,
/// burn, seed-LP, or vault signer capability.
module strategy::native_market {
    use std::bcs;
    use std::option::{Self, Option};
    use std::signer;
    use std::string;
    use std::vector;
    use aptos_framework::account::{Self, SignerCapability};
    use aptos_framework::event;
    use aptos_framework::fungible_asset::{Self, BurnRef, Metadata, MintRef};
    use aptos_framework::object::{Self, Object};
    use aptos_framework::primary_fungible_store;
    use aptos_std::aptos_hash;
    use aptos_std::secp256k1;
    use flowx_clmm::comparator;
    use flowx_clmm::i32;
    use flowx_clmm::pool::{Self, Pool, Position};
    use flowx_clmm::tick_math;

    const E_NOT_STRATEGY: u64 = 1;
    const E_INITIALIZED: u64 = 2;
    const E_INPUT: u64 = 3;
    const E_TIMESTAMP: u64 = 4;
    const E_DEPOSIT: u64 = 5;
    const E_NONCE: u64 = 6;
    const E_SIGNATURE: u64 = 7;
    const E_POLICY: u64 = 8;
    const E_AGENT: u64 = 9;
    const E_EXPIRED: u64 = 10;
    const E_REVOKED: u64 = 11;
    const E_SLIPPAGE: u64 = 12;
    const E_ORACLE: u64 = 13;
    const E_PRICE: u64 = 14;
    const E_BALANCE: u64 = 15;
    const E_WITHDRAW: u64 = 16;
    const E_MARKET: u64 = 17;
    const E_TRADE_CAP: u64 = 18;
    const E_DAILY_CAP: u64 = 19;
    const E_TOTAL_BUDGET: u64 = 20;

    const USDC_SCALE: u64 = 1_000_000;
    const MIN_SEED_USDC: u64 = 1_000_000_000_000;
    const MIN_SEED_BTC: u64 = 1_250_000_000;
    const BPS: u128 = 10_000;
    // floor(2^64 * sqrt(raw price)) at 45,000 tUSDC per tBTC, for each token order.
    const PRICE_USDC_X_BTC_Y: u128 = 869587855022185480;
    const PRICE_BTC_X_USDC_Y: u128 = 391314534759983466370;
    // Fits the first 1,000,000 tUSDC + 12.5 tBTC deposit at the fixed 45k
    // initial price with a modest reserve for CLMM rounding.
    const SEED_LIQUIDITY: u128 = 10_000_000_000;
    const MARKET: vector<u8> = b"Ranvier tUSDC/tBTC 0.05%";

    struct Factory has key {
        authority: SignerCapability,
        instance: vector<u8>,
        maker: vector<u8>,
        reporters: vector<vector<u8>>,
        usdc: Object<Metadata>,
        btc: Object<Metadata>,
        usdc_mint: MintRef,
        btc_mint: MintRef,
        usdc_burn: BurnRef,
        btc_burn: BurnRef,
        pool: Option<Object<Pool>>,
        seed: Option<Object<Position>>,
        usdc_is_x: bool,
        last_timestamp: u64,
        revision: u64,
        next_deposit: u64,
    }

    struct Vault has key {
        owner: vector<u8>, agent: address, budget: u64, per_trade: u64, daily: u64,
        spent: u64, daily_spent: u64, day_started: u64, slippage: u64, expires: u64,
        control_nonce: u64, action_nonce: u64, withdrawal_nonce: u64, epoch: u64,
        active: bool, signer_cap: SignerCapability,
    }

    #[event]
    struct Effect has drop, store {
        kind: u8, owner: vector<u8>, index: u64, usdc: u64, btc: u64,
        timestamp: u64, instance: vector<u8>,
    }

    fun init_module(admin: &signer) {
        assert!(signer::address_of(admin) == @strategy, E_NOT_STRATEGY);
        let (factory, authority) = account::create_resource_account(admin, b"ranvier-native-market-v1");
        let usdc_ref = object::create_named_object(admin, b"ranvier-native-tUSDC-v1");
        primary_fungible_store::create_primary_store_enabled_fungible_asset(&usdc_ref, option::none(), string::utf8(b"Ranvier Test USD Coin"), string::utf8(b"tUSDC"), 6, string::utf8(b""), string::utf8(b""));
        let btc_ref = object::create_named_object(admin, b"ranvier-native-tBTC-v1");
        primary_fungible_store::create_primary_store_enabled_fungible_asset(&btc_ref, option::none(), string::utf8(b"Ranvier Test Bitcoin"), string::utf8(b"tBTC"), 8, string::utf8(b""), string::utf8(b""));
        move_to(&factory, Factory {
            authority, instance: vector::empty(), maker: vector::empty(), reporters: vector::empty(),
            usdc: object::object_from_constructor_ref(&usdc_ref), btc: object::object_from_constructor_ref(&btc_ref),
            usdc_mint: fungible_asset::generate_mint_ref(&usdc_ref), btc_mint: fungible_asset::generate_mint_ref(&btc_ref),
            usdc_burn: fungible_asset::generate_burn_ref(&usdc_ref), btc_burn: fungible_asset::generate_burn_ref(&btc_ref),
            pool: option::none(), seed: option::none(), usdc_is_x: false, last_timestamp: 0, revision: 0, next_deposit: 1,
        });
    }

    public entry fun initialize(
        admin: &signer,
        instance: vector<u8>,
        maker: vector<u8>,
        reporters: vector<vector<u8>>,
    ) acquires Factory {
        assert!(signer::address_of(admin) == @strategy, E_NOT_STRATEGY);
        assert!(vector::length(&instance) == 32 && vector::length(&maker) == 20 && vector::length(&reporters) == 3, E_INPUT);
        assert!(three_unique(&reporters), E_INPUT);
        let f = borrow_global_mut<Factory>(factory_address());
        assert!(vector::is_empty(&f.instance), E_INITIALIZED);
        f.instance = instance;
        f.maker = maker;
        f.reporters = reporters;
    }

    public entry fun approve_assets(admin: &signer) acquires Factory {
        assert!(signer::address_of(admin) == @flowx_clmm, E_NOT_STRATEGY);
        let f = borrow_global<Factory>(factory_address());
        pool::approve_asset(admin, f.usdc);
        pool::approve_asset(admin, f.btc);
    }

    public entry fun deposit(
        admin: &signer,
        owner: vector<u8>,
        index: u64,
        usdc: u64,
        btc: u64,
        timestamp: u64,
    ) acquires Factory {
        assert!(signer::address_of(admin) == @strategy && vector::length(&owner) == 20 && (usdc > 0 || btc > 0), E_INPUT);
        let f = borrow_global_mut<Factory>(factory_address());
        clock(f, timestamp);
        assert!(index == f.next_deposit, E_DEPOSIT);
        f.next_deposit = f.next_deposit + 1;
        if (index == 1) {
            assert!(owner == f.maker && usdc >= MIN_SEED_USDC && btc >= MIN_SEED_BTC && option::is_none(&f.pool), E_DEPOSIT);
            let market = account::create_signer_with_capability(&f.authority);
            primary_fungible_store::deposit(factory_address(), fungible_asset::mint(&f.usdc_mint, usdc));
            primary_fungible_store::deposit(factory_address(), fungible_asset::mint(&f.btc_mint, btc));
            let usdc_is_x = comparator::is_greater_than(&comparator::compare(&object::object_address(&f.usdc), &object::object_address(&f.btc)));
            let price = if (usdc_is_x) { PRICE_USDC_X_BTC_Y } else { PRICE_BTC_X_USDC_Y };
            let (x, y) = if (usdc_is_x) { (f.usdc, f.btc) } else { (f.btc, f.usdc) };
            let p = pool::create_protected_at(&market, x, y, 500, 10, price, factory_address(), timestamp);
            let pos = pool::open_protected_position(&market, p, i32::neg_from(100000), i32::from(100000));
            pool::modify_protected_liquidity_at(&market, p, pos, SEED_LIQUIDITY, true, max_x(usdc, btc, usdc_is_x), max_y(usdc, btc, usdc_is_x), timestamp);
            f.pool = option::some(p);
            f.seed = option::some(pos);
            f.usdc_is_x = usdc_is_x;
        } else {
            assert!(option::is_some(&f.pool) && owner != f.maker, E_DEPOSIT);
            let address = ensure_vault(f, &owner, timestamp);
            if (usdc > 0) primary_fungible_store::deposit(address, fungible_asset::mint(&f.usdc_mint, usdc));
            if (btc > 0) primary_fungible_store::deposit(address, fungible_asset::mint(&f.btc_mint, btc));
        };
        emit_effect(1, owner, index, usdc, btc, timestamp, &f.instance);
    }

    public entry fun grant(
        relayer: &signer,
        owner: vector<u8>,
        agent: address,
        budget: u64,
        cap: u64,
        daily: u64,
        slippage: u64,
        expires: u64,
        nonce: u64,
        signature: vector<u8>,
        timestamp: u64,
    ) acquires Factory, Vault {
        let f = borrow_global_mut<Factory>(factory_address());
        clock(f, timestamp);
        assert!(owner != f.maker &&
            vector::length(&owner) == 20 &&
            budget > 0 &&
            cap > 0 &&
            cap <= daily &&
            daily <= budget &&
            slippage <= 500 &&
            expires > timestamp, E_POLICY);
        verify_mandate(&f.instance, copy owner, agent, false, budget, cap, daily, slippage, expires, nonce, signature);
        let address = ensure_vault(f, &owner, timestamp);
        let v = borrow_global_mut<Vault>(address);
        assert!(nonce == v.control_nonce, E_NONCE);
        let day = (timestamp / 86400) * 86400;
        if (day != v.day_started) { v.daily_spent = 0; v.day_started = day; };
        assert!(v.daily_spent <= scale(daily), E_DAILY_CAP);
        v.agent = agent;
        v.budget = scale(budget);
        v.per_trade = scale(cap);
        v.daily = scale(daily);
        v.spent = 0;
        v.slippage = slippage;
        v.expires = expires;
        v.control_nonce = nonce + 1;
        v.action_nonce = 0;
        v.epoch = v.epoch + 1;
        v.active = true;
        emit_effect(2, owner, nonce, 0, 0, timestamp, &f.instance);
    }

    public entry fun revoke(
        relayer: &signer,
        owner: vector<u8>,
        agent: address,
        budget: u64,
        cap: u64,
        daily: u64,
        slippage: u64,
        expires: u64,
        nonce: u64,
        signature: vector<u8>,
        timestamp: u64,
    ) acquires Factory, Vault {
        let f = borrow_global_mut<Factory>(factory_address());
        clock(f, timestamp);
        assert!(owner != f.maker, E_POLICY);
        verify_mandate(&f.instance, copy owner, agent, true, budget, cap, daily, slippage, expires, nonce, signature);
        let v = borrow_global_mut<Vault>(vault_address(&owner));
        assert!(nonce == v.control_nonce && v.agent == agent, E_NONCE);
        assert!(expires > timestamp, E_EXPIRED);
        v.control_nonce = nonce + 1;
        v.epoch = v.epoch + 1;
        v.active = false;
        emit_effect(3, owner, nonce, 0, 0, timestamp, &f.instance);
    }

    public entry fun execute_swap(
        agent: &signer,
        owner: vector<u8>,
        epoch: u64,
        action_nonce: u64,
        operation: u8,
        recipient: address,
        amount_in: u64,
        min_output: u64,
        round: u64,
        observed: u64,
        prices: vector<u64>,
        signatures: vector<vector<u8>>,
        timestamp: u64,
    ) acquires Factory, Vault {
        let f = borrow_global_mut<Factory>(factory_address());
        clock(f, timestamp);
        let v = borrow_global_mut<Vault>(vault_address(&owner));
        assert!(owner != f.maker &&
            operation == 1 &&
            recipient == vault_address(&owner) &&
            epoch == v.epoch &&
            action_nonce == v.action_nonce &&
            amount_in > 0, E_POLICY);
        assert!(signer::address_of(agent) == v.agent, E_AGENT);
        assert!(v.active, E_REVOKED);
        assert!(timestamp < v.expires, E_EXPIRED);
        assert!(amount_in <= v.per_trade, E_TRADE_CAP);
        assert!(amount_in <= v.budget - v.spent, E_TOTAL_BUDGET);
        roll_day(v, timestamp);
        assert!(amount_in <= v.daily - v.daily_spent, E_DAILY_CAP);
        let price = verify_prices(&f.reporters, &f.instance, round, observed, prices, signatures, timestamp);
        assert!(round > f.revision, E_ORACLE);
        f.revision = round;
        let floor = min_output_for(amount_in, price, v.slippage);
        assert!(min_output >= floor, E_SLIPPAGE);
        let vault = account::create_signer_with_capability(&v.signer_cap);
        let p = *option::borrow(&f.pool);
        let before_in = primary_fungible_store::balance(vault_address(&owner), f.usdc);
        let before_out = primary_fungible_store::balance(vault_address(&owner), f.btc);
        assert!(before_in >= amount_in, E_BALANCE);
        let limit = if (f.usdc_is_x) {
            tick_math::min_sqrt_price() + 1
        } else {
            tick_math::max_sqrt_price() - 1
        };
        let (_, out) = pool::swap_protected_at(&vault, p, f.usdc_is_x, true, amount_in, limit, min_output, timestamp);
        assert!(before_in - primary_fungible_store::balance(vault_address(&owner), f.usdc) == amount_in &&
            primary_fungible_store::balance(vault_address(&owner), f.btc) - before_out == out, E_BALANCE);
        v.spent = v.spent + amount_in;
        v.daily_spent = v.daily_spent + amount_in;
        v.action_nonce = v.action_nonce + 1;
        emit_effect(4, owner, action_nonce, amount_in, out, timestamp, &f.instance);
    }

    public entry fun withdraw(
        relayer: &signer,
        owner: vector<u8>,
        usdc: u64,
        btc: u64,
        nonce: u64,
        expires: u64,
        signature: vector<u8>,
        timestamp: u64,
    ) acquires Factory, Vault {
        let f = borrow_global_mut<Factory>(factory_address());
        clock(f, timestamp);
        assert!(usdc > 0 || btc > 0, E_WITHDRAW);
        verify_withdraw(&f.instance, copy owner, usdc, btc, nonce, expires, signature);
        assert!(owner != f.maker && expires > timestamp, E_WITHDRAW);
        let v = borrow_global_mut<Vault>(vault_address(&owner));
        assert!(nonce == v.withdrawal_nonce, E_WITHDRAW);
        let vault = account::create_signer_with_capability(&v.signer_cap);
        if (usdc > 0) fungible_asset::burn(&f.usdc_burn, fungible_asset::withdraw(&vault, primary_fungible_store::primary_store(vault_address(&owner), f.usdc), usdc));
        if (btc > 0) fungible_asset::burn(&f.btc_burn, fungible_asset::withdraw(&vault, primary_fungible_store::primary_store(vault_address(&owner), f.btc), btc));
        v.withdrawal_nonce = nonce + 1;
        emit_effect(5, owner, nonce, usdc, btc, timestamp, &f.instance);
    }

    #[view]
    public fun balances(owner: vector<u8>): (u64, u64) acquires Factory {
        let f = borrow_global<Factory>(factory_address());
        let a = vault_address(&owner);
        if (!exists<Vault>(a)) {
            (0, 0)
        } else {
            (primary_fungible_store::balance(a, f.usdc), primary_fungible_store::balance(a, f.btc))
        }
    }
    // BCS tuple order for Rust: agent,budget,per_trade,daily,spent,slippage,
    // expires,control_nonce,action_nonce,epoch,active. Unregistered owners
    // return an inert default; their deterministic address remains vault_for.
    #[view]
    public fun policy(
        owner: vector<u8>,
    ): (address, u64, u64, u64, u64, u64, u64, u64, u64, u64, bool) acquires Vault {
        let address = vault_address(&owner);
        if (!exists<Vault>(address)) { (@0x0, 0, 0, 0, 0, 0, 0, 0, 0, 0, false) }
        else {
            let v = borrow_global<Vault>(address);
            (v.agent, v.budget, v.per_trade, v.daily, v.spent, v.slippage, v.expires, v.control_nonce, v.action_nonce, v.epoch, v.active)
        }
    }

    #[view]
    public fun daily_usage(owner: vector<u8>): (u64, u64) acquires Vault {
        let a = vault_address(&owner);
        if (!exists<Vault>(a)) {
            (0, 0)
        } else {
            let v = borrow_global<Vault>(a);
            (v.daily_spent, v.day_started)
        }
    }

    #[view]
    public fun withdrawal_nonce(owner: vector<u8>): u64 acquires Vault {
        let a = vault_address(&owner);
        if (!exists<Vault>(a)) {
            0
        } else {
            borrow_global<Vault>(a).withdrawal_nonce
        }
    }

    #[view]
    public fun pool_reserves(): (address, u64, u64, u64) acquires Factory {
        let f = borrow_global<Factory>(factory_address());
        let p = object::object_address(option::borrow(&f.pool));
        (p, primary_fungible_store::balance(p, f.usdc), primary_fungible_store::balance(p, f.btc), f.revision)
    }

    #[view]
    public fun asset_addresses(): (address, address) acquires Factory {
        let f = borrow_global<Factory>(factory_address());
        (object::object_address(&f.usdc), object::object_address(&f.btc))
    }

    #[view] public fun vault_for(owner: vector<u8>): address { vault_address(&owner) }

    #[view]
    public fun minimum_output(amount: u64, price: u64, bps: u64): u64 {
        min_output_for(amount, price, bps)
    }

    fun factory_address(): address {
        account::create_resource_address(&@strategy, b"ranvier-native-market-v1")
    }

    fun vault_address(owner: &vector<u8>): address {
        let s = b"ranvier-native-vault-v1";
        vector::append(&mut s, clone(owner));
        account::create_resource_address(&factory_address(), s)
    }

    fun ensure_vault(f: &mut Factory, owner: &vector<u8>, timestamp: u64): address {
        let address = vault_address(owner);
        if (!exists<Vault>(address)) {
            let seed = b"ranvier-native-vault-v1";
            vector::append(&mut seed, clone(owner));
            let market = account::create_signer_with_capability(&f.authority);
            let (v, cap) = account::create_resource_account(&market, seed);
            move_to(&v, Vault {
                owner: clone(owner),
                agent: @0x0,
                budget: 0,
                per_trade: 0,
                daily: 0,
                spent: 0,
                daily_spent: 0,
                day_started: (timestamp / 86400) * 86400,
                slippage: 0,
                expires: 0,
                control_nonce: 0,
                action_nonce: 0,
                withdrawal_nonce: 0,
                epoch: 0,
                active: false,
                signer_cap: cap
            });
            let p = *option::borrow(&f.pool);
            pool::authorize_protected_swapper(&market, p, address);
        };
        address
    }

    fun clock(f: &mut Factory, timestamp: u64) {
        assert!(timestamp >= f.last_timestamp, E_TIMESTAMP);
        f.last_timestamp = timestamp;
    }

    fun roll_day(v: &mut Vault, timestamp: u64) {
        let day = (timestamp / 86400) * 86400;
        if (day != v.day_started) {
            v.day_started = day;
            v.daily_spent = 0;
        }
    }

    fun scale(n: u64): u64 { assert!(n <= 18_446_744_073_709, E_INPUT); n * USDC_SCALE }

    fun max_x(usdc: u64, btc: u64, usdc_is_x: bool): u64 { if (usdc_is_x) usdc else btc }

    fun max_y(usdc: u64, btc: u64, usdc_is_x: bool): u64 { if (usdc_is_x) btc else usdc }

    fun min_output_for(amount: u64, price: u64, bps: u64): u64 {
        assert!(price > 0 && bps <= 10_000, E_PRICE);
        let n = (amount as u128) * (BPS - (bps as u128));
        let d = (price as u128) * 100;
        ((n + d - 1) / d) as u64
    }

    fun emit_effect(
        kind: u8,
        owner: vector<u8>,
        index: u64,
        usdc: u64,
        btc: u64,
        timestamp: u64,
        instance: &vector<u8>,
    ) {
        event::emit(Effect {
            kind, owner, index, usdc, btc, timestamp, instance: clone(instance)
        });
    }

    fun clone(v: &vector<u8>): vector<u8> {
        let r = vector::empty<u8>();
        let i = 0;
        while (i < vector::length(v)) {
            vector::push_back(&mut r, *vector::borrow(v, i));
            i = i + 1;
        };
        r
    }

    fun three_unique(r: &vector<vector<u8>>): bool {
        vector::length(vector::borrow(r, 0)) == 20 &&
            vector::length(vector::borrow(r, 1)) == 20 &&
            vector::length(vector::borrow(r, 2)) == 20 &&
            *vector::borrow(r, 0) != *vector::borrow(r, 1) &&
            *vector::borrow(r, 0) != *vector::borrow(r, 2) &&
            *vector::borrow(r, 1) != *vector::borrow(r, 2)
    }

    fun verify_prices(
        reporters: &vector<vector<u8>>,
        instance: &vector<u8>,
        round: u64,
        observed: u64,
        prices: vector<u64>,
        signatures: vector<vector<u8>>,
        timestamp: u64,
    ): u64 {
        assert!(vector::length(&prices) >= 2 &&
            vector::length(&prices) <= 3 &&
            vector::length(&prices) == vector::length(&signatures) &&
            observed <= timestamp &&
            timestamp - observed <= 60, E_ORACLE);
        let accepted = vector::empty<vector<u8>>();
        let sorted = vector::empty<u64>();
        let i = 0;
        while (i < vector::length(&prices)) {
            let price = *vector::borrow(&prices, i);
            let who = recover(price_digest(instance, round, observed, price), *vector::borrow(&signatures, i));
            assert!(vector::contains(reporters, &who) && !vector::contains(&accepted, &who), E_ORACLE);
            vector::push_back(&mut accepted, who);
            insert_sorted(&mut sorted, price);
            i = i + 1;
        };
        let lo = *vector::borrow(&sorted, 0);
        let count = vector::length(&sorted);
        let last = count - 1;
        let hi = *vector::borrow(&sorted, last);
        let spread = ((hi - lo) as u128) * 100;
        let base = lo as u128;
        assert!(lo > 0 && spread <= base, E_PRICE);
        if (count == 2) { (lo + hi) / 2 } else { *vector::borrow(&sorted, 1) }
    }

    fun insert_sorted(v: &mut vector<u64>, value: u64) {
        let i = 0;
        while (i < vector::length(v) && *vector::borrow(v, i) <= value) {
            i = i + 1;
        };
        vector::insert(v, i, value);
    }

    fun price_digest(instance: &vector<u8>, round: u64, observed: u64, price: u64): vector<u8> {
        let x = b"RanvierPriceV1";
        vector::append(&mut x, clone(instance));
        vector::append(&mut x, bcs::to_bytes(&round));
        vector::append(&mut x, bcs::to_bytes(&observed));
        vector::append(&mut x, bcs::to_bytes(&price));
        aptos_hash::keccak256(x)
    }

    fun verify_mandate(
        instance: &vector<u8>,
        owner: vector<u8>,
        agent: address,
        revoke: bool,
        budget: u64,
        cap: u64,
        daily: u64,
        slippage: u64,
        expires: u64,
        nonce: u64,
        signature: vector<u8>,
    ) {
        let d = domain(instance);
        let x = aptos_hash::keccak256(b"Mandate(address owner,bytes32 agent,bytes32 vaultModule,string action,string market,uint64 budgetUSDC,uint64 perTradeUSDC,uint64 dailyUSDC,uint64 slippageBps,uint64 expiresAt,uint64 nonce)");
        vector::append(&mut x, x"000000000000000000000000");
        vector::append(&mut x, clone(&owner));
        vector::append(&mut x, bcs::to_bytes(&agent));
        vector::append(&mut x, bcs::to_bytes(&@strategy));
        vector::append(&mut x, aptos_hash::keccak256(if (revoke) b"Revoke" else b"Grant"));
        vector::append(&mut x, aptos_hash::keccak256(MARKET));
        vector::append(&mut x, word(budget as u256));
        vector::append(&mut x, word(cap as u256));
        vector::append(&mut x, word(daily as u256));
        vector::append(&mut x, word(slippage as u256));
        vector::append(&mut x, word(expires as u256));
        vector::append(&mut x, word(nonce as u256));
        let z = x"1901";
        vector::append(&mut z, d);
        vector::append(&mut z, aptos_hash::keccak256(x));
        assert!(recover(aptos_hash::keccak256(z), signature) == owner, E_SIGNATURE);
    }

    fun verify_withdraw(
        instance: &vector<u8>,
        owner: vector<u8>,
        usdc: u64,
        btc: u64,
        nonce: u64,
        expires: u64,
        signature: vector<u8>,
    ) {
        let x = aptos_hash::keccak256(b"Withdraw(address owner,bytes32 vaultModule,uint64 usdc,uint64 btc,uint64 nonce,uint64 expiresAt)");
        vector::append(&mut x, x"000000000000000000000000");
        vector::append(&mut x, clone(&owner));
        vector::append(&mut x, bcs::to_bytes(&@strategy));
        vector::append(&mut x, word(usdc as u256));
        vector::append(&mut x, word(btc as u256));
        vector::append(&mut x, word(nonce as u256));
        vector::append(&mut x, word(expires as u256));
        let z = x"1901";
        vector::append(&mut z, domain(instance));
        vector::append(&mut z, aptos_hash::keccak256(x));
        assert!(recover(aptos_hash::keccak256(z), signature) == owner, E_SIGNATURE);
    }

    fun domain(instance: &vector<u8>): vector<u8> {
        let x = aptos_hash::keccak256(b"EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)");
        vector::append(&mut x, aptos_hash::keccak256(b"Ranvier Native Market"));
        vector::append(&mut x, aptos_hash::keccak256(b"1"));
        vector::append(&mut x, word(1));
        vector::append(&mut x, clone(instance));
        aptos_hash::keccak256(x)
    }

    fun word(n: u256): vector<u8> { let x = bcs::to_bytes(&n); vector::reverse(&mut x); x }

    fun recover(message: vector<u8>, signature: vector<u8>): vector<u8> {
        assert!(vector::length(&signature) == 65, E_SIGNATURE);
        let v = *vector::borrow(&signature, 64);
        assert!((v == 27 || v == 28) && low_s(&signature), E_SIGNATURE);
        let sig = secp256k1::ecdsa_signature_from_bytes(vector::slice(&signature, 0, 64));
        let p = secp256k1::ecdsa_recover(message, v - 27, &sig);
        assert!(option::is_some(&p), E_SIGNATURE);
        let h = aptos_hash::keccak256(secp256k1::ecdsa_raw_public_key_to_bytes(option::borrow(&p)));
        vector::slice(&h, 12, 32)
    }

    fun low_s(s: &vector<u8>): bool {
        let h = x"7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0";
        let i = 32;
        let less = false;
        let greater = false;
        let nonzero = false;
        while (i < 64) {
            let b = *vector::borrow(s, i);
            if (b != 0) nonzero = true;
            if (!less && !greater) {
                let x = *vector::borrow(&h, i - 32);
                if (b < x) less = true;
                if (b > x) greater = true;
            };
            i = i + 1;
        };
        nonzero && !greater
    }
}
