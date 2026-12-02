/// Bounded spend payment vault for autonomous agents.
///
/// An owner deposits funds once and issues a capability to an agent. The
/// capability carries a recipient allowlist, a cumulative budget, an expiration
/// timestamp, and a nonce window. The agent composes a single use transaction
/// script that calls `execute_payment`. The module validates the policy, moves the
/// funds to the approved recipient inside the module boundary, and returns an
/// execution receipt. An agent never holds a signer with unrestricted coin access,
/// so a prompt injection that changes the recipient or the amount is rejected by
/// the module instead of draining the vault.
///
/// Nonce handling: each capability tracks the nonces it has consumed in a table.
/// A nonce inside the declared window can be used exactly once. Replaying an
/// identical script fails with `E_NONCE_REPLAY` even when the bytecode is
/// unchanged, and a nonce outside the window fails with `E_NONCE_OUT_OF_RANGE`.
module ranvier::payment_vault {
    use std::signer;
    use std::vector;
    use aptos_framework::coin::{Self, Coin};
    use aptos_framework::event;
    use aptos_framework::timestamp;
    use aptos_std::table::{Self, Table};

    /// The publisher is not the owner of the vault.
    const E_NOT_VAULT_OWNER: u64 = 101;
    /// A capability already exists for this agent.
    const E_CAPABILITY_EXISTS: u64 = 102;
    /// The vault does not exist.
    const E_VAULT_NOT_FOUND: u64 = 103;
    /// The nonce window is empty or inverted.
    const E_INVALID_NONCE_WINDOW: u64 = 104;
    /// The expiration timestamp is not in the future.
    const E_INVALID_EXPIRY: u64 = 105;
    /// The allowlist is empty.
    const E_EMPTY_ALLOWLIST: u64 = 106;
    /// The budget is zero.
    const E_ZERO_BUDGET: u64 = 107;
    /// The statement digest is empty.
    const E_EMPTY_STATEMENT: u64 = 108;

    // Policy abort codes. These match the reference executor and are part of the
    // consensus surface, so they must not be renumbered.
    const E_INVALID_AMOUNT: u64 = 1;
    const E_INSUFFICIENT_FUNDS: u64 = 2;
    const E_UNKNOWN_CAPABILITY: u64 = 201;
    const E_RECIPIENT_NOT_ALLOWED: u64 = 202;
    const E_CAPABILITY_EXPIRED: u64 = 203;
    const E_BUDGET_EXCEEDED: u64 = 204;
    const E_NONCE_REPLAY: u64 = 205;
    const E_NONCE_OUT_OF_RANGE: u64 = 206;
    const E_CAPABILITY_REVOKED: u64 = 207;
    const E_AGENT_MISMATCH: u64 = 208;

    struct Vault<phantom CoinType> has key {
        owner: address,
        custody: Coin<CoinType>,
        capabilities: Table<address, SpendCapability>,
        next_capability_id: u64,
        receipts_issued: u64,
    }

    struct SpendCapability has store {
        capability_id: u64,
        owner: address,
        agent: address,
        budget_total: u64,
        budget_spent: u64,
        expires_at_secs: u64,
        nonce_min: u64,
        nonce_max: u64,
        allowed_recipients: vector<address>,
        revoked: bool,
        // The value identifies the last grant that consumed this nonce.
        used_nonces: Table<u64, u64>,
    }

    /// Record returned to the calling script. It is a plain struct with drop and
    /// store, so the script can log it or discard it, and it never carries coins.
    struct ExecutionReceipt has drop, store {
        capability_id: u64,
        owner: address,
        agent: address,
        nonce: u64,
        recipient: address,
        amount: u64,
        budget_spent: u64,
        budget_remaining: u64,
        statement_digest: vector<u8>,
        executed_at_secs: u64,
    }

    #[event]
    struct PaymentExecuted has drop, store {
        capability_id: u64,
        owner: address,
        agent: address,
        nonce: u64,
        recipient: address,
        amount: u64,
        budget_spent: u64,
        budget_remaining: u64,
        statement_digest: vector<u8>,
        executed_at_secs: u64,
    }

    #[event]
    struct CapabilityIssued has drop, store {
        capability_id: u64,
        owner: address,
        agent: address,
        budget_total: u64,
        expires_at_secs: u64,
        nonce_min: u64,
        nonce_max: u64,
        recipient_count: u64,
    }

    #[event]
    struct CapabilityRevoked has drop, store {
        capability_id: u64,
        owner: address,
        agent: address,
        budget_spent: u64,
    }

    #[event]
    struct CapabilityRenewed has drop, store {
        capability_id: u64,
        owner: address,
        agent: address,
        budget_total: u64,
        expires_at_secs: u64,
        nonce_min: u64,
        nonce_max: u64,
        recipient_count: u64,
    }

    // -- vault lifecycle ---------------------------------------------------

    /// Create the vault that holds this owner's custody for CoinType.
    public entry fun create_vault<CoinType>(owner: &signer) {
        let owner_address = signer::address_of(owner);
        assert!(!exists<Vault<CoinType>>(owner_address), E_CAPABILITY_EXISTS);
        move_to(
            owner,
            Vault<CoinType> {
                owner: owner_address,
                custody: coin::zero<CoinType>(),
                capabilities: table::new<address, SpendCapability>(),
                next_capability_id: 1,
                receipts_issued: 0,
            },
        );
    }

    /// Add an already withdrawn coin to a vault. This is the composable form: a
    /// caller that already holds a `Coin<CoinType>`, for example from a swap or a
    /// split, moves it here without a second withdrawal.
    public fun fund_vault_coin<CoinType>(vault_addr: address, funds: Coin<CoinType>)
    acquires Vault {
        assert_vault_owner<CoinType>(vault_addr);
        let vault = borrow_global_mut<Vault<CoinType>>(vault_addr);
        coin::merge(&mut vault.custody, funds);
    }

    /// Withdraw from the signer balance and fund the named vault in one call.
    ///
    /// `vault_addr` is the account whose vault receives the coins. It is normally
    /// the signer, and any other account with a vault of this coin type can be
    /// funded as well, which is how a treasury is topped up from an operational
    /// account.
    public entry fun fund_vault<CoinType>(owner: &signer, vault_addr: address, amount: u64)
    acquires Vault {
        assert_vault_owner<CoinType>(vault_addr);
        let funds = coin::withdraw<CoinType>(owner, amount);
        fund_vault_coin<CoinType>(vault_addr, funds);
    }

    /// Withdraw unspent custody. Only the owner can call this, and only the owner
    /// signer is accepted, which keeps custody out of agent reach.
    public entry fun withdraw<CoinType>(
        owner: &signer, amount: u64, recipient: address
    ) acquires Vault {
        let owner_address = signer::address_of(owner);
        assert_vault_owner<CoinType>(owner_address);
        let vault = borrow_global_mut<Vault<CoinType>>(owner_address);
        assert!(coin::value(&vault.custody) >= amount, E_INSUFFICIENT_FUNDS);
        let funds = coin::extract(&mut vault.custody, amount);
        coin::deposit(recipient, funds);
    }

    // -- capability lifecycle ---------------------------------------------

    /// Issue a scoped capability to an agent.
    public entry fun issue_capability<CoinType>(
        owner: &signer,
        agent: address,
        budget_total: u64,
        expires_at_secs: u64,
        nonce_min: u64,
        nonce_max: u64,
        allowed_recipients: vector<address>,
    ) acquires Vault {
        let owner_address = signer::address_of(owner);
        assert_vault_owner<CoinType>(owner_address);
        assert!(budget_total > 0, E_ZERO_BUDGET);
        assert!(nonce_max > nonce_min, E_INVALID_NONCE_WINDOW);
        assert!(expires_at_secs > timestamp::now_seconds(), E_INVALID_EXPIRY);
        assert!(!vector::is_empty(&allowed_recipients), E_EMPTY_ALLOWLIST);

        let vault = borrow_global_mut<Vault<CoinType>>(owner_address);
        assert!(!table::contains(&vault.capabilities, agent), E_CAPABILITY_EXISTS);

        let capability_id = vault.next_capability_id;
        vault.next_capability_id = capability_id + 1;
        let capability = SpendCapability {
            capability_id,
            owner: owner_address,
            agent,
            budget_total,
            budget_spent: 0,
            expires_at_secs,
            nonce_min,
            nonce_max,
            allowed_recipients,
            revoked: false,
            used_nonces: table::new<u64, u64>(),
        };
        table::add(&mut vault.capabilities, agent, capability);

        event::emit(CapabilityIssued {
            capability_id,
            owner: owner_address,
            agent,
            budget_total,
            expires_at_secs,
            nonce_min,
            nonce_max,
            recipient_count: vector::length(&allowed_recipients),
        });
    }

    /// Revoke a capability. Remaining budget becomes unusable immediately.
    public entry fun revoke_capability<CoinType>(owner: &signer, agent: address)
    acquires Vault {
        let owner_address = signer::address_of(owner);
        assert_vault_owner<CoinType>(owner_address);
        let vault = borrow_global_mut<Vault<CoinType>>(owner_address);
        assert!(table::contains(&vault.capabilities, agent), E_UNKNOWN_CAPABILITY);
        let capability = table::borrow_mut(&mut vault.capabilities, agent);
        capability.revoked = true;
        let spent = capability.budget_spent;
        let capability_id = capability.capability_id;

        event::emit(CapabilityRevoked {
            capability_id,
            owner: owner_address,
            agent,
            budget_spent: spent,
        });
    }

    /// Renew or replace a capability after expiration, revocation, or budget
    /// exhaustion.
    ///
    /// The owner keeps the agent and gives the new grant a fresh id, budget, and
    /// nonce window. Previously authorized scripts cannot spend against it. Renewal is an explicit owner
    /// action: it is the only path that clears a revocation, so an agent cannot
    /// recover its own access.
    public entry fun renew_capability<CoinType>(
        owner: &signer,
        agent: address,
        budget_total: u64,
        expires_at_secs: u64,
        nonce_min: u64,
        nonce_max: u64,
        allowed_recipients: vector<address>,
    ) acquires Vault {
        let owner_address = signer::address_of(owner);
        assert_vault_owner<CoinType>(owner_address);
        assert!(budget_total > 0, E_ZERO_BUDGET);
        assert!(nonce_max > nonce_min, E_INVALID_NONCE_WINDOW);
        assert!(expires_at_secs > timestamp::now_seconds(), E_INVALID_EXPIRY);
        assert!(!vector::is_empty(&allowed_recipients), E_EMPTY_ALLOWLIST);

        let vault = borrow_global_mut<Vault<CoinType>>(owner_address);
        assert!(table::contains(&vault.capabilities, agent), E_UNKNOWN_CAPABILITY);
        let capability_id = vault.next_capability_id;
        vault.next_capability_id = capability_id + 1;
        let capability = table::borrow_mut(&mut vault.capabilities, agent);

        capability.capability_id = capability_id;
        capability.budget_total = budget_total;
        capability.budget_spent = 0;
        capability.expires_at_secs = expires_at_secs;
        capability.nonce_min = nonce_min;
        capability.nonce_max = nonce_max;
        capability.allowed_recipients = allowed_recipients;
        capability.revoked = false;

        event::emit(CapabilityRenewed {
            capability_id: capability.capability_id,
            owner: owner_address,
            agent,
            budget_total,
            expires_at_secs,
            nonce_min,
            nonce_max,
            recipient_count: vector::length(&capability.allowed_recipients),
        });
    }

    // -- execution ---------------------------------------------------------

    /// Execute one bounded payment. This is the only function an agent script
    /// calls, and it never returns coins: the transfer happens inside the module
    /// after every policy check passes.
    public fun execute_payment<CoinType>(
        agent: &signer,
        owner: address,
        capability_id: u64,
        nonce: u64,
        recipient: address,
        amount: u64,
        statement_digest: vector<u8>,
    ): ExecutionReceipt acquires Vault {
        let agent_address = signer::address_of(agent);
        assert!(exists<Vault<CoinType>>(owner), E_VAULT_NOT_FOUND);
        assert!(amount > 0, E_INVALID_AMOUNT);
        assert!(!vector::is_empty(&statement_digest), E_EMPTY_STATEMENT);

        let vault = borrow_global_mut<Vault<CoinType>>(owner);
        assert!(table::contains(&vault.capabilities, agent_address), E_UNKNOWN_CAPABILITY);
        let capability = table::borrow_mut(&mut vault.capabilities, agent_address);

        assert!(capability.capability_id == capability_id, E_UNKNOWN_CAPABILITY);
        assert!(capability.agent == agent_address, E_AGENT_MISMATCH);
        assert!(!capability.revoked, E_CAPABILITY_REVOKED);
        assert!(timestamp::now_seconds() <= capability.expires_at_secs, E_CAPABILITY_EXPIRED);
        assert!(nonce >= capability.nonce_min && nonce < capability.nonce_max, E_NONCE_OUT_OF_RANGE);
        assert!(!nonce_consumed(capability, nonce), E_NONCE_REPLAY);
        assert!(vector::contains(&capability.allowed_recipients, &recipient), E_RECIPIENT_NOT_ALLOWED);
        assert!(
            amount <= capability.budget_total - capability.budget_spent,
            E_BUDGET_EXCEEDED
        );

        let vault_balance = coin::value(&vault.custody);
        assert!(vault_balance >= amount, E_INSUFFICIENT_FUNDS);

        table::upsert(&mut capability.used_nonces, nonce, capability_id);
        capability.budget_spent = capability.budget_spent + amount;
        let spent = capability.budget_spent;
        let remaining = capability.budget_total - spent;

        let payment = coin::extract(&mut vault.custody, amount);
        coin::deposit(recipient, payment);
        vault.receipts_issued = vault.receipts_issued + 1;

        let executed_at = timestamp::now_seconds();
        let receipt = ExecutionReceipt {
            capability_id,
            owner,
            agent: agent_address,
            nonce,
            recipient,
            amount,
            budget_spent: spent,
            budget_remaining: remaining,
            statement_digest: *&statement_digest,
            executed_at_secs: executed_at,
        };

        event::emit(PaymentExecuted {
            capability_id,
            owner,
            agent: agent_address,
            nonce,
            recipient,
            amount,
            budget_spent: spent,
            budget_remaining: remaining,
            statement_digest,
            executed_at_secs: executed_at,
        });
        receipt
    }

    // -- views -------------------------------------------------------------

    #[view]
    public fun vault_balance<CoinType>(owner: address): u64 acquires Vault {
        if (!exists<Vault<CoinType>>(owner)) {
            return 0
        };
        coin::value(&borrow_global<Vault<CoinType>>(owner).custody)
    }

    #[view]
    public fun capability_exists<CoinType>(owner: address, agent: address): bool acquires Vault {
        if (!exists<Vault<CoinType>>(owner)) {
            return false
        };
        table::contains(&borrow_global<Vault<CoinType>>(owner).capabilities, agent)
    }

    #[view]
    public fun capability_budget_remaining<CoinType>(owner: address, agent: address): u64 acquires Vault {
        if (!exists<Vault<CoinType>>(owner)) {
            return 0
        };
        let vault = borrow_global<Vault<CoinType>>(owner);
        if (!table::contains(&vault.capabilities, agent)) {
            return 0
        };
        let capability = table::borrow(&vault.capabilities, agent);
        capability.budget_total - capability.budget_spent
    }

    #[view]
    public fun is_nonce_used<CoinType>(owner: address, agent: address, nonce: u64): bool acquires Vault {
        if (!exists<Vault<CoinType>>(owner)) {
            return false
        };
        let vault = borrow_global<Vault<CoinType>>(owner);
        if (!table::contains(&vault.capabilities, agent)) {
            return false
        };
        let capability = table::borrow(&vault.capabilities, agent);
        nonce_consumed(capability, nonce)
    }

    fun nonce_consumed(capability: &SpendCapability, nonce: u64): bool {
        *table::borrow_with_default(&capability.used_nonces, nonce, &0) == capability.capability_id
    }

    #[view]
    public fun receipts_issued<CoinType>(owner: address): u64 acquires Vault {
        if (!exists<Vault<CoinType>>(owner)) {
            return 0
        };
        borrow_global<Vault<CoinType>>(owner).receipts_issued
    }

    // -- internals ---------------------------------------------------------

    fun assert_vault_owner<CoinType>(owner: address) acquires Vault {
        assert!(exists<Vault<CoinType>>(owner), E_VAULT_NOT_FOUND);
        let vault = borrow_global<Vault<CoinType>>(owner);
        assert!(vault.owner == owner, E_NOT_VAULT_OWNER);
    }

    // -- tests -------------------------------------------------------------

    #[test_only]
    use aptos_framework::account;
    #[test_only]
    use aptos_framework::aptos_coin::{Self, AptosCoin};
    #[test_only]
    use aptos_framework::coin::{BurnCapability, MintCapability};

    #[test_only]
    struct Fixture {
        owner: signer,
        agent: signer,
        recipient: signer,
        stranger: signer,
        burn_cap: BurnCapability<AptosCoin>,
        mint_cap: MintCapability<AptosCoin>,
    }

    #[test_only]
    fun setup(): Fixture {
        let framework = account::create_account_for_test(@aptos_framework);
        timestamp::set_time_has_started_for_testing(&framework);
        timestamp::update_global_time_for_test_secs(1_000);
        let (burn_cap, mint_cap) = aptos_coin::initialize_for_test(&framework);

        let owner = account::create_account_for_test(@0x1000);
        let agent = account::create_account_for_test(@0x2000);
        let recipient = account::create_account_for_test(@0x3000);
        let stranger = account::create_account_for_test(@0x4000);
        coin::register<AptosCoin>(&owner);
        coin::register<AptosCoin>(&agent);
        coin::register<AptosCoin>(&recipient);
        coin::register<AptosCoin>(&stranger);

        create_vault<AptosCoin>(&owner);
        coin::deposit(@0x1000, coin::mint<AptosCoin>(1_000, &mint_cap));
        fund_vault<AptosCoin>(&owner, @0x1000, 1_000);

        Fixture { owner, agent, recipient, stranger, burn_cap, mint_cap }
    }

    #[test_only]
    fun issue_default(fixture: &Fixture) {
        issue_capability<AptosCoin>(
            &fixture.owner,
            signer::address_of(&fixture.agent),
            300,
            2_000,
            0,
            100,
            vector<address>[signer::address_of(&fixture.recipient)],
        );
    }

    #[test_only]
    fun teardown(fixture: Fixture) {
        let Fixture {
            owner: _owner,
            agent: _agent,
            recipient: _recipient,
            stranger: _stranger,
            burn_cap,
            mint_cap,
        } = fixture;
        coin::destroy_burn_cap(burn_cap);
        coin::destroy_mint_cap(mint_cap);
    }

    #[test]
    fun payment_settles_and_consumes_budget() {
        let fixture = setup();
        issue_default(&fixture);
        let receipt = execute_payment<AptosCoin>(
            &fixture.agent,
            @0x1000,
            1,
            0,
            signer::address_of(&fixture.recipient),
            120,
            b"api-usage",
        );
        assert!(receipt.budget_spent == 120, 1);
        assert!(receipt.budget_remaining == 180, 2);
        assert!(coin::balance<AptosCoin>(signer::address_of(&fixture.recipient)) == 120, 3);
        assert!(vault_balance<AptosCoin>(@0x1000) == 880, 4);
        assert!(is_nonce_used<AptosCoin>(@0x1000, signer::address_of(&fixture.agent), 0), 5);
        assert!(capability_budget_remaining<AptosCoin>(@0x1000, signer::address_of(&fixture.agent)) == 180, 6);
        teardown(fixture);
    }

    #[test]
    fun cumulative_budget_is_enforced() {
        let fixture = setup();
        issue_default(&fixture);
        let recipient = signer::address_of(&fixture.recipient);
        execute_payment<AptosCoin>(&fixture.agent, @0x1000, 1, 0, recipient, 200, b"first");
        execute_payment<AptosCoin>(&fixture.agent, @0x1000, 1, 1, recipient, 100, b"second");
        assert!(capability_budget_remaining<AptosCoin>(@0x1000, signer::address_of(&fixture.agent)) == 0, 1);
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_BUDGET_EXCEEDED, location = Self)]
    fun budget_overrun_aborts() {
        let fixture = setup();
        issue_default(&fixture);
        execute_payment<AptosCoin>(
            &fixture.agent,
            @0x1000,
            1,
            0,
            signer::address_of(&fixture.recipient),
            301,
            b"too-much",
        );
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_RECIPIENT_NOT_ALLOWED, location = Self)]
    fun recipient_outside_allowlist_aborts() {
        let fixture = setup();
        issue_default(&fixture);
        execute_payment<AptosCoin>(
            &fixture.agent,
            @0x1000,
            1,
            0,
            signer::address_of(&fixture.stranger),
            10,
            b"exfiltrate",
        );
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_NONCE_REPLAY, location = Self)]
    fun nonce_replay_aborts() {
        let fixture = setup();
        issue_default(&fixture);
        let recipient = signer::address_of(&fixture.recipient);
        execute_payment<AptosCoin>(&fixture.agent, @0x1000, 1, 7, recipient, 10, b"once");
        execute_payment<AptosCoin>(&fixture.agent, @0x1000, 1, 7, recipient, 10, b"once");
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_NONCE_OUT_OF_RANGE, location = Self)]
    fun nonce_outside_window_aborts() {
        let fixture = setup();
        issue_default(&fixture);
        execute_payment<AptosCoin>(
            &fixture.agent,
            @0x1000,
            1,
            5_000,
            signer::address_of(&fixture.recipient),
            10,
            b"stale",
        );
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_CAPABILITY_EXPIRED, location = Self)]
    fun expired_capability_aborts() {
        let fixture = setup();
        issue_default(&fixture);
        timestamp::update_global_time_for_test_secs(2_001);
        execute_payment<AptosCoin>(
            &fixture.agent,
            @0x1000,
            1,
            0,
            signer::address_of(&fixture.recipient),
            10,
            b"late",
        );
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_CAPABILITY_REVOKED, location = Self)]
    fun revoked_capability_aborts() {
        let fixture = setup();
        issue_default(&fixture);
        revoke_capability<AptosCoin>(&fixture.owner, signer::address_of(&fixture.agent));
        execute_payment<AptosCoin>(
            &fixture.agent,
            @0x1000,
            1,
            0,
            signer::address_of(&fixture.recipient),
            10,
            b"revoked",
        );
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_UNKNOWN_CAPABILITY, location = Self)]
    fun payment_without_capability_aborts() {
        let fixture = setup();
        execute_payment<AptosCoin>(
            &fixture.stranger,
            @0x1000,
            1,
            0,
            signer::address_of(&fixture.recipient),
            10,
            b"no-capability",
        );
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_UNKNOWN_CAPABILITY, location = Self)]
    fun mismatched_capability_id_aborts() {
        let fixture = setup();
        issue_default(&fixture);
        execute_payment<AptosCoin>(
            &fixture.agent,
            @0x1000,
            99,
            0,
            signer::address_of(&fixture.recipient),
            10,
            b"wrong-id",
        );
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_CAPABILITY_EXISTS, location = Self)]
    fun duplicate_capability_aborts() {
        let fixture = setup();
        issue_default(&fixture);
        issue_default(&fixture);
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_INVALID_EXPIRY, location = Self)]
    fun issuing_with_past_expiry_aborts() {
        let fixture = setup();
        issue_capability<AptosCoin>(
            &fixture.owner,
            signer::address_of(&fixture.agent),
            100,
            500,
            0,
            10,
            vector<address>[signer::address_of(&fixture.recipient)],
        );
        teardown(fixture);
    }

    #[test_only]
    fun renew_default(fixture: &Fixture) {
        renew_capability<AptosCoin>(&fixture.owner, @0x2000, 50, 3_000,
            0, 2, vector[@0x3000]);
        assert!(!is_nonce_used<AptosCoin>(@0x1000, @0x2000, 0), 1);
        let receipt = execute_payment<AptosCoin>(&fixture.agent, @0x1000, 2, 0,
            @0x3000, 50, b"renewed");
        assert!(receipt.budget_remaining == 0 && receipt.capability_id == 2, 2);
    }

    #[test]
    fun owner_can_renew_exhausted_grant_and_reuse_its_nonce() {
        let fixture = setup();
        issue_default(&fixture);
        execute_payment<AptosCoin>(&fixture.agent, @0x1000, 1, 0, @0x3000, 300, b"exhaust");
        renew_default(&fixture);
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_UNKNOWN_CAPABILITY, location = Self)]
    fun old_grant_id_cannot_pay_after_renewal() {
        let fixture = setup();
        issue_default(&fixture);
        renew_default(&fixture);
        execute_payment<AptosCoin>(&fixture.agent, @0x1000, 1, 1, @0x3000, 10, b"old");
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_VAULT_NOT_FOUND, location = Self)]
    fun agent_cannot_renew_owner_grant() {
        let fixture = setup();
        issue_default(&fixture);
        renew_capability<AptosCoin>(&fixture.agent, @0x2000, 1_000, 3_000,
            0, 2, vector[@0x3000]);
        teardown(fixture);
    }

    #[test]
    fun composable_funding_adds_exact_coin_value() {
        let fixture = setup();
        fund_vault_coin(@0x1000, coin::mint<AptosCoin>(80, &fixture.mint_cap));
        assert!(vault_balance<AptosCoin>(@0x1000) == 1_080, 1);
        teardown(fixture);
    }

    #[test]
    fun owner_as_agent_and_recipient_conserves_coins() {
        let fixture = setup();
        issue_capability<AptosCoin>(&fixture.owner, @0x1000, 300, 2_000,
            0, 2, vector[@0x1000]);
        execute_payment<AptosCoin>(&fixture.owner, @0x1000, 1, 0, @0x1000, 120, b"self");
        assert!(vault_balance<AptosCoin>(@0x1000) == 880, 1);
        assert!(coin::balance<AptosCoin>(@0x1000) == 120, 2);
        teardown(fixture);
    }

    #[test]
    fun agent_as_recipient_conserves_coins() {
        let fixture = setup();
        issue_capability<AptosCoin>(&fixture.owner, @0x2000, 300, 2_000,
            0, 2, vector[@0x2000]);
        execute_payment<AptosCoin>(&fixture.agent, @0x1000, 1, 0, @0x2000, 120, b"self");
        assert!(vault_balance<AptosCoin>(@0x1000) == 880, 1);
        assert!(coin::balance<AptosCoin>(@0x2000) == 120, 2);
        teardown(fixture);
    }

    #[test]
    fun lifecycle_records_module_events() {
        let fixture = setup();
        issue_default(&fixture);
        execute_payment<AptosCoin>(&fixture.agent, @0x1000, 1, 0, @0x3000, 120, b"event");
        revoke_capability<AptosCoin>(&fixture.owner, @0x2000);
        let issued = event::emitted_events<CapabilityIssued>();
        let paid = event::emitted_events<PaymentExecuted>();
        let revoked = event::emitted_events<CapabilityRevoked>();
        assert!(vector::length(&issued) == 1 && issued[0].agent == @0x2000, 1);
        assert!(vector::length(&paid) == 1 && paid[0].budget_remaining == 180, 2);
        assert!(vector::length(&revoked) == 1 && revoked[0].budget_spent == 120, 3);
        teardown(fixture);
    }

    #[test]
    fun funding_debits_only_the_requested_amount() {
        let fixture = setup();
        let owner = signer::address_of(&fixture.owner);
        coin::deposit(owner, coin::mint<AptosCoin>(80, &fixture.mint_cap));
        fund_vault<AptosCoin>(&fixture.owner, @0x1000, 30);
        assert!(coin::balance<AptosCoin>(owner) == 50, 1);
        assert!(vault_balance<AptosCoin>(owner) == 1_030, 2);
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_BUDGET_EXCEEDED, location = Self)]
    fun maximum_amount_after_spending_reports_budget_abort() {
        let fixture = setup();
        issue_default(&fixture);
        execute_payment<AptosCoin>(&fixture.agent, @0x1000, 1, 0, @0x3000, 1, b"first");
        execute_payment<AptosCoin>(&fixture.agent, @0x1000, 1, 1, @0x3000,
            0xffffffffffffffff, b"over-budget");
        teardown(fixture);
    }

    #[test]
    fun owner_can_withdraw_unspent_custody() {
        let fixture = setup();
        let recipient = signer::address_of(&fixture.recipient);
        withdraw<AptosCoin>(&fixture.owner, 400, recipient);
        assert!(coin::balance<AptosCoin>(recipient) == 400, 1);
        assert!(vault_balance<AptosCoin>(@0x1000) == 600, 2);
        teardown(fixture);
    }

    #[test]
    fun a_renewed_capability_restores_spending_after_expiry() {
        let fixture = setup();
        issue_default(&fixture);
        let recipient = signer::address_of(&fixture.recipient);
        execute_payment<AptosCoin>(&fixture.agent, @0x1000, 1, 0, recipient, 100, b"first");
        timestamp::update_global_time_for_test_secs(2_001);
        renew_capability<AptosCoin>(
            &fixture.owner,
            signer::address_of(&fixture.agent),
            300,
            4_000,
            0,
            100,
            vector<address>[signer::address_of(&fixture.recipient)],
        );
        assert!(capability_budget_remaining<AptosCoin>(@0x1000, signer::address_of(&fixture.agent)) == 300, 1);
        // A fresh grant id makes the first nonce usable again.
        assert!(!is_nonce_used<AptosCoin>(@0x1000, signer::address_of(&fixture.agent), 0), 2);
        execute_payment<AptosCoin>(&fixture.agent, @0x1000, 2, 0, recipient, 100, b"second");
        assert!(capability_budget_remaining<AptosCoin>(@0x1000, signer::address_of(&fixture.agent)) == 200, 3);
        teardown(fixture);
    }

    #[test]
    fun renewal_clears_a_revocation() {
        let fixture = setup();
        issue_default(&fixture);
        revoke_capability<AptosCoin>(&fixture.owner, signer::address_of(&fixture.agent));
        renew_capability<AptosCoin>(
            &fixture.owner,
            signer::address_of(&fixture.agent),
            300,
            4_000,
            0,
            100,
            vector<address>[signer::address_of(&fixture.recipient)],
        );
        let receipt = execute_payment<AptosCoin>(
            &fixture.agent,
            @0x1000,
            2,
            0,
            signer::address_of(&fixture.recipient),
            50,
            b"after-renewal",
        );
        assert!(receipt.amount == 50, 1);
        teardown(fixture);
    }

    #[test]
    fun funding_from_an_operational_account_reaches_the_treasury() {
        let fixture = setup();
        coin::deposit(@0x4000, coin::mint<AptosCoin>(500, &fixture.mint_cap));
        fund_vault<AptosCoin>(&fixture.stranger, @0x1000, 200);
        assert!(vault_balance<AptosCoin>(@0x1000) == 1_200, 1);
        assert!(coin::balance<AptosCoin>(@0x4000) == 300, 2);
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_UNKNOWN_CAPABILITY, location = Self)]
    fun renewing_an_unknown_capability_aborts() {
        let fixture = setup();
        renew_capability<AptosCoin>(
            &fixture.owner,
            signer::address_of(&fixture.agent),
            300,
            4_000,
            0,
            100,
            vector<address>[signer::address_of(&fixture.recipient)],
        );
        teardown(fixture);
    }

    #[test]
    #[expected_failure(abort_code = E_VAULT_NOT_FOUND, location = Self)]
    fun agent_cannot_withdraw_custody() {
        let fixture = setup();
        // The agent has no vault of its own, so the withdrawal aborts before any
        // custody can move. Custody stays reachable only through the owner signer.
        withdraw<AptosCoin>(&fixture.agent, 1, signer::address_of(&fixture.stranger));
        teardown(fixture);
    }
}
