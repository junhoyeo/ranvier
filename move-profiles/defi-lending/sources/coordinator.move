// SPDX-License-Identifier: AGPL-3.0-or-later
/// Signed coordinator lifecycle and chained receipts for the local lending
/// market.
///
/// The Move side of `ranvier_core::lending`: one coordinator per account, a
/// single phase machine, an inclusive deadline against chain time, a health
/// factor at the liquidation threshold, and one receipt per applied entry. The
/// receipt digest chains to the previous one with SHA3-256, so dropping,
/// reordering, or editing an entry breaks the chain.
///
/// Local and private testing only. The market here is a mock: it tracks
/// collateral and debt per coordinator without a reserve, aToken, or debt
/// token. It does not custody real value and is not a deployable Aave market.
module defi_lending::coordinator {
    use std::bcs;
    use std::hash;
    use std::signer;
    use std::vector;
    use aptos_framework::event;
    use aptos_framework::timestamp;

    friend defi_lending::lending;

    public const E_ALREADY_OPEN: u64 = 1;
    public const E_CLOSED: u64 = 2;
    public const E_DEADLINE: u64 = 3;
    public const E_PHASE: u64 = 4;
    public const E_DEBT: u64 = 5;
    public const E_ZERO: u64 = 6;
    public const E_COLLATERAL: u64 = 7;
    public const E_HEALTHY: u64 = 8;
    public const E_OVERFLOW: u64 = 9;
    public const E_FEE: u64 = 10;

    const PHASE_OPEN: u8 = 0;
    const PHASE_SUPPLIED: u8 = 1;
    const PHASE_BORROWED: u8 = 2;
    const PHASE_CLOSED: u8 = 3;
    const PHASE_LIQUIDATED: u8 = 4;

    const ACTION_SUPPLY: u8 = 1;
    const ACTION_BORROW: u8 = 2;
    const ACTION_REPAY: u8 = 3;
    const ACTION_WITHDRAW: u8 = 4;
    const ACTION_LIQUIDATE: u8 = 5;
    const ACTION_CLOSE: u8 = 6;

    public const BPS: u128 = 10000;
    public const MAX_LTV_BPS: u128 = 7500;
    public const LIQUIDATION_THRESHOLD_BPS: u128 = 8000;
    public const LIQUIDATION_BONUS_BPS: u128 = 500;
    public const HEALTH_SCALE: u128 = 1000000000000000000;
    const U128_MAX: u128 = 340282366920938463463374607431768211455;

    /// The pinned risk parameters for this local market.
    public fun risk_parameters(): (u128, u128, u128) {
        (MAX_LTV_BPS, LIQUIDATION_THRESHOLD_BPS, LIQUIDATION_BONUS_BPS)
    }

    struct Receipt has copy, drop, store {
        sequence: u64,
        action: u8,
        amount: u128,
        fee: u128,
        price: u128,
        timestamp: u64,
        phase_after: u8,
        collateral: u128,
        debt: u128,
        digest: vector<u8>,
    }

    struct ReceiptEvent has drop, store {
        owner: address,
        receipt: Receipt,
    }

    struct ReceiptLog has key {
        events: event::EventHandle<ReceiptEvent>,
    }

    struct Coordinator has key {
        owner: address,
        phase: u8,
        deadline: u64,
        collateral: u128,
        debt: u128,
        fees_paid: u128,
        sequence: u64,
        previous_digest: vector<u8>,
    }

    /// One log per publisher, so a verifier can read the receipt stream.
    public entry fun initialize(publisher: &signer) {
        move_to(publisher, ReceiptLog { events: event::new_event_handle<ReceiptEvent>(publisher) });
    }

    /// Open with an exclusive deadline. The caller has already verified the
    /// signed intent; this model trusts the account signer.
    public entry fun open(account: &signer, deadline: u64) {
        let owner = signer::address_of(account);
        assert!(!exists<Coordinator>(owner), E_ALREADY_OPEN);
        let now = timestamp::now_seconds();
        assert!(deadline > now, E_DEADLINE);
        move_to(
            account,
            Coordinator {
                owner,
                phase: PHASE_OPEN,
                deadline,
                collateral: 0,
                debt: 0,
                fees_paid: 0,
                sequence: 0,
                previous_digest: vector::empty<u8>(),
            },
        );
    }

    public fun exists_for(owner: address): bool {
        exists<Coordinator>(owner)
    }

    public fun phase_of(owner: address): u8 acquires Coordinator {
        borrow_global<Coordinator>(owner).phase
    }

    public fun totals(owner: address): (u128, u128, u128, u64) acquires Coordinator {
        let c = borrow_global<Coordinator>(owner);
        (c.collateral, c.debt, c.fees_paid, c.sequence)
    }

    public fun receipt_count(owner: address): u64 acquires Coordinator {
        borrow_global<Coordinator>(owner).sequence
    }

    fun check_live(c: &mut Coordinator, now: u64) {
        assert!(c.phase != PHASE_CLOSED && c.phase != PHASE_LIQUIDATED, E_CLOSED);
        assert!(now < c.deadline, E_DEADLINE);
    }

    /// Collateral value in debt base units at the observation's decimals.
    fun collateral_value(collateral: u128, price: u128, decimals: u8): u128 {
        let scale = pow10(decimals);
        (collateral * price) / scale
    }

    fun pow10(decimals: u8): u128 {
        let value: u128 = 1;
        let i = 0;
        while (i < (decimals as u64)) {
            value = value * 10;
            i = i + 1;
        };
        value
    }

    fun health(c: &mut Coordinator, price: u128, decimals: u8): u128 {
        if (c.debt == 0) {
            return U128_MAX
        };
        let value = collateral_value(c.collateral, price, decimals);
        ((value * LIQUIDATION_THRESHOLD_BPS) * HEALTH_SCALE) / BPS / c.debt
    }

    fun digest_of(
        previous: &vector<u8>,
        sequence: u64,
        action: u8,
        amount: u128,
        fee: u128,
        price: u128,
        at: u64,
        collateral: u128,
        debt: u128,
    ): vector<u8> {
        let preimage = vector::empty<u8>();
        vector::append(&mut preimage, b"ranvier.lending.receipt.v1");
        vector::append(&mut preimage, *previous);
        vector::append(&mut preimage, bcs::to_bytes(&sequence));
        vector::append(&mut preimage, bcs::to_bytes(&action));
        vector::append(&mut preimage, bcs::to_bytes(&amount));
        vector::append(&mut preimage, bcs::to_bytes(&fee));
        vector::append(&mut preimage, bcs::to_bytes(&price));
        vector::append(&mut preimage, bcs::to_bytes(&at));
        vector::append(&mut preimage, bcs::to_bytes(&collateral));
        vector::append(&mut preimage, bcs::to_bytes(&debt));
        hash::sha3_256(preimage)
    }

    fun record(
        owner: address,
        c: &mut Coordinator,
        action: u8,
        amount: u128,
        fee: u128,
        price: u128,
        at: u64,
    ): Receipt acquires ReceiptLog {
        let sequence = c.sequence + 1;
        let digest = digest_of(
            &c.previous_digest,
            sequence,
            action,
            amount,
            fee,
            price,
            at,
            c.collateral,
            c.debt,
        );
        let receipt = Receipt {
            sequence,
            action,
            amount,
            fee,
            price,
            timestamp: at,
            phase_after: c.phase,
            collateral: c.collateral,
            debt: c.debt,
            digest,
        };
        c.sequence = sequence;
        c.previous_digest = digest;
        let log = borrow_global_mut<ReceiptLog>(@defi_lending);
        event::emit_event(&mut log.events, ReceiptEvent { owner, receipt });
        receipt
    }

    fun charge(c: &mut Coordinator, fee: u128) {
        c.fees_paid = c.fees_paid + fee;
    }

    public(friend) fun supply(owner: address, amount: u128, fee: u128, price: u128, decimals: u8, fee_min: u128): Receipt acquires Coordinator, ReceiptLog {
        let now = timestamp::now_seconds();
        let c = borrow_global_mut<Coordinator>(owner);
        check_live(c, now);
        assert!(amount > 0, E_ZERO);
        assert!(fee >= fee_min, E_FEE);
        assert!(price > 0, E_ZERO);
        let _ = decimals;
        let next = c.collateral + amount;
        assert!(next >= c.collateral, E_OVERFLOW);
        c.collateral = next;
        c.phase = PHASE_SUPPLIED;
        charge(c, fee);
        record(owner, c, ACTION_SUPPLY, amount, fee, price, now)
    }

    public(friend) fun borrow(owner: address, amount: u128, fee: u128, price: u128, decimals: u8, fee_min: u128): Receipt acquires Coordinator, ReceiptLog {
        let now = timestamp::now_seconds();
        let c = borrow_global_mut<Coordinator>(owner);
        check_live(c, now);
        assert!(amount > 0, E_ZERO);
        assert!(fee >= fee_min, E_FEE);
        assert!(c.phase != PHASE_OPEN, E_PHASE);
        let next = c.debt + amount;
        assert!(next >= c.debt, E_OVERFLOW);
        let max_debt = (collateral_value(c.collateral, price, decimals) * MAX_LTV_BPS) / BPS;
        assert!(next <= max_debt, E_COLLATERAL);
        c.debt = next;
        c.phase = PHASE_BORROWED;
        charge(c, fee);
        record(owner, c, ACTION_BORROW, amount, fee, price, now)
    }

    public(friend) fun repay(owner: address, amount: u128, fee: u128, price: u128, fee_min: u128): Receipt acquires Coordinator, ReceiptLog {
        let now = timestamp::now_seconds();
        let c = borrow_global_mut<Coordinator>(owner);
        check_live(c, now);
        assert!(amount > 0, E_ZERO);
        assert!(fee >= fee_min, E_FEE);
        let applied = if (amount < c.debt) { amount } else { c.debt };
        c.debt = c.debt - applied;
        charge(c, fee);
        record(owner, c, ACTION_REPAY, applied, fee, price, now)
    }

    public(friend) fun withdraw(owner: address, amount: u128, fee: u128, price: u128, decimals: u8, fee_min: u128): Receipt acquires Coordinator, ReceiptLog {
        let now = timestamp::now_seconds();
        let c = borrow_global_mut<Coordinator>(owner);
        check_live(c, now);
        assert!(amount > 0, E_ZERO);
        assert!(fee >= fee_min, E_FEE);
        assert!(amount <= c.collateral, E_COLLATERAL);
        let remaining = c.collateral - amount;
        if (c.debt > 0) {
            let covered = (collateral_value(remaining, price, decimals) * LIQUIDATION_THRESHOLD_BPS) / BPS;
            assert!(covered >= c.debt, E_COLLATERAL);
        };
        c.collateral = remaining;
        charge(c, fee);
        record(owner, c, ACTION_WITHDRAW, amount, fee, price, now)
    }

    public(friend) fun liquidate(owner: address, amount: u128, fee: u128, price: u128, decimals: u8, fee_min: u128): Receipt acquires Coordinator, ReceiptLog {
        let now = timestamp::now_seconds();
        let c = borrow_global_mut<Coordinator>(owner);
        check_live(c, now);
        assert!(amount > 0, E_ZERO);
        assert!(fee >= fee_min, E_FEE);
        assert!(health(c, price, decimals) < HEALTH_SCALE, E_HEALTHY);
        let applied = if (amount < c.debt) { amount } else { c.debt };
        let seized = (applied * (BPS + LIQUIDATION_BONUS_BPS)) / BPS;
        let collateral = c.collateral;
        c.debt = c.debt - applied;
        c.collateral = if (seized > collateral) { 0 } else { collateral - seized };
        if (c.debt == 0 && c.collateral == 0) {
            c.phase = PHASE_LIQUIDATED;
        };
        charge(c, fee);
        record(owner, c, ACTION_LIQUIDATE, applied, fee, price, now)
    }

    public(friend) fun close(owner: address, fee: u128, fee_min: u128): Receipt acquires Coordinator, ReceiptLog {
        let now = timestamp::now_seconds();
        let c = borrow_global_mut<Coordinator>(owner);
        check_live(c, now);
        assert!(fee >= fee_min, E_FEE);
        assert!(c.debt == 0, E_DEBT);
        c.phase = PHASE_CLOSED;
        charge(c, fee);
        record(owner, c, ACTION_CLOSE, 0, fee, 0, now)
    }
}
