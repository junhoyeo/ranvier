// SPDX-License-Identifier: AGPL-3.0-or-later
/// Signed coordinator lifecycle and chained receipts for the local lending
/// market.
///
/// The Move side of `ranvier_core::lending`: one coordinator per account, a
/// single phase machine, an exclusive deadline against chain time, a health
/// factor at the liquidation threshold, and one receipt per applied entry. The
/// receipt digest chains to the previous one with SHA-256, so dropping,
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

    const E_ALREADY_OPEN: u64 = 1;
    const E_CLOSED: u64 = 2;
    const E_DEADLINE: u64 = 3;
    const E_PHASE: u64 = 4;
    const E_DEBT: u64 = 5;
    const E_ZERO: u64 = 6;
    const E_COLLATERAL: u64 = 7;
    const E_HEALTHY: u64 = 8;
    const E_OVERFLOW: u64 = 9;
    const E_FEE: u64 = 10;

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

    const BPS: u128 = 10000;
    const MAX_LTV_BPS: u128 = 7500;
    const LIQUIDATION_THRESHOLD_BPS: u128 = 8000;
    const LIQUIDATION_BONUS_BPS: u128 = 500;
    const HEALTH_SCALE: u128 = 1000000000000000000;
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
        price_updated_at: u64,
        timestamp: u64,
        phase_after: u8,
        collateral: u128,
        debt: u128,
        digest: vector<u8>,
    }

    #[event]
    struct ReceiptEvent has drop, store {
        owner: address,
        receipt: Receipt,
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

    /// Module events make receipts observable without a deprecated event handle.
    public entry fun initialize(publisher: &signer) {
        assert!(signer::address_of(publisher) == @defi_lending, E_ALREADY_OPEN);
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
                previous_digest: x"0000000000000000000000000000000000000000000000000000000000000000",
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

    /// SHA-256 digest of the latest receipt, or 32 zero bytes before the first action.
    public fun current_digest(owner: address): vector<u8> acquires Coordinator {
        *&borrow_global<Coordinator>(owner).previous_digest
    }

    fun check_live(c: &mut Coordinator, now: u64) {
        assert!(c.phase != PHASE_CLOSED && c.phase != PHASE_LIQUIDATED, E_CLOSED);
        assert!(now < c.deadline, E_DEADLINE);
    }

    /// Collateral value in debt base units at the observation's decimals.
    fun collateral_value(collateral: u128, price: u128, decimals: u8): u128 {
        mul_div(collateral, price, pow10(decimals))
    }

    /// `floor(a * b / c)` with the product in a native `u256`, matching
    /// `ranvier_core::lending::mul_div`.
    ///
    /// A 10^18 collateral at a 10^18 price is 10^36, and the health factor
    /// multiplies that by the threshold and `HEALTH_SCALE`, so a plain `u128`
    /// product overflows. Aborts with `E_OVERFLOW` exactly where the Rust side
    /// returns `None`: a zero divisor, or a quotient that does not fit in
    /// `u128`.
    fun mul_div(a: u128, b: u128, c: u128): u128 {
        assert!(c != 0, E_OVERFLOW);
        let quotient = ((a as u256) * (b as u256)) / (c as u256);
        assert!(quotient <= (U128_MAX as u256), E_OVERFLOW);
        (quotient as u128)
    }

    fun pow10(decimals: u8): u128 {
        let value: u128 = 1;
        let i = 0;
        while (i < (decimals as u64)) {
            assert!(value <= U128_MAX / 10, E_OVERFLOW);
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
        assert!(c.debt <= U128_MAX / BPS, E_OVERFLOW);
        mul_div(value, LIQUIDATION_THRESHOLD_BPS * HEALTH_SCALE, BPS * c.debt)
    }

    fun digest_of(
        previous: &vector<u8>,
        sequence: u64,
        action: u8,
        amount: u128,
        fee: u128,
        price: u128,
        price_updated_at: u64,
        at: u64,
        phase_after: u8,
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
        vector::append(&mut preimage, bcs::to_bytes(&price_updated_at));
        vector::append(&mut preimage, bcs::to_bytes(&at));
        vector::append(&mut preimage, bcs::to_bytes(&phase_after));
        vector::append(&mut preimage, bcs::to_bytes(&collateral));
        vector::append(&mut preimage, bcs::to_bytes(&debt));
        hash::sha2_256(preimage)
    }

    fun record(
        owner: address,
        c: &mut Coordinator,
        action: u8,
        amount: u128,
        fee: u128,
        price: u128,
        price_updated_at: u64,
        at: u64,
    ): Receipt {
        let sequence = c.sequence + 1;
        let digest = digest_of(
            &c.previous_digest,
            sequence,
            action,
            amount,
            fee,
            price,
            price_updated_at,
            at,
            c.phase,
            c.collateral,
            c.debt,
        );
        let receipt = Receipt {
            sequence,
            action,
            amount,
            fee,
            price,
            price_updated_at,
            timestamp: at,
            phase_after: c.phase,
            collateral: c.collateral,
            debt: c.debt,
            digest,
        };
        c.sequence = sequence;
        c.previous_digest = digest;
        event::emit(ReceiptEvent { owner, receipt });
        receipt
    }

    fun charge(c: &mut Coordinator, fee: u128) {
        c.fees_paid = c.fees_paid + fee;
    }

    public(friend) fun supply(owner: address, amount: u128, fee: u128, price: u128, decimals: u8, price_updated_at: u64, fee_min: u128): Receipt acquires Coordinator {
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
        record(owner, c, ACTION_SUPPLY, amount, fee, price, price_updated_at, now)
    }

    public(friend) fun borrow(owner: address, amount: u128, fee: u128, price: u128, decimals: u8, price_updated_at: u64, fee_min: u128): Receipt acquires Coordinator {
        let now = timestamp::now_seconds();
        let c = borrow_global_mut<Coordinator>(owner);
        check_live(c, now);
        assert!(amount > 0, E_ZERO);
        assert!(fee >= fee_min, E_FEE);
        assert!(c.phase != PHASE_OPEN, E_PHASE);
        let next = c.debt + amount;
        assert!(next >= c.debt, E_OVERFLOW);
        let max_debt = mul_div(collateral_value(c.collateral, price, decimals), MAX_LTV_BPS, BPS);
        assert!(next <= max_debt, E_COLLATERAL);
        c.debt = next;
        c.phase = PHASE_BORROWED;
        charge(c, fee);
        record(owner, c, ACTION_BORROW, amount, fee, price, price_updated_at, now)
    }

    public(friend) fun repay(owner: address, amount: u128, fee: u128, price: u128, price_updated_at: u64, fee_min: u128): Receipt acquires Coordinator {
        let now = timestamp::now_seconds();
        let c = borrow_global_mut<Coordinator>(owner);
        check_live(c, now);
        assert!(amount > 0, E_ZERO);
        assert!(fee >= fee_min, E_FEE);
        let applied = if (amount < c.debt) { amount } else { c.debt };
        c.debt = c.debt - applied;
        charge(c, fee);
        record(owner, c, ACTION_REPAY, applied, fee, price, price_updated_at, now)
    }

    public(friend) fun withdraw(owner: address, amount: u128, fee: u128, price: u128, decimals: u8, price_updated_at: u64, fee_min: u128): Receipt acquires Coordinator {
        let now = timestamp::now_seconds();
        let c = borrow_global_mut<Coordinator>(owner);
        check_live(c, now);
        assert!(amount > 0, E_ZERO);
        assert!(fee >= fee_min, E_FEE);
        assert!(amount <= c.collateral, E_COLLATERAL);
        let remaining = c.collateral - amount;
        if (c.debt > 0) {
            let covered = mul_div(collateral_value(remaining, price, decimals), LIQUIDATION_THRESHOLD_BPS, BPS);
            assert!(covered >= c.debt, E_COLLATERAL);
        };
        c.collateral = remaining;
        charge(c, fee);
        record(owner, c, ACTION_WITHDRAW, amount, fee, price, price_updated_at, now)
    }

    public(friend) fun liquidate(owner: address, amount: u128, fee: u128, price: u128, decimals: u8, price_updated_at: u64, fee_min: u128): Receipt acquires Coordinator {
        let now = timestamp::now_seconds();
        let c = borrow_global_mut<Coordinator>(owner);
        check_live(c, now);
        assert!(amount > 0, E_ZERO);
        assert!(fee >= fee_min, E_FEE);
        assert!(health(c, price, decimals) < HEALTH_SCALE, E_HEALTHY);
        let scale = pow10(decimals);
        let bonus = BPS + LIQUIDATION_BONUS_BPS;
        // `amount` is in debt units. The repayment is capped by the collateral
        // the position still holds at the bonus rate, so a liquidator never
        // takes more collateral than exists.
        let wanted = if (amount < c.debt) { amount } else { c.debt };
        let repayable = mul_div(collateral_value(c.collateral, price, decimals), BPS, bonus);
        let applied = if (wanted < repayable) { wanted } else { repayable };
        assert!(applied > 0, E_COLLATERAL);
        // Debt units to collateral units: the bonus-adjusted repayment is
        // converted at the observation price, so `applied` debt at `price`
        // seizes `applied * (BPS + bonus) * 10^decimals / (price * BPS)`. A
        // debt-denominated seizure would ignore the price entirely.
        let seized = mul_div(mul_div(applied, bonus, BPS), scale, price);
        assert!(seized <= c.collateral, E_COLLATERAL);
        c.debt = c.debt - applied;
        c.collateral = c.collateral - seized;
        if (c.debt == 0 && c.collateral == 0) {
            c.phase = PHASE_LIQUIDATED;
        };
        charge(c, fee);
        record(owner, c, ACTION_LIQUIDATE, applied, fee, price, price_updated_at, now)
    }

    public(friend) fun close(owner: address, fee: u128, fee_min: u128): Receipt acquires Coordinator {
        let now = timestamp::now_seconds();
        let c = borrow_global_mut<Coordinator>(owner);
        check_live(c, now);
        assert!(fee >= fee_min, E_FEE);
        assert!(c.debt == 0, E_DEBT);
        c.phase = PHASE_CLOSED;
        charge(c, fee);
        record(owner, c, ACTION_CLOSE, 0, fee, 0, 0, now)
    }
}
