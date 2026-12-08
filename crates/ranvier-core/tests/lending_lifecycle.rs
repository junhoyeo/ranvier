// SPDX-License-Identifier: AGPL-3.0-or-later
//! End-to-end lending lifecycle over the reference coordinator.
//!
//! Every step uses the same pinned risk configuration and a local oracle
//! observation, mirroring the Move entrypoint order in
//! `move-profiles/defi-lending`. The tests are the executable half of that
//! package while no Move toolchain is available on this host.

use ranvier_core::lending::{
    read_fresh, Coordinator, LendingAction, LendingError, OracleError, OraclePolicy, OraclePrice,
    Phase, RiskConfig, HEALTH_SCALE,
};

const DEADLINE: u64 = 2_000;

fn config() -> RiskConfig {
    RiskConfig::default()
}

fn price(value: u128, at: u64) -> OraclePrice {
    // 6 decimals: value 1_000_000 is one debt unit per collateral unit.
    OraclePrice { value, decimals: 6, last_update: at }
}

fn owner() -> [u8; 32] {
    [0x11; 32]
}

fn coordinator(now: u64) -> Coordinator {
    Coordinator::open([0xaa; 32], owner(), now, DEADLINE).expect("open")
}

#[test]
fn full_lifecycle_records_a_verifiable_receipt_chain() {
    let config = config();
    let fee = config.entry_fee;
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);

    c.supply(5_000_000, fee, &p, 100, &config).expect("supply");
    assert_eq!(c.phase, Phase::Supplied);
    assert_eq!(c.collateral, 5_000_000);

    // 75% LTV on a 1:1 price allows 3_750_000.
    let borrow_error = c.borrow(3_750_001, fee, &p, 110, &config).unwrap_err();
    assert!(matches!(borrow_error, LendingError::InsufficientCollateral { .. }));
    c.borrow(3_000_000, fee, &p, 110, &config).expect("borrow");
    assert_eq!(c.phase, Phase::Borrowed);
    assert_eq!(c.debt, 3_000_000);

    let repay = c.repay(9_000_000, fee, &p, 120, &config).expect("repay clamps");
    assert_eq!(repay.amount, 3_000_000, "repay records only what was applied");
    assert_eq!(c.debt, 0);

    c.withdraw(5_000_000, fee, &p, 130, &config).expect("withdraw");
    assert_eq!(c.collateral, 0);

    let close = c.close(fee, 140, &config).expect("close");
    assert_eq!(close.phase_after, Phase::Closed);
    assert_eq!(c.phase, Phase::Closed);

    let actions: Vec<_> = c.receipts.iter().map(|receipt| receipt.action).collect();
    assert_eq!(
        actions,
        vec![
            LendingAction::Supply,
            LendingAction::Borrow,
            LendingAction::Repay,
            LendingAction::Withdraw,
            LendingAction::Close
        ]
    );
    let sequences: Vec<_> = c.receipts.iter().map(|receipt| receipt.sequence).collect();
    assert_eq!(sequences, vec![1, 2, 3, 4, 5]);
    assert_eq!(c.fees_paid, fee * 5);
    assert!(c.verify_chain());
}

#[test]
fn stale_future_and_zero_prices_abort() {
    let config = config();
    let policy = config.oracle;
    assert_eq!(
        read_fresh(&price(1_000_000, 100), 100 + policy.max_age_secs, policy),
        Ok(1_000_000)
    );
    assert_eq!(
        read_fresh(&price(1_000_000, 100), 101 + policy.max_age_secs, policy),
        Err(OracleError::Stale { last_update: 100, max_age_secs: policy.max_age_secs })
    );
    assert_eq!(
        read_fresh(&price(1_000_000, 200), 199, policy),
        Err(OracleError::FutureDated { last_update: 200, now: 199 })
    );
    assert_eq!(read_fresh(&price(0, 100), 100, policy), Err(OracleError::ZeroPrice));
    let precise = OraclePrice { value: 1, decimals: 19, last_update: 100 };
    assert_eq!(
        read_fresh(&precise, 100, policy),
        Err(OracleError::DecimalsTooLarge { decimals: 19, max_decimals: policy.max_decimals })
    );

    let mut c = coordinator(100);
    let stale = price(1_000_000, 0);
    assert_eq!(
        c.supply(1_000, config.entry_fee, &stale, 100, &config).unwrap_err(),
        LendingError::Oracle(OracleError::Stale { last_update: 0, max_age_secs: 60 })
    );
    assert!(c.receipts.is_empty(), "an aborted entry must not record a receipt");
}

#[test]
fn fee_below_the_pinned_minimum_is_rejected() {
    let config = config();
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    assert_eq!(
        c.supply(1_000, 0, &p, 100, &config).unwrap_err(),
        LendingError::FeeRequired
    );
    assert_eq!(c.fees_paid, 0);
    assert_eq!(
        c.supply(1_000, config.entry_fee - 1, &p, 100, &config).unwrap_err(),
        LendingError::FeeRequired
    );
}

#[test]
fn borrow_before_supply_is_a_phase_error() {
    let config = config();
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    assert_eq!(
        c.borrow(1, config.entry_fee, &p, 100, &config).unwrap_err(),
        LendingError::WrongPhase { expected: Phase::Supplied, actual: Phase::Open }
    );
}

#[test]
fn withdraw_cannot_leave_debt_uncovered() {
    let config = config();
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    c.supply(5_000_000, config.entry_fee, &p, 100, &config).unwrap();
    c.borrow(3_000_000, config.entry_fee, &p, 101, &config).unwrap();
    // Liquidation threshold is 80%: 3.75M collateral covers exactly 3M of debt.
    let error = c.withdraw(2_000_000, config.entry_fee, &p, 102, &config).unwrap_err();
    assert!(matches!(error, LendingError::InsufficientCollateral { .. }));
    c.withdraw(1_250_000, config.entry_fee, &p, 103, &config).expect("boundary is allowed");
    assert_eq!(c.collateral, 3_750_000);
}

#[test]
fn liquidation_requires_an_underwater_position() {
    let config = config();
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    c.supply(5_000_000, config.entry_fee, &p, 100, &config).unwrap();
    c.borrow(3_000_000, config.entry_fee, &p, 101, &config).unwrap();

    let healthy = c.liquidate(1_000, config.entry_fee, &p, 102, &config).unwrap_err();
    assert!(matches!(healthy, LendingError::PositionHealthy { .. }));

    // A 40% price drop makes the health factor 0.8 * 0.6 / 0.6 of the debt.
    let crashed = price(600_000, 103);
    let receipt = c.liquidate(1_000_000, config.entry_fee, &crashed, 104, &config).unwrap();
    assert_eq!(receipt.amount, 1_000_000);
    assert_eq!(c.debt, 2_000_000);
    // 5% bonus: 1_000_000 * 1.05 seized.
    assert_eq!(c.collateral, 5_000_000 - 1_050_000);
    assert_ne!(c.phase, Phase::Liquidated, "debt remains");
}

#[test]
fn deadline_and_closed_states_are_terminal() {
    let config = config();
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    assert_eq!(
        c.supply(1_000, config.entry_fee, &p, DEADLINE, &config).unwrap_err(),
        LendingError::DeadlinePassed { now: DEADLINE, deadline: DEADLINE }
    );
    c.supply(1_000, config.entry_fee, &p, 100, &config).unwrap();
    c.close(config.entry_fee, 110, &config).unwrap();
    assert_eq!(
        c.supply(1_000, config.entry_fee, &p, 111, &config).unwrap_err(),
        LendingError::AlreadyClosed
    );
    assert_eq!(
        c.close(config.entry_fee, 112, &config).unwrap_err(),
        LendingError::AlreadyClosed
    );
}

#[test]
fn close_is_blocked_by_outstanding_debt() {
    let config = config();
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    c.supply(5_000_000, config.entry_fee, &p, 100, &config).unwrap();
    c.borrow(1_000_000, config.entry_fee, &p, 101, &config).unwrap();
    assert_eq!(
        c.close(config.entry_fee, 102, &config).unwrap_err(),
        LendingError::OutstandingDebt { debt: 1_000_000 }
    );
}

#[test]
fn tampering_with_a_receipt_breaks_the_chain() {
    let config = config();
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    c.supply(5_000_000, config.entry_fee, &p, 100, &config).unwrap();
    c.borrow(1_000_000, config.entry_fee, &p, 101, &config).unwrap();
    assert!(c.verify_chain());

    let mut tampered = c.clone();
    tampered.receipts[1].amount = 999_999;
    assert!(!tampered.verify_chain());

    let mut dropped = c.clone();
    dropped.receipts.remove(0);
    assert!(!dropped.verify_chain());

    let mut reordered = c.clone();
    reordered.receipts.swap(0, 1);
    assert!(!reordered.verify_chain());
}

#[test]
fn health_factor_is_scale_invariant() {
    let config = config();
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    c.supply(1_000_000, config.entry_fee, &p, 100, &config).unwrap();
    c.borrow(500_000, config.entry_fee, &p, 101, &config).unwrap();
    // 1.0 collateral at the 80% threshold against 0.5 debt is 1.6.
    let health = c.health(1_000_000, 6, &config);
    assert_eq!(health, HEALTH_SCALE * 8 / 5);
}

#[test]
fn price_decimals_change_the_value_not_the_policy() {
    let policy = OraclePolicy { max_age_secs: 30, max_decimals: 6 };
    let eighteen = OraclePrice { value: 1_000_000_000_000_000_000, decimals: 18, last_update: 10 };
    assert_eq!(read_fresh(&eighteen, 10, policy), Err(OracleError::DecimalsTooLarge {
        decimals: 18,
        max_decimals: 6,
    }));
    let six = OraclePrice { value: 1_000_000, decimals: 6, last_update: 10 };
    assert_eq!(read_fresh(&six, 40, policy), Ok(1_000_000));
    assert_eq!(
        read_fresh(&six, 41, policy),
        Err(OracleError::Stale { last_update: 10, max_age_secs: 30 })
    );
}
