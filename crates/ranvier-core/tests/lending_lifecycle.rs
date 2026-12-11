// SPDX-License-Identifier: AGPL-3.0-or-later
//! End-to-end lending lifecycle over the reference coordinator.
//!
//! Every step uses the same pinned risk configuration and a local oracle
//! observation, mirroring the Move entrypoint order in
//! `move-profiles/defi-lending`. The tests are the executable half of that
//! package while no Move toolchain is available on this host.

use ranvier_core::lending::{
    mul_div, read_fresh, Coordinator, LendingAction, LendingError, OracleError, OraclePolicy,
    OraclePrice, Phase, RiskConfig, HEALTH_SCALE,
};

const DEADLINE: u64 = 2_000;

fn config() -> RiskConfig {
    RiskConfig::default()
}

fn assert_unchanged_after_error(before: &Coordinator, after: &Coordinator) {
    assert_eq!(after, before, "an aborted entry must be fully atomic");
}

#[test]
fn default_oracle_precision_matches_move_policy() {
    assert_eq!(RiskConfig::default().oracle.max_decimals, 6);
}

#[test]
fn supply_overflow_does_not_charge_or_record() {
    let config = config();
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    c.supply(u128::MAX, config.entry_fee, &p, 100, &config)
        .unwrap();
    let before = c.clone();

    assert_eq!(
        c.supply(1, config.entry_fee, &p, 101, &config),
        Err(LendingError::ArithmeticOverflow)
    );
    assert_unchanged_after_error(&before, &c);
}

#[test]
fn failed_underwater_liquidation_does_not_charge_or_record() {
    let config = config();
    let mut c = coordinator(100);
    // A tiny collateral balance at a six-decimal price rounds to zero value,
    // while outstanding debt keeps the position underwater.
    c.phase = Phase::Borrowed;
    c.collateral = 1;
    c.debt = 1;
    let before = c.clone();
    let p = price(1, 100);

    assert!(matches!(
        c.liquidate(1, config.entry_fee, &p, 101, &config),
        Err(LendingError::InsufficientCollateral { .. })
    ));
    assert_unchanged_after_error(&before, &c);
}

#[test]
fn fee_and_sequence_overflow_do_not_partially_mutate() {
    let config = config();
    let p = price(1_000_000, 100);

    let mut fee_overflow = coordinator(100);
    fee_overflow.fees_paid = u128::MAX;
    let before_fee = fee_overflow.clone();
    assert_eq!(
        fee_overflow.supply(1, config.entry_fee, &p, 100, &config),
        Err(LendingError::ArithmeticOverflow)
    );
    assert_unchanged_after_error(&before_fee, &fee_overflow);

    let mut sequence_overflow = coordinator(100);
    sequence_overflow.sequence = u64::MAX;
    let before_sequence = sequence_overflow.clone();
    assert_eq!(
        sequence_overflow.supply(1, config.entry_fee, &p, 100, &config),
        Err(LendingError::ArithmeticOverflow)
    );
    assert_unchanged_after_error(&before_sequence, &sequence_overflow);
}

fn price(value: u128, at: u64) -> OraclePrice {
    // 6 decimals: value 1_000_000 is one debt unit per collateral unit.
    OraclePrice {
        value,
        decimals: 6,
        last_update: at,
    }
}

fn owner() -> [u8; 32] {
    [0x11; 32]
}

fn coordinator(now: u64) -> Coordinator {
    Coordinator::open([0xaa; 32], owner(), now, DEADLINE).expect("open")
}

fn parse_hex_digest(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64, "receipt digest must be 32 bytes");
    let mut digest = [0u8; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).expect("fixture digest hex");
    }
    digest
}

#[test]
fn coordinator_receipts_match_independent_cross_language_vectors() {
    let config = config();
    let fee = config.entry_fee;
    let normal = price(1_000_000, 100);
    let crashed = price(600_000, 103);

    let mut first = coordinator(100);
    let scenario_zero = vec![
        first.supply(5_000_000, fee, &normal, 100, &config).unwrap(),
        first.borrow(3_000_000, fee, &normal, 110, &config).unwrap(),
        // The input exceeds the debt; the receipt records the clamped amount.
        first.repay(9_000_000, fee, &normal, 120, &config).unwrap(),
        first
            .withdraw(5_000_000, fee, &normal, 130, &config)
            .unwrap(),
        first.close(fee, 140, &config).unwrap(),
    ];
    assert!(first.verify_chain());

    let mut second = coordinator(100);
    let scenario_one = vec![
        second
            .supply(5_000_000, fee, &normal, 100, &config)
            .unwrap(),
        second
            .borrow(3_000_000, fee, &normal, 101, &config)
            .unwrap(),
        second
            .liquidate(1_000_000, fee, &crashed, 104, &config)
            .unwrap(),
    ];
    assert!(second.verify_chain());
    let scenarios = [scenario_zero, scenario_one];

    let vectors = include_str!("../../../fixtures/lending/receipt-vectors.tsv");
    let mut seen = 0usize;
    for line in vectors
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let columns: Vec<_> = line.split('\t').collect();
        assert_eq!(columns.len(), 12, "fixture must have 12 columns: {line}");
        let scenario: usize = columns[0].parse().expect("fixture scenario");
        let sequence: u64 = columns[1].parse().expect("fixture sequence");
        let receipt = &scenarios[scenario][sequence as usize - 1];
        assert_eq!(receipt.sequence, sequence, "{line}");
        assert_eq!(receipt.action.code().to_string(), columns[2], "{line}");
        assert_eq!(receipt.amount.to_string(), columns[3], "{line}");
        assert_eq!(receipt.fee.to_string(), columns[4], "{line}");
        assert_eq!(receipt.price.to_string(), columns[5], "{line}");
        assert_eq!(receipt.price_updated_at.to_string(), columns[6], "{line}");
        assert_eq!(receipt.timestamp.to_string(), columns[7], "{line}");
        assert_eq!(receipt.phase_after.code().to_string(), columns[8], "{line}");
        assert_eq!(receipt.collateral.to_string(), columns[9], "{line}");
        assert_eq!(receipt.debt.to_string(), columns[10], "{line}");
        assert_eq!(receipt.digest, parse_hex_digest(columns[11]), "{line}");
        seen += 1;
    }
    assert_eq!(seen, 8, "all independent vectors must be consumed");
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
    assert!(matches!(
        borrow_error,
        LendingError::InsufficientCollateral { .. }
    ));
    c.borrow(3_000_000, fee, &p, 110, &config).expect("borrow");
    assert_eq!(c.phase, Phase::Borrowed);
    assert_eq!(c.debt, 3_000_000);

    let repay = c
        .repay(9_000_000, fee, &p, 120, &config)
        .expect("repay clamps");
    assert_eq!(
        repay.amount, 3_000_000,
        "repay records only what was applied"
    );
    assert_eq!(c.debt, 0);

    c.withdraw(5_000_000, fee, &p, 130, &config)
        .expect("withdraw");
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
        Err(OracleError::Stale {
            last_update: 100,
            max_age_secs: policy.max_age_secs
        })
    );
    assert_eq!(
        read_fresh(&price(1_000_000, 200), 199, policy),
        Err(OracleError::FutureDated {
            last_update: 200,
            now: 199
        })
    );
    assert_eq!(
        read_fresh(&price(0, 100), 100, policy),
        Err(OracleError::ZeroPrice)
    );
    let precise = OraclePrice {
        value: 1,
        decimals: 19,
        last_update: 100,
    };
    assert_eq!(
        read_fresh(&precise, 100, policy),
        Err(OracleError::DecimalsTooLarge {
            decimals: 19,
            max_decimals: policy.max_decimals
        })
    );

    let mut c = coordinator(100);
    let stale = price(1_000_000, 0);
    assert_eq!(
        c.supply(1_000, config.entry_fee, &stale, 100, &config)
            .unwrap_err(),
        LendingError::Oracle(OracleError::Stale {
            last_update: 0,
            max_age_secs: 60
        })
    );
    assert!(
        c.receipts.is_empty(),
        "an aborted entry must not record a receipt"
    );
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
        c.supply(1_000, config.entry_fee - 1, &p, 100, &config)
            .unwrap_err(),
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
        LendingError::WrongPhase {
            expected: Phase::Supplied,
            actual: Phase::Open
        }
    );
}

#[test]
fn withdraw_cannot_leave_debt_uncovered() {
    let config = config();
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    c.supply(5_000_000, config.entry_fee, &p, 100, &config)
        .unwrap();
    c.borrow(3_000_000, config.entry_fee, &p, 101, &config)
        .unwrap();
    // Liquidation threshold is 80%: 3.75M collateral covers exactly 3M of debt.
    let error = c
        .withdraw(2_000_000, config.entry_fee, &p, 102, &config)
        .unwrap_err();
    assert!(matches!(error, LendingError::InsufficientCollateral { .. }));
    c.withdraw(1_250_000, config.entry_fee, &p, 103, &config)
        .expect("boundary is allowed");
    assert_eq!(c.collateral, 3_750_000);
}

#[test]
fn liquidation_requires_an_underwater_position() {
    let config = config();
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    c.supply(5_000_000, config.entry_fee, &p, 100, &config)
        .unwrap();
    c.borrow(3_000_000, config.entry_fee, &p, 101, &config)
        .unwrap();

    let healthy = c
        .liquidate(1_000, config.entry_fee, &p, 102, &config)
        .unwrap_err();
    assert!(matches!(healthy, LendingError::PositionHealthy { .. }));

    // A 40% price drop makes the health factor 0.8 * 0.6 / 0.6 of the debt.
    let crashed = price(600_000, 103);
    let receipt = c
        .liquidate(1_000_000, config.entry_fee, &crashed, 104, &config)
        .unwrap();
    assert_eq!(receipt.amount, 1_000_000);
    assert_eq!(c.debt, 2_000_000);
    // The repaid debt is converted at the observation price: 1_000_000 debt
    // units at 0.6 are 1_666_667 collateral units, and the 5% bonus lifts that
    // to 1_750_000. A debt-denominated seizure of 1_050_000 would be wrong.
    assert_eq!(c.collateral, 5_000_000 - 1_750_000);
    assert_ne!(c.phase, Phase::Liquidated, "debt remains");
}

#[test]
fn deadline_and_closed_states_are_terminal() {
    let config = config();
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    assert_eq!(
        c.supply(1_000, config.entry_fee, &p, DEADLINE, &config)
            .unwrap_err(),
        LendingError::DeadlinePassed {
            now: DEADLINE,
            deadline: DEADLINE
        }
    );
    c.supply(1_000, config.entry_fee, &p, 100, &config).unwrap();
    c.close(config.entry_fee, 110, &config).unwrap();
    assert_eq!(
        c.supply(1_000, config.entry_fee, &p, 111, &config)
            .unwrap_err(),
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
    c.supply(5_000_000, config.entry_fee, &p, 100, &config)
        .unwrap();
    c.borrow(1_000_000, config.entry_fee, &p, 101, &config)
        .unwrap();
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
    c.supply(5_000_000, config.entry_fee, &p, 100, &config)
        .unwrap();
    c.borrow(1_000_000, config.entry_fee, &p, 101, &config)
        .unwrap();
    assert!(c.verify_chain());

    let mut tampered = c.clone();
    tampered.receipts[1].amount = 999_999;
    assert!(!tampered.verify_chain());

    let mut phase_tampered = c.clone();
    phase_tampered.receipts[1].phase_after = Phase::Supplied;
    assert!(!phase_tampered.verify_chain());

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
    c.supply(1_000_000, config.entry_fee, &p, 100, &config)
        .unwrap();
    c.borrow(500_000, config.entry_fee, &p, 101, &config)
        .unwrap();
    // 1.0 collateral at the 80% threshold against 0.5 debt is 1.6.
    let health = c.health(1_000_000, 6, &config);
    assert_eq!(health, HEALTH_SCALE * 8 / 5);
}

#[test]
fn price_decimals_change_the_value_not_the_policy() {
    let policy = OraclePolicy {
        max_age_secs: 30,
        max_decimals: 6,
    };
    let eighteen = OraclePrice {
        value: 1_000_000_000_000_000_000,
        decimals: 18,
        last_update: 10,
    };
    assert_eq!(
        read_fresh(&eighteen, 10, policy),
        Err(OracleError::DecimalsTooLarge {
            decimals: 18,
            max_decimals: 6,
        })
    );
    let six = OraclePrice {
        value: 1_000_000,
        decimals: 6,
        last_update: 10,
    };
    assert_eq!(read_fresh(&six, 40, policy), Ok(1_000_000));
    assert_eq!(
        read_fresh(&six, 41, policy),
        Err(OracleError::Stale {
            last_update: 10,
            max_age_secs: 30
        })
    );
}

/// The 10^18-scale lifecycle from the Codex review. `collateral * price` is
/// 10^36 and the threshold times [`HEALTH_SCALE`] pushes the product past
/// `u128`, so a saturating multiply reports this position as liquidatable.
#[test]
fn health_factor_survives_e18_positions() {
    let config = config();
    let entry = config.entry_fee;
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    c.supply(1_000_000_000_000_000_000, entry, &p, 100, &config)
        .unwrap();
    c.borrow(500_000_000_000_000_000, entry, &p, 101, &config)
        .unwrap();

    // 1.0 collateral at the 80% threshold against 0.5 debt is 1.6, and the
    // position is healthy at 10^18 scale.
    assert_eq!(c.health(p.value, p.decimals, &config), HEALTH_SCALE * 8 / 5);
    let healthy = c.liquidate(1, entry, &p, 102, &config).unwrap_err();
    assert_eq!(
        healthy,
        LendingError::PositionHealthy {
            health: HEALTH_SCALE * 8 / 5
        }
    );
    assert_eq!(c.collateral, 1_000_000_000_000_000_000);
    assert_eq!(c.debt, 500_000_000_000_000_000);

    // A 40% drop leaves 0.8 * 0.6 / 0.5 = 0.96.
    let crashed = price(600_000, 103);
    assert_eq!(
        c.health(crashed.value, crashed.decimals, &config),
        HEALTH_SCALE * 24 / 25
    );
    let receipt = c
        .liquidate(100_000_000_000_000_000, entry, &crashed, 104, &config)
        .unwrap();
    assert_eq!(receipt.amount, 100_000_000_000_000_000);
    assert_eq!(c.debt, 400_000_000_000_000_000);
    // 10^17 debt at 0.6 is 1.666... * 10^17 collateral, plus the 5% bonus.
    assert_eq!(
        c.collateral,
        1_000_000_000_000_000_000 - 175_000_000_000_000_000
    );
    assert!(c.verify_chain());
}

/// A deeply underwater position cannot hand the liquidator more collateral
/// than it holds: the repayment is capped at what the collateral covers.
#[test]
fn liquidation_caps_the_repayment_at_the_available_collateral() {
    let config = config();
    let entry = config.entry_fee;
    let mut c = coordinator(100);
    let p = price(1_000_000, 100);
    c.supply(1_000_000, entry, &p, 100, &config).unwrap();
    c.borrow(750_000, entry, &p, 101, &config).unwrap();

    // At 0.1 the collateral is worth 100_000 debt units against 750_000 debt.
    let crashed = price(100_000, 102);
    let receipt = c
        .liquidate(1_000_000, entry, &crashed, 103, &config)
        .unwrap();
    // Repayable is floor(100_000 * 10_000 / 10_500) = 95_238, not the 750_000
    // the caller asked for.
    assert_eq!(receipt.amount, 95_238);
    assert_eq!(c.debt, 750_000 - 95_238);
    assert_eq!(
        c.collateral, 10,
        "the position keeps only the rounding dust"
    );
    assert_ne!(c.phase, Phase::Liquidated, "debt remains");
}

#[test]
fn wide_mul_div_is_exact_and_reports_overflow() {
    assert_eq!(mul_div(0, u128::MAX, 1), Some(0));
    assert_eq!(mul_div(1, 1, 0), None);
    assert_eq!(mul_div(7, 7, 3), Some(16));
    assert_eq!(mul_div(u128::MAX, u128::MAX, u128::MAX), Some(u128::MAX));
    // The quotient does not fit: 10^18 collateral times 8000 * 10^18 is 8 * 10^39.
    assert_eq!(mul_div(u128::MAX, 2, 1), None);
    assert_eq!(mul_div(u128::MAX, u128::MAX, u128::MAX - 1), None);
    assert_eq!(
        mul_div(
            1_000_000_000_000_000_000,
            8_000 * HEALTH_SCALE,
            10_000 * 500_000_000_000_000_000
        ),
        Some(HEALTH_SCALE * 8 / 5)
    );

    // Products above u128, with the exact floor computed independently.
    let wide = [
        (
            134351473349708985578604307872871789624u128,
            279465158934149700935886463558486303824u128,
            198312484241472401536209650552541253675u128,
            189330268320352262764558626986114669928u128,
        ),
        (
            73058006044257005900892087411535316085,
            142296611445275798544334485869926371544,
            187511663845513135275015529792981306255,
            55441386876131694765482888365971965799,
        ),
        (
            194271862749270911701471291964587370148,
            232073492410828643875980809038366026296,
            194370781444533333649553552910296814987,
            231955386145557370517915753065717660038,
        ),
    ];
    for (a, b, c, expected) in wide {
        assert_eq!(mul_div(a, b, c), Some(expected), "{a} * {b} / {c}");
    }

    // Whenever the plain product fits, the wide path must agree with it.
    let mut state: u128 = 0x2545_f491_4f6c_dd1d;
    for _ in 0..512 {
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state
        };
        let a = next() >> 1;
        let b = next() >> 1;
        let c = next() >> 1;
        if let Some(product) = a.checked_mul(b) {
            assert_eq!(mul_div(a, b, c), Some(product / c), "{a} * {b} / {c}");
        }
    }
}
