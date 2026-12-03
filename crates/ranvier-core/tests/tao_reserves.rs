use ranvier_core::tao_reserves::{ClaimKind, Claims, TaoReserves};

fn claims(withdrawals: u128, deposit_refunds: u128) -> Claims {
    Claims {
        withdrawals,
        deposit_refunds,
    }
}

fn reconcile(r: TaoReserves) {
    assert_eq!(
        r.backing(),
        r.supply() + r.unconsumed() + r.outstanding().withdrawals + r.outstanding().deposit_refunds
    );
}

#[test]
fn later_deposits_do_not_invalidate_an_earlier_prefix() {
    let empty = TaoReserves::default();
    let deposited = empty
        .record_deposit(100_000)
        .unwrap()
        .record_deposit(100_001)
        .unwrap();
    let minted = deposited
        .apply_transition(0, 100_000, claims(0, 0), 100_000)
        .unwrap();
    // A signed payment and its network fee change owners, not total supply.
    let paid = minted
        .apply_transition(100_000, 100_000, claims(0, 0), 100_000)
        .unwrap();
    assert_eq!(paid, minted);
    assert!(paid
        .apply_transition(0, 100_000, claims(0, 0), 200_000)
        .is_none());
    let claims_ready = paid
        .apply_transition(100_000, 200_001, claims(100_000, 100_001), 0)
        .unwrap();
    // Ignore donated surplus; book principal and pay only verified claims.
    let sent = claims_ready
        .record_payout(ClaimKind::Withdrawal, 100_000, 200_008, 100_008, 0, 100_000)
        .unwrap();
    let done = sent
        .record_payout(
            ClaimKind::DepositRefund,
            100_001,
            100_008,
            7,
            100_000,
            200_001,
        )
        .unwrap();
    assert_eq!(done.backing(), 0);
    assert!(done
        .record_payout(ClaimKind::DepositRefund, 1, 7, 6, 0, 1)
        .is_none());
    for state in [empty, deposited, minted, paid, claims_ready, sent, done] {
        reconcile(state);
    }
}

#[test]
fn a_balanced_total_does_not_excuse_the_wrong_claim_kind_or_a_short_delivery() {
    let s = TaoReserves::default()
        .record_deposit(30)
        .unwrap()
        .apply_transition(0, 30, claims(10, 5), 15)
        .unwrap();
    assert!(s
        .record_payout(ClaimKind::DepositRefund, 10, 30, 20, 0, 10)
        .is_none());
    assert!(s
        .record_payout(ClaimKind::Withdrawal, 10, 30, 20, 0, 9)
        .is_none());
    assert!(s
        .record_payout(ClaimKind::Withdrawal, 10, 30, 21, 0, 10)
        .is_none());
    assert!(s
        .record_payout(ClaimKind::Withdrawal, 10, 29, 19, 0, 10)
        .is_none());
    assert!(s
        .record_payout(ClaimKind::Withdrawal, 0, 30, 30, 0, 0)
        .is_none());
}

#[test]
fn forbid_issuance_without_a_deposit_or_a_supply_debit() {
    let s = TaoReserves::default();
    assert!(s.record_deposit(0).is_none());
    assert!(s.apply_transition(0, 0, claims(0, 0), 1).is_none());
    let d = s.record_deposit(u64::MAX).unwrap();
    let n = u128::from(u64::MAX);
    assert!(d.apply_transition(0, n + 1, claims(0, 0), n + 1).is_none());
    assert!(d.apply_transition(0, n, claims(0, n + 1), 0).is_none());
    assert!(d.apply_transition(0, n, claims(1, 0), n).is_none());
    let m = d.apply_transition(0, n, claims(0, 0), n).unwrap();
    assert!(m.apply_transition(n, n - 1, claims(0, 0), n).is_none());
    assert!(m.apply_transition(n, n, claims(n + 1, 0), 0).is_none());
    assert!(m.apply_transition(n, n, claims(0, 0), n - 1).is_none());
    let wide = m
        .record_deposit(1)
        .unwrap()
        .apply_transition(n, n + 1, claims(0, 0), n + 1)
        .unwrap();
    assert_eq!(wide.supply(), n + 1);
    reconcile(wide);
}
