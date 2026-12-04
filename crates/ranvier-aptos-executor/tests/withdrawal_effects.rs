use aptos_types::transaction::{SignedTransaction, TransactionOutput};
use ranvier_aptos_executor::withdrawal_effects::WithdrawalOutbox;
use ranvier_core::tao_statement::outbox_root;

#[test]
fn mismatched_supply_never_issues_or_appends_a_second_claim() {
    let tx: SignedTransaction = bcs::from_bytes(include_bytes!(
        "../../../fixtures/tao-withdraw-linear/transaction.bcs"
    ))
    .unwrap();
    let success: TransactionOutput = bcs::from_bytes(include_bytes!(
        "../../../fixtures/tao-withdraw-linear/output.bcs"
    ))
    .unwrap();
    let replay: SignedTransaction = bcs::from_bytes(include_bytes!(
        "../../../fixtures/tao-withdraw-linear/replay-transaction.bcs"
    ))
    .unwrap();
    let abort: TransactionOutput = bcs::from_bytes(include_bytes!(
        "../../../fixtures/tao-withdraw-linear/replay-output.bcs"
    ))
    .unwrap();
    let mut outbox = WithdrawalOutbox::new([0x12; 32], 0, 1);
    let before = 1_000_100_000;
    assert!(outbox.observe(&tx, &success, before, before).is_err());
    assert!(outbox.observe(&tx, &success, before, before + 1).is_err());
    // A genuine successful Alpha output cannot stand in for a withdrawal event,
    // even with a matching numerical supply difference supplied to the projector.
    let payment_outputs: Vec<TransactionOutput> = bcs::from_bytes(include_bytes!(
        "../../../fixtures/taocoin-combined-local-observations/alpha-payment-outputs.bcs"
    ))
    .unwrap();
    let payments: Vec<SignedTransaction> = bcs::from_bytes(include_bytes!(
        "../../../fixtures/taocoin-combined-local-observations/alpha-payment-transactions.bcs"
    ))
    .unwrap();
    assert!(outbox
        .observe(&tx, &payment_outputs[0], before, before - 40_000)
        .is_err());
    assert!(outbox
        .observe(&payments[0], &success, before, before - 40_000)
        .is_err());
    assert!(outbox.leaves().is_empty());
    outbox
        .observe(&tx, &success, before, before - 40_000)
        .unwrap();
    let root = outbox_root(outbox.leaves()).unwrap();
    assert!(outbox
        .observe(&replay, &abort, before - 40_000, before - 80_000)
        .is_err());
    outbox
        .observe(&replay, &abort, before - 40_000, before - 40_000)
        .unwrap();
    assert_eq!(outbox.leaves().len(), 1);
    assert_eq!(outbox_root(outbox.leaves()).unwrap(), root);
}
