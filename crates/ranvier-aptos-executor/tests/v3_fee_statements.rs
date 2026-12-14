// SPDX-License-Identifier: AGPL-3.0-or-later
#[path = "../src/wire/v3_fees.rs"]
#[allow(dead_code)]
mod fees;
use aptos_types::{
    contract_event::ContractEvent,
    event::EventKey,
    fee_statement::FeeStatement,
    transaction::{
        ExecutionStatus, TransactionAuxiliaryData, TransactionOutput, TransactionStatus,
    },
};
use move_core_types::account_address::AccountAddress;

fn statement() -> FeeStatement {
    FeeStatement::new(10, 3, 4, 20, 0)
}
fn event(bytes: Vec<u8>) -> ContractEvent {
    ContractEvent::new_v2("0x1::transaction_fee::FeeStatement".parse().unwrap(), bytes).unwrap()
}
fn output(events: Vec<ContractEvent>, gas: u64) -> TransactionOutput {
    TransactionOutput::new(
        Default::default(),
        events,
        gas,
        TransactionStatus::Keep(ExecutionStatus::Success),
        TransactionAuxiliaryData::None,
    )
}

#[test]
fn fee_statement_is_unique_canonical_v2_and_matches_output() {
    let bytes = bcs::to_bytes(&statement()).unwrap();
    assert_eq!(
        fees::unique_statement(&output(vec![event(bytes.clone())], 10)).unwrap(),
        statement()
    );
    assert!(fees::unique_statement(&output(vec![], 10)).is_err());
    assert!(fees::unique_statement(&output(
        vec![event(bytes.clone()), event(bytes.clone())],
        10
    ))
    .is_err());
    assert!(fees::unique_statement(&output(vec![event(bytes.clone())], 9)).is_err());
    assert!(
        fees::unique_statement(&output(vec![event(bytes[..bytes.len() - 1].to_vec())], 10))
            .is_err()
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(fees::unique_statement(&output(vec![event(trailing)], 10)).is_err());
    let legacy = ContractEvent::new_v1(
        EventKey::new(0, AccountAddress::ONE),
        0,
        "0x1::transaction_fee::FeeStatement".parse().unwrap(),
        bytes,
    )
    .unwrap();
    assert!(fees::unique_statement(&output(vec![legacy], 10)).is_err());
}

#[test]
fn principal_is_per_key_and_per_metadata_field() {
    use aptos_types::{
        on_chain_config::CurrentTimeMicroseconds,
        state_store::{
            state_key::StateKey,
            state_slot::StateSlot,
            state_storage_usage::StateStorageUsage,
            state_value::{StateValue, StateValueMetadata},
            StateViewResult, TStateView,
        },
        write_set::{WriteOp, WriteSetMut},
    };
    struct Before(std::collections::BTreeMap<StateKey, StateValue>);
    impl TStateView for Before {
        type Key = StateKey;
        fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
            Ok(StateStorageUsage::Untracked)
        }
        fn next_version(&self) -> u64 {
            0
        }
        fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
            Ok(StateSlot::from_db_get(
                self.0.get(key).cloned().map(|v| (0, v)),
            ))
        }
    }
    let time = CurrentTimeMicroseconds { microseconds: 0 };
    let removed = StateKey::raw(b"removed");
    let created = StateKey::raw(b"created");
    let changed = StateKey::raw(b"changed");
    let old = StateValueMetadata::new(7, 3, &time);
    let before = Before(std::collections::BTreeMap::from([
        (
            removed.clone(),
            StateValue::new_with_metadata(vec![1].into(), old.clone()),
        ),
        (
            changed.clone(),
            StateValue::new_with_metadata(vec![1].into(), StateValueMetadata::new(5, 9, &time)),
        ),
    ]));
    let writes = WriteSetMut::new(vec![
        (removed, WriteOp::deletion(old)),
        (
            created,
            WriteOp::creation(vec![1].into(), StateValueMetadata::new(7, 3, &time)),
        ),
        (
            changed,
            WriteOp::modification(vec![1].into(), StateValueMetadata::new(8, 5, &time)),
        ),
    ])
    .freeze()
    .unwrap();
    let actual = TransactionOutput::new(
        writes,
        vec![],
        0,
        TransactionStatus::Keep(ExecutionStatus::Success),
        TransactionAuxiliaryData::None,
    );
    // Key replacement contributes both +10 and -10; the modification contributes
    // +3 slot principal and -4 byte principal without cancellation.
    assert_eq!(
        fees::metadata_principal(&before, &actual).unwrap(),
        (13, 14)
    );
}

#[test]
fn nonrefundable_storage_charge_does_not_inflate_principal() {
    use aptos_keygen::KeyGen;
    use aptos_transaction_simulation::{Account, InMemoryStateStore};
    use aptos_types::transaction::Script;
    let account = Account::new_from_seed(&mut KeyGen::from_seed([37; 32]));
    let txn = account
        .transaction()
        .sequence_number(0)
        .gas_unit_price(2)
        .script(Script::new(vec![], vec![], vec![]))
        .sign();
    let state = InMemoryStateStore::new();
    let fees_only = output(vec![event(bcs::to_bytes(&statement()).unwrap())], 10);
    let observed = fees::observe(&state, &txn, &fees_only).unwrap();
    assert_eq!(observed.gross_rao, 20);
    assert_eq!(observed.deposited_rao, 0);
    assert_eq!(observed.refunded_rao, 0);

    let fabricated_refund = FeeStatement::new(10, 3, 4, 20, 1);
    assert!(fees::observe(
        &state,
        &txn,
        &output(vec![event(bcs::to_bytes(&fabricated_refund).unwrap())], 10,)
    )
    .is_err());
}
