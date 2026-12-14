// SPDX-License-Identifier: AGPL-3.0-or-later
#[path = "../src/wire/v3_withdrawals.rs"]
mod withdrawals;

use aptos_types::event::EventKey;
use aptos_types::{
    contract_event::ContractEvent,
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        state_value::StateValue, StateViewResult, TStateView,
    },
    transaction::{
        ExecutionStatus, TransactionAuxiliaryData, TransactionOutput, TransactionStatus,
    },
};
use move_core_types::account_address::AccountAddress;
use std::collections::BTreeMap;
use withdrawals::WithdrawalOutbox;

struct State(BTreeMap<StateKey, StateValue>);
impl TStateView for State {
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
fn state(sender: AccountAddress, nonce: u64) -> State {
    State(BTreeMap::from([(
        StateKey::resource(&sender, &"0x1::tao_withdraw::Requests".parse().unwrap()).unwrap(),
        StateValue::new_legacy(bcs::to_bytes(&nonce).unwrap().into()),
    )]))
}
fn event(sender: AccountAddress, nonce: u64, amount: u64, beneficiary: [u8; 32]) -> ContractEvent {
    ContractEvent::new_v2(
        "0x1::tao_withdraw::WithdrawalRequested".parse().unwrap(),
        bcs::to_bytes(&(sender, nonce, amount, beneficiary.to_vec())).unwrap(),
    )
    .unwrap()
}
fn output(events: Vec<ContractEvent>) -> TransactionOutput {
    TransactionOutput::new(
        Default::default(),
        events,
        0,
        TransactionStatus::Keep(ExecutionStatus::Success),
        TransactionAuxiliaryData::None,
    )
}

#[test]
fn nested_multiple_withdrawals_preserve_order_and_height() {
    let sender = AccountAddress::from_hex_literal("0x123").unwrap();
    let before = state(sender, 7);
    let after = state(sender, 9);
    let actual = output(vec![
        event(sender, 7, 4, [1; 32]),
        event(sender, 8, 6, [2; 32]),
    ]);
    let mut outbox = WithdrawalOutbox::new([3; 32], 2, 11);
    outbox.observe(&before, &after, &actual, 100, 90).unwrap();
    assert_eq!(outbox.amount(), 10);
    assert_eq!(outbox.leaves().len(), 2);
    assert_eq!(
        (outbox.leaves()[0].height, outbox.leaves()[0].index),
        (11, 0)
    );
    assert_eq!(
        (outbox.leaves()[1].height, outbox.leaves()[1].index),
        (11, 1)
    );
    assert_ne!(outbox.leaves()[0].intent, outbox.leaves()[1].intent);
}

#[test]
fn nonce_and_supply_failures_never_partially_append() {
    let sender = AccountAddress::from_hex_literal("0x123").unwrap();
    let before = state(sender, 7);
    let after = state(sender, 9);
    let mut outbox = WithdrawalOutbox::new([3; 32], 2, 11);
    for actual in [
        output(vec![
            event(sender, 7, 4, [1; 32]),
            event(sender, 9, 6, [2; 32]),
        ]),
        output(vec![
            event(sender, 7, 4, [1; 32]),
            event(sender, 8, 6, [0; 32]),
        ]),
    ] {
        assert!(outbox.observe(&before, &after, &actual, 100, 90).is_err());
        assert!(outbox.leaves().is_empty());
        assert_eq!(outbox.amount(), 0);
    }
    let actual = output(vec![
        event(sender, 7, 4, [1; 32]),
        event(sender, 8, 6, [2; 32]),
    ]);
    assert!(outbox.observe(&before, &after, &actual, 100, 89).is_err());
    assert!(outbox
        .observe(&before, &state(sender, 8), &actual, 100, 90)
        .is_err());
    assert!(outbox.leaves().is_empty());
    assert_eq!(outbox.amount(), 0);
}

#[test]
fn kept_failures_cannot_emit_withdrawals_or_burn_supply() {
    let sender = AccountAddress::from_hex_literal("0x123").unwrap();
    let before = state(sender, 7);
    let mut outbox = WithdrawalOutbox::new([3; 32], 2, 11);
    let failed = |events| {
        TransactionOutput::new(
            Default::default(),
            events,
            5,
            TransactionStatus::Keep(ExecutionStatus::OutOfGas),
            TransactionAuxiliaryData::None,
        )
    };
    assert!(outbox
        .observe(&before, &before, &failed(vec![]), 100, 100)
        .is_ok());
    assert!(outbox
        .observe(&before, &before, &failed(vec![]), 100, 99)
        .is_err());
    assert!(outbox
        .observe(
            &before,
            &state(sender, 8),
            &failed(vec![event(sender, 7, 4, [1; 32])]),
            100,
            96
        )
        .is_err());
    assert!(outbox.leaves().is_empty());
    assert_eq!(outbox.amount(), 0);
}

fn raw_event(data: Vec<u8>) -> ContractEvent {
    ContractEvent::new_v2(
        "0x1::tao_withdraw::WithdrawalRequested".parse().unwrap(),
        data,
    )
    .unwrap()
}
fn canonical(sender: AccountAddress, nonce: u64, amount: u64, beneficiary: &[u8]) -> Vec<u8> {
    bcs::to_bytes(&(sender, nonce, amount, beneficiary.to_vec())).unwrap()
}

#[test]
fn noncanonical_or_wrong_form_events_are_rejected_without_effect() {
    let sender = AccountAddress::from_hex_literal("0x123").unwrap();
    let before = state(sender, 7);
    let after = state(sender, 8);
    let good = canonical(sender, 7, 4, &[1; 32]);
    let mut trailing = good.clone();
    trailing.push(0);
    let mut non_minimal = Vec::new();
    non_minimal.extend(bcs::to_bytes(&(sender, 7u64, 4u64)).unwrap());
    non_minimal.extend([0xa0, 0x00]);
    non_minimal.extend([1u8; 32]);
    let v1 = ContractEvent::new_v1(
        EventKey::new(0, sender),
        0,
        "0x1::tao_withdraw::WithdrawalRequested".parse().unwrap(),
        good.clone(),
    )
    .unwrap();
    let mut outbox = WithdrawalOutbox::new([3; 32], 2, 11);
    for (name, actual) in [
        ("v1 keyed event", output(vec![v1])),
        ("trailing byte", output(vec![raw_event(trailing)])),
        ("non-minimal ULEB", output(vec![raw_event(non_minimal)])),
        (
            "zero amount",
            output(vec![raw_event(canonical(sender, 7, 0, &[1; 32]))]),
        ),
        (
            "31-byte beneficiary",
            output(vec![raw_event(canonical(sender, 7, 4, &[1; 31]))]),
        ),
        (
            "33-byte beneficiary",
            output(vec![raw_event(canonical(sender, 7, 4, &[1; 33]))]),
        ),
        (
            "zero beneficiary",
            output(vec![raw_event(canonical(sender, 7, 4, &[0; 32]))]),
        ),
        (
            "truncated",
            output(vec![raw_event(good[..good.len() - 1].to_vec())]),
        ),
    ] {
        assert!(
            outbox.observe(&before, &after, &actual, 100, 96).is_err(),
            "{name}"
        );
        assert!(outbox.leaves().is_empty(), "{name}");
        assert_eq!(outbox.amount(), 0, "{name}");
    }
    outbox
        .observe(&before, &after, &output(vec![raw_event(good)]), 100, 96)
        .unwrap();
    assert_eq!(outbox.leaves().len(), 1);
}

#[test]
fn duplicate_sender_nonce_is_rejected() {
    let sender = AccountAddress::from_hex_literal("0x123").unwrap();
    let before = state(sender, 7);
    let after = state(sender, 9);
    let mut outbox = WithdrawalOutbox::new([3; 32], 2, 11);
    let duplicate = output(vec![
        event(sender, 7, 4, [1; 32]),
        event(sender, 7, 4, [1; 32]),
    ]);
    assert!(outbox
        .observe(&before, &after, &duplicate, 100, 92)
        .is_err());
    assert!(outbox.leaves().is_empty());
    assert_eq!(outbox.amount(), 0);
}

#[test]
fn unrelated_event_types_are_ignored_even_when_malformed() {
    let sender = AccountAddress::from_hex_literal("0x123").unwrap();
    let before = state(sender, 7);
    let after = state(sender, 8);
    let unrelated = ContractEvent::new_v2(
        "0x1::tao_withdraw::SomethingElse".parse().unwrap(),
        vec![255, 255, 255],
    )
    .unwrap();
    let keyed = ContractEvent::new_v1(
        EventKey::new(0, sender),
        0,
        "0x1::coin::DepositEvent".parse().unwrap(),
        vec![1],
    )
    .unwrap();
    let mut outbox = WithdrawalOutbox::new([3; 32], 2, 11);
    outbox
        .observe(
            &before,
            &after,
            &output(vec![unrelated, event(sender, 7, 4, [1; 32]), keyed]),
            100,
            96,
        )
        .unwrap();
    assert_eq!(outbox.leaves().len(), 1);
    assert_eq!(outbox.amount(), 4);
}
