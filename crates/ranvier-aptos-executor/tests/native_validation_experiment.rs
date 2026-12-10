// SPDX-License-Identifier: AGPL-3.0-or-later
//! Differential checks for the experimental prologue/epilogue overlay.
//! Run with the overlay patched into aptos-vm and RANVIER_CHAIN184_BATCH_DIR
//! pointing at an independently captured Move reference fixture.
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    transaction::{SignedTransaction, TransactionStatus},
    vm_status::StatusCode,
};
use ranvier_aptos_executor::{state_commitment, AptosExecutor, ExecutionSettings, StateSnapshot};
use ranvier_core::Mode;
use std::{
    env, fs,
    path::{Path, PathBuf},
};

#[derive(serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

fn read_fixture(dir: &Path, name: &str) -> Vec<u8> {
    let path = dir.join(name);
    fs::read(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
}

fn fixture() -> (PathBuf, Parent, Vec<SignedTransaction>) {
    let dir = PathBuf::from(
        env::var_os("RANVIER_CHAIN184_BATCH_DIR").expect("select a retained reference fixture"),
    );
    let parent: Parent = bcs::from_bytes(&read_fixture(&dir, "parent.bcs")).unwrap();
    assert_eq!(parent.tag, *b"RVAPAR01");
    let txns: Vec<SignedTransaction> =
        bcs::from_bytes(&read_fixture(&dir, "transactions.bcs")).unwrap();
    assert!(!txns.is_empty());
    (dir, parent, txns)
}

fn executor() -> AptosExecutor {
    AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 2,
        ..ExecutionSettings::default()
    })
    .unwrap()
}

#[test]
#[ignore = "requires research VM overlay and a retained reference fixture"]
fn outputs_and_poststate_match_move_reference_in_both_modes() {
    let (dir, parent, txns) = fixture();
    let state = InMemoryStateStore::new_with_state_values(parent.values);
    let count = txns.len();
    let outputs = executor()
        .execute(&state, txns, Mode::BothComparison)
        .unwrap();
    // Includes statuses, gas, fee events, resource-group writes, sequence
    // changes, kept aborts and withdrawals present in the selected fixture.
    assert_eq!(
        bcs::to_bytes(&outputs).unwrap(),
        read_fixture(&dir, "outputs.bcs")
    );
    for output in outputs {
        state.apply_write_set(output.write_set()).unwrap();
    }
    let expected: Parent = bcs::from_bytes(&read_fixture(&dir, "poststate.bcs")).unwrap();
    assert_eq!(expected.tag, *b"RVAPAR01");
    assert_eq!(expected.version, parent.version + count as u64);
    assert_eq!(
        state_commitment(&state.to_btree_map()).unwrap(),
        state_commitment(&expected.values).unwrap()
    );
}

#[test]
#[ignore = "requires research VM overlay and a retained reference fixture"]
fn vm_prologue_rejects_replayed_and_future_sequences() {
    let (dir, parent, txns) = fixture();
    let state = InMemoryStateStore::new_with_state_values(parent.values);
    let executor = executor();
    // Use the VM directly: the batch admission layer also checks sequences,
    // which would hide a missing sequence check in the native prologue.
    let outputs = executor
        .execute(
            &state,
            vec![txns[0].clone(), txns[0].clone()],
            Mode::BothComparison,
        )
        .unwrap();
    let reference: Vec<aptos_types::transaction::TransactionOutput> =
        bcs::from_bytes(&read_fixture(&dir, "outputs.bcs")).unwrap();
    assert_eq!(outputs[0], reference[0]);
    assert_eq!(
        outputs[1].status(),
        &TransactionStatus::Discard(StatusCode::SEQUENCE_NUMBER_TOO_OLD)
    );
    assert!(outputs[1].write_set().is_empty());
    assert!(outputs[1].events().is_empty());
    assert_eq!(outputs[1].gas_used(), 0);
    // The withdrawal fixture uses another sender; only a later transaction
    // by the first sender is a future-sequence probe against this parent.
    if let Some(later) = txns.iter().skip(1).find(|tx| {
        tx.sender() == txns[0].sender() && tx.sequence_number() > txns[0].sequence_number()
    }) {
        let future = executor
            .execute(&state, vec![later.clone()], Mode::BothComparison)
            .unwrap();
        assert_eq!(
            future[0].status(),
            &TransactionStatus::Discard(StatusCode::SEQUENCE_NUMBER_TOO_NEW)
        );
        assert!(future[0].write_set().is_empty());
        assert!(future[0].events().is_empty());
        assert_eq!(future[0].gas_used(), 0);
    }
}
