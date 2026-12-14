// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cold versus diagnostic assumed-parent execution after real publication.
//!
//! The parent state is produced by the cold executor (publish, then upgrade).
//! A sparse witness of that parent is captured from the same executor. These
//! are correctness tests of the diagnostic mode only. They do not provide
//! authenticated per-attempt publication receipts or any trust in a parent.
use crate::{
    authenticated_state::WitnessState,
    sparse_openings::{export, CaptureLimits, RecordingView},
    state_commitment, AptosExecutor, ExecutionSettings, StateSnapshot,
};
use aptos_framework::natives::code::{ModuleMetadata, PackageMetadata, UpgradePolicy};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    on_chain_config::{Features, GasScheduleV2, OnChainConfig},
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{
        EntryFunction, ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus,
    },
};
use move_binary_format::file_format::{basic_test_module, Bytecode};
use move_core_types::{identifier::Identifier, language_storage::ModuleId};
use ranvier_core::Mode;

const MODULE: &str = "assumed_fixture";
const LIMITS: CaptureLimits = CaptureLimits {
    max_rows: 4096,
    max_bytes: 8 * 1024 * 1024,
};

struct View(StateSnapshot);
impl TStateView for View {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.0.get(key).cloned().map(|v| (0, v)),
        ))
    }
}

fn module_bytes(sender: &Account, upgraded: bool) -> Vec<u8> {
    let mut module = basic_test_module();
    module.address_identifiers[0] = *sender.address();
    module.identifiers[0] = Identifier::new(MODULE).unwrap();
    module.function_defs[0].visibility = move_binary_format::file_format::Visibility::Public;
    module.function_defs[0].is_entry = true;
    if upgraded {
        module.function_defs[0].code.as_mut().unwrap().code =
            vec![Bytecode::LdU64(9), Bytecode::Pop, Bytecode::Ret];
    }
    let mut bytes = vec![];
    module.serialize(&mut bytes).unwrap();
    bytes
}

fn publish(sender: &Account, seq: u64, bytes: Vec<u8>) -> SignedTransaction {
    let metadata = PackageMetadata {
        name: MODULE.to_owned(),
        upgrade_policy: UpgradePolicy::compat(),
        upgrade_number: 0,
        source_digest: String::new(),
        manifest: vec![],
        modules: vec![ModuleMetadata {
            name: MODULE.to_owned(),
            source: vec![],
            source_map: vec![],
            extension: None,
        }],
        deps: vec![],
        extension: None,
    };
    let entry = EntryFunction::new(
        "0x1::code".parse().unwrap(),
        Identifier::new("publish_package_txn").unwrap(),
        vec![],
        vec![
            bcs::to_bytes(&bcs::to_bytes(&metadata).unwrap()).unwrap(),
            bcs::to_bytes(&vec![bytes]).unwrap(),
        ],
    );
    sender
        .transaction()
        .sequence_number(seq)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(entry)
        .sign()
}

fn call(sender: &Account, seq: u64) -> SignedTransaction {
    let entry = EntryFunction::new(
        ModuleId::new(*sender.address(), Identifier::new(MODULE).unwrap()),
        Identifier::new("foo").unwrap(),
        vec![],
        vec![],
    );
    sender
        .transaction()
        .sequence_number(seq)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(entry)
        .sign()
}

fn executor() -> AptosExecutor {
    AptosExecutor::new(ExecutionSettings::default()).unwrap()
}

fn kept_success(output: &TransactionOutput) -> bool {
    output.status() == &TransactionStatus::Keep(ExecutionStatus::Success)
}

fn writes_module(output: &TransactionOutput, id: &ModuleId) -> bool {
    let key = StateKey::module_id(id);
    output
        .write_set()
        .write_op_iter()
        .any(|(k, op)| k == &key && op.bytes().is_some())
}

/// Execute `txn` once on the full parent through a recording view and export
/// a witness for exactly that read set. Returns the witness bytes, its root
/// and the cold output observed on the full parent.
fn capture(
    snapshot: &StateSnapshot,
    txn: &SignedTransaction,
) -> (Vec<u8>, aptos_crypto::HashValue, TransactionOutput) {
    let view = View(snapshot.clone());
    let root = state_commitment(snapshot).unwrap();
    let recording = RecordingView::new(&view);
    // The diagnostic verifier identity reads these two configs.
    Features::fetch_config(&recording).expect("features");
    GasScheduleV2::fetch_config(&recording).expect("gas schedule");
    let mut outputs = executor()
        .execute(&recording, vec![txn.clone()], Mode::SequentialOnly)
        .unwrap();
    assert_eq!(outputs.len(), 1);
    let output = outputs.remove(0);
    let bytes = export(
        snapshot,
        root,
        recording.accessed_keys().unwrap(),
        std::slice::from_ref(&output),
        LIMITS,
    )
    .unwrap();
    (bytes, root, output)
}

fn witness(bytes: &[u8], root: aptos_crypto::HashValue) -> WitnessState {
    WitnessState::new(root, 0, bytes).unwrap()
}

fn clear_verifier_cache() {
    move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
    let _ = move_vm_runtime::take_verified_module_cache_misses();
}

struct Parent {
    state: InMemoryStateStore,
    publisher: Account,
    id: ModuleId,
}

/// Cold publish at sequence 0 and cold upgrade at sequence 1; both kept.
fn published_parent() -> Parent {
    let state = InMemoryStateStore::from_head_genesis();
    let publisher = Account::new();
    state
        .store_and_fund_account(publisher.clone(), 1_000_000_000, 0)
        .unwrap();
    let id = ModuleId::new(*publisher.address(), Identifier::new(MODULE).unwrap());
    let key = StateKey::module_id(&id);
    for (seq, upgraded) in [(0, false), (1, true)] {
        let output = executor()
            .execute(
                &state,
                vec![publish(&publisher, seq, module_bytes(&publisher, upgraded))],
                Mode::SequentialOnly,
            )
            .unwrap()
            .remove(0);
        assert!(
            kept_success(&output),
            "publish {seq}: {:?}",
            output.status()
        );
        assert!(writes_module(&output, &id), "publish {seq} wrote no module");
        state.apply_write_set(output.write_set()).unwrap();
    }
    let stored = state
        .get_state_value(&key)
        .unwrap()
        .expect("module")
        .bytes()
        .to_vec();
    assert_eq!(
        stored,
        module_bytes(&publisher, true),
        "upgrade did not land"
    );
    assert_ne!(stored, module_bytes(&publisher, false));
    Parent {
        state,
        publisher,
        id,
    }
}

#[test]
fn call_to_cold_published_upgraded_module_matches_assumed_output() {
    let _guard = crate::VERIFIER_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let parent = published_parent();
    let snapshot: StateSnapshot = parent.state.to_btree_map();
    let txn = call(&parent.publisher, 2);

    let direct = executor()
        .execute(&parent.state, vec![txn.clone()], Mode::SequentialOnly)
        .unwrap()
        .remove(0);
    assert!(kept_success(&direct), "{:?}", direct.status());
    assert!(direct.gas_used() > 0);
    assert!(!writes_module(&direct, &parent.id));
    assert!(
        direct.write_set().write_op_iter().next().is_some(),
        "call wrote nothing"
    );

    let (bytes, root, recorded) = capture(&snapshot, &txn);
    assert_eq!(recorded, direct, "recording view changed the cold output");

    let cold_state = witness(&bytes, root);
    let cold = executor()
        .execute(&cold_state, vec![txn.clone()], Mode::SequentialOnly)
        .unwrap()
        .remove(0);
    assert_eq!(
        cold, direct,
        "cold sparse output differs from cold full-state output"
    );

    let assumed_state = witness(&bytes, root);
    assert!(
        assumed_state
            .authenticated_module_rows()
            .iter()
            .any(|(id, _)| id == &parent.id),
        "published module is not an authenticated row"
    );
    let identity = assumed_state.diagnostic_verifier_identity().unwrap();
    clear_verifier_cache();
    let assumed = executor()
        .execute_assuming_verified_parent(&assumed_state, vec![txn], Mode::SequentialOnly, identity)
        .unwrap()
        .remove(0);
    assert!(
        move_vm_runtime::take_verified_module_cache_misses().is_empty(),
        "assumed mode re-verified an authenticated parent module"
    );
    assert_eq!(
        assumed, cold,
        "complete TransactionOutput differs between cold and assumed"
    );
    assert_eq!(
        bcs::to_bytes(&assumed.write_set()).unwrap(),
        bcs::to_bytes(&cold.write_set()).unwrap()
    );
    assert_eq!(assumed.events(), cold.events());
    assert_eq!(assumed.gas_used(), cold.gas_used());
    assert_eq!(
        cold_state.accessed_keys().unwrap(),
        assumed_state.accessed_keys().unwrap()
    );
}

#[test]
fn publication_attempts_stay_rejected_under_assumed_parent() {
    let _guard = crate::VERIFIER_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let parent = published_parent();
    let fresh = Account::new();
    parent
        .state
        .store_and_fund_account(fresh.clone(), 1_000_000_000, 0)
        .unwrap();
    let snapshot: StateSnapshot = parent.state.to_btree_map();
    let fresh_id = ModuleId::new(*fresh.address(), Identifier::new(MODULE).unwrap());
    let cases = [
        // A new module id and a replacement of the already published module.
        (
            "new module",
            publish(&fresh, 0, module_bytes(&fresh, false)),
            fresh_id,
        ),
        (
            "upgrade",
            publish(&parent.publisher, 2, module_bytes(&parent.publisher, false)),
            parent.id.clone(),
        ),
    ];
    for (label, txn, id) in cases {
        let (bytes, root, recorded) = capture(&snapshot, &txn);
        // Control: the cold executor keeps this exact publication and writes the module.
        assert!(kept_success(&recorded), "{label}: {:?}", recorded.status());
        assert!(
            writes_module(&recorded, &id),
            "{label}: cold wrote no module"
        );
        let cold_state = witness(&bytes, root);
        let cold = executor()
            .execute(&cold_state, vec![txn.clone()], Mode::SequentialOnly)
            .unwrap()
            .remove(0);
        assert_eq!(
            cold, recorded,
            "{label}: cold sparse differs from full state"
        );

        let assumed_state = witness(&bytes, root);
        let identity = assumed_state.diagnostic_verifier_identity().unwrap();
        clear_verifier_cache();
        let error = executor()
            .execute_assuming_verified_parent(
                &assumed_state,
                vec![txn],
                Mode::SequentialOnly,
                identity,
            )
            .expect_err(label);
        assert!(
            error
                .to_string()
                .contains("module write in assumed-parent range"),
            "{label}: unexpected rejection: {error}"
        );
    }
}
