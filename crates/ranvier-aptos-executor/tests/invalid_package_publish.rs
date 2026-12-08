// SPDX-License-Identifier: AGPL-3.0-or-later

use aptos_framework::natives::code::{ModuleMetadata, PackageMetadata, UpgradePolicy};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    state_store::{state_key::StateKey, TStateView},
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
};
use move_binary_format::file_format::{basic_test_module, Bytecode, CompiledModule};
use move_core_types::{identifier::Identifier, vm_status::StatusCode};
use ranvier_aptos_executor::{
    wire::general_user_output::check_user_output, AptosExecutor, ExecutionSettings,
};
use ranvier_core::Mode;

fn publish(
    module_bytes: Vec<u8>,
    sender: &Account,
    state: &InMemoryStateStore,
) -> aptos_types::transaction::TransactionOutput {
    let metadata = PackageMetadata {
        name: "InvalidPackage".to_owned(),
        upgrade_policy: UpgradePolicy::compat(),
        upgrade_number: 0,
        source_digest: String::new(),
        manifest: vec![],
        modules: vec![ModuleMetadata {
            name: "invalid_module".to_owned(),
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
            bcs::to_bytes(&vec![module_bytes]).unwrap(),
        ],
    );
    let txn = sender
        .transaction()
        .sequence_number(0)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(entry)
        .sign();
    let mut outputs = AptosExecutor::new(ExecutionSettings::default())
        .unwrap()
        .execute(state, vec![txn], Mode::SequentialOnly)
        .unwrap();
    assert_eq!(outputs.len(), 1);
    outputs.remove(0)
}

fn assert_invalid_publish(
    make_bytes: impl FnOnce(&Account) -> Vec<u8>,
    expected: impl FnOnce(StatusCode),
) {
    let state = InMemoryStateStore::from_head_genesis();
    let sender = Account::new();
    state
        .store_and_fund_account(sender.clone(), 1_000_000_000, 0)
        .unwrap();
    let module_bytes = make_bytes(&sender);
    let name = Identifier::new("invalid_module").unwrap();
    let module_key = StateKey::module(sender.address(), name.as_ident_str());
    assert!(state.get_state_value(&module_key).unwrap().is_none());
    let output = publish(module_bytes, &sender, &state);
    match output.status() {
        TransactionStatus::Keep(ExecutionStatus::MiscellaneousError(Some(code))) => expected(*code),
        status => panic!("expected kept miscellaneous error, got {status:?}"),
    }
    assert!(output.gas_used() > 0);
    assert!(!output
        .write_set()
        .write_op_iter()
        .any(|(key, _)| key == &module_key));
    state.apply_write_set(output.write_set()).unwrap();
    assert!(state.get_state_value(&module_key).unwrap().is_none());
}

fn module_bytes(sender: &Account, code: Vec<Bytecode>) -> Vec<u8> {
    let mut module = basic_test_module();
    module.address_identifiers[0] = *sender.address();
    module.identifiers[0] = Identifier::new("invalid_module").unwrap();
    module.function_defs[0].code.as_mut().unwrap().code = code;
    let mut bytes = vec![];
    module.serialize_for_version(Some(6), &mut bytes).unwrap();
    CompiledModule::deserialize(&bytes).unwrap();
    bytes
}

#[test]
fn valid_module_publish_succeeds() {
    let state = InMemoryStateStore::from_head_genesis();
    let sender = Account::new();
    state
        .store_and_fund_account(sender.clone(), 1_000_000_000, 0)
        .unwrap();
    let name = Identifier::new("invalid_module").unwrap();
    let module_key = StateKey::module(sender.address(), name.as_ident_str());
    assert!(state.get_state_value(&module_key).unwrap().is_none());
    let output = publish(module_bytes(&sender, vec![Bytecode::Ret]), &sender, &state);
    assert_eq!(
        output.status(),
        &TransactionStatus::Keep(ExecutionStatus::Success)
    );
    assert!(output.gas_used() > 0);
    assert!(output
        .write_set()
        .write_op_iter()
        .any(|(key, op)| key == &module_key && op.bytes().is_some()));
    check_user_output(&state, &output, &[]).expect("ordinary publication output");
    assert!(check_user_output(&state, &output, &[*sender.address()]).is_err());
    state.apply_write_set(output.write_set()).unwrap();
    assert!(state.get_state_value(&module_key).unwrap().is_some());
}

#[test]
fn invalid_module_verification_is_kept_and_charged() {
    assert_invalid_publish(
        // Leave a value on the stack in a function with no return values.
        |sender| module_bytes(sender, vec![Bytecode::LdU64(1), Bytecode::Ret]),
        |code| assert_eq!(code, StatusCode::POSITIVE_STACK_SIZE_AT_BLOCK_END),
    );
}

#[test]
fn malformed_module_is_kept_and_charged() {
    assert_invalid_publish(
        |_| vec![0xff],
        |code| {
            assert_eq!(code, StatusCode::CODE_DESERIALIZATION_ERROR);
        },
    );
}
