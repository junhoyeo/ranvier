// SPDX-License-Identifier: AGPL-3.0-or-later
//! Real-VM publication scenarios checked against `check_user_output`.
//!
//! Every output comes from the cold executor. No scenario relies on a
//! hand-built write set, a mocked verifier, or the diagnostic assumed-parent
//! mode. Warm/verify-once publication coverage is NOT here; it needs #310.

use aptos_framework::natives::code::{ModuleMetadata, PackageMetadata, UpgradePolicy};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    state_store::{state_key::StateKey, TStateView},
    transaction::{
        EntryFunction, ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus,
    },
};
use move_binary_format::file_format::{
    basic_test_module, Bytecode, CodeUnit, FunctionDefinition, FunctionHandle, FunctionHandleIndex,
    IdentifierIndex, ModuleHandleIndex, Signature, SignatureIndex, SignatureToken, Visibility,
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use ranvier_aptos_executor::{
    wire::general_user_output::{check_user_output, ReservedAddressWrite, ReservedKind},
    AptosExecutor, ExecutionSettings,
};
use ranvier_core::Mode;

const MODULE: &str = "policy_fixture";

#[derive(Clone, Copy, PartialEq)]
enum Body {
    Original,
    Upgraded,
    AbortingInit,
}

fn module_bytes(sender: &Account, body: Body) -> Vec<u8> {
    let mut module = basic_test_module();
    module.address_identifiers[0] = *sender.address();
    module.identifiers[0] = Identifier::new(MODULE).unwrap();
    module.function_defs[0].visibility = Visibility::Public;
    module.function_defs[0].is_entry = true;
    if body == Body::Upgraded {
        module.function_defs[0].code.as_mut().unwrap().code =
            vec![Bytecode::LdU64(9), Bytecode::Pop, Bytecode::Ret];
    }
    if body == Body::AbortingInit {
        let name = IdentifierIndex(module.identifiers.len() as u16);
        module
            .identifiers
            .push(Identifier::new("init_module").unwrap());
        let params = SignatureIndex(module.signatures.len() as u16);
        module
            .signatures
            .push(Signature(vec![SignatureToken::Reference(Box::new(
                SignatureToken::Signer,
            ))]));
        let handle = FunctionHandleIndex(module.function_handles.len() as u16);
        module.function_handles.push(FunctionHandle {
            module: ModuleHandleIndex(0),
            name,
            parameters: params,
            return_: SignatureIndex(0),
            type_parameters: vec![],
            access_specifiers: None,
            attributes: vec![],
        });
        module.function_defs.push(FunctionDefinition {
            function: handle,
            visibility: Visibility::Private,
            is_entry: false,
            acquires_global_resources: vec![],
            code: Some(CodeUnit {
                locals: SignatureIndex(0),
                code: vec![Bytecode::LdU64(73), Bytecode::Abort],
            }),
        });
    }
    let mut bytes = vec![];
    module.serialize(&mut bytes).unwrap();
    bytes
}

fn publish_txn(sender: &Account, seq: u64, bytes: Vec<u8>) -> SignedTransaction {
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

fn call_txn(sender: &Account, seq: u64) -> SignedTransaction {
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

fn run_one(state: &InMemoryStateStore, txn: SignedTransaction) -> TransactionOutput {
    let mut outputs = AptosExecutor::new(ExecutionSettings::default())
        .unwrap()
        .execute(state, vec![txn], Mode::SequentialOnly)
        .unwrap();
    assert_eq!(outputs.len(), 1);
    outputs.remove(0)
}

fn funded(address: Option<AccountAddress>, state: &InMemoryStateStore) -> Account {
    let base = Account::new();
    let account = match address {
        None => base,
        Some(address) => Account::new_validator(
            address,
            base.privkey.clone(),
            base.pubkey.as_ed25519().unwrap(),
        ),
    };
    state
        .store_and_fund_account(account.clone(), 1_000_000_000, 0)
        .unwrap();
    account
}

fn module_key(sender: &Account) -> StateKey {
    StateKey::module(
        sender.address(),
        Identifier::new(MODULE).unwrap().as_ident_str(),
    )
}

fn writes_module(output: &TransactionOutput, key: &StateKey) -> bool {
    output
        .write_set()
        .write_op_iter()
        .any(|(k, op)| k == key && op.bytes().is_some())
}

fn kept_success(output: &TransactionOutput) -> bool {
    output.status() == &TransactionStatus::Keep(ExecutionStatus::Success)
}

#[test]
fn ordinary_publish_call_upgrade_pass_the_guard_in_sequence() {
    let state = InMemoryStateStore::from_head_genesis();
    let sender = funded(None, &state);
    let key = module_key(&sender);
    let mut originals = vec![];
    for (seq, txn, expect_module_write) in [
        (
            0,
            publish_txn(&sender, 0, module_bytes(&sender, Body::Original)),
            true,
        ),
        (1, call_txn(&sender, 1), false),
        (
            2,
            publish_txn(&sender, 2, module_bytes(&sender, Body::Upgraded)),
            true,
        ),
        (3, call_txn(&sender, 3), false),
    ] {
        let output = run_one(&state, txn);
        assert!(kept_success(&output), "seq {seq}: {:?}", output.status());
        assert_eq!(
            writes_module(&output, &key),
            expect_module_write,
            "seq {seq}"
        );
        check_user_output(&state, &output, &[]).unwrap_or_else(|e| panic!("seq {seq}: {e}"));
        originals.push(
            state
                .get_state_value(&key)
                .unwrap()
                .map(|v| v.bytes().to_vec()),
        );
        state.apply_write_set(output.write_set()).unwrap();
    }
    // The upgrade replaced the module bytes; the calls left them untouched.
    assert!(originals[0].is_none());
    let final_bytes = state
        .get_state_value(&key)
        .unwrap()
        .unwrap()
        .bytes()
        .to_vec();
    assert_eq!(final_bytes, module_bytes(&sender, Body::Upgraded));
}

#[test]
fn publisher_added_to_spec_reserved_set_is_rejected_for_the_same_real_output() {
    let state = InMemoryStateStore::from_head_genesis();
    let sender = funded(None, &state);
    let output = run_one(
        &state,
        publish_txn(&sender, 0, module_bytes(&sender, Body::Original)),
    );
    assert!(kept_success(&output));
    assert!(writes_module(&output, &module_key(&sender)));
    check_user_output(&state, &output, &[]).expect("ordinary output");
    let error = check_user_output(&state, &output, &[*sender.address()])
        .expect_err("spec-reserved publisher");
    let typed = error
        .downcast_ref::<ReservedAddressWrite>()
        .expect("typed rejection");
    assert_eq!(typed.kind, ReservedKind::Spec);
    assert_eq!(
        typed.module,
        ModuleId::new(*sender.address(), Identifier::new(MODULE).unwrap())
    );
    assert_eq!(error.to_string(), "reserved module write");
    check_user_output(
        &state,
        &output,
        &[AccountAddress::from_hex_literal("0x1234").unwrap()],
    )
    .expect("unrelated reserved address");
}

/// Real VM publication from signers at the protected addresses. The guard, not
/// the VM, is the authority under test, so each case records what the VM did
/// and requires a rejection whenever a module write exists.
#[test]
fn real_publish_from_protected_addresses_is_rejected_by_the_guard() {
    let mut rejected_module_writes = 0;
    for literal in ["0xa11ce", "0xb", "0xf"] {
        let address = AccountAddress::from_hex_literal(literal).unwrap();
        let state = InMemoryStateStore::from_head_genesis();
        let sender = funded(Some(address), &state);
        let output = run_one(
            &state,
            publish_txn(&sender, 0, module_bytes(&sender, Body::Original)),
        );
        let wrote = writes_module(&output, &module_key(&sender));
        let verdict = check_user_output(&state, &output, &[]);
        if wrote {
            assert!(kept_success(&output), "{literal}: {:?}", output.status());
            let error = verdict.expect_err(literal);
            let typed = error
                .downcast_ref::<ReservedAddressWrite>()
                .expect("typed rejection");
            assert_eq!(*typed.module.address(), address, "{literal}");
            let expected = if literal == "0xa11ce" {
                ReservedKind::Ranvier
            } else {
                ReservedKind::Special
            };
            assert_eq!(typed.kind, expected, "{literal}");
            rejected_module_writes += 1;
        } else {
            verdict.unwrap_or_else(|e| panic!("{literal}: no module write yet rejected: {e}"));
        }
    }
    assert!(
        rejected_module_writes > 0,
        "the VM produced no protected-address module write to test"
    );
}

#[test]
fn failed_init_module_writes_no_module_and_same_id_publish_recovers() {
    let state = InMemoryStateStore::from_head_genesis();
    let sender = funded(None, &state);
    let key = module_key(&sender);
    let failed = run_one(
        &state,
        publish_txn(&sender, 0, module_bytes(&sender, Body::AbortingInit)),
    );
    assert!(
        matches!(
            failed.status(),
            TransactionStatus::Keep(ExecutionStatus::MoveAbort { .. })
        ),
        "{:?}",
        failed.status()
    );
    assert!(failed.gas_used() > 0);
    assert!(!writes_module(&failed, &key));
    check_user_output(&state, &failed, &[]).expect("kept failure has no protected write");
    state.apply_write_set(failed.write_set()).unwrap();
    assert!(
        state.get_state_value(&key).unwrap().is_none(),
        "aborted publish left a module"
    );

    let recovered = run_one(
        &state,
        publish_txn(&sender, 1, module_bytes(&sender, Body::Original)),
    );
    assert!(kept_success(&recovered));
    assert!(writes_module(&recovered, &key));
    check_user_output(&state, &recovered, &[]).expect("same-ID recovery");
}

#[test]
fn call_to_unpublished_module_is_kept_failure_without_module_write() {
    let state = InMemoryStateStore::from_head_genesis();
    let sender = funded(None, &state);
    let output = run_one(&state, call_txn(&sender, 0));
    assert!(!kept_success(&output));
    assert!(!writes_module(&output, &module_key(&sender)));
    check_user_output(&state, &output, &[]).expect("no protected write");
}
