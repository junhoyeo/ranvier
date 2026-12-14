//! Checks the v1 offline boundary against native Aptos test genesis.
use aptos_crypto::HashValue;
use aptos_keygen::KeyGen;
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::transaction::{ExecutionStatus, Script, SignedTransaction, TransactionStatus};
use move_binary_format::file_format::{empty_script, Bytecode};
use ranvier_aptos_executor::{
    state_commitment,
    wire::{encode_batch, encode_parent, execute},
    AptosExecutor, ExecutionSettings, APTOS_PIN,
};
use ranvier_core::Mode;
use serde_json::{json, Value};
use std::sync::LazyLock;

// A local fixture version, not a certified ledger version.
const VERSION: u64 = 0;

struct Fixture {
    parent: Vec<u8>,
    root: HashValue,
    chain: u8,
    valid: SignedTransaction,
    invalid: SignedTransaction,
    expected_final_root: HashValue,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let state = InMemoryStateStore::from_head_genesis();
    let account = Account::new_from_seed(&mut KeyGen::from_seed([29; 32]));
    state
        .store_and_fund_account(account.clone(), 1_000_000_000, 0)
        .unwrap();
    let snapshot = state.to_btree_map();
    let root = state_commitment(&snapshot).unwrap();
    let parent = encode_parent(VERSION, snapshot).unwrap();
    let chain = state.get_chain_id().unwrap().id();

    let mut script = empty_script();
    script.code.code = vec![Bytecode::Ret];
    let mut bytecode = vec![];
    script.serialize(&mut bytecode).unwrap();
    let tx = |seq| {
        account
            .transaction()
            .sequence_number(seq)
            .gas_unit_price(100)
            .script(Script::new(bytecode.clone(), vec![], vec![]))
    };
    let valid = tx(0).sign();
    let invalid =
        SignedTransaction::new_signed_transaction(tx(0).raw(), tx(1).sign().authenticator());
    assert!(valid.verify_signature().is_ok());
    assert!(invalid.verify_signature().is_err());

    // Independent oracle: apply the expected valid transaction directly to
    // upstream's genesis store, without decoding the parent or a wire report.
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })
    .unwrap();
    let outputs = vm
        .execute(&state, vec![valid.clone()], Mode::SequentialOnly)
        .unwrap();
    assert_eq!(
        outputs[0].status(),
        &TransactionStatus::Keep(ExecutionStatus::Success)
    );
    state.apply_write_set(outputs[0].write_set()).unwrap();
    let expected_final_root = state_commitment(&state.to_btree_map()).unwrap();
    println!("wire fixture roots: parent={root:x} final={expected_final_root:x}");
    assert_ne!(expected_final_root, root);
    Fixture {
        parent,
        root,
        chain,
        valid,
        invalid,
        expected_final_root,
    }
});

fn rejected(parent: &[u8], batch: &[u8], reason: &str) {
    let err = execute(parent, batch, Mode::SequentialOnly, 1).unwrap_err();
    assert!(format!("{err:#}").contains(reason), "{err:#}");
}

#[test]
fn batch_must_match_parent_version_state_root_and_chain() {
    let f = &*FIXTURE;
    let batch = |version, root, chain| encode_batch(version, root, chain, &[]).unwrap();
    rejected(&f.parent, &batch(VERSION + 1, f.root, f.chain), "version");
    rejected(
        &f.parent,
        &batch(VERSION, HashValue::zero(), f.chain),
        "root",
    );
    rejected(&f.parent, &batch(VERSION, f.root, 1), "non-mainnet");
    rejected(
        &f.parent,
        &batch(VERSION, f.root, f.chain + 1),
        "chain id mismatch",
    );
    assert!(encode_parent(u64::MAX, Default::default()).is_err());
}

#[test]
fn wire_domains_build_pin_and_canonical_encodings_are_required() {
    let f = &*FIXTURE;
    // Construct the published v1 BCS field sequence independently of the
    // production encoder so malformed envelopes can reach each decoder.
    let batch = |pin: &str, signed: Vec<u8>| {
        bcs::to_bytes(&(*b"RVABAT01", pin, f.chain, VERSION, f.root, vec![signed])).unwrap()
    };
    let signed = bcs::to_bytes(&f.valid).unwrap();
    let canonical = batch(APTOS_PIN, signed.clone());
    assert_eq!(
        canonical,
        encode_batch(VERSION, f.root, f.chain, std::slice::from_ref(&f.valid)).unwrap()
    );
    rejected(&canonical, &canonical, "parent v1");
    rejected(&f.parent, &f.parent, "batch v1");
    rejected(&f.parent, &batch("unknown", signed.clone()), "pin mismatch");
    let mut trailing = signed;
    trailing.push(0);
    rejected(&f.parent, &batch(APTOS_PIN, trailing), "transaction 0");
    let mut trailing = canonical.clone();
    trailing.push(0);
    rejected(&f.parent, &trailing, "batch BCS");
    let mut trailing = f.parent.clone();
    trailing.push(0);
    rejected(&trailing, &canonical, "snapshot BCS");
}

#[test]
fn invalid_signature_is_discarded_without_mutating_parent_or_consuming_sequence() {
    let f = &*FIXTURE;
    let run = |txns: &[SignedTransaction]| -> Value {
        let batch = encode_batch(VERSION, f.root, f.chain, txns).unwrap();
        serde_json::from_str(&execute(&f.parent, &batch, Mode::SequentialOnly, 1).unwrap()).unwrap()
    };
    let invalid = run(std::slice::from_ref(&f.invalid));
    assert_eq!(invalid["statuses"], json!(["discard:INVALID_SIGNATURE"]));
    assert_eq!(invalid["parent_state_root"], format!("{:x}", f.root));
    assert_eq!(invalid["final_state_root"], invalid["parent_state_root"]);
    let mixed = run(&[f.invalid.clone(), f.valid.clone()]);
    assert_eq!(
        mixed["statuses"],
        json!(["discard:INVALID_SIGNATURE", "success"])
    );
    assert_eq!(
        mixed["final_state_root"],
        format!("{:x}", f.expected_final_root)
    );
}

#[test]
fn head_bound_execution_uses_the_expected_legacy_parent() {
    use ranvier_aptos_executor::wire::{execute_native_for_head, ExpectedParent};

    let f = &*FIXTURE;
    let batch = encode_batch(VERSION, f.root, f.chain, std::slice::from_ref(&f.valid)).unwrap();
    let root = format!("{:x}", f.root);
    let parent = ExpectedParent {
        version: VERSION,
        state_root: &root,
        chain_id: f.chain,
    };
    let execute = |p: &ExpectedParent<'_>| {
        execute_native_for_head(
            &f.parent,
            &batch,
            "ranvier-local-ledger-v1",
            p,
            Mode::SequentialOnly,
            1,
        )
    };
    let out = execute(&parent).unwrap();
    assert_eq!(out.final_root, format!("{:x}", f.expected_final_root));

    let next = ExpectedParent {
        version: VERSION + out.kept,
        state_root: &out.final_root,
        ..parent
    };
    assert!(execute(&next).is_err());
}

#[test]
fn untimed_serial_transition_matches_native_for_success_abort_and_rejection() {
    use ranvier_aptos_executor::wire::{execute_native, execute_serial_transition};
    let f = &*FIXTURE;
    let account = Account::new_from_seed(&mut KeyGen::from_seed([29; 32]));
    let mut script = empty_script();
    script.code.code = vec![Bytecode::LdU64(42), Bytecode::Abort];
    let mut bytecode = vec![];
    script.serialize(&mut bytecode).unwrap();
    let abort = account
        .transaction()
        .sequence_number(0)
        .gas_unit_price(100)
        .script(Script::new(bytecode, vec![], vec![]))
        .sign();
    for txn in [f.valid.clone(), abort] {
        let batch = encode_batch(VERSION, f.root, f.chain, &[txn]).unwrap();
        let serial = execute_serial_transition(&f.parent, &batch).unwrap();
        let native = execute_native(&f.parent, &batch, Mode::SequentialOnly, 1).unwrap();
        assert_eq!(serial.outputs_bcs, native.outputs_bcs);
        assert_eq!(serial.final_root, native.final_root);
        assert_eq!(serial.outputs_digest, native.outputs_digest);
        let outputs: Vec<aptos_types::transaction::TransactionOutput> =
            bcs::from_bytes(&serial.outputs_bcs).unwrap();
        assert!(matches!(outputs[0].status(), TransactionStatus::Keep(_)));
    }
    let bad = encode_batch(VERSION + 1, f.root, f.chain, std::slice::from_ref(&f.valid)).unwrap();
    let serial_error = format!(
        "{:#}",
        execute_serial_transition(&f.parent, &bad).err().unwrap()
    );
    let native_error = format!(
        "{:#}",
        execute_native(&f.parent, &bad, Mode::SequentialOnly, 1)
            .err()
            .unwrap()
    );
    assert_eq!(serial_error, native_error);
}
