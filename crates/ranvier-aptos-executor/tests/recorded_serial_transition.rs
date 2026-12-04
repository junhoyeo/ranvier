//! Opt-in replay of an independently recorded branded signed-payment corpus.
use aptos_types::transaction::{ExecutionStatus, TransactionOutput, TransactionStatus};
use ranvier_aptos_executor::wire::{
    decode_snapshot, execute_native, execute_serial_fixture_payment, execute_serial_transition,
};
use ranvier_core::Mode;
use std::{fs, path::PathBuf};

#[test]
#[ignore = "requires the recorded corpus path in RANVIER_SIGNED_CORPUS"]
fn branded_success_and_kept_abort_match_recorded_outputs() {
    let root = PathBuf::from(std::env::var_os("RANVIER_SIGNED_CORPUS").unwrap());
    for (name, parent) in [
        ("success", root.join("parent.bcs")),
        ("abort", root.join("split/success.post.bcs")),
    ] {
        let read = |path: PathBuf| fs::read(path).unwrap();
        let parent = read(parent);
        let batch = read(root.join(format!("split/{name}.bcs")));
        let expected = read(root.join(format!("split/{name}.outputs.bcs")));
        let post = read(root.join(format!("split/{name}.post.bcs")));
        let serial = execute_serial_transition(&parent, &batch).unwrap();
        let native = execute_native(&parent, &batch, Mode::SequentialOnly, 1).unwrap();
        let restricted = execute_serial_fixture_payment(&parent, &batch).unwrap();
        assert_eq!(restricted.outputs_bcs, expected);
        assert_eq!(restricted.final_root, serial.final_root);
        assert_eq!(serial.outputs_bcs, expected);
        assert_eq!(serial.outputs_bcs, native.outputs_bcs);
        assert_eq!(serial.final_root, decode_snapshot(&post).unwrap().root);
        assert_eq!(serial.final_root, native.final_root);
        let outputs: Vec<TransactionOutput> = bcs::from_bytes(&serial.outputs_bcs).unwrap();
        assert_eq!(outputs.len(), 1);
        match (name, outputs[0].status()) {
            ("success", TransactionStatus::Keep(ExecutionStatus::Success)) => (),
            ("abort", TransactionStatus::Keep(ExecutionStatus::MoveAbort { .. })) => (),
            _ => panic!("unexpected status for {name}"),
        }
        let mut bad = batch.clone();
        bad.push(0);
        let serial_error = format!(
            "{:#}",
            execute_serial_transition(&parent, &bad).err().unwrap()
        );
        let native_error = format!(
            "{:#}",
            execute_native(&parent, &bad, Mode::SequentialOnly, 1)
                .err()
                .unwrap()
        );
        assert_eq!(serial_error, native_error);
    }
}

#[test]
#[ignore = "requires the recorded corpus path in RANVIER_SIGNED_CORPUS"]
fn fixture_admission_rejects_other_authenticators_before_execution() {
    use aptos_crypto::HashValue;
    use aptos_types::transaction::{authenticator::TransactionAuthenticator, SignedTransaction};
    let root = PathBuf::from(std::env::var_os("RANVIER_SIGNED_CORPUS").unwrap());
    let parent = fs::read(root.join("parent.bcs")).unwrap();
    let batch = fs::read(root.join("split/success.bcs")).unwrap();
    let (tag, identity, chain, version, root_hash, txs): (
        [u8; 8],
        String,
        u8,
        u64,
        HashValue,
        Vec<Vec<u8>>,
    ) = bcs::from_bytes(&batch).unwrap();
    let tx: SignedTransaction = bcs::from_bytes(&txs[0]).unwrap();
    let TransactionAuthenticator::FeePayer { sender, .. } = tx.authenticator() else {
        panic!("fixture is not fee payer")
    };
    let other = SignedTransaction::new_single_sender(tx.into_raw_transaction(), sender);
    let altered = bcs::to_bytes(&(
        tag,
        &identity,
        chain,
        version,
        root_hash,
        vec![bcs::to_bytes(&other).unwrap()],
    ))
    .unwrap();
    let error = format!(
        "{:#}",
        execute_serial_fixture_payment(&parent, &altered)
            .err()
            .unwrap()
    );
    assert!(error.contains("requires Ed25519 fee payer"), "{error}");
    let mixed = bcs::to_bytes(&(
        tag,
        &identity,
        chain,
        version,
        root_hash,
        vec![txs[0].clone(), bcs::to_bytes(&other).unwrap()],
    ))
    .unwrap();
    let error = format!(
        "{:#}",
        execute_serial_fixture_payment(&parent, &mixed)
            .err()
            .unwrap()
    );
    assert!(error.contains("requires Ed25519 fee payer"), "{error}");
    // The unrestricted native path still processes the same authenticator.
    assert!(execute_native(&parent, &altered, Mode::SequentialOnly, 1).is_ok());

    let original: SignedTransaction = bcs::from_bytes(&txs[0]).unwrap();
    let TransactionAuthenticator::FeePayer {
        sender,
        secondary_signer_addresses,
        secondary_signers,
        fee_payer_address,
        fee_payer_signer,
    } = original.authenticator()
    else {
        unreachable!()
    };
    let bad_signature = SignedTransaction::new_fee_payer(
        original.into_raw_transaction(),
        fee_payer_signer,
        secondary_signer_addresses,
        secondary_signers,
        fee_payer_address,
        sender,
    );
    let altered = bcs::to_bytes(&(
        tag,
        &identity,
        chain,
        version,
        root_hash,
        vec![bcs::to_bytes(&bad_signature).unwrap()],
    ))
    .unwrap();
    let restricted = execute_serial_fixture_payment(&parent, &altered).unwrap();
    let native = execute_native(&parent, &altered, Mode::SequentialOnly, 1).unwrap();
    assert_eq!(restricted.outputs_bcs, native.outputs_bcs);
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&restricted.outputs_bcs).unwrap();
    assert!(matches!(outputs[0].status(), TransactionStatus::Discard(_)));

    // The payment name is checked before executing the stale signed payload.
    use aptos_types::transaction::{EntryFunction, RawTransaction, TransactionPayload};
    use move_core_types::identifier::Identifier;
    let original: SignedTransaction = bcs::from_bytes(&txs[0]).unwrap();
    let TransactionPayload::EntryFunction(entry) = original.payload() else {
        unreachable!()
    };
    let wrong_entry = EntryFunction::new(
        entry.module().clone(),
        Identifier::new("payment_state").unwrap(),
        entry.ty_args().to_vec(),
        entry.args().to_vec(),
    );
    let raw = RawTransaction::new_entry_function(
        original.sender(),
        original.sequence_number(),
        wrong_entry,
        original.max_gas_amount(),
        original.gas_unit_price(),
        original.expiration_timestamp_secs(),
        original.chain_id(),
    );
    let wrong = SignedTransaction::new_signed_transaction(raw, original.authenticator());
    let altered = bcs::to_bytes(&(
        tag,
        &identity,
        chain,
        version,
        root_hash,
        vec![bcs::to_bytes(&wrong).unwrap()],
    ))
    .unwrap();
    let error = format!(
        "{:#}",
        execute_serial_fixture_payment(&parent, &altered)
            .err()
            .unwrap()
    );
    assert!(
        error.contains("unsupported fixture payment entry"),
        "{error}"
    );

    // Recompute the claimed parent root after changing the non-framework module;
    // admission must reject the actual module, not merely a stale batch root.
    use aptos_types::state_store::{state_key::StateKey, state_value::StateValue};
    use move_core_types::{account_address::AccountAddress, ident_str};
    use ranvier_aptos_executor::{
        state_commitment,
        wire::{encode_parent, encode_test_tao_batch},
        StateSnapshot,
    };
    let (_, parent_version, mut state): ([u8; 8], u64, StateSnapshot) =
        bcs::from_bytes(&parent).unwrap();
    let address: AccountAddress = "0xa11ce".parse().unwrap();
    let key = StateKey::module(&address, ident_str!("fixture_alpha"));
    let mut module_bytes = state[&key].bytes().to_vec();
    module_bytes.push(0);
    state.insert(key, StateValue::new_legacy(module_bytes.into()));
    let changed_root = state_commitment(&state).unwrap();
    let changed_parent = encode_parent(parent_version, state).unwrap();
    let spec = decode_snapshot(&changed_parent).unwrap().test_tao.unwrap();
    let tx: SignedTransaction = bcs::from_bytes(&txs[0]).unwrap();
    let changed_batch = encode_test_tao_batch(&spec, parent_version, changed_root, &[tx]).unwrap();
    let error = format!(
        "{:#}",
        execute_serial_fixture_payment(&changed_parent, &changed_batch)
            .err()
            .unwrap()
    );
    assert!(
        error.contains("fixture payment module hash mismatch"),
        "{error}"
    );
}
