// SPDX-License-Identifier: AGPL-3.0-or-later
use aptos_keygen::KeyGen;
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::transaction::{ExecutionStatus, Script, TransactionStatus};
use move_binary_format::file_format::{empty_script, Bytecode};
use ranvier_aptos_executor::{
    archive_replay::{replay, Checkpoint, Record},
    state_commitment,
    wire::{encode_batch, encode_parent},
    AptosExecutor, ExecutionSettings,
};
use ranvier_core::{sha256::sha256, Mode};

#[test]
fn real_serial_replay_checks_every_checkpoint_and_record() {
    let state = InMemoryStateStore::from_head_genesis();
    let account = Account::new_from_seed(&mut KeyGen::from_seed([29; 32]));
    state
        .store_and_fund_account(account.clone(), 1_000_000_000, 0)
        .unwrap();
    let initial = state.to_btree_map();
    let root = state_commitment(&initial).unwrap();
    let snapshot = encode_parent(0, initial).unwrap();
    let chain = state.get_chain_id().unwrap().id();
    let anchor = Checkpoint {
        root: format!("{root:x}"),
        version: 0,
        chain_id: chain,
    };
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })
    .unwrap();
    let mut script = empty_script();
    script.code.code = vec![Bytecode::Ret];
    let mut bytecode = vec![];
    script.serialize(&mut bytecode).unwrap();
    let invalid = aptos_types::transaction::SignedTransaction::new_signed_transaction(
        account
            .transaction()
            .sequence_number(0)
            .gas_unit_price(100)
            .script(Script::new(bytecode.clone(), vec![], vec![]))
            .raw(),
        account
            .transaction()
            .sequence_number(1)
            .gas_unit_price(100)
            .script(Script::new(bytecode.clone(), vec![], vec![]))
            .sign()
            .authenticator(),
    );
    let invalid_batch = encode_batch(0, root, chain, &[invalid]).unwrap();
    let invalid_record = Record {
        batch_sha256: sha256(&invalid_batch),
        batch: invalid_batch,
        outputs_sha3: String::new(),
        post_root: String::new(),
        post_version: 0,
    };
    let error = replay(&snapshot, &anchor, &[invalid_record]).err().unwrap();
    assert!(format!("{error:#}").contains("discarded transaction"));
    let mut records = Vec::new();
    for version in 0..3 {
        let mut code = bytecode.clone();
        if version == 1 {
            let mut abort = empty_script();
            abort.code.code = vec![Bytecode::LdU64(42), Bytecode::Abort];
            code.clear();
            abort.serialize(&mut code).unwrap();
        }
        let tx = account
            .transaction()
            .sequence_number(version)
            .gas_unit_price(100)
            .script(Script::new(code, vec![], vec![]))
            .sign();
        let parent_root = state_commitment(&state.to_btree_map()).unwrap();
        let batch = encode_batch(version, parent_root, chain, std::slice::from_ref(&tx)).unwrap();
        let outputs = vm.execute(&state, vec![tx], Mode::SequentialOnly).unwrap();
        if version == 1 {
            assert!(matches!(
                outputs[0].status(),
                TransactionStatus::Keep(ExecutionStatus::MoveAbort { .. })
            ));
        } else {
            assert_eq!(
                outputs[0].status(),
                &TransactionStatus::Keep(ExecutionStatus::Success)
            );
        }
        state.apply_write_set(outputs[0].write_set()).unwrap();
        records.push(Record {
            batch_sha256: sha256(&batch),
            batch,
            outputs_sha3: format!(
                "{:x}",
                aptos_crypto::HashValue::sha3_256_of(&bcs::to_bytes(&outputs).unwrap())
            ),
            post_root: format!("{:x}", state_commitment(&state.to_btree_map()).unwrap()),
            post_version: version + 1,
        });
    }
    let result = replay(&snapshot, &anchor, &records).unwrap();
    assert_eq!(result.records_replayed, 3);
    assert_eq!(result.checkpoint.root, records[2].post_root);
    assert_eq!(result.checkpoint.version, 3);
    assert_eq!(
        result.snapshot,
        encode_parent(3, state.to_btree_map()).unwrap()
    );
    assert!(replay(&snapshot, &anchor, &records[1..]).is_err());
    let mut changed = records.clone();
    changed[0].batch[0] ^= 1;
    assert!(replay(&snapshot, &anchor, &changed).is_err());
    let mut changed = records.clone();
    changed[0].post_root = "00".repeat(32);
    assert!(replay(&snapshot, &anchor, &changed).is_err());
    let mut changed = records.clone();
    changed[0].outputs_sha3 = "00".repeat(32);
    assert!(replay(&snapshot, &anchor, &changed).is_err());
    let mut changed = records.clone();
    changed[0].post_version += 1;
    assert!(replay(&snapshot, &anchor, &changed).is_err());
    let mut bad_anchor = anchor.clone();
    bad_anchor.root = "00".repeat(32);
    assert!(replay(&snapshot, &bad_anchor, &records).is_err());
    assert!(replay(&snapshot, &anchor, &[]).is_err());
}
