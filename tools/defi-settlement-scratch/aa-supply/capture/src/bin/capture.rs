//! Local research test; module and synthetic governance signer are not production.
#[path = "support/openings.rs"]
mod openings;
use anyhow::{ensure, Result};
use aptos_crypto::{traits::signing_message, SigningKey};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    function_info::FunctionInfo,
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{
        authenticator::{AASigningData, AccountAuthenticator},
        EntryFunction, ExecutionStatus, RawTransaction, RawTransactionWithData, SignedTransaction,
        TransactionStatus,
    },
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
    vm_status::StatusCode,
};
use ranvier_aptos_executor::{
    authenticated_state::{WitnessRow, WitnessState},
    state_commitment, AptosExecutor, ExecutionSettings,
};
use ranvier_core::Mode;
use serde_json::Value;
use std::{collections::BTreeSet, fs, path::PathBuf, str::FromStr, sync::Mutex};
struct Recording<'a> {
    state: &'a InMemoryStateStore,
    reads: Mutex<BTreeSet<StateKey>>,
}
impl TStateView for Recording<'_> {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.state.next_version()
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        self.state.get_usage()
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        self.reads.lock().unwrap().insert(key.clone());
        self.state.get_state_slot(key)
    }
}
fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let package = PathBuf::from(args.next().unwrap());
    let fixture: Value = serde_json::from_slice(&fs::read(args.next().unwrap())?)?;
    let state = InMemoryStateStore::from_head_genesis();
    let mut features = state.get_features()?;
    features.disable(aptos_types::on_chain_config::FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
    state.set_features(features)?;
    let publisher = Account::new_genesis_account(AccountAddress::from_str("0xcafe")?);
    state.store_and_fund_account(publisher.clone(), 1_000_000_000, 0)?;
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let success = TransactionStatus::Keep(ExecutionStatus::Success);
    let exec = |tx: SignedTransaction| -> Result<_> {
        let mut out = vm.execute(&state, vec![tx], Mode::SequentialOnly)?;
        Ok(out.remove(0))
    };
    let metadata = fs::read(package.join("package-metadata.bcs"))?;
    let modules = vec![fs::read(
        package.join("bytecode_modules/eip712_account.mv"),
    )?];
    let entry = EntryFunction::new(
        "0x1::code".parse::<ModuleId>()?,
        Identifier::new("publish_package_txn")?,
        vec![],
        vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&modules)?],
    );
    let out = exec(
        publisher
            .transaction()
            .sequence_number(0)
            .gas_unit_price(100)
            .entry_function(entry)
            .sign(),
    )?;
    ensure!(out.status() == &success, "publish: {:?}", out.status());
    state.apply_write_set(out.write_set())?;
    let address = |s: &str| AccountAddress::from_str(s).unwrap();
    let mut chain_word = vec![0u8; 32];
    chain_word[0] = 1;
    let init = EntryFunction::new(
        "0xcafe::eip712_account".parse::<ModuleId>()?,
        Identifier::new("initialize")?,
        vec![],
        vec![
            chain_word,
            bcs::to_bytes(&address(
                "0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb",
            ))?,
            bcs::to_bytes(&address("0x100"))?,
            bcs::to_bytes(&address("0x101"))?,
            bcs::to_bytes(&b"USDC".to_vec())?,
            bcs::to_bytes(&6u8)?,
        ],
    );
    let out = exec(
        publisher
            .transaction()
            .sequence_number(1)
            .gas_unit_price(100)
            .entry_function(init)
            .sign(),
    )?;
    ensure!(out.status() == &success, "initialize: {:?}", out.status());
    state.apply_write_set(out.write_set())?;
    let framework = Account::new_genesis_account(AccountAddress::ONE);
    state.store_and_fund_account(framework.clone(), 1_000_000_000, 0)?;
    let registration = EntryFunction::new(
        "0x1::account_abstraction".parse::<ModuleId>()?,
        Identifier::new("register_derivable_authentication_function")?,
        vec![],
        vec![
            bcs::to_bytes(publisher.address())?,
            bcs::to_bytes(&"eip712_account".to_string())?,
            bcs::to_bytes(&"authenticate".to_string())?,
        ],
    );
    let out = exec(
        framework
            .transaction()
            .sequence_number(0)
            .gas_unit_price(100)
            .entry_function(registration)
            .sign(),
    )?;
    ensure!(out.status() == &success, "register: {:?}", out.status());
    state.apply_write_set(out.write_set())?;
    let fi = FunctionInfo::new(
        *publisher.address(),
        "eip712_account".into(),
        "authenticate".into(),
    );
    let raw: RawTransaction = bcs::from_bytes(&unhex(&fixture["aptosRawTransaction"]))?;
    let sender = AccountAddress::from_str(fixture["message"]["account"].as_str().unwrap())?;
    state.store_and_fund_account(Account::new_genesis_account(sender), 1_000_000_000, 0)?;
    let key = unhex(&fixture["abstractPublicKey"]);
    let action = unhex(&fixture["actionBcs"]);
    let sig = unhex(&fixture["signature"]);
    let digest = AASigningData::signing_message_digest(signing_message(&raw)?, fi.clone())?;
    let build = |a: Vec<u8>, s: Vec<u8>| -> Result<SignedTransaction> {
        let mut proof = bcs::to_bytes(&a)?;
        proof.extend(bcs::to_bytes(&s)?);
        Ok(SignedTransaction::new_single_sender(
            raw.clone(),
            AccountAuthenticator::derivable_abstraction(
                fi.clone(),
                digest.clone(),
                proof,
                key.clone(),
            ),
        ))
    };
    let good_tx = build(action.clone(), sig.clone())?;
    let mut bad_sig = sig;
    bad_sig[0] ^= 1;
    let bad_tx = build(action, bad_sig)?;
    let good = exec(good_tx.clone())?;
    ensure!(
        good.status() == &success,
        "golden auth: {:?}",
        good.status()
    );
    let bad = exec(bad_tx.clone())?;
    ensure!(
        bad.status() == &TransactionStatus::Discard(StatusCode::ABORTED),
        "mutated signature was not discarded in AA authentication: {:?}",
        bad.status()
    );
    let dir = PathBuf::from(args.next().expect("new output directory"));
    fs::create_dir(&dir)?;
    let snapshot = state.to_btree_map();
    let root = state_commitment(&snapshot)?;
    let leaves = openings::leaves(&snapshot)?;
    let sparse_vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    fs::write(dir.join("root.bin"), root.as_ref())?;
    for (label, tx, expected) in [("good", &good_tx, &good), ("bad", &bad_tx, &bad)] {
        let recording = Recording {
            state: &state,
            reads: Mutex::new(BTreeSet::new()),
        };
        let observed = sparse_vm.execute(&recording, vec![tx.clone()], Mode::SequentialOnly)?;
        ensure!(
            observed.len() == 1 && &observed[0] == expected,
            "{label}: sparse-mode native output differs"
        );
        let keys = recording.reads.into_inner().unwrap();
        let rows: Vec<WitnessRow> = keys
            .iter()
            .map(|key| openings::opening(&snapshot, &leaves, root, key.clone()))
            .collect::<Result<_>>()?;
        let encoded = bcs::to_bytes(&rows)?;
        let view = WitnessState::new(root, 0, &encoded)?;
        let replay = sparse_vm.execute(&view, vec![tx.clone()], Mode::SequentialOnly)?;
        ensure!(
            replay.len() == 1 && &replay[0] == expected,
            "{label}: authenticated replay differs"
        );
        ensure!(
            view.missing_keys()?.is_empty() && view.accessed_keys()? == keys,
            "{label}: witness access mismatch"
        );
        ensure!(
            WitnessState::new(
                aptos_crypto::HashValue::sha3_256_of(b"wrong-root"),
                0,
                &encoded
            )
            .is_err(),
            "{label}: wrong root accepted"
        );
        fs::write(dir.join(format!("{label}.witness.bcs")), &encoded)?;
        println!(
            "{label}: opened={} present={} absent={} bytes={}",
            rows.len(),
            rows.iter().filter(|r| r.value.is_some()).count(),
            rows.iter().filter(|r| r.value.is_none()).count(),
            encoded.len()
        );
    }
    fs::write(dir.join("good.signed.bcs"), bcs::to_bytes(&good_tx)?)?;
    fs::write(dir.join("good.output.bcs"), bcs::to_bytes(&good)?)?;
    fs::write(dir.join("bad.signed.bcs"), bcs::to_bytes(&bad_tx)?)?;
    fs::write(dir.join("bad.output.bcs"), bcs::to_bytes(&bad)?)?;
    println!(
        "good={:?}; bad={:?}; output={}",
        good.status(),
        bad.status(),
        dir.display()
    );
    Ok(())
}
