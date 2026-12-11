// SOURCE ONLY: unbuilt, untested local measurement fixture; never broadcast.
// Setup must be an externally constructed vector of ordinary signed transactions.
#[path = "support/sparse_openings.rs"]
mod openings;
use anyhow::{bail, ensure, Context, Result};
use aptos_crypto::{ed25519::{Ed25519PrivateKey, Ed25519PublicKey}, HashValue};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_config::AccountResource,
    state_store::state_key::StateKey,
    transaction::{EntryFunction, ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus},
};
use move_core_types::{account_address::AccountAddress, ident_str, identifier::Identifier};
use ranvier_aptos_executor::{
    apply_outputs, authenticated_state::{WitnessRow, WitnessState}, state_commitment,
    wire::encode_parent, AptosExecutor, ExecutionSettings, StateSnapshot,
};
use ranvier_core::Mode;
use std::{collections::BTreeMap, env, fs, path::Path};

#[derive(serde::Deserialize, serde::Serialize)]
struct Parent { tag: [u8; 8], version: u64, values: StateSnapshot }

struct SnapshotView<'a> { values: &'a StateSnapshot, version: u64 }
impl aptos_types::state_store::TStateView for SnapshotView<'_> {
    type Key = StateKey;
    fn next_version(&self) -> u64 { self.version + 1 }
    fn get_usage(&self) -> aptos_types::state_store::StateViewResult<aptos_types::state_store::state_storage_usage::StateStorageUsage> {
        Ok(aptos_types::state_store::state_storage_usage::StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> aptos_types::state_store::StateViewResult<aptos_types::state_store::state_slot::StateSlot> {
        Ok(aptos_types::state_store::state_slot::StateSlot::from_db_get(self.values.get(key).cloned().map(|v| (self.version, v))))
    }
}

fn run(vm: &AptosExecutor, view: &WitnessState, tx: &SignedTransaction) -> Result<(Vec<TransactionOutput>, HashValue)> {
    let outputs = vm.execute(view, vec![tx.clone()], Mode::SequentialOnly)?;
    ensure!(outputs.len() == 1 && outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "action did not succeed: {:?}", outputs.iter().map(|o| o.status()).collect::<Vec<_>>());
    let post = view.root_after(&outputs[0])?;
    view.ensure_no_extra()?;
    Ok((outputs, post))
}

fn main() -> Result<()> {
    let a: Vec<_> = env::args().skip(1).collect();
    let [base, setup, key, action, asset, amount, beneficiary, collateral, output] = a.as_slice() else {
        bail!("usage: aave_action_capture PARENT SETUP_VECTOR KEY ACTION ASSET AMOUNT BENEFICIARY COLLATERAL NEW_OUTPUT_DIR")
    };
    let raw = fs::read(base)?;
    let parent: Parent = bcs::from_bytes(&raw)?;
    ensure!(parent.tag == *b"RVAPAR01" && parent.version < u64::MAX && bcs::to_bytes(&parent)? == raw, "invalid parent");
    let setup_bytes = fs::read(setup)?;
    let transactions: Vec<SignedTransaction> = bcs::from_bytes(&setup_bytes)?;
    ensure!(bcs::to_bytes(&transactions)? == setup_bytes, "noncanonical setup vector");
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings { concurrency_level: 1, ..Default::default() })?;
    let state = InMemoryStateStore::new_with_state_values(parent.values);
    let mut version = parent.version;
    let mut setup_outputs = Vec::new();
    for (i, tx) in transactions.iter().enumerate() {
        tx.clone().verify_signature().context("setup signature")?;
        let out = vm.execute(&state, vec![tx.clone()], Mode::SequentialOnly)?;
        ensure!(out.len() == 1 && out[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
            "setup transaction {i} failed: {:?}", out.iter().map(|o| o.status()).collect::<Vec<_>>());
        state.apply_write_set(out[0].write_set())?;
        version = version.checked_add(1).context("version overflow")?;
        setup_outputs.extend(out);
    }
    let private = Ed25519PrivateKey::try_from(fs::read(key)?.as_slice()).map_err(|_| anyhow::anyhow!("invalid fixture private key"))?;
    let public = Ed25519PublicKey::from(&private);
    let user = if action == "price" { Account::new_validator("0x48".parse()?, private, public) } else { Account::with_keypair(private, public) };
    let account = state.get_resource::<AccountResource>(*user.address())?.context("supplier account missing; fund it in setup")?;
    let asset: AccountAddress = asset.parse()?;
    let amount: u64 = amount.parse()?;
    ensure!(amount > 0, "zero amount");
    // Move u256 is a fixed 32-byte little-endian integer. Limit this local CLI to u64 amounts.
    let mut amount256 = [0u8; 32];
    amount256[..8].copy_from_slice(&amount.to_le_bytes());
    let beneficiary: AccountAddress = beneficiary.parse()?;
    let collateral: AccountAddress = collateral.parse()?;
    let (module, function, args) = match action.as_str() {
        "supply" => ("0x48::supply_logic", "supply", vec![bcs::to_bytes(&asset)?, bcs::to_bytes(&amount256)?, bcs::to_bytes(&beneficiary)?, bcs::to_bytes(&0u16)?]),
        "withdraw" => ("0x48::supply_logic", "withdraw", vec![bcs::to_bytes(&asset)?, bcs::to_bytes(&amount256)?, bcs::to_bytes(&beneficiary)?]),
        "enable_collateral" => ("0x48::supply_logic", "set_user_use_reserve_as_collateral", vec![bcs::to_bytes(&asset)?, bcs::to_bytes(&true)?]),
        "borrow" => ("0x48::borrow_logic", "borrow", vec![bcs::to_bytes(&asset)?, bcs::to_bytes(&amount256)?, bcs::to_bytes(&2u8)?, bcs::to_bytes(&0u16)?, bcs::to_bytes(&beneficiary)?]),
        "repay" => ("0x48::borrow_logic", "repay", vec![bcs::to_bytes(&asset)?, bcs::to_bytes(&amount256)?, bcs::to_bytes(&2u8)?, bcs::to_bytes(&beneficiary)?]),
        "liquidation" => ("0x48::liquidation_logic", "liquidation_call", vec![bcs::to_bytes(&collateral)?, bcs::to_bytes(&asset)?, bcs::to_bytes(&beneficiary)?, bcs::to_bytes(&amount256)?, bcs::to_bytes(&false)?]),
        "price" => ("0x45::oracle", "set_asset_custom_price", vec![bcs::to_bytes(&asset)?, bcs::to_bytes(&amount256)?]),
        _ => bail!("unknown action"),
    };
    let entry = EntryFunction::new(module.parse()?, Identifier::new(function)?, vec![], args);
    let tx = user.transaction().sequence_number(account.sequence_number()).chain_id(state.get_chain_id()?)
        .gas_unit_price(100).max_gas_amount(2_000_000).entry_function(entry).sign();
    tx.clone().verify_signature()?;
    let snapshot = state.to_btree_map();
    let parent_root = state_commitment(&snapshot)?;
    let native_parent = SnapshotView { values: &snapshot, version };
    let full = vm.execute(&native_parent, vec![tx.clone()], Mode::SequentialOnly)?;
    ensure!(full.len() == 1 && full[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success), "native action failed: {:?}", full.iter().map(|o| o.status()).collect::<Vec<_>>());
    let mut next = snapshot.clone();
    apply_outputs(&mut next, &full);
    let expected_root = state_commitment(&next)?;
    let leaves = openings::leaves(&snapshot)?;
    let first = snapshot.keys().next().context("empty snapshot")?.clone();
    let mut rows = BTreeMap::<StateKey, WitnessRow>::new();
    rows.insert(first.clone(), openings::opening(&snapshot, &leaves, parent_root, first)?);
    let mut witness = None;
    for _ in 0..4096 {
        let bytes = bcs::to_bytes(&rows.values().cloned().collect::<Vec<_>>())?;
        // Always use the version encoded by the actual post-setup parent, not #188's v7.
        let view = WitnessState::new(parent_root, version, &bytes)?;
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&vm, &view, &tx)));
        let missing = view.missing_keys()?;
        if !missing.is_empty() {
            let old = rows.len();
            for key in missing { rows.insert(key.clone(), openings::opening(&snapshot, &leaves, parent_root, key)?); }
            ensure!(rows.len() > old, "capture did not advance");
            continue;
        }
        match attempt {
            Ok(Ok((observed, root))) => {
                ensure!(bcs::to_bytes(&observed)? == bcs::to_bytes(&full)? && root == expected_root, "sparse/native divergence");
                witness = Some(bytes); break;
            }
            Ok(Err(e)) if format!("{e:#}").contains("unused witness row") => {
                let used = view.accessed_keys()?; let old = rows.len(); rows.retain(|k, _| used.contains(k));
                ensure!(!rows.is_empty() && rows.len() < old, "pruning did not advance");
            }
            Ok(Err(e)) => return Err(e.context("sparse replay failed")),
            Err(_) => bail!("sparse replay panicked without recorded missing key"),
        }
    }
    let witness = witness.context("capture did not converge")?;
    let rows: Vec<WitnessRow> = bcs::from_bytes(&witness)?;
    ensure!(rows.len() > 1, "too few rows for negative controls");
    ensure!(WitnessState::new(HashValue::sha3_256_of(b"wrong root"), version, &witness).is_err(), "wrong root accepted");
    let mut altered = rows.clone();
    altered.iter_mut().find(|r| r.value.is_some()).context("no present row")?.value = None;
    ensure!(WitnessState::new(parent_root, version, &bcs::to_bytes(&altered)?).is_err(), "altered value accepted");
    let mut missing = rows.clone(); missing.remove(0);
    let view = WitnessState::new(parent_root, version, &bcs::to_bytes(&missing)?)?;
    let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&vm, &view, &tx)));
    ensure!(!matches!(attempt, Ok(Ok(_))) && !view.missing_keys()?.is_empty(), "missing row accepted");
    let extra_key = StateKey::module(&AccountAddress::ONE, ident_str!("aave_capture_irrelevant_control"));
    ensure!(!rows.iter().any(|r| r.key == extra_key), "control key used");
    let mut extra = rows.clone(); extra.push(openings::opening(&snapshot, &leaves, parent_root, extra_key)?);
    let view = WitnessState::new(parent_root, version, &bcs::to_bytes(&extra)?)?;
    let error = run(&vm, &view, &tx).err().context("extra opening accepted")?;
    ensure!(format!("{error:#}").contains("unused witness row"), "unexpected extra control error: {error:#}");
    let dir = Path::new(output);
    fs::create_dir(dir)?;
    fs::write(dir.join("setup-outputs.bcs"), bcs::to_bytes(&setup_outputs)?)?;
    fs::write(dir.join("parent.bcs"), encode_parent(version, snapshot)?)?;
    fs::write(dir.join("supply-signed.bcs"), bcs::to_bytes(&tx)?)?;
    fs::write(dir.join("supply-output.bcs"), bcs::to_bytes(&full)?)?;
    fs::write(dir.join("witness.bcs"), &witness)?;
    let signed_bytes = bcs::to_bytes(&tx)?;
    let output_bytes = bcs::to_bytes(&full)?;
    let mut context = parent_root.as_ref().to_vec();
    context.extend_from_slice(&version.to_le_bytes());
    fs::write(dir.join("context.bin"), &context)?;
    let mut expected = b"ranvier/aave-supply-measurement/v0\0".to_vec();
    expected.extend_from_slice(&context);
    expected.extend_from_slice(HashValue::sha3_256_of(&signed_bytes).as_ref());
    expected.extend_from_slice(HashValue::sha3_256_of(&output_bytes).as_ref());
    expected.extend_from_slice(expected_root.as_ref());
    fs::write(dir.join("expected-public.bin"), &expected)?;
    println!("parent_version={version} parent_root={parent_root:x} post_root={expected_root:x} rows={} witness_bytes={} witness_sha3={:x} gas={}", rows.len(), witness.len(), HashValue::sha3_256_of(&witness), full[0].gas_used());
    Ok(())
}
