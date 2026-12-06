// SPDX-License-Identifier: AGPL-3.0-or-later
//! Diagnostic signed publish and call on a synthetic post-deposit parent.
#[path = "support/v3_plain_supply.rs"]
mod v3_plain_supply;
use anyhow::{ensure, Context, Result};
use aptos_crypto::{ed25519::{Ed25519PrivateKey, Ed25519PublicKey}, HashValue};
use aptos_transaction_simulation::Account;
use aptos_types::{chain_id::ChainId, state_store::{state_key::StateKey, state_slot::StateSlot,
    state_storage_usage::StateStorageUsage, StateViewResult, TStateView},
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus}};
use ranvier_aptos_executor::{apply_outputs, state_commitment, strict_fee_statement,
    AptosExecutor, ExecutionSettings, StateSnapshot};
use std::{fs::{self, OpenOptions}, io::Write, path::Path};

#[derive(serde::Serialize, serde::Deserialize)]
struct Parent { tag: [u8; 8], version: u64, values: StateSnapshot }
struct View<'a>(&'a Parent);
impl TStateView for View<'_> {
    type Key = StateKey;
    fn next_version(&self) -> u64 { self.0.version + 1 }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> { Ok(StateStorageUsage::Untracked) }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(self.0.values.get(key).cloned().map(|v| (self.0.version, v))))
    }
}
fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    OpenOptions::new().write(true).create_new(true).open(dir.join(name))?.write_all(bytes)?;
    Ok(())
}
fn main() -> Result<()> {
    const GAS_PRICE: u64 = 100;
    const MAX_GAS: u64 = 2_000_000;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [parent_path, expected_root, key_path, metadata_path, module_path, module_name, function_name, out_dir] = args.as_slice() else {
        anyhow::bail!("usage: v3_local_publish_call POST_DEPOSIT_PARENT EXPECTED_ROOT TEST_KEY METADATA_BCS MODULE_MV MODULE_NAME ENTRY_NAME EMPTY_OUTPUT_DIR");
    };
    let parent_bytes = fs::read(parent_path)?;
    let mut parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(parent.tag == *b"RVAPAR01" && parent.version == 2 && bcs::to_bytes(&parent)? == parent_bytes, "invalid post-deposit parent");
    let root = state_commitment(&parent.values)?;
    ensure!(format!("{root:x}") == expected_root.to_string_lossy().to_lowercase(), "parent root mismatch");
    let private = Ed25519PrivateKey::try_from(fs::read(key_path)?.as_slice()).map_err(|_| anyhow::anyhow!("invalid test key"))?;
    let public = Ed25519PublicKey::from(&private);
    let publisher = Account::with_keypair(private, public);
    let metadata = fs::read(metadata_path)?;
    let module = fs::read(module_path)?;
    ensure!(!metadata.is_empty() && !module.is_empty(), "empty package artifact");
    let module_id = format!("{}::{}", publisher.address().to_hex_literal(), module_name.to_string_lossy()).parse()?;
    let publish = EntryFunction::new("0x1::code".parse()?, "publish_package_txn".parse()?, vec![],
        vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&vec![module.clone()])?]);
    let call = EntryFunction::new(module_id, function_name.to_string_lossy().parse()?, vec![], vec![]);
    let txs: Vec<_> = [publish, call].into_iter().enumerate().map(|(seq, payload)|
        publisher.transaction().sequence_number(seq as u64).chain_id(ChainId::new(184))
        .gas_unit_price(GAS_PRICE).max_gas_amount(MAX_GAS).entry_function(payload).sign()).collect();
    for tx in &txs { tx.verify_signature().map_err(|_| anyhow::anyhow!("invalid signature"))?; }
    let start_balance = v3_plain_supply::balance(&View(&parent), *publisher.address())?;
    ensure!(start_balance >= 2 * MAX_GAS * GAS_PRICE, "publisher lacks maximum gas budget");
    let vm = AptosExecutor::new(ExecutionSettings { concurrency_level: 1, ..Default::default() })?;
    let outputs = vm.execute(&View(&parent), txs.clone(), ranvier_core::Mode::SequentialOnly)?;
    ensure!(outputs.len() == 2 && outputs.iter().all(|o| o.status() == &TransactionStatus::Keep(ExecutionStatus::Success)),
        "publish/call failed: {:?}", outputs.iter().map(|o| o.status()).collect::<Vec<_>>());
    let fees = outputs.iter().map(strict_fee_statement::extract).collect::<Result<Vec<_>>>()?;
    let mut steps = Vec::new();
    for (tx, expected) in txs.iter().zip(&outputs) {
        let root = state_commitment(&parent.values)?;
        let actual = vm.execute(&View(&parent), vec![tx.clone()], ranvier_core::Mode::SequentialOnly)?;
        ensure!(actual.as_slice() == std::slice::from_ref(expected), "single-step output differs from batch");
        let feature_key = StateKey::on_chain_config::<aptos_types::on_chain_config::Features>()?;
        let gas_key = StateKey::on_chain_config::<aptos_types::on_chain_config::GasScheduleV2>()?;
        let features = parent.values.get(&feature_key).context("missing features")?.bytes().to_vec();
        let gas = parent.values.get(&gas_key).context("missing gas schedule")?.bytes().to_vec();
        let root_bytes: [u8; 32] = *root.as_ref();
        steps.push((bcs::to_bytes(&parent)?, root_bytes, bcs::to_bytes(&vec![tx.clone()])?, features, gas));
        apply_outputs(&mut parent.values, std::slice::from_ref(expected));
        parent.version = parent.version.checked_add(1).context("version overflow")?;
    }
    let post_root = state_commitment(&parent.values)?;
    let observation = serde_json::json!({"synthetic":true,"l1_authenticated":false,
        "publisher":publisher.address().to_hex_literal(), "parent_version":2, "post_version":parent.version,
        "pre_root":format!("{root:x}"),"post_root":format!("{post_root:x}"),
        "parent_sha3":format!("{:x}",HashValue::sha3_256_of(&parent_bytes)),
        "metadata_sha3":format!("{:x}",HashValue::sha3_256_of(&metadata)),
        "module_sha3":format!("{:x}",HashValue::sha3_256_of(&module)),
        "signed_sha3":format!("{:x}",HashValue::sha3_256_of(&bcs::to_bytes(&txs)?)),
        "outputs_sha3":format!("{:x}",HashValue::sha3_256_of(&bcs::to_bytes(&outputs)?)),
        "gas_unit_price":GAS_PRICE,"gas_units":fees.iter().map(|f|f.gas_used()).collect::<Vec<_>>(),
        "storage_refund_rao":fees.iter().map(|f|f.storage_fee_refund()).collect::<Vec<_>>()});
    let out = Path::new(out_dir);
    ensure!(out.is_dir() && fs::read_dir(out)?.next().is_none(), "output directory must be empty");
    write_new(out, "signed.bcs", &bcs::to_bytes(&txs)?)?;
    write_new(out, "native-output.bcs", &bcs::to_bytes(&outputs)?)?;
    write_new(out, "native-post-root.bin", post_root.as_ref())?;
    write_new(out, "observation.json", &serde_json::to_vec_pretty(&observation)?)?;
    for (index, (parent, root, signed, features, gas)) in steps.iter().enumerate() {
        write_new(out, &format!("step-{index}-parent.bcs"), parent)?;
        write_new(out, &format!("step-{index}-root.bin"), root)?;
        write_new(out, &format!("step-{index}-signed.bcs"), signed)?;
        write_new(out, &format!("step-{index}-features.bcs"), features)?;
        write_new(out, &format!("step-{index}-gas.bcs"), gas)?;
    }
    Ok(())
}
