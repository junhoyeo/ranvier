// SPDX-License-Identifier: AGPL-3.0-or-later
//! Diagnostic signed publish and call on a synthetic post-deposit parent.
#[path = "support/v3_plain_supply.rs"]
mod v3_plain_supply;
#[path = "support/v3_draft_executor.rs"]
mod v3_draft_executor;
use anyhow::{ensure, Context, Result};
use aptos_crypto::{ed25519::{Ed25519PrivateKey, Ed25519PublicKey}, HashValue};
use aptos_transaction_simulation::Account;
use aptos_types::{chain_id::ChainId, on_chain_config::OnChainConfig, state_store::{state_key::StateKey, state_slot::StateSlot,
    state_storage_usage::StateStorageUsage, StateViewResult, TStateView},
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus}};
use ranvier_aptos_executor::{apply_outputs, state_commitment, strict_fee_statement,
    StateSnapshot};
use std::{fs::{self, OpenOptions}, io::Write, path::Path};
use move_binary_format::CompiledModule;
use move_core_types::{account_address::AccountAddress, language_storage::{ModuleId, StructTag}};
use ranvier_core::tao_deposits::{DepositPrefix, TaoDeposit};
use ranvier_aptos_executor::{tao_system_dispatch::{dispatch, Deposit}, wire::deposit_transition::move_prefix};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DepositInput { instance: String, deposits: Vec<DepositRecord> }
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DepositRecord { index: u64, receiver: String, refund: String, rao: u64 }
fn digest(s: &str) -> Result<[u8; 32]> {
    ensure!(s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()), "expected 32-byte hex");
    Ok(*HashValue::from_hex(s)?.as_ref())
}
fn replay_genesis(genesis_bytes: &[u8], records_bytes: &[u8], publisher: AccountAddress) -> Result<Parent> {
    ensure!(format!("{:x}", HashValue::sha3_256_of(genesis_bytes)) ==
        "35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e", "wrong #222 genesis");
    let mut parent: Parent = bcs::from_bytes(genesis_bytes).context("decode pinned genesis")?;
    ensure!(parent.tag == *b"RVAPAR01" && parent.version == 0 && bcs::to_bytes(&parent)? == genesis_bytes,
        "noncanonical genesis");
    ensure!(format!("{:x}", state_commitment(&parent.values)?) ==
        "a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5", "wrong genesis root");
    let input: DepositInput = serde_json::from_slice(records_bytes).context("decode synthetic records")?;
    ensure!(input.deposits.len() == 2, "expected exactly two synthetic records");
    let instance = digest(&input.instance)?;
    let mut prefix = DepositPrefix::default();
    let mut publisher_issued = false;
    for (index, item) in input.deposits.iter().enumerate() {
        let receiver = digest(&item.receiver)?;
        let refund = digest(&item.refund)?;
        ensure!(item.index == index as u64 && item.rao > 0 && receiver != [0; 32] && refund != [0; 32], "invalid deposit");
        let address = AccountAddress::new(receiver);
        publisher_issued |= address == publisher;
        let record = TaoDeposit { move_receiver: receiver, native_refund_account: refund, amount_rao: item.rao };
        let next = prefix.append(&instance, &record).context("deposit prefix overflow")?;
        let before = View(&parent);
        let prior_supply = v3_plain_supply::supply(&before)?;
        let prior_balance = v3_plain_supply::balance(&before, address)?;
        ensure!(prior_supply == prefix.cumulative_rao && move_prefix(&before, &instance)? == prefix, "deposit prestate mismatch");
        let output = dispatch(&before, &Deposit { instance, receiver: address, refund: AccountAddress::new(refund), index: prefix.count, rao: item.rao })?;
        ensure!(output.status() == &TransactionStatus::Keep(ExecutionStatus::Success), "deposit failed");
        apply_outputs(&mut parent.values, &[output]);
        parent.version += 1;
        let after = View(&parent);
        ensure!(v3_plain_supply::supply(&after)? == next.cumulative_rao && move_prefix(&after, &instance)? == next &&
            prior_supply.checked_add(u128::from(item.rao)) == Some(next.cumulative_rao) &&
            prior_balance.checked_add(item.rao) == Some(v3_plain_supply::balance(&after, address)?), "deposit poststate mismatch");
        prefix = next;
    }
    ensure!(publisher_issued, "test-key publisher was not issued funds");
    Ok(parent)
}

#[derive(serde::Serialize)]
struct GuestInput { parent_root: [u8; 32], parent_version: u64, signed_transactions: Vec<Vec<u8>>,
    expected_outputs_sha3: [u8; 32], expected_post_root: [u8; 32] }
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
    let [genesis_path, records_path, parent_path, expected_root, key_path, metadata_path, module_path, spec_path, pin_path, out_dir] = args.as_slice() else {
        anyhow::bail!("usage: v3_local_publish_call GENESIS RECORDS_JSON POST_DEPOSIT_PARENT EXPECTED_ROOT TEST_KEY METADATA_BCS MODULE_MV GUEST_SPEC GUEST_PIN EMPTY_OUTPUT_DIR");
    };
    let parent_bytes = fs::read(parent_path)?;
    let mut parent: Parent = bcs::from_bytes(&parent_bytes).context("decode post-deposit parent")?;
    ensure!(parent.tag == *b"RVAPAR01" && parent.version == 2 && bcs::to_bytes(&parent)? == parent_bytes, "invalid post-deposit parent");
    let root = state_commitment(&parent.values)?;
    ensure!(format!("{root:x}") == expected_root.to_string_lossy().to_lowercase(), "parent root mismatch");
    let private = Ed25519PrivateKey::try_from(fs::read(key_path)?.as_slice()).map_err(|_| anyhow::anyhow!("invalid test key"))?;
    let public = Ed25519PublicKey::from(&private);
    let publisher = Account::with_keypair(private, public);
    let genesis = fs::read(genesis_path)?;
    let records = fs::read(records_path)?;
    let replayed = replay_genesis(&genesis, &records, *publisher.address())?;
    ensure!(bcs::to_bytes(&replayed)? == parent_bytes, "post-deposit parent does not match genesis replay");
    let metadata = fs::read(metadata_path)?;
    let module = fs::read(module_path)?;
    ensure!(!metadata.is_empty() && !module.is_empty(), "empty package artifact");
    let module_id: ModuleId = format!("{}::diagnostic", publisher.address().to_hex_literal()).parse()?;
    ensure!(CompiledModule::deserialize(&module).context("decode compiled module")?.self_id() == module_id, "module ID differs from diagnostic publisher");
    let module_key = StateKey::module_id(&module_id);
    let marker_tag: StructTag = format!("{}::diagnostic::Marker", publisher.address().to_hex_literal()).parse()?;
    let marker_key = StateKey::resource(publisher.address(), &marker_tag)?;
    ensure!(!parent.values.contains_key(&module_key) && !parent.values.contains_key(&marker_key), "module or marker already exists");
    let publish = EntryFunction::new("0x1::code".parse()?, "publish_package_txn".parse()?, vec![],
        vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&vec![module.clone()])?]);
    let call = EntryFunction::new(module_id, "initialize".parse()?, vec![], vec![]);
    let txs: Vec<_> = [publish, call].into_iter().enumerate().map(|(seq, payload)|
        publisher.transaction().sequence_number(seq as u64).chain_id(ChainId::new(184))
        .gas_unit_price(GAS_PRICE).max_gas_amount(MAX_GAS).entry_function(payload).sign()).collect();
    for tx in &txs { tx.verify_signature().map_err(|_| anyhow::anyhow!("invalid signature"))?; }
    let start_balance = v3_plain_supply::balance(&View(&parent), *publisher.address())?;
    ensure!(start_balance >= 2 * MAX_GAS * GAS_PRICE, "publisher lacks maximum gas budget");
    let features_key = StateKey::on_chain_config::<aptos_types::on_chain_config::Features>()?;
    let gas_key = StateKey::on_chain_config::<aptos_types::on_chain_config::GasScheduleV2>()?;
    let chain_id = ChainId::fetch_config(&View(&parent)).context("missing chain ID")?.id();
    let (vm, _spec) = v3_draft_executor::executor(spec_path, pin_path, chain_id,
        parent.values.get(&features_key).context("missing features")?.bytes().as_ref(),
        parent.values.get(&gas_key).context("missing gas schedule")?.bytes().as_ref())?;
    let outputs = vm.execute(&View(&parent), txs.clone(), ranvier_core::Mode::SequentialOnly)?;
    ensure!(outputs.len() == 2 && outputs.iter().all(|o| o.status() == &TransactionStatus::Keep(ExecutionStatus::Success)),
        "publish/call failed: {:?}", outputs.iter().map(|o| o.status()).collect::<Vec<_>>());
    let fees = outputs.iter().map(strict_fee_statement::extract).collect::<Result<Vec<_>>>()?;
    let mut steps = Vec::new();
    for (index, (tx, expected)) in txs.iter().zip(&outputs).enumerate() {
        let root = state_commitment(&parent.values)?;
        let feature_key = StateKey::on_chain_config::<aptos_types::on_chain_config::Features>()?;
        let gas_key = StateKey::on_chain_config::<aptos_types::on_chain_config::GasScheduleV2>()?;
        let features = parent.values.get(&feature_key).context("missing features")?.bytes().to_vec();
        let gas = parent.values.get(&gas_key).context("missing gas schedule")?.bytes().to_vec();
        let root_bytes: [u8; 32] = *root.as_ref();
        steps.push((bcs::to_bytes(&parent)?, root_bytes, bcs::to_bytes(&vec![tx.clone()])?, features, gas));
        apply_outputs(&mut parent.values, std::slice::from_ref(expected));
        if index == 0 {
            ensure!(!parent.values.contains_key(&marker_key), "publish unexpectedly created marker");
        }
        parent.version = parent.version.checked_add(1).context("version overflow")?;
    }
    let post_root = state_commitment(&parent.values)?;
    let features: aptos_types::on_chain_config::Features = bcs::from_bytes(&steps[0].3)?;
    let gas: aptos_types::on_chain_config::GasScheduleV2 = bcs::from_bytes(&steps[0].4)?;
    let mut verifier = aptos_vm_environment::prod_configs::aptos_prod_verifier_config(gas.feature_version, &features);
    verifier.max_function_definitions = Some(2048);
    let verifier_bytes = bcs::to_bytes(&verifier)?;
    use aptos_gas_schedule::{AptosGasParameters, FromOnChainGasSchedule};
    let gas_params = AptosGasParameters::from_on_chain_gas_schedule(&gas.clone().into_btree_map(), gas.feature_version)
        .map_err(|error| anyhow::anyhow!("invalid gas schedule: {error}"))?;
    let min_gas_price: u64 = gas_params.vm.txn.min_price_per_gas_unit.into();
    ensure!(min_gas_price >= 1 && GAS_PRICE >= min_gas_price, "invalid gas minimum or diagnostic price");
    ensure!(parent.values.get(&module_key).context("published module missing")?.bytes().as_ref() == module.as_slice(), "published module differs");
    ensure!(parent.values.get(&marker_key).context("marker missing")?.bytes().as_ref() == 1u64.to_le_bytes().as_slice(), "incorrect marker value");
    let observation = serde_json::json!({"synthetic":true,"l1_authenticated":false,
        "publisher":publisher.address().to_hex_literal(), "parent_version":2, "post_version":parent.version,
        "pre_root":format!("{root:x}"),"post_root":format!("{post_root:x}"),
        "genesis_sha3":format!("{:x}",HashValue::sha3_256_of(&genesis)),
        "records_sha3":format!("{:x}",HashValue::sha3_256_of(&records)),
        "parent_sha3":format!("{:x}",HashValue::sha3_256_of(&parent_bytes)),
        "metadata_sha3":format!("{:x}",HashValue::sha3_256_of(&metadata)),
        "module_sha3":format!("{:x}",HashValue::sha3_256_of(&module)),
        "signed_sha3":format!("{:x}",HashValue::sha3_256_of(&bcs::to_bytes(&txs)?)),
        "outputs_sha3":format!("{:x}",HashValue::sha3_256_of(&bcs::to_bytes(&outputs)?)),
        "features_sha3":format!("{:x}",HashValue::sha3_256_of(&steps[0].3)),
        "gas_schedule_sha3":format!("{:x}",HashValue::sha3_256_of(&steps[0].4)),
        "verifier_config_sha3":format!("{:x}",HashValue::sha3_256_of(&verifier_bytes)),
        "verifier_max_function_definitions":2048,"minimum_gas_unit_price":min_gas_price,
        "gas_unit_price":GAS_PRICE,"gas_units":fees.iter().map(|f|f.gas_used()).collect::<Vec<_>>(),
        "storage_refund_rao":fees.iter().map(|f|f.storage_fee_refund()).collect::<Vec<_>>()});
    let out = Path::new(out_dir);
    ensure!(out.is_dir() && fs::read_dir(out)?.next().is_none(), "output directory must be empty");
    let guest_input = GuestInput { parent_root: *root.as_ref(), parent_version: 2,
        signed_transactions: txs.iter().map(bcs::to_bytes).collect::<Result<Vec<_>, _>>()?,
        expected_outputs_sha3: *HashValue::sha3_256_of(&bcs::to_bytes(&outputs)?).as_ref(),
        expected_post_root: *post_root.as_ref() };
    write_new(out, "verifier-config.bcs", &verifier_bytes)?;
    write_new(out, "guest-input.bcs", &bcs::to_bytes(&guest_input)?)?;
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
