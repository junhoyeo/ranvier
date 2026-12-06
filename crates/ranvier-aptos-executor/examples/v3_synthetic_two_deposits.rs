// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local synthetic deposit replay. These records have no L1 authentication.
#[path = "support/v3_plain_supply.rs"]
mod v3_plain_supply;
use anyhow::{ensure, Context, Result};
use aptos_crypto::{ed25519::{Ed25519PrivateKey, Ed25519PublicKey}, HashValue};
use aptos_transaction_simulation::Account;
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::AccountResource,
    chain_id::ChainId,
    on_chain_config::{FeatureFlag, Features, OnChainConfig},
    state_store::{state_key::{inner::StateKeyInner, StateKey}, state_slot::StateSlot,
        state_storage_usage::StateStorageUsage, StateViewResult, TStateView},
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
};
use move_core_types::account_address::AccountAddress;
use ranvier_aptos_executor::{apply_outputs, profile::framework_digest, state_commitment,
    tao_system_dispatch::{dispatch, Deposit}, wire::deposit_transition::move_prefix,
    strict_fee_statement, AptosExecutor, ExecutionSettings, StateSnapshot};
use ranvier_core::{tao_deposit_witness::DepositWitness, tao_deposits::{DepositPrefix, TaoDeposit}};
use v3_plain_supply::{balance, supply};
use std::{fs::{self, OpenOptions}, io::Write, path::Path};

#[derive(serde::Serialize, serde::Deserialize)]
struct Parent { tag: [u8; 8], version: u64, values: StateSnapshot }
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Input { instance: String, deposits: Vec<InputDeposit> }
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InputDeposit { index: u64, receiver: String, refund: String, rao: u64 }
struct View<'a>(&'a Parent);
impl TStateView for View<'_> {
    type Key = StateKey;
    fn next_version(&self) -> u64 { self.0.version + 1 }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> { Ok(StateStorageUsage::Untracked) }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(self.0.values.get(key).cloned().map(|v| (self.0.version, v))))
    }
}
fn digest(s: &str) -> Result<[u8; 32]> {
    ensure!(s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()), "expected 32-byte hex");
    Ok(*HashValue::from_hex(s)?.as_ref())
}
fn witness_record_has_receiver(records: &[TaoDeposit], address: &AccountAddress) -> bool {
    records.iter().any(|record| record.move_receiver == address.into_bytes())
}
fn account_sequence(parent: &Parent, address: &AccountAddress) -> Result<Option<u64>> {
    let key = StateKey::resource_typed::<AccountResource>(address)?;
    parent.values.get(&key).map(|value| {
        Ok(bcs::from_bytes::<AccountResource>(value.bytes())?.sequence_number())
    }).transpose()
}
fn ensure_fresh(parent: &Parent, address: &AccountAddress) -> Result<()> {
    let primary = create_derived_object_address(*address, AccountAddress::TEN);
    ensure!(parent.values.keys().all(|key| match key.inner() {
        StateKeyInner::AccessPath(path) => path.address != *address && path.address != primary,
        _ => true,
    }), "recipient or primary store already has an access-path resource");
    Ok(())
}
fn load_account(key_path: &std::ffi::OsStr) -> Result<Account> {
    let private = Ed25519PrivateKey::try_from(fs::read(key_path)?.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid test key"))?;
    let public = Ed25519PublicKey::from(&private);
    Ok(Account::with_keypair(private, public))
}
fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    OpenOptions::new().write(true).create_new(true).open(dir.join(name))?.write_all(bytes)?;
    Ok(())
}
fn main() -> Result<()> {
    const GAS_UNIT_PRICE: u64 = 100;
    const MAX_GAS_AMOUNT: u64 = 2_000_000;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (genesis_path, records_path, output_dir, payment) = match args.as_slice() {
        [g, r, o] => (g, r, o, None),
        [g, r, o, key, receiver, amount] => (g, r, o, Some((key, receiver, amount))),
        _ => anyhow::bail!("usage: v3_synthetic_two_deposits GENESIS RECORDS_JSON EMPTY_OUTPUT_DIR [TEST_PRIVATE_KEY FRESH_RECIPIENT_TEST_PRIVATE_KEY AMOUNT]"),
    };
    let genesis = fs::read(genesis_path)?;
    ensure!(format!("{:x}", HashValue::sha3_256_of(&genesis)) ==
        "35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e", "genesis bytes mismatch");
    let mut parent: Parent = bcs::from_bytes(&genesis)?;
    ensure!(parent.tag == *b"RVAPAR01" && parent.version == 0 && bcs::to_bytes(&parent)? == genesis,
        "invalid genesis encoding or version");
    let root = state_commitment(&parent.values)?;
    ensure!(format!("{root:x}") == "a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5", "genesis root mismatch");
    ensure!(framework_digest(&parent.values)? == "558cf90cd194839b787f1cbc31c27b76783f76eaa8673a86c9c2fa4b23101000", "framework mismatch");
    ensure!(ChainId::fetch_config(&View(&parent)).context("missing chain ID")?.id() == 184,
        "wrong chain ID");
    let feature_key = StateKey::on_chain_config::<Features>()?;
    let feature_bytes = parent.values.get(&feature_key).context("missing features")?.bytes();
    ensure!(format!("{:x}", HashValue::sha3_256_of(feature_bytes)) ==
        "7f0aebd6c00f921c8e88462c0f5394e92ed7dcd849f87049fa01cf09426404f0", "features mismatch");
    let features: Features = bcs::from_bytes(feature_bytes)?;
    ensure!(features.is_enabled(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE),
        "implicit accounts are disabled");
    for flag in [FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS, FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
        FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE, FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE] {
        ensure!(!features.is_enabled(flag), "unexpected concurrent feature");
    }
    let input_bytes = fs::read(records_path)?;
    let input: Input = serde_json::from_slice(&input_bytes)?;
    let instance = digest(&input.instance)?;
    ensure!(input.deposits.len() == 2, "expected exactly two records");
    let mut records = Vec::new();
    for (index, record) in input.deposits.iter().enumerate() {
        let receiver = digest(&record.receiver)?;
        let refund = digest(&record.refund)?;
        ensure!(record.index == index as u64 && record.rao > 0 && receiver != [0; 32] && refund != [0; 32], "invalid record");
        records.push(TaoDeposit { move_receiver: receiver, native_refund_account: refund, amount_rao: record.rao });
    }
    let payment = if let Some((key_path, receiver_arg, amount_arg)) = payment {
        let sender = load_account(key_path)?;
        let recipient_account = load_account(receiver_arg)?;
        let recipient = *recipient_account.address();
        let amount: u64 = amount_arg.to_string_lossy().parse()?;
        ensure!(amount > 0 && recipient != AccountAddress::ZERO && *sender.address() != recipient,
            "invalid payment");
        ensure!(witness_record_has_receiver(&records, sender.address()), "sender was not issued funds");
        ensure!(!witness_record_has_receiver(&records, &recipient), "recipient was issued funds");
        for address in [*sender.address(), recipient] {
            ensure!(account_sequence(&parent, &address)?.is_none(), "account resource exists at genesis");
        }
        ensure_fresh(&parent, &recipient)?;
        Some((sender, recipient, amount))
    } else { None };
    let old = DepositPrefix::default();
    let end = records.iter().try_fold(old, |p, r| p.append(&instance, r)).context("prefix overflow")?;
    let witness = DepositWitness { instance, pre_version: 0, pre_state_root: *root.as_ref(), old, end, records };
    let witness_bytes = witness.encode();
    ensure!(witness.verifies_fold(), "invalid synthetic witness");
    let mut prefix = old;
    let mut outputs = Vec::new();
    let mut roots = Vec::new();
    for (position, record) in witness.records.iter().enumerate() {
        let before = View(&parent);
        let receiver = AccountAddress::new(record.move_receiver);
        let prior_supply = supply(&before)?;
        let prior_balance = balance(&before, receiver)?;
        ensure!(prior_supply == prefix.cumulative_rao && move_prefix(&before, &instance)? == prefix, "prestate mismatch");
        let next = prefix.append(&instance, record).context("invalid prefix")?;
        let output = dispatch(&before, &Deposit { instance, receiver,
            refund: AccountAddress::new(record.native_refund_account), index: prefix.count, rao: record.amount_rao })?;
        ensure!(output.status() == &TransactionStatus::Keep(ExecutionStatus::Success), "issuance failed");
        apply_outputs(&mut parent.values, std::slice::from_ref(&output));
        parent.version = parent.version.checked_add(1).context("version overflow")?;
        let after = View(&parent);
        ensure!(supply(&after)? == next.cumulative_rao && move_prefix(&after, &instance)? == next &&
            prior_supply.checked_add(u128::from(record.amount_rao)) == Some(next.cumulative_rao) &&
            prior_balance.checked_add(record.amount_rao) == Some(balance(&after, receiver)?), "poststate mismatch");
        roots.push(format!("{:x}", state_commitment(&parent.values)?));
        outputs.push(output);
        prefix = next;
        ensure!(parent.version == position as u64 + 1, "version mismatch");
    }
    ensure!(prefix == end && parent.version == 2, "wrong final boundary");
    let payment_artifacts = if let Some((sender, recipient, amount)) = payment {
        let before = View(&parent);
        ensure_fresh(&parent, &recipient)?;
        let initial_recipient = balance(&before, recipient)?;
        let initial_sender = balance(&before, *sender.address())?;
        ensure!(initial_recipient == 0 && account_sequence(&parent, sender.address())?.unwrap_or(0) == 0,
            "recipient has funds or sender sequence is nonzero");
        let max_fee = MAX_GAS_AMOUNT.checked_mul(GAS_UNIT_PRICE).context("max fee overflow")?;
        ensure!(initial_sender >= amount.checked_add(max_fee).context("budget overflow")?,
            "sender lacks payment plus maximum gas budget");
        let payload = EntryFunction::new(
            "0x1::aptos_account".parse()?, "transfer_coins".parse()?,
            vec!["0x1::tao_coin::TaoCoin".parse()?],
            vec![bcs::to_bytes(&recipient)?, bcs::to_bytes(&amount)?],
        );
        let tx = sender.transaction().sequence_number(0).chain_id(ChainId::new(184))
            .gas_unit_price(GAS_UNIT_PRICE).max_gas_amount(MAX_GAS_AMOUNT).entry_function(payload).sign();
        tx.verify_signature().map_err(|_| anyhow::anyhow!("invalid test signature"))?;
        let vm = AptosExecutor::new(ExecutionSettings { concurrency_level: 1, ..Default::default() })?;
        let payment_outputs = vm.execute(&before, vec![tx.clone()], ranvier_core::Mode::SequentialOnly)?;
        ensure!(payment_outputs.len() == 1 && payment_outputs[0].status() ==
            &TransactionStatus::Keep(ExecutionStatus::Success), "first signed payment failed");
        let mut post_values = parent.values.clone();
        apply_outputs(&mut post_values, &payment_outputs);
        let post = Parent { tag: parent.tag, version: parent.version.checked_add(1).context("version overflow")?, values: post_values };
        let final_recipient = balance(&View(&post), recipient)?;
        let final_sender = balance(&View(&post), *sender.address())?;
        let fee = strict_fee_statement::extract(&payment_outputs[0])?;
        let gross = u128::from(fee.gas_used()).checked_mul(u128::from(tx.gas_unit_price())).context("gas charge overflow")?;
        let before_with_refund = u128::from(initial_sender).checked_add(u128::from(fee.storage_fee_refund()))
            .context("refund overflow")?;
        let after_with_charge = u128::from(final_sender).checked_add(u128::from(amount))
            .and_then(|v| v.checked_add(gross)).context("debit overflow")?;
        ensure!(final_recipient == amount && before_with_refund == after_with_charge,
            "payment or net fee balance mismatch");
        ensure!(account_sequence(&post, sender.address())? == Some(1), "sender sequence did not advance");
        let observation = serde_json::json!({"synthetic":true,"sender":sender.address().to_hex_literal(),
            "recipient":recipient.to_hex_literal(),"amount":amount,"sender_before":initial_sender,
            "sender_after":final_sender,"recipient_before":initial_recipient,"recipient_after":final_recipient,
            "sequence_before":0,"sequence_after":1,"gas_units":fee.gas_used(),"gas_unit_price":tx.gas_unit_price(),
            "gross_rao":gross.to_string(),"storage_refund_rao":fee.storage_fee_refund()});
        Some((bcs::to_bytes(&vec![tx])?, bcs::to_bytes(&payment_outputs)?,
            *state_commitment(&post.values)?.as_ref(), serde_json::to_vec_pretty(&observation)?))
    } else { None };
    let outputs_bytes = bcs::to_bytes(&outputs)?;
    let report = serde_json::json!({"synthetic":true,"l1_authenticated":false,
        "pre_root":format!("{root:x}"),"pre_version":0,"roots":roots,"post_version":parent.version,
        "input_count":2,"kept_count":2,"outputs_sha3":format!("{:x}",HashValue::sha3_256_of(&outputs_bytes)),
        "deposit_count":prefix.count,"deposit_total":prefix.cumulative_rao.to_string(),
        "deposit_digest":format!("{:x}",HashValue::new(prefix.digest))});
    // These bytes come from the post-deposit parent; the deposit replay above
    // checks the full pinned genesis, prefix, supply and receiver balances.
    let features_key = StateKey::on_chain_config::<Features>()?;
    let gas_key = StateKey::on_chain_config::<aptos_types::on_chain_config::GasScheduleV2>()?;
    let features_bytes = parent.values.get(&features_key).context("missing features")?.bytes();
    let gas_bytes = parent.values.get(&gas_key).context("missing gas schedule")?.bytes();
    let features: Features = bcs::from_bytes(features_bytes)?;
    let gas: aptos_types::on_chain_config::GasScheduleV2 = bcs::from_bytes(gas_bytes)?;
    let mut verifier = aptos_vm_environment::prod_configs::aptos_prod_verifier_config(gas.feature_version, &features);
    verifier.max_function_definitions = Some(2048);
    let verifier_bytes = bcs::to_bytes(&verifier)?;
    use aptos_gas_schedule::{AptosGasParameters, FromOnChainGasSchedule};
    let gas_params = AptosGasParameters::from_on_chain_gas_schedule(&gas.clone().into_btree_map(), gas.feature_version)
        .map_err(|error| anyhow::anyhow!("invalid gas schedule: {error}"))?;
    let min_gas_price: u64 = gas_params.vm.txn.min_price_per_gas_unit.into();
    ensure!(min_gas_price >= 1, "zero minimum gas price");
    let config_report = serde_json::json!({"post_root":roots.last().context("missing deposit root")?,
        "post_version":parent.version,"features_sha3":format!("{:x}",HashValue::sha3_256_of(features_bytes)),
        "gas_schedule_sha3":format!("{:x}",HashValue::sha3_256_of(gas_bytes)),
        "verifier_config_sha3":format!("{:x}",HashValue::sha3_256_of(&verifier_bytes)),
        "verifier_max_function_definitions":2048,"minimum_gas_unit_price":min_gas_price});
    let dir = Path::new(output_dir);
    ensure!(dir.is_dir() && fs::read_dir(dir)?.next().is_none(), "output directory must be empty");
    write_new(dir, "features.bcs", features_bytes)?;
    write_new(dir, "gas-schedule.bcs", gas_bytes)?;
    write_new(dir, "verifier-config.bcs", &verifier_bytes)?;
    write_new(dir, "config-observation.json", &serde_json::to_vec_pretty(&config_report)?)?;
    write_new(dir, "records.json", &input_bytes)?;
    write_new(dir, "deposit-witness.bin", &witness_bytes)?;
    write_new(dir, "outputs.bcs", &outputs_bytes)?;
    write_new(dir, "post-parent.bcs", &bcs::to_bytes(&parent)?)?;
    write_new(dir, "observation.json", &serde_json::to_vec_pretty(&report)?)?;
    if let Some((signed, output, post_root, observation)) = payment_artifacts {
        write_new(dir, "payment-signed.bcs", &signed)?;
        write_new(dir, "payment-native-output.bcs", &output)?;
        write_new(dir, "payment-native-post-root.bin", &post_root)?;
        write_new(dir, "payment-observation.json", &observation)?;
    }
    Ok(())
}
