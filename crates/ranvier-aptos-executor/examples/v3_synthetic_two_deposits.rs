// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local synthetic deposit replay. These records have no L1 authentication.
#[path = "support/v3_plain_supply.rs"]
mod v3_plain_supply;
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{FeatureFlag, Features, OnChainConfig},
    state_store::{state_key::StateKey, state_slot::StateSlot,
        state_storage_usage::StateStorageUsage, StateViewResult, TStateView},
    transaction::{ExecutionStatus, TransactionStatus},
};
use move_core_types::account_address::AccountAddress;
use ranvier_aptos_executor::{apply_outputs, profile::framework_digest, state_commitment,
    tao_system_dispatch::{dispatch, Deposit}, wire::deposit_transition::{balance, move_prefix},
    StateSnapshot};
use ranvier_core::{tao_deposit_witness::DepositWitness, tao_deposits::{DepositPrefix, TaoDeposit}};
use v3_plain_supply::supply;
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
fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    OpenOptions::new().write(true).create_new(true).open(dir.join(name))?.write_all(bytes)?;
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [genesis_path, records_path, output_dir] = args.as_slice() else {
        anyhow::bail!("usage: v3_synthetic_two_deposits GENESIS RECORDS_JSON EMPTY_OUTPUT_DIR");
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
    let outputs_bytes = bcs::to_bytes(&outputs)?;
    let report = serde_json::json!({"synthetic":true,"l1_authenticated":false,
        "pre_root":format!("{root:x}"),"pre_version":0,"roots":roots,"post_version":parent.version,
        "input_count":2,"kept_count":2,"outputs_sha3":format!("{:x}",HashValue::sha3_256_of(&outputs_bytes)),
        "deposit_count":prefix.count,"deposit_total":prefix.cumulative_rao.to_string(),
        "deposit_digest":format!("{:x}",HashValue::new(prefix.digest))});
    let dir = Path::new(output_dir);
    ensure!(dir.is_dir() && fs::read_dir(dir)?.next().is_none(), "output directory must be empty");
    write_new(dir, "records.json", &input_bytes)?;
    write_new(dir, "deposit-witness.bin", &witness_bytes)?;
    write_new(dir, "outputs.bcs", &outputs_bytes)?;
    write_new(dir, "post-parent.bcs", &bcs::to_bytes(&parent)?)?;
    write_new(dir, "observation.json", &serde_json::to_vec_pretty(&report)?)?;
    Ok(())
}
