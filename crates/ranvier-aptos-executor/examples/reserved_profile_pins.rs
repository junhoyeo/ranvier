// SPDX-License-Identifier: AGPL-3.0-or-later
//! Extract configuration evidence from the separately root-pinned local test parent.
//! This does not authenticate a production genesis or execute the publication gate.
#[allow(dead_code)]
#[path = "support/tao_genesis.rs"]
mod tao_genesis;
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_config::AccountResource,
    on_chain_config::{FeatureFlag, Features, GasSchedule, GasScheduleV2},
    state_store::{state_key::StateKey, TStateView},
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
};
use aptos_vm_environment::environment::AptosEnvironment;
use move_core_types::identifier::Identifier;
use move_vm_runtime::WithRuntimeEnvironment;
use ranvier_aptos_executor::{state_commitment, wire, AptosExecutor, ExecutionSettings};
use ranvier_core::Mode;
use std::{collections::BTreeSet, fs, path::PathBuf, sync::Mutex};

#[derive(serde::Deserialize)]
struct LocalParent {
    tag: [u8; 8],
    version: u64,
    values: ranvier_aptos_executor::StateSnapshot,
}

struct RecordingView {
    rows: ranvier_aptos_executor::StateSnapshot,
    reads: Mutex<BTreeSet<StateKey>>,
}
impl TStateView for RecordingView {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        2
    }
    fn get_usage(
        &self,
    ) -> aptos_types::state_store::StateViewResult<
        aptos_types::state_store::state_storage_usage::StateStorageUsage,
    > {
        Ok(aptos_types::state_store::state_storage_usage::StateStorageUsage::Untracked)
    }
    fn get_state_slot(
        &self,
        key: &StateKey,
    ) -> aptos_types::state_store::StateViewResult<aptos_types::state_store::state_slot::StateSlot>
    {
        self.reads
            .lock()
            .map_err(|_| {
                aptos_types::state_store::errors::StateViewError::Other("poisoned reads".into())
            })?
            .insert(key.clone());
        Ok(
            aptos_types::state_store::state_slot::StateSlot::from_db_get(
                self.rows.get(key).cloned().map(|v| (1, v)),
            ),
        )
    }
}

fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    let [parent_file, signed_file, raw_file, out] = args.as_slice() else {
        anyhow::bail!("usage: reserved_profile_pins PINNED_PARENT PINNED_SIGNED PINNED_RAW_OUTPUT NEW_OUTPUT_DIR");
    };
    let bytes = fs::read(parent_file)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes))
            == "9e3c3b2c25830d42e69be28ae9319f667e80422a332e511c2bf2dea9f2512749",
        "wrong parent bytes"
    );
    // The normal wire decoder classifies production profiles, which this
    // no-delayed local test genesis intentionally does not claim to be.
    let parent: LocalParent = bcs::from_bytes(&bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 1,
        "wrong parent binding"
    );
    let rows = parent.values;
    ensure!(
        format!("{:x}", state_commitment(&rows)?)
            == "6b95c95fcdb75e0ec8e11b4d95992d4f4981ec32d5075dde098775a45a5c0994",
        "root mismatch"
    );
    ensure!(
        wire::encode_parent(1, rows.clone())? == bytes,
        "noncanonical parent"
    );
    let state = InMemoryStateStore::new_with_state_values(rows);
    ensure!(
        state.get_chain_id()?.id() == 79,
        "unexpected local chain ID"
    );
    let value = |key: StateKey| -> Result<Option<Vec<u8>>> {
        Ok(state.get_state_value(&key)?.map(|v| v.bytes().to_vec()))
    };
    let features_bytes =
        value(StateKey::on_chain_config::<Features>()?)?.context("missing features")?;
    let features: Features = bcs::from_bytes(&features_bytes)?;
    ensure!(
        !features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "bit36 enabled"
    );
    ensure!(
        features.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET),
        "bit41 disabled"
    );
    ensure!(
        bcs::to_bytes(&features)? == features_bytes,
        "noncanonical features"
    );
    let gas_v1 = value(StateKey::on_chain_config::<GasSchedule>()?)?;
    if let Some(bytes) = &gas_v1 {
        let gas: GasSchedule = bcs::from_bytes(bytes)?;
        ensure!(bcs::to_bytes(&gas)? == *bytes, "noncanonical gas v1");
    }
    let gas_v2 = value(StateKey::on_chain_config::<GasScheduleV2>()?)?.context("missing gas v2")?;
    let gas: GasScheduleV2 = bcs::from_bytes(&gas_v2)?;
    ensure!(bcs::to_bytes(&gas)? == gas_v2, "noncanonical gas v2");
    let env = AptosEnvironment::new_with_delayed_field_optimization_enabled(&state);
    ensure!(
        !env.vm_config().delayed_field_optimization_enabled,
        "runtime delayed optimization enabled"
    );
    let option = env.runtime_environment().get_option_module_bytes();
    let mem = env.runtime_environment().get_mem_module_bytes();
    let hash = |data: &[u8]| format!("{:x}", HashValue::sha3_256_of(data));
    let (_, sponsor, _, _) = tao_genesis::actors();
    ensure!(
        sponsor.auth_key() == sponsor.address().to_vec(),
        "sponsor not key-derived"
    );
    ensure!(
        !sponsor.address().is_special() && *sponsor.address() != "0xa11ce".parse()?,
        "reserved sponsor"
    );
    let sponsor_account = state
        .get_resource::<AccountResource>(*sponsor.address())?
        .context("missing sponsor account")?;
    ensure!(
        sponsor_account.authentication_key() == sponsor.auth_key()
            && sponsor_account.sequence_number() == 1,
        "unexpected sponsor auth or sequence"
    );
    let sponsor_balance = tao_genesis::balance(&state, *sponsor.address())?;
    ensure!(sponsor_balance > 0, "sponsor unfunded");
    let sentinel = sponsor
        .transaction()
        .sequence_number(1)
        .chain_id(state.get_chain_id()?)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(EntryFunction::new(
            "0x1::aptos_account".parse()?,
            Identifier::new("transfer_coins")?,
            vec!["0x1::tao_coin::TaoCoin".parse()?],
            vec![bcs::to_bytes(sponsor.address())?, bcs::to_bytes(&1u64)?],
        ))
        .sign();
    sentinel.verify_signature()?;
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let sentinel_recording = RecordingView {
        rows: state.to_btree_map(),
        reads: Mutex::new(BTreeSet::new()),
    };
    let sentinel_outputs = vm.execute(
        &sentinel_recording,
        vec![sentinel.clone()],
        Mode::SequentialOnly,
    )?;
    ensure!(
        sentinel_outputs.len() == 1
            && sentinel_outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "sentinel failed on original parent: {:?}",
        sentinel_outputs.first().map(|o| o.status())
    );
    let signed_bytes = fs::read(signed_file)?;
    let raw_bytes = fs::read(raw_file)?;
    ensure!(
        hash(&signed_bytes) == "92641817088787741b88b4294e188977070e9ce89d846e9fcc1a43d56bcc779b",
        "wrong signed publication"
    );
    ensure!(
        hash(&raw_bytes) == "541c22e578f48ab41bd442df64b81a297f58e8d5462b2dba92f92d66350e1682",
        "wrong raw output"
    );
    let signed: aptos_types::transaction::SignedTransaction = bcs::from_bytes(&signed_bytes)?;
    signed.verify_signature()?;
    ensure!(
        bcs::to_bytes(&signed)? == signed_bytes,
        "noncanonical signed publication"
    );
    let raw: Vec<aptos_types::transaction::TransactionOutput> = bcs::from_bytes(&raw_bytes)?;
    ensure!(bcs::to_bytes(&raw)? == raw_bytes, "noncanonical raw output");
    let recording = RecordingView {
        rows: state.to_btree_map(),
        reads: Mutex::new(BTreeSet::new()),
    };
    // Record preflight config lookups plus the cold VM reads on the same parent.
    for key in [
        StateKey::on_chain_config::<aptos_types::chain_id::ChainId>()?,
        StateKey::on_chain_config::<Features>()?,
        StateKey::on_chain_config::<GasSchedule>()?,
        StateKey::on_chain_config::<GasScheduleV2>()?,
    ] {
        recording.get_state_value(&key)?;
    }
    let replay = vm.execute(&recording, vec![signed], Mode::SequentialOnly)?;
    ensure!(
        replay == raw,
        "cold replay differs from retained raw output"
    );
    let mut reads = recording
        .reads
        .into_inner()
        .map_err(|_| anyhow::anyhow!("poisoned reads"))?;
    let cold_reads = reads.len();
    for output in &raw {
        reads.extend(
            output
                .write_set()
                .write_op_iter()
                .map(|(key, _)| key.clone()),
        );
    }
    let reads_bytes = bcs::to_bytes(&reads.into_iter().collect::<Vec<_>>())?;
    let mut sentinel_reads = sentinel_recording
        .reads
        .into_inner()
        .map_err(|_| anyhow::anyhow!("poisoned sentinel reads"))?;
    for output in &sentinel_outputs {
        sentinel_reads.extend(
            output
                .write_set()
                .write_op_iter()
                .map(|(key, _)| key.clone()),
        );
    }
    let sentinel_reads_bytes = bcs::to_bytes(&sentinel_reads.into_iter().collect::<Vec<_>>())?;
    let report = serde_json::json!({
        "cold_reads": cold_reads,
        "reads_union_output_writes_sha3": hash(&reads_bytes),
        "sentinel_reads_union_writes_sha3": hash(&sentinel_reads_bytes),
        "scope": "local test parent config; not production authority or gate verdict",
        "chain_id": state.get_chain_id()?.id(),
        "sentinel_sender": sponsor.address().to_hex_literal(),
        "sentinel_sequence": sponsor_account.sequence_number(),
        "sentinel_balance": sponsor_balance,
        "sentinel_sha3": hash(&bcs::to_bytes(&sentinel)?),
        "sentinel_output_sha3": hash(&bcs::to_bytes(&sentinel_outputs)?),
        "feature36": features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "feature41": features.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET),
        "features_sha3": hash(&features_bytes),
        "gas_v1_sha3": gas_v1.as_ref().map(|b| hash(b)),
        "gas_v2_sha3": hash(&gas_v2),
        "enable_enum_option": env.vm_config().enable_enum_option,
        "enable_framework_for_option": env.vm_config().enable_framework_for_option,
        "option_builtin_sha3": hash(&option),
        "mem_builtin_sha3": hash(&mem),
    });
    fs::create_dir(out)?;
    fs::write(out.join("reads-union-writes.bcs"), reads_bytes)?;
    fs::write(
        out.join("sentinel-reads-union-writes.bcs"),
        sentinel_reads_bytes,
    )?;
    fs::write(out.join("sentinel.bcs"), bcs::to_bytes(&sentinel)?)?;
    fs::write(
        out.join("sentinel-outputs.bcs"),
        bcs::to_bytes(&sentinel_outputs)?,
    )?;
    fs::write(out.join("features.bcs"), features_bytes)?;
    if let Some(bytes) = gas_v1 {
        fs::write(out.join("gas-v1.bcs"), bytes)?;
    }
    fs::write(out.join("gas-v2.bcs"), gas_v2)?;
    fs::write(out.join("pins.json"), serde_json::to_vec_pretty(&report)?)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
