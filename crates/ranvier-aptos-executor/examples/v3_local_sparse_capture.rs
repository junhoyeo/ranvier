// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local sparse capture for an already prepared parent and signed vector.
//! This does not establish the parent lineage or authorize a transaction.
#[allow(dead_code)]
#[path = "chain83_deposit_state_witness.rs"]
mod exporter;
#[path = "support/v3_draft_executor.rs"]
mod v3_draft_executor;

use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    on_chain_config::OnChainConfig,
    state_store::{state_key::StateKey, state_slot::StateSlot, state_value::StateValue,
        state_storage_usage::StateStorageUsage, StateViewResult, TStateView},
    transaction::{SignedTransaction, TransactionStatus},
};
use ranvier_aptos_executor::{apply_outputs, authenticated_state::{CumulativeOverlay, WitnessState},
    execution_spec::ExecutionSpecV1, state_commitment, wire::general_user_output, StateSnapshot};
use ranvier_core::Mode;
use std::{collections::{BTreeMap, BTreeSet}, fs::{self, OpenOptions}, io::Write, path::Path, sync::Mutex};

#[derive(serde::Serialize, serde::Deserialize)]
struct Parent { tag: [u8; 8], version: u64, values: StateSnapshot }

struct Recording<'a> { parent: &'a Parent, reads: Mutex<BTreeSet<StateKey>> }
impl TStateView for Recording<'_> {
    type Key = StateKey;
    fn next_version(&self) -> u64 { self.parent.version + 1 }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> { Ok(StateStorageUsage::Untracked) }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        self.reads.lock().map_err(|_| aptos_types::state_store::errors::StateViewError::Other(
            "poisoned reads".into()))?.insert(key.clone());
        Ok(StateSlot::from_db_get(self.parent.values.get(key).cloned()
            .map(|value| (self.parent.version, value))))
    }
}
struct RecordingOverlay<'a> { base: &'a Recording<'a>, writes: BTreeMap<StateKey, Option<StateValue>> }
impl TStateView for RecordingOverlay<'_> {
    type Key = StateKey;
    fn next_version(&self) -> u64 { self.base.next_version() }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> { self.base.get_usage() }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        match self.writes.get(key) {
            Some(value) => Ok(StateSlot::from_db_get(value.clone().map(|v| (self.base.parent.version, v)))),
            None => self.base.get_state_slot(key),
        }
    }
}
fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    OpenOptions::new().write(true).create_new(true).open(path)?.write_all(data)?;
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [parent_file, parent_root, signed_file, spec_path, pin_path, out_dir] = args.as_slice() else {
        anyhow::bail!("usage: v3_local_sparse_capture PARENT EXPECTED_PARENT_ROOT_HEX SIGNED_VECTOR GUEST_SPEC GUEST_PIN EMPTY_OUTPUT_DIR");
    };
    let data = fs::read(parent_file)?;
    let parent: Parent = bcs::from_bytes(&data)?;
    ensure!(parent.tag == *b"RVAPAR01" && bcs::to_bytes(&parent)? == data, "invalid parent");
    ensure!(parent.version < u64::MAX, "parent version overflow");
    let root = state_commitment(&parent.values)?;
    let expected = HashValue::from_hex(parent_root.to_string_lossy().as_ref())?;
    ensure!(root == expected, "parent root mismatch");
    let signed = fs::read(signed_file)?;
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&signed)?;
    ensure!(!txs.is_empty() && bcs::to_bytes(&txs)? == signed, "invalid signed vector");
    let view = Recording { parent: &parent, reads: Mutex::new(BTreeSet::new()) };
    let feature_key = StateKey::on_chain_config::<aptos_types::on_chain_config::Features>()?;
    let gas_key = StateKey::on_chain_config::<aptos_types::on_chain_config::GasScheduleV2>()?;
    let chain_key = StateKey::on_chain_config::<aptos_types::chain_id::ChainId>()?;
    let features = parent.values.get(&feature_key).ok_or_else(|| anyhow::anyhow!("missing features"))?.bytes();
    let gas = parent.values.get(&gas_key).ok_or_else(|| anyhow::anyhow!("missing gas"))?.bytes();
    let chain_id = aptos_types::chain_id::ChainId::fetch_config(&view)
        .ok_or_else(|| anyhow::anyhow!("missing chain ID"))?.id();
    let vm = v3_draft_executor::executor(spec_path, pin_path, chain_id, features.as_ref(), gas.as_ref())?;
    let outputs = vm.execute(&view, txs.clone(), Mode::SequentialOnly)?;
    ensure!(outputs.len() == txs.len(), "output count mismatch");
    ensure!(outputs.iter().all(|out| matches!(out.status(), TransactionStatus::Keep(_))),
        "discard or retry is outside this local capture");
    let spec: ExecutionSpecV1 = bcs::from_bytes(&fs::read(spec_path)?)?;
    let reserved: Vec<_> = spec.reserved_addresses.iter().copied()
        .map(move_core_types::account_address::AccountAddress::new).collect();
    let mut guard = RecordingOverlay { base: &view, writes: BTreeMap::new() };
    for output in &outputs {
        general_user_output::check_user_output(&guard, output, &reserved)?;
        for (key, op) in output.write_set().write_op_iter() {
            guard.writes.insert(key.clone(), op.as_state_value());
        }
    }
    let mut keys = view.reads.into_inner().map_err(|_| anyhow::anyhow!("poisoned reads"))?;
    keys.extend([feature_key.clone(), gas_key.clone(), chain_key.clone()]);
    for output in &outputs { keys.extend(output.write_set().write_op_iter().map(|(key, _)| key.clone())); }
    let leaves = exporter::leaves(&parent.values)?;
    let rows = keys.into_iter().map(|key| exporter::opening(&parent.values, &leaves, root, key))
        .collect::<Result<Vec<_>>>()?;
    let witness = bcs::to_bytes(&rows)?;
    let sparse = WitnessState::new(root, parent.version, &witness)?;
    for key in [&feature_key, &gas_key, &chain_key] { sparse.get_state_slot(key)?; }
    let sparse_outputs = vm.execute(&sparse, txs, Mode::SequentialOnly)?;
    ensure!(sparse_outputs == outputs, "sparse output mismatch");
    let mut before = CumulativeOverlay::new(&sparse);
    for output in &sparse_outputs {
        general_user_output::check_user_output(&before, output, &reserved)?;
        before.apply(output)?;
    }
    let roots = sparse.roots_after(&sparse_outputs)?;
    let mut post = parent.values.clone();
    apply_outputs(&mut post, &outputs);
    let post_root = state_commitment(&post)?;
    ensure!(roots.last() == Some(&post_root), "sparse post-root mismatch");
    sparse.ensure_no_extra()?;
    let dir = Path::new(out_dir);
    ensure!(dir.is_dir() && fs::read_dir(dir)?.next().is_none(), "output directory must be empty");
    write_new(&dir.join("witness.bcs"), &witness)?;
    write_new(&dir.join("native-output.bcs"), &bcs::to_bytes(&outputs)?)?;
    write_new(&dir.join("native-post-root.bin"), post_root.as_ref())?;
    Ok(())
}
