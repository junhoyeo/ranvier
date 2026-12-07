// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local genesis-root synthetic system+user capture. No L1 or settlement authority.
#[allow(dead_code)]
#[path = "chain83_deposit_state_witness.rs"]
mod exporter;
#[path = "support/v3_draft_executor.rs"]
mod v3_draft_executor;

use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{chain_id::ChainId, on_chain_config::{Features, GasScheduleV2, OnChainConfig},
    state_store::{state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage, StateViewResult, TStateView},
    transaction::{ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus}};
use move_core_types::account_address::AccountAddress;
use ranvier_aptos_executor::{apply_outputs, authenticated_state::{VersionedOverlay, WitnessState}, state_commitment,
    execution_spec::ExecutionSpecV1, proving_work_spec::Calibrated, strict_fee_statement, tao_system_dispatch::{dispatch, Deposit}, wire::{deposit_transition::move_prefix,
        general_user_output, v3_boundary_state}, withdrawal_events, StateSnapshot};
use ranvier_core::{tao_deposit_witness::DepositWitness, tao_deposits::DepositPrefix, Mode};
use std::{collections::BTreeSet, fs::{self, OpenOptions}, io::Write, path::Path, sync::Mutex};

#[derive(serde::Serialize, serde::Deserialize)]
struct Parent { tag: [u8; 8], version: u64, values: StateSnapshot }
struct Recording<'a> { parent: &'a Parent, reads: Mutex<BTreeSet<StateKey>> }
impl TStateView for Recording<'_> {
    type Key = StateKey;
    fn next_version(&self) -> u64 { self.parent.version + 1 }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> { Ok(StateStorageUsage::Untracked) }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        self.reads.lock().map_err(|_| aptos_types::state_store::errors::StateViewError::Other("poisoned reads".into()))?.insert(key.clone());
        Ok(StateSlot::from_db_get(self.parent.values.get(key).cloned().map(|v| (self.parent.version, v))))
    }
}
fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    OpenOptions::new().write(true).create_new(true).open(dir.join(name))?.write_all(bytes)?;
    Ok(())
}
fn boundary(state: &impl TStateView<Key=StateKey>, instance: &[u8;32], holder: AccountAddress) -> Result<serde_json::Value> {
    let prefix = move_prefix(state, instance)?;
    Ok(serde_json::json!({"supply":v3_boundary_state::supply(state)?.to_string(),
        "holder_balance":v3_boundary_state::holding_fa_balance(state, holder)?,
        "deposit_count":prefix.count,"deposit_total":prefix.cumulative_rao.to_string(),
        "deposit_digest":format!("{:x}",HashValue::new(prefix.digest))}))
}
fn execute<S: TStateView<Key=StateKey> + Sync>(base: &S, witness: &DepositWitness,
    txs: &[SignedTransaction], spec: &ExecutionSpecV1, pin: &[u8; 32], holder: AccountAddress)
    -> Result<(Vec<TransactionOutput>, Vec<serde_json::Value>)> {
    let mut state = VersionedOverlay::new(base, 0)?;
    let mut outputs = Vec::new();
    let mut boundaries = vec![boundary(&state, &witness.instance, holder)?];
    let mut prefix = DepositPrefix::default();
    ensure!(move_prefix(&state, &witness.instance)? == prefix && v3_boundary_state::supply(&state)? == 0,
        "genesis deposit state not zero");
    for record in &witness.records {
        ensure!(record.move_receiver != [0; 32] && record.native_refund_account != [0; 32] && record.amount_rao > 0, "invalid deposit identity");
        let receiver = AccountAddress::new(record.move_receiver);
        let before = v3_boundary_state::tao_balance(&state, receiver)?;
        let next = prefix.append(&witness.instance, record).context("deposit prefix overflow")?;
        let output = dispatch(&state, &Deposit { instance:witness.instance, receiver,
            refund:AccountAddress::new(record.native_refund_account), index:prefix.count, rao:record.amount_rao })?;
        ensure!(output.status() == &TransactionStatus::Keep(ExecutionStatus::Success) && output.gas_used() == 0,
            "deposit failed or charged gas");
        state.apply(&output)?;
        ensure!(move_prefix(&state, &witness.instance)? == next &&
            v3_boundary_state::supply(&state)? == next.cumulative_rao &&
            before.checked_add(record.amount_rao) == Some(v3_boundary_state::tao_balance(&state, receiver)?), "deposit poststate mismatch");
        prefix = next;
        outputs.push(output);
        boundaries.push(boundary(&state, &witness.instance, holder)?);
    }
    ensure!(prefix == witness.end && state.version() == 2, "issuance boundary mismatch");
    let feature_key = StateKey::on_chain_config::<Features>()?;
    let gas_key = StateKey::on_chain_config::<GasScheduleV2>()?;
    let feature_value = state.get_state_value(&feature_key)?.context("missing features")?;
    let gas_value = state.get_state_value(&gas_key)?.context("missing gas")?;
    let chain = ChainId::fetch_config(&state).context("missing chain id")?.id();
    let vm = v3_draft_executor::executor_with_spec(spec, pin, chain,
        feature_value.bytes().as_ref(), gas_value.bytes().as_ref())?;
    let user_outputs = vm.execute(&state, txs.to_vec(), Mode::SequentialOnly)?;
    ensure!(user_outputs.len() == 2, "expected two user outputs");
    let reserved: Vec<_> = spec.reserved_addresses.iter().copied().map(AccountAddress::new).collect();
    for output in user_outputs {
        ensure!(output.status() == &TransactionStatus::Keep(ExecutionStatus::Success), "user transaction failed: {:?}", output.status());
        general_user_output::check_user_output(&state, &output, &reserved)?;
        state.apply(&output)?;
        outputs.push(output);
        boundaries.push(boundary(&state, &witness.instance, holder)?);
    }
    ensure!(state.version() == 4 && move_prefix(&state, &witness.instance)? == witness.end, "final boundary mismatch");
    // No withdrawal events occur in this fixture; epoch/height are not authority.
    ensure!(withdrawal_events::withdrawal_leaves(witness.instance, 0, 0, &outputs)?.is_empty(), "unexpected withdrawal");
    Ok((outputs, boundaries))
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [genesis_path, witness_path, signed_path, expected_user_path, expected_signed_sha3, expected_user_sha3, spec_path, pin_path, out_dir] = args.as_slice() else {
        anyhow::bail!("usage: v3_genesis_batch_capture GENESIS DEPOSIT_WITNESS SIGNED EXPECTED_USER_OUTPUTS EXPECTED_SIGNED_SHA3 EXPECTED_USER_SHA3 SPEC PIN EMPTY_OUTPUT_DIR");
    };
    let genesis = fs::read(genesis_path)?;
    ensure!(format!("{:x}",HashValue::sha3_256_of(&genesis)) == "35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e", "wrong genesis");
    let parent: Parent = bcs::from_bytes(&genesis)?;
    ensure!(parent.tag == *b"RVAPAR01" && parent.version == 0 && bcs::to_bytes(&parent)? == genesis, "invalid genesis encoding");
    let root = state_commitment(&parent.values)?;
    ensure!(format!("{root:x}") == "a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5", "wrong genesis root");
    let deposit_bytes = fs::read(witness_path)?;
    let witness = DepositWitness::decode(&deposit_bytes).map_err(|e| anyhow::anyhow!("invalid deposit witness: {e:?}"))?;
    ensure!(witness.encode() == deposit_bytes && witness.pre_version == 0 && witness.pre_state_root == *root.as_ref() &&
        witness.old == DepositPrefix::default() && witness.records.len() == 2 && witness.verifies_fold(), "invalid issuance input");
    let signed = fs::read(signed_path)?;
    ensure!(format!("{:x}",HashValue::sha3_256_of(&signed)) == expected_signed_sha3.to_string_lossy().to_lowercase(), "signed provenance hash mismatch");
    let expected_user = fs::read(expected_user_path)?;
    ensure!(format!("{:x}",HashValue::sha3_256_of(&expected_user)) == expected_user_sha3.to_string_lossy().to_lowercase(), "user output provenance hash mismatch");
    let (spec, pin) = v3_draft_executor::load_spec(spec_path, pin_path)?;
    ensure!(spec.genesis_state_root == Calibrated::Value(*root.as_ref()) &&
        spec.genesis_version == Calibrated::Value(0), "spec genesis anchor mismatch");
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&signed)?;
    ensure!(txs.len() == 2 && bcs::to_bytes(&txs)? == signed, "invalid user vector");
    for tx in &txs { tx.verify_signature().map_err(|_| anyhow::anyhow!("bad signature"))?; }
    let holder: AccountAddress = "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d".parse()?;
    let recording = Recording { parent: &parent, reads: Mutex::new(BTreeSet::new()) };
    let (outputs, boundaries) = execute(&recording, &witness, &txs, &spec, &pin, holder)?;
    ensure!(bcs::to_bytes(&outputs[2..])? == expected_user, "user outputs differ from previous native capture");
    let keys = recording.reads.into_inner().map_err(|_| anyhow::anyhow!("poisoned reads"))?;
    let leaves = exporter::leaves(&parent.values)?;
    let rows = keys.into_iter().map(|key| exporter::opening(&parent.values, &leaves, root, key)).collect::<Result<Vec<_>>>()?;
    let sparse_bytes = bcs::to_bytes(&rows)?;
    let sparse = WitnessState::new(root, 0, &sparse_bytes)?;
    let (replayed, sparse_boundaries) = execute(&sparse, &witness, &txs, &spec, &pin, holder)?;
    ensure!(bcs::to_bytes(&replayed)? == bcs::to_bytes(&outputs)? && sparse_boundaries == boundaries, "sparse execution differs");
    let roots = sparse.roots_after(&replayed)?;
    let mut values = parent.values.clone();
    for (output, expected) in outputs.iter().zip(&roots) {
        apply_outputs(&mut values, std::slice::from_ref(output));
        ensure!(state_commitment(&values)? == *expected, "post root differs");
    }
    sparse.ensure_no_extra()?;
    let mut fees = vec![serde_json::json!({"gross":0,"storage_fee":0,"storage_refund":0,"gas":0,"system":true}),
        serde_json::json!({"gross":0,"storage_fee":0,"storage_refund":0,"gas":0,"system":true})];
    for (tx, output) in txs.iter().zip(&outputs[2..]) {
        let fee = strict_fee_statement::extract(output)?;
        let gross = fee.gas_used().checked_mul(tx.gas_unit_price()).context("gross overflow")?;
        fees.push(serde_json::json!({"gross":gross,"storage_fee":fee.storage_fee_used(),"storage_refund":fee.storage_fee_refund(),
            "gas":fee.gas_used(),"execution":fee.execution_gas_used(),"io":fee.io_gas_used()}));
    }
    let output_bytes = bcs::to_bytes(&outputs)?;
    let report = serde_json::json!({"synthetic":true,"l1_authenticated":false,"pre_version":0,"post_version":4,
        "pre_root":format!("{root:x}"),"roots":roots.iter().map(|r|format!("{r:x}")).collect::<Vec<_>>(),
        "spec_digest":format!("{:x}",HashValue::new(pin)),
        "signed_sha3":format!("{:x}",HashValue::sha3_256_of(&signed)),
        "expected_user_outputs_sha3":format!("{:x}",HashValue::sha3_256_of(&expected_user)),
        "combined_outputs_sha3":format!("{:x}",HashValue::sha3_256_of(&output_bytes)),
        "witness_sha3":format!("{:x}",HashValue::sha3_256_of(&sparse_bytes)),"witness_bytes":sparse_bytes.len(),
        "boundaries":boundaries,"per_output_fees":fees});
    let dir = Path::new(out_dir);
    ensure!(dir.is_dir() && fs::read_dir(dir)?.next().is_none(), "output directory must be empty");
    write_new(dir, "witness.bcs", &sparse_bytes)?;
    write_new(dir, "combined-output.bcs", &output_bytes)?;
    write_new(dir, "post-root.bin", roots.last().context("missing post root")?.as_ref())?;
    write_new(dir, "observation.json", &serde_json::to_vec_pretty(&report)?)?;
    Ok(())
}
