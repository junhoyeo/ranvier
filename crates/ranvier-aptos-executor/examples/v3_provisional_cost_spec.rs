// SPDX-License-Identifier: AGPL-3.0-or-later
//! Build a non-finalizable diagnostic spec with the v6 provisional work policy.
//! Input outputs are not authenticated; a guest must derive its own cost facts.
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use aptos_types::transaction::{SignedTransaction, TransactionOutput};
use ranvier_aptos_executor::{
    execution_spec::{provisional_proving_cost_policy, CompiledExecutionSpecV1},
    proving_cost_policy::{evaluate_cost, CostItem}, proving_work_spec::Calibrated,
    v3_cost_facts::kept_item,
};
use std::{fs::{self, OpenOptions}, io::Write, path::Path};

fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    OpenOptions::new().write(true).create_new(true).open(dir.join(name))?.write_all(bytes)?;
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [signed_path, outputs_path, witness_path, out_dir] = args.as_slice() else {
        anyhow::bail!("usage: v3_provisional_cost_spec SIGNED OUTPUTS WITNESS EMPTY_OUTPUT_DIR");
    };
    let base = CompiledExecutionSpecV1::from_embedded(
        include_bytes!("../../../proofs/v3-execution-diagnostic/fixtures/chain184-v6-spec.bcs"),
        include_bytes!("../../../proofs/v3-execution-diagnostic/fixtures/chain184-v6-spec-digest.bin"),
    )?;
    let signed_bytes = fs::read(signed_path)?;
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&signed_bytes)?;
    ensure!(!txs.is_empty() && bcs::to_bytes(&txs)? == signed_bytes, "noncanonical signed vector");
    let raw_outputs = fs::read(outputs_path)?;
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&raw_outputs)?;
    ensure!(txs.len() == outputs.len() && bcs::to_bytes(&outputs)? == raw_outputs,
        "invalid output vector");
    let witness = fs::read(witness_path)?;
    let mut items = Vec::with_capacity(txs.len());
    for (index, (txn, output)) in txs.iter().zip(&outputs).enumerate() {
        let bytes = bcs::to_bytes(txn)?;
        let item = kept_item(&bytes, output, false)?;
        if let CostItem::Keep { signed_bytes, execution_gas, io_gas, .. } = item {
            println!("tx={index} signed_bytes={signed_bytes} execution_gas={execution_gas} io_gas={io_gas} total_gas={}", output.gas_used());
        }
        items.push(item);
    }
    let mut spec = base.spec().clone();
    // Diagnostic-only #222 genesis from separately retained local evidence.
    // It is not an L1 deployment or finality claim.
    let genesis = HashValue::from_hex("a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5")?;
    spec.genesis_state_root = Calibrated::Value(*genesis.as_ref());
    spec.genesis_version = Calibrated::Value(0);
    spec.proving_work = provisional_proving_cost_policy();
    let cost = evaluate_cost(&spec.proving_work, u64::try_from(witness.len())?, 0, &items)
        .map_err(|error| anyhow::anyhow!("provisional cost rejected: {error:?}"))?;
    let digest = spec.draft_hash()?;
    ensure!(spec.validate_for_finalization(&digest).is_err(), "diagnostic policy unexpectedly qualified");
    let commitment = spec.v3_spec_commitment()?;
    let encoded = spec.canonical_bytes()?;
    let report = serde_json::json!({"diagnostic_only":true,"outputs_authenticated":false,
        "witness_bytes":witness.len(),"deposit_count":0,"proving_cost_total":cost,
        "diagnostic_genesis_root":format!("{genesis:x}"),"diagnostic_genesis_version":0,
        "spec_digest":format!("{:x}",HashValue::new(digest)),
        "spec_commitment":format!("{:x}",HashValue::new(commitment))});
    let out = Path::new(out_dir);
    ensure!(out.is_dir() && fs::read_dir(out)?.next().is_none(), "output directory must be empty");
    write_new(out, "spec.bcs", &encoded)?;
    write_new(out, "spec-digest.bin", &digest)?;
    write_new(out, "spec-commitment.bin", &commitment)?;
    write_new(out, "observation.json", &serde_json::to_vec_pretty(&report)?)?;
    Ok(())
}
