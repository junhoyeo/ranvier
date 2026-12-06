// SPDX-License-Identifier: AGPL-3.0-or-later
//! Fixture-self-consistent native full/sparse diagnostic, not a proof or trust
//! anchor. Input files are trusted local artifacts and are read without caps.
use super::{capture, pinned_full, Parent};
use crate::{
    authenticated_state::{strict_module_id, WitnessState, MAX_WITNESS_BYTES, MAX_WITNESS_ROWS},
    lab_publish_batch::{
        execute_on_assumed_full, execute_on_assumed_witness, LabBatchContext, StrictOverridePins,
    },
    sparse_openings::CaptureLimits,
    state_commitment, AptosExecutor, ExecutionSettings,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::transaction::{
    ExecutionStatus, SignedTransaction, TransactionPayload, TransactionStatus,
};
use move_core_types::account_address::AccountAddress;
use ranvier_core::Mode;
use std::{collections::BTreeSet, env, fs, io::Write, path::Path};

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

/// Input directory: a complete post-publication parent.bcs and one canonical
/// transactions.bcs signed entry call, both prepared by the fixture setup.
/// Publisher must match the actual key-derived address used for publication.
/// This test compares actual VM outputs; it does not infer loads from source.
#[test]
#[ignore = "requires local built/published fixture artifacts"]
fn full_and_sparse_load_calls() -> Result<()> {
    let dir = std::path::PathBuf::from(env::var("RANVIER_LOAD_FIXTURE")?);
    let output_dir = std::path::PathBuf::from(env::var("RANVIER_LOAD_OUTPUT")?);
    let publisher: AccountAddress = env::var("RANVIER_LOAD_PUBLISHER")?.parse()?;
    ensure!(
        !publisher.is_special(),
        "publisher must not use special-address exemption"
    );
    let parent_bytes = fs::read(dir.join("parent.bcs"))?;
    let parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        bcs::to_bytes(&parent)? == parent_bytes,
        "noncanonical parent"
    );
    let root = state_commitment(&parent.values)?;
    let version = parent.version;
    let signed = fs::read(dir.join("transactions.bcs"))?;
    let txns: Vec<SignedTransaction> = bcs::from_bytes(&signed)?;
    ensure!(
        txns.len() == 1 && bcs::to_bytes(&txns)? == signed,
        "expected one canonical transaction"
    );
    let TransactionPayload::EntryFunction(entry) = txns[0].payload() else {
        anyhow::bail!("expected a signed entry-function transaction");
    };
    ensure!(
        entry.module().address() == &publisher
            && entry.module().name().as_str() == "entry"
            && entry.function().as_str() == "run"
            && entry.ty_args().is_empty()
            && entry.args().is_empty(),
        "transaction does not call the expected publisher entry"
    );
    let chain = txns[0].chain_id().id();
    let features = fs::read(dir.join("features.bcs"))?;
    let gas = fs::read(dir.join("gas-v2.bcs"))?;
    let gas_v1 = if dir.join("gas-v1.bcs").exists() {
        Some(fs::read(dir.join("gas-v1.bcs"))?)
    } else {
        None
    };
    let context = LabBatchContext {
        expected_chain_id: chain,
        fixed_features_bcs: features,
        fixed_gas_v1_bcs: gas_v1,
        fixed_gas_v2_bcs: gas,
        override_pins: StrictOverridePins {
            enable_enum_option: true,
            enable_framework_for_option: true,
            option_builtin_hash: *HashValue::from_hex(
                "4ce5980ecbbb1c3e6e791609dac6d37f4cca1dbe2d9a1b00b517dcd095a12aae",
            )?
            .as_ref(),
            mem_builtin_hash: *HashValue::from_hex(
                "2bfb709b92928d7749b65e6f62e2203f51599bb51fdc97340907d9c3a18be2ea",
            )?
            .as_ref(),
        },
        max_transactions: 1,
        max_signed_bytes: signed.len(),
        max_gas_per_block: 100_000_000,
    };
    let cold = pinned_full(&parent_bytes, root, version)?;
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: context.max_gas_per_block,
    })?;
    let oracle = executor.execute(&cold, txns, Mode::SequentialOnly)?;
    ensure!(
        oracle.len() == 1
            && oracle[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "entry call did not succeed"
    );
    let keys = cold.accessed_keys()?;
    let mut absent = BTreeSet::new();
    let mut modules = BTreeSet::new();
    for key in &keys {
        if let Some(id) = strict_module_id(key)? {
            if !cold.snapshot().contains_key(key) {
                absent.insert(id);
            } else if id.address() == &publisher {
                modules.insert(id);
            }
        }
    }
    ensure!(
        modules
            .iter()
            .any(|id| id.name().as_str().starts_with("load_")),
        "no generated load-module reads observed in the cold full-state view"
    );
    let output_bytes = bcs::to_bytes(&oracle)?;
    let captured = capture(
        &parent_bytes,
        root,
        version,
        CaptureLimits {
            max_rows: MAX_WITNESS_ROWS,
            max_bytes: MAX_WITNESS_BYTES,
        },
        |full| {
            let run = execute_on_assumed_full(
                &context,
                root,
                version,
                full,
                absent.into_iter().collect(),
                &signed,
            )?;
            ensure!(
                bcs::to_bytes(&run.outputs)? == output_bytes,
                "strict full output differs from cold output"
            );
            Ok((run.outputs, run.roots))
        },
    )?;
    let input = WitnessState::new(root, version, &captured.witness)?;
    let replay = execute_on_assumed_witness(&context, root, version, &input, &signed)?;
    ensure!(
        bcs::to_bytes(&replay.outputs)? == output_bytes && replay.roots == captured.roots,
        "sparse output or roots differ from full run"
    );
    ensure!(
        replay.post_version == version.checked_add(1).context("version overflow")?,
        "wrong post version"
    );
    replay.witness.ensure_no_extra()?;
    // Consumers must check the exact marker bytes, not just file existence.
    // This marker is not crash-durable; no fsync or atomic rename is performed.
    fs::create_dir(&output_dir)?;
    write_new(&output_dir.join("witness.bcs"), &captured.witness)?;
    write_new(&output_dir.join("outputs.bcs"), &output_bytes)?;
    write_new(
        &output_dir.join("roots.bcs"),
        &bcs::to_bytes(&captured.roots)?,
    )?;
    write_new(
        &output_dir.join("COMPLETE"),
        b"fixture-self-consistent diagnostic\n",
    )?;
    println!("fixture-self-consistent: parent_root={root} version={version} full_read_user_modules={} gas_used={} witness_bytes={}",
        modules.len(), oracle[0].gas_used(), captured.witness.len());
    Ok(())
}
