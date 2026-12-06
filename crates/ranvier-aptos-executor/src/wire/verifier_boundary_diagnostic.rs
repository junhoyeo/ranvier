// SPDX-License-Identifier: AGPL-3.0-or-later
//! Direct-publish research capture. Inputs are trusted local fixture artifacts.
use super::{capture, pinned_full, Parent};
use crate::{
    authenticated_state::{strict_module_id, WitnessState, MAX_WITNESS_BYTES, MAX_WITNESS_ROWS},
    lab_publish_batch::{
        boundary_verifier_config_bcs, execute_on_assumed_full, execute_on_assumed_witness,
        LabBatchContext, StrictOverridePins,
    },
    sparse_openings::CaptureLimits,
    state_commitment, AptosExecutor, ExecutionSettings,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::transaction::{SignedTransaction, TransactionPayload, TransactionStatus};
use move_binary_format::{access::ModuleAccess, file_format::Visibility, CompiledModule};
use ranvier_core::Mode;
use std::{collections::BTreeSet, env, fs, path::Path};

fn has_public_f2047(module: &CompiledModule) -> bool {
    module.function_defs.iter().any(|def| {
        let handle = module.function_handle_at(def.function);
        def.visibility == Visibility::Public
            && module.identifier_at(handle.name).as_str() == "f2047"
    })
}

fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(name))?;
    f.write_all(bytes)?;
    Ok(())
}

/// A cold non-Keep result or a gate failure is recorded, not reclassified as
/// an accepted/rejected publication. Only Keep results can produce a witness.
#[test]
#[ignore = "requires prepared local parent and compiled package artifacts"]
fn capture_direct_boundary() -> Result<()> {
    let input = std::path::PathBuf::from(env::var("RANVIER_BOUNDARY_INPUT")?);
    let output = std::path::PathBuf::from(env::var("RANVIER_BOUNDARY_OUTPUT")?);
    let expected_root = HashValue::from_hex(&env::var("RANVIER_BOUNDARY_ROOT")?)?;
    let version: u64 = env::var("RANVIER_BOUNDARY_VERSION")?.parse()?;
    let case = env::var("RANVIER_BOUNDARY_CASE")?;
    ensure!(
        ["limit", "over", "upgrade-incompatible"].contains(&case.as_str()),
        "unknown case"
    );
    let parent_bytes = fs::read(input.join("parent.bcs"))?;
    let parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        bcs::to_bytes(&parent)? == parent_bytes
            && parent.version == version
            && state_commitment(&parent.values)? == expected_root,
        "parent pin mismatch"
    );
    let signed = fs::read(input.join("transactions.bcs"))?;
    let txns: Vec<SignedTransaction> = bcs::from_bytes(&signed)?;
    ensure!(
        txns.len() == 1 && bcs::to_bytes(&txns)? == signed,
        "expected one canonical transaction"
    );
    let TransactionPayload::EntryFunction(entry) = txns[0].payload() else {
        anyhow::bail!("not an entry call")
    };
    ensure!(
        entry.module().address() == &move_core_types::account_address::AccountAddress::ONE
            && entry.module().name().as_str() == "code"
            && entry.function().as_str() == "publish_package_txn"
            && entry.ty_args().is_empty()
            && entry.args().len() == 2,
        "not a direct package publication"
    );
    let metadata: Vec<u8> = bcs::from_bytes(&entry.args()[0])?;
    let modules: Vec<Vec<u8>> = bcs::from_bytes(&entry.args()[1])?;
    ensure!(
        bcs::to_bytes(&metadata)? == entry.args()[0] && bcs::to_bytes(&modules)? == entry.args()[1],
        "noncanonical publication arguments"
    );
    ensure!(
        modules.len() == 1 && !txns[0].sender().is_special(),
        "expected one module and non-special publisher"
    );
    let module = CompiledModule::deserialize(&modules[0])?;
    ensure!(
        module.self_id().address() == &txns[0].sender(),
        "publisher mismatch"
    );
    let expected_count = if case == "over" { 2049 } else { 2048 };
    ensure!(
        module.function_defs.len() == expected_count,
        "compiled function count mismatch"
    );
    let module_key = aptos_types::state_store::state_key::StateKey::module_id(&module.self_id());
    let base_bytes = if case == "upgrade-incompatible" {
        let bytes = fs::read(input.join("base-module.mv"))?;
        let base = CompiledModule::deserialize(&bytes)?;
        ensure!(
            base.self_id() == module.self_id()
                && base.function_defs.len() == 2048
                && has_public_f2047(&base)
                && !has_public_f2047(&module),
            "invalid upgrade pair"
        );
        let installed = parent
            .values
            .get(&module_key)
            .context("base module absent from parent")?;
        ensure!(
            installed.bytes().as_ref() == bytes.as_slice(),
            "base module bytes not installed in parent"
        );
        Some(bytes)
    } else {
        ensure!(
            !parent.values.contains_key(&module_key),
            "fresh candidate exists in parent"
        );
        None
    };
    let features = fs::read(input.join("features.bcs"))?;
    let gas = fs::read(input.join("gas-v2.bcs"))?;
    let root = expected_root;
    let context = LabBatchContext {
        expected_chain_id: txns[0].chain_id().id(),
        fixed_features_bcs: features.clone(),
        fixed_gas_v1_bcs: None,
        fixed_gas_v2_bcs: gas.clone(),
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
    let verifier = boundary_verifier_config_bcs(&cold)?;
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: context.max_gas_per_block,
    })?;
    fs::create_dir(&output)?;
    write_new(&output, "parent.bcs", &parent_bytes)?;
    write_new(&output, "transactions.bcs", &signed)?;
    write_new(&output, "module.mv", &modules[0])?;
    if let Some(bytes) = &base_bytes {
        write_new(&output, "base-module.mv", bytes)?;
    }
    write_new(&output, "features.bcs", &features)?;
    write_new(&output, "gas-v2.bcs", &gas)?;
    write_new(&output, "verifier.bcs", &verifier)?;
    let mut report = serde_json::json!({
        "case": case, "phase": "cold",
        "module_id": module.self_id().to_string(), "function_definitions": module.function_defs.len(),
        "module_bytes": modules[0].len(), "module_sha3": format!("{:x}", HashValue::sha3_256_of(&modules[0])),
        "base_module_sha3": base_bytes.as_ref().map(|bytes| format!("{:x}", HashValue::sha3_256_of(bytes))),
        "signed_sha3": format!("{:x}", HashValue::sha3_256_of(&signed)),
        "parent_root": format!("{:x}", root), "parent_version": version,
        "verifier_config_sha3": format!("{:x}", HashValue::sha3_256_of(&verifier)),
        "classification": "unattributed",
        "max_function_definitions": 2048, "max_gas_per_block": context.max_gas_per_block,
        "staged": "untested", "in_batch": "untested",
    });
    let oracle = match executor.execute(&cold, txns, Mode::SequentialOnly) {
        Ok(outputs) if outputs.len() == 1 => outputs,
        Ok(outputs) => {
            report["error"] = format!("cold VM output count {}", outputs.len()).into();
            write_new(&output, "report.json", &serde_json::to_vec_pretty(&report)?)?;
            anyhow::bail!("cold VM output count mismatch");
        }
        Err(error) => {
            report["error"] = format!("cold VM execution: {error:#}").into();
            write_new(&output, "report.json", &serde_json::to_vec_pretty(&report)?)?;
            return Err(error);
        }
    };
    report["cold_status"] = format!("{:?}", oracle[0].status()).into();
    report["cold_class"] = match oracle[0].status() {
        TransactionStatus::Keep(aptos_types::transaction::ExecutionStatus::Success) => {
            "keep-success"
        }
        TransactionStatus::Keep(_) => "keep-failure",
        TransactionStatus::Discard(_) => "discard",
        TransactionStatus::Retry => "retry",
    }
    .into();
    let output_bytes = bcs::to_bytes(&oracle)?;
    write_new(&output, "cold-outputs.bcs", &output_bytes)?;
    let result =
        (|| -> Result<()> {
            ensure!(
                matches!(oracle[0].status(), TransactionStatus::Keep(_)),
                "cold output not Keep"
            );
            use aptos_types::write_set::TransactionWrite;
            let module_key =
                aptos_types::state_store::state_key::StateKey::module_id(&module.self_id());
            let module_writes: Vec<_> = oracle[0]
                .write_set()
                .write_op_iter()
                .filter(|(key, _)| *key == &module_key)
                .collect();
            if oracle[0].status()
                == &TransactionStatus::Keep(aptos_types::transaction::ExecutionStatus::Success)
            {
                ensure!(
                    module_writes.len() == 1,
                    "successful publish did not write exactly one target module"
                );
                ensure!(
                    if case == "upgrade-incompatible" {
                        module_writes[0].1.is_modification()
                    } else {
                        module_writes[0].1.is_creation()
                    },
                    "wrong target module write kind"
                );
                let written = module_writes[0]
                    .1
                    .as_state_value()
                    .context("target module was deleted")?;
                ensure!(
                    written.bytes().as_ref() == modules[0].as_slice(),
                    "target module bytes differ"
                );
                report["classification"] = "installed-exact-module".into();
            } else {
                ensure!(
                    module_writes.is_empty(),
                    "failed transaction wrote target module"
                );
            }
            let mut absent = BTreeSet::new();
            for key in cold.accessed_keys()? {
                if let Some(id) = strict_module_id(&key)? {
                    if !cold.snapshot().contains_key(&key) {
                        absent.insert(id);
                    }
                }
            }
            let target = module.self_id();
            if !cold.snapshot().contains_key(
                &aptos_types::state_store::state_key::StateKey::module_id(&target),
            ) {
                absent.insert(target);
            }
            report["phase"] = "strict-full".into();
            let captured = capture(
                &parent_bytes,
                root,
                version,
                CaptureLimits {
                    max_rows: MAX_WITNESS_ROWS,
                    max_bytes: MAX_WITNESS_BYTES,
                },
                |full| {
                    ensure!(
                        boundary_verifier_config_bcs(full)? == verifier,
                        "strict-full environment verifier mismatch"
                    );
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
                        "cold/strict-full output mismatch"
                    );
                    Ok((run.outputs, run.roots))
                },
            )?;
            report["phase"] = "sparse".into();
            let witness = WitnessState::new(root, version, &captured.witness)?;
            let replay = execute_on_assumed_witness(&context, root, version, &witness, &signed)?;
            ensure!(
                boundary_verifier_config_bcs(&replay.witness)? == verifier,
                "sparse environment verifier mismatch"
            );
            ensure!(
                replay.witness.missing_keys()?.is_empty(),
                "sparse environment observation missed keys"
            );
            ensure!(
                bcs::to_bytes(&replay.outputs)? == output_bytes && replay.roots == captured.roots,
                "full/sparse output or root mismatch"
            );
            ensure!(
                replay.post_version == version.checked_add(1).context("version overflow")?,
                "post version mismatch"
            );
            replay.witness.ensure_no_extra()?;
            report["witness_bytes"] = captured.witness.len().into();
            report["witness_sha3"] =
                format!("{:x}", HashValue::sha3_256_of(&captured.witness)).into();
            write_new(&output, "witness.bcs", &captured.witness)?;
            write_new(&output, "outputs.bcs", &output_bytes)?;
            write_new(&output, "roots.bcs", &bcs::to_bytes(&captured.roots)?)?;
            report["phase"] = "native-parity-and-closure-complete".into();
            Ok(())
        })();
    if let Err(error) = &result {
        report["error"] = format!("{error:#}").into();
    }
    write_new(&output, "report.json", &serde_json::to_vec_pretty(&report)?)?;
    result
}

/// Synthesize a funded local genesis parent and signed direct publication. For
/// upgrades the base publication runs first; failure stops setup and records it.
/// This is fixture setup, not an accepted chain or production account.
#[test]
#[ignore = "requires locally compiled boundary package artifacts"]
fn prepare_boundary_fixture() -> Result<()> {
    use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
    use aptos_types::{
        on_chain_config::{Features, GasSchedule, GasScheduleV2},
        state_store::{state_key::StateKey, state_value::StateValue},
        transaction::{EntryFunction, ExecutionStatus},
    };
    use move_core_types::identifier::Identifier;
    let build = std::path::PathBuf::from(env::var("RANVIER_BOUNDARY_BUILD")?);
    let output = std::path::PathBuf::from(env::var("RANVIER_BOUNDARY_PREPARE_OUTPUT")?);
    let base = env::var_os("RANVIER_BOUNDARY_BASE_BUILD").map(std::path::PathBuf::from);
    let mut seed = aptos_keygen::KeyGen::from_seed([71; 32]);
    let publisher = aptos_transaction_simulation::Account::new_from_seed(&mut seed);
    let read_package = |path: &Path| -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
        let metadata = fs::read(path.join("package-metadata.bcs"))?;
        let mut paths = fs::read_dir(path.join("bytecode_modules"))?
            .map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        paths.retain(|path| path.extension().is_some_and(|ext| ext == "mv"));
        ensure!(paths.len() == 1, "expected one compiled module");
        let bytes = fs::read(&paths[0])?;
        let module = CompiledModule::deserialize(&bytes)?;
        ensure!(
            module.self_id().address() == publisher.address(),
            "compiled publisher mismatch"
        );
        Ok((metadata, vec![bytes]))
    };
    let (metadata, modules) = read_package(&build)?;
    let genesis = InMemoryStateStore::from_head_genesis();
    let mut snapshot = genesis.to_btree_map();
    let features = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../proofs/lab-open-user-publish/pins/features-no-delayed.bcs"
    ));
    let gas = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../proofs/lab-open-user-publish/pins/gas-v2.bcs"
    ));
    for (key, bytes) in [
        (
            StateKey::on_chain_config::<Features>()?,
            features.as_slice(),
        ),
        (
            StateKey::on_chain_config::<GasScheduleV2>()?,
            gas.as_slice(),
        ),
    ] {
        let metadata = snapshot
            .get(&key)
            .context("genesis config missing")?
            .metadata()
            .clone();
        snapshot.insert(
            key,
            StateValue::new_with_metadata(bytes.to_vec().into(), metadata),
        );
    }
    snapshot.remove(&StateKey::on_chain_config::<GasSchedule>()?);
    let state = InMemoryStateStore::new_with_state_values(snapshot);
    state.store_and_fund_account(publisher.clone(), 1_000_000_000, 0)?;
    let publish = |seq, metadata: &[u8], modules: &Vec<Vec<u8>>| -> Result<SignedTransaction> {
        Ok(publisher
            .transaction()
            .sequence_number(seq)
            .gas_unit_price(100)
            .max_gas_amount(2_000_000)
            .entry_function(EntryFunction::new(
                "0x1::code".parse()?,
                Identifier::new("publish_package_txn")?,
                vec![],
                vec![bcs::to_bytes(metadata)?, bcs::to_bytes(modules)?],
            ))
            .sign())
    };
    fs::create_dir(&output)?;
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: 100_000_000,
    })?;
    let mut version = 0;
    if let Some(base) = base {
        let (base_metadata, base_modules) = read_package(&base)?;
        let candidate = CompiledModule::deserialize(&modules[0])?;
        let original = CompiledModule::deserialize(&base_modules[0])?;
        ensure!(
            candidate.self_id() == original.self_id(),
            "upgrade module identity mismatch"
        );
        ensure!(
            has_public_f2047(&original) && !has_public_f2047(&candidate),
            "upgrade candidate did not remove the base public function"
        );
        let base_tx = publish(0, &base_metadata, &base_modules)?;
        let snapshot = state.to_btree_map();
        let root = state_commitment(&snapshot)?;
        let parent = crate::wire::encode_parent(0, snapshot)?;
        let view = pinned_full(&parent, root, 0)?;
        let outputs = executor.execute(&view, vec![base_tx.clone()], Mode::SequentialOnly)?;
        write_new(&output, "base-transaction.bcs", &bcs::to_bytes(&base_tx)?)?;
        write_new(&output, "base-module.mv", &base_modules[0])?;
        write_new(&output, "base-outputs.bcs", &bcs::to_bytes(&outputs)?)?;
        write_new(
            &output,
            "base-status.txt",
            format!(
                "{:?}\n",
                outputs.iter().map(|o| o.status()).collect::<Vec<_>>()
            )
            .as_bytes(),
        )?;
        ensure!(
            outputs.len() == 1
                && outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
            "base publication did not succeed; upgrade phase not reached"
        );
        state.apply_write_set(outputs[0].write_set())?;
        let key = StateKey::module_id(&original.self_id());
        let post = state.to_btree_map();
        ensure!(
            post.get(&key)
                .context("base module missing after publication")?
                .bytes()
                .as_ref()
                == base_modules[0].as_slice(),
            "base module bytes differ"
        );
        version = 1;
    }
    let snapshot = state.to_btree_map();
    let root = state_commitment(&snapshot)?;
    let parent = crate::wire::encode_parent(version, snapshot)?;
    let tx = publish(version, &metadata, &modules)?;
    ensure!(tx.chain_id() == state.get_chain_id()?, "chain id mismatch");
    write_new(&output, "parent.bcs", &parent)?;
    write_new(&output, "transactions.bcs", &bcs::to_bytes(&vec![tx])?)?;
    write_new(&output, "features.bcs", features)?;
    write_new(&output, "gas-v2.bcs", gas)?;
    write_new(&output, "parent-root.bcs", &bcs::to_bytes(&root)?)?;
    write_new(&output, "COMPLETE", b"local boundary fixture\n")?;
    println!(
        "publisher={} parent_root={:x} version={} max_transaction_gas=2000000",
        publisher.address().to_hex_literal(),
        root,
        version
    );
    Ok(())
}
