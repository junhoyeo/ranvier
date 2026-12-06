// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local single-publish full/sparse parity capture, not an admission policy.
use super::diagnostic_capture::{capture, pinned_full};
use crate::{
    authenticated_state::{strict_module_id, WitnessState, MAX_WITNESS_BYTES, MAX_WITNESS_ROWS},
    lab_publish_batch::{
        execute_on_assumed_full, execute_on_assumed_witness, LabBatchContext, StrictOverridePins,
    },
    sparse_openings::CaptureLimits,
    AptosExecutor, ExecutionSettings,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    transaction::{ExecutionStatus, SignedTransaction, TransactionPayload, TransactionStatus},
    write_set::TransactionWrite,
};
use move_binary_format::CompiledModule;
use move_core_types::account_address::AccountAddress;
use ranvier_core::Mode;
use std::{collections::BTreeSet, env, fs, io::Write, path::Path};

#[test]
#[ignore = "requires a separately prepared local parent and signed publish"]
fn capture_single_publish() -> Result<()> {
    let parent = fs::read(env::var("PUBLISH_CAL_PARENT")?)?;
    let signed = fs::read(env::var("PUBLISH_CAL_SIGNED_VECTOR")?)?;
    let signed_pin = HashValue::from_hex(&env::var("PUBLISH_CAL_SIGNED_SHA3")?)?;
    let module_pin = HashValue::from_hex(&env::var("PUBLISH_CAL_MODULE_SHA3")?)?;
    ensure!(
        HashValue::sha3_256_of(&signed) == signed_pin,
        "signed vector pin mismatch"
    );
    let root = HashValue::from_hex(&env::var("PUBLISH_CAL_ROOT")?)?;
    let version: u64 = env::var("PUBLISH_CAL_VERSION")?.parse()?;
    let chain: u8 = env::var("PUBLISH_CAL_CHAIN")?.parse()?;
    let block_gas: u64 = env::var("PUBLISH_CAL_BLOCK_GAS")?.parse()?;
    let signed_limit: usize = env::var("PUBLISH_CAL_SIGNED_LIMIT")?.parse()?;
    ensure!(
        signed_limit > 0 && signed.len() <= signed_limit,
        "signed vector exceeds diagnostic cap"
    );
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&signed)?;
    ensure!(
        txs.len() == 1 && bcs::to_bytes(&txs)? == signed,
        "expected canonical single transaction vector"
    );
    let TransactionPayload::EntryFunction(entry) = txs[0].payload() else {
        anyhow::bail!("expected direct publication");
    };
    ensure!(
        entry.module().address() == &AccountAddress::ONE
            && entry.module().name().as_str() == "code"
            && entry.function().as_str() == "publish_package_txn"
            && entry.ty_args().is_empty()
            && entry.args().len() == 2,
        "unexpected entry"
    );
    let modules: Vec<Vec<u8>> = bcs::from_bytes(&entry.args()[1])?;
    ensure!(modules.len() == 1, "expected one module");
    ensure!(
        HashValue::sha3_256_of(&modules[0]) == module_pin,
        "module pin mismatch"
    );
    let module = CompiledModule::deserialize(&modules[0])?;
    ensure!(module.self_addr() == &txs[0].sender(), "publisher mismatch");
    let module_id = module.self_id();
    let context = LabBatchContext {
        expected_chain_id: chain,
        fixed_features_bcs: fs::read(env::var("PUBLISH_CAL_FEATURES")?)?,
        fixed_gas_v1_bcs: None,
        fixed_gas_v2_bcs: fs::read(env::var("PUBLISH_CAL_GAS_V2")?)?,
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
        max_signed_bytes: signed_limit,
        max_gas_per_block: block_gas,
    };
    let cold = pinned_full(&parent, root, version)?;
    ensure!(
        !cold
            .snapshot()
            .contains_key(&aptos_types::state_store::state_key::StateKey::module_id(
                &module_id
            )),
        "module already exists in parent"
    );
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: block_gas,
    })?;
    writeln!(std::io::stderr().lock(), "OBSERVER_PHASE cold start")?;
    let outputs = vm.execute(&cold, txs, Mode::SequentialOnly)?;
    writeln!(std::io::stderr().lock(), "OBSERVER_PHASE cold end")?;
    ensure!(
        outputs.len() == 1
            && outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "cold transaction did not succeed"
    );
    let mut writes = Vec::new();
    for (key, op) in outputs[0].write_set().write_op_iter() {
        if let Some(id) = strict_module_id(key)? {
            let value = op.as_state_value().context("missing module write value")?;
            ensure!(
                op.is_creation() && value.bytes().as_ref() == modules[0].as_slice(),
                "module write differs from published bytes"
            );
            writes.push(id);
        }
    }
    ensure!(writes == vec![module_id], "unexpected module writes");
    let mut hints = cold.accessed_keys()?;
    hints.extend(
        outputs[0]
            .write_set()
            .write_op_iter()
            .map(|(key, _)| key.clone()),
    );
    let mut absent = BTreeSet::new();
    for key in hints {
        if !cold.snapshot().contains_key(&key) {
            if let Some(id) = strict_module_id(&key)? {
                absent.insert(id);
            }
        }
    }
    let captured = capture(
        &parent,
        root,
        version,
        CaptureLimits {
            max_rows: MAX_WITNESS_ROWS,
            max_bytes: MAX_WITNESS_BYTES,
        },
        |view| {
            writeln!(std::io::stderr().lock(), "OBSERVER_PHASE full start")?;
            let result = execute_on_assumed_full(
                &context,
                root,
                version,
                view,
                absent.into_iter().collect(),
                &signed,
            )?;
            writeln!(std::io::stderr().lock(), "OBSERVER_PHASE full end")?;
            ensure!(
                bcs::to_bytes(&result.outputs)? == bcs::to_bytes(&outputs)?,
                "full output differs from cold native execution"
            );
            ensure!(
                result.post_version == version.checked_add(1).context("version overflow")?,
                "wrong post version"
            );
            Ok((result.outputs, result.roots))
        },
    )?;
    let witness = WitnessState::new(root, version, &captured.witness)?;
    writeln!(std::io::stderr().lock(), "OBSERVER_PHASE sparse start")?;
    let replay = execute_on_assumed_witness(&context, root, version, &witness, &signed)?;
    writeln!(std::io::stderr().lock(), "OBSERVER_PHASE sparse end")?;
    ensure!(
        replay.post_version == version.checked_add(1).context("version overflow")?
            && replay.roots == captured.roots
            && bcs::to_bytes(&replay.outputs)? == bcs::to_bytes(&outputs)?,
        "sparse/full mismatch"
    );
    replay.witness.ensure_no_extra()?;
    let root_bytes: [u8; 32] = *root.as_ref();
    let signed_hash: [u8; 32] = *HashValue::sha3_256_of(&signed).as_ref();
    let context_bytes = bcs::to_bytes(&(
        root_bytes,
        version,
        chain,
        context.fixed_features_bcs.clone(),
        context.fixed_gas_v2_bcs.clone(),
        u64::try_from(signed_limit)?,
        block_gas,
        signed_hash,
    ))?;
    let expected_public = bcs::to_bytes(&(
        b"ranvier/lab-publish-size/v1".to_vec(),
        root_bytes,
        version,
        signed_hash,
        &outputs,
        &captured.roots,
        replay.post_version,
    ))?;
    let dir = env::var("PUBLISH_CAL_CAPTURE_OUT")?;
    let dir = Path::new(&dir);
    fs::create_dir(dir)?;
    fs::write(dir.join("witness.bcs"), &captured.witness)?;
    fs::write(dir.join("output.bcs"), bcs::to_bytes(&outputs)?)?;
    fs::write(dir.join("roots.bcs"), bcs::to_bytes(&captured.roots)?)?;
    fs::write(dir.join("context.bcs"), context_bytes)?;
    fs::write(dir.join("expected-public.bcs"), expected_public)?;
    println!(
        "local full/sparse parity: gas_used={} root={:?}",
        outputs[0].gas_used(),
        captured.roots
    );
    Ok(())
}
