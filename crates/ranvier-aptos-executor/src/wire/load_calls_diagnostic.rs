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
    ensure!(
        fs::read(dir.join("COMPLETE"))? == b"fixture-self-consistent setup\n",
        "missing or incomplete fixture setup marker"
    );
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

/// Deterministic research key only. Never fund or use it outside local tests.
fn fixture_publisher() -> aptos_transaction_simulation::Account {
    let mut seed = aptos_keygen::KeyGen::from_seed([71; 32]);
    aptos_transaction_simulation::Account::new_from_seed(&mut seed)
}

#[test]
#[ignore = "prints the local fixture publisher for source generation"]
fn load_fixture_publisher() {
    println!(
        "publisher={}",
        fixture_publisher().address().to_hex_literal()
    );
}

/// Prepare a local full-state parent after real publication. The supplied
/// compiled package is trusted local input; its owner and bytecode are checked.
/// Funding and feature/gas state edits are synthetic setup, not transactions.
/// Build artifacts and the deterministic test private key are not authority.
#[test]
#[ignore = "requires a locally compiled fixture package"]
fn prepare_load_fixture() -> Result<()> {
    use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
    use aptos_types::{
        account_config::AccountResource,
        on_chain_config::{Features, GasSchedule, GasScheduleV2},
        state_store::{state_key::StateKey, state_value::StateValue},
        transaction::EntryFunction,
        write_set::TransactionWrite,
    };
    use move_binary_format::CompiledModule;
    use move_core_types::{identifier::Identifier, language_storage::ModuleId};

    let build = std::path::PathBuf::from(env::var("RANVIER_LOAD_BUILD")?);
    let dir = std::path::PathBuf::from(env::var("RANVIER_LOAD_PREPARE_OUTPUT")?);
    let publisher = fixture_publisher();
    ensure!(!publisher.address().is_special(), "special publisher");
    let metadata = fs::read(build.join("package-metadata.bcs"))?;
    let mut paths = fs::read_dir(build.join("bytecode_modules"))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.retain(|path| path.extension().is_some_and(|ext| ext == "mv"));
    paths.sort();
    ensure!(!paths.is_empty(), "no compiled modules");
    let mut modules = Vec::with_capacity(paths.len());
    let mut ids = BTreeSet::new();
    let mut expected_modules = std::collections::BTreeMap::new();
    for path in paths {
        let bytes = fs::read(path)?;
        let module = CompiledModule::deserialize(&bytes)?;
        let id = module.self_id();
        ensure!(
            id.address() == publisher.address(),
            "compiled publisher mismatch"
        );
        ensure!(ids.insert(id.clone()), "duplicate module identity");
        expected_modules.insert(id, bytes.clone());
        modules.push(bytes);
    }
    ensure!(
        ids.iter().any(|id| id.name().as_str() == "entry")
            && ids.iter().any(|id| id.name().as_str().starts_with("load_")),
        "expected entry and load modules"
    );
    let genesis = InMemoryStateStore::from_head_genesis();
    let mut snapshot = genesis.to_btree_map();
    let features_key = StateKey::on_chain_config::<Features>()?;
    let gas_key = StateKey::on_chain_config::<GasScheduleV2>()?;
    let gas_v1_key = StateKey::on_chain_config::<GasSchedule>()?;
    let feature_bytes = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../proofs/lab-open-user-publish/pins/features-no-delayed.bcs"
    ));
    let gas_bytes = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../proofs/lab-open-user-publish/pins/gas-v2.bcs"
    ));
    for (key, bytes) in [
        (features_key, feature_bytes.as_slice()),
        (gas_key, gas_bytes.as_slice()),
    ] {
        let metadata = snapshot
            .get(&key)
            .context("genesis config absent")?
            .metadata()
            .clone();
        snapshot.insert(
            key,
            StateValue::new_with_metadata(bytes.to_vec().into(), metadata),
        );
    }
    snapshot.remove(&gas_v1_key);
    let state = InMemoryStateStore::new_with_state_values(snapshot);
    // This funds only an isolated local genesis fixture, not a live account.
    state.store_and_fund_account(publisher.clone(), 1_000_000_000, 0)?;
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: 100_000_000,
    })?;
    let publish = publisher
        .transaction()
        .sequence_number(0)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(EntryFunction::new(
            "0x1::code".parse()?,
            Identifier::new("publish_package_txn")?,
            vec![],
            vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&modules)?],
        ))
        .sign();
    let setup_snapshot = state.to_btree_map();
    for id in &ids {
        ensure!(
            !setup_snapshot.contains_key(&StateKey::module(id.address(), id.name())),
            "candidate module already exists in pre-parent"
        );
    }
    let setup_root = state_commitment(&setup_snapshot)?;
    let setup_parent = crate::wire::encode_parent(0, setup_snapshot)?;
    let setup_view = pinned_full(&setup_parent, setup_root, 0)?;
    let setup = executor.execute(&setup_view, vec![publish.clone()], Mode::SequentialOnly)?;
    ensure!(
        setup.len() == 1 && setup[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "fixture publication failed: {:?}",
        setup
            .iter()
            .map(|output| output.status())
            .collect::<Vec<_>>()
    );
    let mut created = BTreeSet::new();
    for (key, op) in setup[0].write_set().write_op_iter() {
        if let Some(id) = strict_module_id(key)? {
            let expected = expected_modules
                .get(&id)
                .context("unexpected module write")?;
            ensure!(
                op.is_creation() && created.insert(id),
                "module write is not a unique creation"
            );
            let value = op
                .as_state_value()
                .context("module creation has no value")?;
            ensure!(
                value.bytes().as_ref() == expected.as_slice(),
                "module bytes differ"
            );
        }
    }
    ensure!(
        created.len() == expected_modules.len(),
        "missing module creation"
    );
    state.apply_write_set(setup[0].write_set())?;
    let resource = state
        .get_resource::<AccountResource>(*publisher.address())?
        .context("publisher account resource missing after publish")?;
    ensure!(
        resource.sequence_number() == 1 && resource.authentication_key() == publisher.auth_key(),
        "publisher account key or sequence mismatch"
    );
    let parent_snapshot = state.to_btree_map();
    for (id, bytes) in &expected_modules {
        let key = StateKey::module(id.address(), id.name());
        let value = parent_snapshot
            .get(&key)
            .context("published module absent from poststate")?;
        ensure!(
            value.bytes().as_ref() == bytes.as_slice(),
            "poststate module bytes differ"
        );
    }
    let root = state_commitment(&parent_snapshot)?;
    let parent = crate::wire::encode_parent(1, parent_snapshot)?;
    let entry = publisher
        .transaction()
        .sequence_number(1)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(EntryFunction::new(
            ModuleId::new(*publisher.address(), Identifier::new("entry")?),
            Identifier::new("run")?,
            vec![],
            vec![],
        ))
        .sign();
    ensure!(
        entry.chain_id() == state.get_chain_id()?,
        "fixture chain ID mismatch"
    );
    fs::create_dir(&dir)?;
    write_new(&dir.join("setup-parent.bcs"), &setup_parent)?;
    write_new(&dir.join("setup-root.bcs"), &bcs::to_bytes(&setup_root)?)?;
    write_new(&dir.join("parent.bcs"), &parent)?;
    write_new(&dir.join("transactions.bcs"), &bcs::to_bytes(&vec![entry])?)?;
    write_new(&dir.join("features.bcs"), feature_bytes)?;
    write_new(&dir.join("gas-v2.bcs"), gas_bytes)?;
    write_new(&dir.join("modules.bcs"), &bcs::to_bytes(&modules)?)?;
    write_new(&dir.join("publish.bcs"), &bcs::to_bytes(&publish)?)?;
    write_new(&dir.join("publish-output.bcs"), &bcs::to_bytes(&setup)?)?;
    write_new(&dir.join("COMPLETE"), b"fixture-self-consistent setup\n")?;
    println!(
        "publisher={} parent_root={root} version=1 modules={}",
        publisher.address().to_hex_literal(),
        ids.len()
    );
    Ok(())
}

#[test]
#[ignore = "requires a locally compiled fixture package"]
fn prepare_staged_load_fixture() -> Result<()> {
    use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
    use aptos_types::{
        account_config::AccountResource,
        on_chain_config::{Features, GasSchedule, GasScheduleV2},
        state_store::{state_key::StateKey, state_value::StateValue},
        transaction::EntryFunction,
        write_set::TransactionWrite,
    };
    use move_binary_format::CompiledModule;
    use move_core_types::{identifier::Identifier, language_storage::ModuleId};

    let build = std::path::PathBuf::from(env::var("RANVIER_LOAD_BUILDS")?);
    let dir = std::path::PathBuf::from(env::var("RANVIER_LOAD_PREPARE_OUTPUT")?);
    let publisher = fixture_publisher();
    ensure!(!publisher.address().is_special(), "special publisher");
    let builds: Vec<_> = env::split_paths(&build).collect();
    ensure!(!builds.is_empty(), "no packages");
    let mut packages = Vec::new();
    let mut expected_modules = std::collections::BTreeMap::new();
    for build in &builds {
        let metadata = fs::read(build.join("package-metadata.bcs"))?;
        let mut paths = fs::read_dir(build.join("bytecode_modules"))?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        paths.retain(|path| path.extension().is_some_and(|ext| ext == "mv"));
        paths.sort();
        ensure!(!paths.is_empty(), "no compiled modules");
        let mut modules = Vec::new();
        let mut package_modules = std::collections::BTreeMap::new();
        for path in paths {
            let bytes = fs::read(path)?;
            let id = CompiledModule::deserialize(&bytes)?.self_id();
            ensure!(
                id.address() == publisher.address(),
                "compiled publisher mismatch"
            );
            ensure!(
                expected_modules.insert(id.clone(), bytes.clone()).is_none(),
                "duplicate module identity"
            );
            package_modules.insert(id, bytes.clone());
            modules.push(bytes);
        }
        packages.push((metadata, modules, package_modules));
    }
    ensure!(
        expected_modules
            .keys()
            .any(|id| id.name().as_str() == "entry")
            && expected_modules
                .keys()
                .any(|id| id.name().as_str().starts_with("load_")),
        "expected entry and load modules"
    );
    let genesis = InMemoryStateStore::from_head_genesis();
    let mut snapshot = genesis.to_btree_map();
    let features_key = StateKey::on_chain_config::<Features>()?;
    let gas_key = StateKey::on_chain_config::<GasScheduleV2>()?;
    let gas_v1_key = StateKey::on_chain_config::<GasSchedule>()?;
    let feature_bytes = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../proofs/lab-open-user-publish/pins/features-no-delayed.bcs"
    ));
    let gas_bytes = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../proofs/lab-open-user-publish/pins/gas-v2.bcs"
    ));
    for (key, bytes) in [
        (features_key, feature_bytes.as_slice()),
        (gas_key, gas_bytes.as_slice()),
    ] {
        let metadata = snapshot
            .get(&key)
            .context("genesis config absent")?
            .metadata()
            .clone();
        snapshot.insert(
            key,
            StateValue::new_with_metadata(bytes.to_vec().into(), metadata),
        );
    }
    snapshot.remove(&gas_v1_key);
    let state = InMemoryStateStore::new_with_state_values(snapshot);
    // This funds only an isolated local genesis fixture, not a live account.
    state.store_and_fund_account(publisher.clone(), 1_000_000_000, 0)?;
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: 100_000_000,
    })?;
    let setup_snapshot = state.to_btree_map();
    for id in expected_modules.keys() {
        ensure!(
            !setup_snapshot.contains_key(&StateKey::module(id.address(), id.name())),
            "candidate already exists"
        );
    }
    let setup_root = state_commitment(&setup_snapshot)?;
    let setup_parent = crate::wire::encode_parent(0, setup_snapshot)?;
    let mut records = Vec::new();
    for (index, (metadata, modules, expected)) in packages.iter().enumerate() {
        let version = u64::try_from(index)?;
        let snapshot = state.to_btree_map();
        let root = state_commitment(&snapshot)?;
        let parent = crate::wire::encode_parent(version, snapshot)?;
        let publish = publisher
            .transaction()
            .sequence_number(version)
            .gas_unit_price(100)
            .max_gas_amount(2_000_000)
            .entry_function(EntryFunction::new(
                "0x1::code".parse()?,
                Identifier::new("publish_package_txn")?,
                vec![],
                vec![bcs::to_bytes(metadata)?, bcs::to_bytes(modules)?],
            ))
            .sign();
        ensure!(
            publish.chain_id() == state.get_chain_id()?,
            "publish chain mismatch"
        );
        let signed = bcs::to_bytes(&publish)?;
        let view = pinned_full(&parent, root, version)?;
        let output = executor.execute(&view, vec![publish], Mode::SequentialOnly)?;
        ensure!(
            output.len() == 1
                && output[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
            "publication {index} failed, signed_bytes={}: {:?}",
            signed.len(),
            output.iter().map(|o| o.status()).collect::<Vec<_>>()
        );
        let mut created = BTreeSet::new();
        for (key, op) in output[0].write_set().write_op_iter() {
            if let Some(id) = strict_module_id(key)? {
                let bytes = expected.get(&id).context("unexpected module write")?;
                ensure!(
                    op.is_creation() && created.insert(id),
                    "module write not unique creation"
                );
                ensure!(
                    op.as_state_value()
                        .context("missing value")?
                        .bytes()
                        .as_ref()
                        == bytes.as_slice(),
                    "module bytes differ"
                );
            }
        }
        ensure!(created.len() == expected.len(), "missing module creation");
        state.apply_write_set(output[0].write_set())?;
        let resource = state
            .get_resource::<AccountResource>(*publisher.address())?
            .context("publisher account resource missing")?;
        ensure!(
            resource.sequence_number() == version + 1
                && resource.authentication_key() == publisher.auth_key(),
            "publisher key or sequence mismatch"
        );
        let next_root = state_commitment(&state.to_btree_map())?;
        println!("publish={index} pre_root={root:x} post_root={next_root:x} signed_bytes={} gas_used={} modules={}", signed.len(), output[0].gas_used(), expected.len());
        records.push((parent, signed, bcs::to_bytes(&output)?, *next_root.as_ref()));
    }
    let version = u64::try_from(packages.len())?;
    let parent_snapshot = state.to_btree_map();
    for (id, bytes) in &expected_modules {
        let key = StateKey::module(id.address(), id.name());
        let value = parent_snapshot
            .get(&key)
            .context("published module absent from poststate")?;
        ensure!(
            value.bytes().as_ref() == bytes.as_slice(),
            "poststate module bytes differ"
        );
    }
    let root = state_commitment(&parent_snapshot)?;
    let parent = crate::wire::encode_parent(version, parent_snapshot)?;
    let entry = publisher
        .transaction()
        .sequence_number(version)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(EntryFunction::new(
            ModuleId::new(*publisher.address(), Identifier::new("entry")?),
            Identifier::new("run")?,
            vec![],
            vec![],
        ))
        .sign();
    ensure!(
        entry.chain_id() == state.get_chain_id()?,
        "fixture chain ID mismatch"
    );
    fs::create_dir(&dir)?;
    write_new(&dir.join("setup-parent.bcs"), &setup_parent)?;
    write_new(&dir.join("setup-root.bcs"), &bcs::to_bytes(&setup_root)?)?;
    write_new(&dir.join("parent.bcs"), &parent)?;
    write_new(&dir.join("transactions.bcs"), &bcs::to_bytes(&vec![entry])?)?;
    write_new(&dir.join("features.bcs"), feature_bytes)?;
    write_new(&dir.join("gas-v2.bcs"), gas_bytes)?;
    write_new(&dir.join("setup-records.bcs"), &bcs::to_bytes(&records)?)?;
    write_new(&dir.join("COMPLETE"), b"fixture-self-consistent setup\n")?;
    println!(
        "publisher={} parent_root={root:x} version={version} modules={}",
        publisher.address().to_hex_literal(),
        expected_modules.len()
    );
    Ok(())
}
