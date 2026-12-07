// SPDX-License-Identifier: AGPL-3.0-or-later
//! UNQUALIFIED DRAFT, not a verifier certificate or an admission gate.
//!
//! Run in a fresh process and inspect its Cargo feature graph.
//! This diagnostic is not a trusted manifest or a reason to skip verification.
use anyhow::{bail, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_framework::ReleaseBundle;
use aptos_types::state_store::{
    state_key::{inner::StateKeyInner, StateKey},
    state_slot::StateSlot,
    state_storage_usage::StateStorageUsage,
    StateViewResult, TStateView,
};
use aptos_types::{chain_id::ChainId, on_chain_config::OnChainConfig};
use aptos_vm::move_vm_ext::GenesisRuntimeBuilder;
use aptos_vm_environment::environment::AptosEnvironment;
use aptos_vm_types::module_and_script_storage::AsAptosCodeStorage;
use move_binary_format::{
    access::ModuleAccess,
    errors::PartialVMError,
    file_format::{CompiledModule, StructFieldInformation},
};
use move_bytecode_verifier::{cyclic_dependencies, dependencies, verify_module_with_config};
use move_core_types::{language_storage::ModuleId, vm_status::StatusCode};
use move_vm_runtime::{ModuleStorage, RuntimeEnvironment, StagingModuleStorage};
use ranvier_aptos_executor::{state_commitment, StateSnapshot, APTOS_PIN};
use std::{collections::BTreeMap, fs};

#[derive(serde::Serialize, serde::Deserialize)]
struct SnapshotView {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

impl TStateView for SnapshotView {
    type Key = StateKey;

    fn next_version(&self) -> u64 {
        1
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }

    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.values.get(key).cloned().map(|v| (0, v)),
        ))
    }
}

fn sha3(bytes: &[u8]) -> String {
    format!("{:x}", HashValue::sha3_256_of(bytes))
}

const VERIFIER_CONFIG_SHA3: &str =
    "be9ee75361e2e3e9a5b1317995a5d087d1eb7ff6904240b2e8fb79cc61e98ace";

fn check_verifier_config(config: &move_bytecode_verifier::VerifierConfig) -> Result<()> {
    ensure!(!config.verify_nothing(), "verifier is disabled");
    ensure!(
        sha3(&bcs::to_bytes(config)?) == VERIFIER_CONFIG_SHA3,
        "verifier configuration mismatch: actual {}",
        sha3(&bcs::to_bytes(config)?)
    );
    Ok(())
}

fn resolve_dependencies<'a>(
    id: &ModuleId,
    module: &CompiledModule,
    modules: &'a BTreeMap<ModuleId, (CompiledModule, Vec<u8>)>,
) -> Result<Vec<&'a CompiledModule>> {
    module
        .immediate_dependencies()
        .into_iter()
        .map(|dep| {
            modules
                .get(&dep)
                .map(|(m, _)| m)
                .with_context(|| format!("{id}: missing dependency {dep}"))
        })
        .collect()
}

fn validate_parent(bytes: &[u8], expected_root: &str) -> Result<(SnapshotView, u8, HashValue)> {
    let view: SnapshotView = bcs::from_bytes(bytes).context("invalid parent BCS")?;
    ensure!(
        view.tag == *b"RVAPAR01" && view.version == 0,
        "wrong parent tag or genesis version"
    );
    ensure!(bcs::to_bytes(&view)? == bytes, "noncanonical parent BCS");
    let chain_id = ChainId::fetch_config(&view)
        .context("missing chain ID")?
        .id();
    ensure!(chain_id == 184, "only candidate chain 184 is supported");
    let parent_root = state_commitment(&view.values)?;
    ensure!(
        format!("{parent_root:x}") == expected_root,
        "candidate genesis root mismatch"
    );
    Ok((view, chain_id, parent_root))
}

fn check_test_sender(
    actual: move_core_types::account_address::AccountAddress,
    expected: move_core_types::account_address::AccountAddress,
) -> Result<()> {
    ensure!(actual == expected, "wrong test package publisher");
    Ok(())
}

fn check_test_registry(
    registry: &aptos_framework::natives::code::PackageRegistry,
    metadata: &aptos_framework::natives::code::PackageMetadata,
) -> Result<()> {
    ensure!(
        registry
            .packages
            .iter()
            .filter(|p| p.name == metadata.name)
            .count()
            == 1
            && registry.packages.iter().any(|p| p == metadata),
        "setup registry metadata differs from signed publication"
    );
    Ok(())
}

struct TestSetupPackage {
    sender: move_core_types::account_address::AccountAddress,
    metadata: aptos_framework::natives::code::PackageMetadata,
    code: Vec<Vec<u8>>,
}

fn read_test_setup(
    view: &SnapshotView,
    tx_path: &std::ffi::OsStr,
    artifact_dir: &std::ffi::OsStr,
) -> Result<TestSetupPackage> {
    use aptos_framework::natives::code::{PackageMetadata, PackageRegistry};
    use aptos_types::transaction::{SignedTransaction, TransactionPayload};
    let bytes = fs::read(tx_path)?;
    ensure!(
        sha3(&bytes) == "3f69e183403e3f83dac57fe4f6236226a6ba49bc146b75e98c974cb06d4255e3",
        "wrong test setup transaction vector"
    );
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&bytes)?;
    ensure!(
        bcs::to_bytes(&txs)? == bytes && txs.len() == 5,
        "invalid setup transaction vector"
    );
    for tx in &txs {
        ensure!(
            tx.chain_id().id() == 184,
            "setup transaction chain id mismatch"
        );
        tx.clone()
            .check_signature()
            .map_err(|e| anyhow::anyhow!("setup signature: {e:?}"))?;
    }
    let tx = &txs[0];
    let sender: move_core_types::account_address::AccountAddress =
        "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554".parse()?;
    check_test_sender(tx.sender(), sender)?;
    check_test_sender(
        tx.sender(),
        move_core_types::account_address::AccountAddress::ZERO,
    )
    .expect_err("wrong-publisher control must fail");
    let mut bad_signature_bytes = bcs::to_bytes(tx)?;
    *bad_signature_bytes
        .last_mut()
        .context("empty signed transaction")? ^= 1;
    let bad_signature: SignedTransaction = bcs::from_bytes(&bad_signature_bytes)?;
    ensure!(
        bad_signature.check_signature().is_err(),
        "modified signed transaction signature control did not fail"
    );
    let TransactionPayload::EntryFunction(entry) = tx.payload() else {
        bail!("setup publication is not an entry function")
    };
    let code_module: ModuleId = "0x1::code".parse()?;
    ensure!(
        entry.module() == &code_module
            && entry.function().as_str() == "publish_package_txn"
            && entry.ty_args().is_empty()
            && entry.args().len() == 2,
        "unexpected publication entry"
    );
    let metadata_bytes: Vec<u8> = bcs::from_bytes(&entry.args()[0])?;
    ensure!(
        bcs::to_bytes(&metadata_bytes)? == entry.args()[0],
        "noncanonical metadata argument"
    );
    let metadata: PackageMetadata = bcs::from_bytes(&metadata_bytes)?;
    ensure!(
        bcs::to_bytes(&metadata)? == metadata_bytes && metadata.name == "RanvierBatchFixture",
        "unexpected package metadata"
    );
    let code: Vec<Vec<u8>> = bcs::from_bytes(&entry.args()[1])?;
    ensure!(
        bcs::to_bytes(&code)? == entry.args()[1] && code.len() == 2,
        "invalid package module vector"
    );
    let mut names = std::collections::BTreeSet::new();
    for bytes in &code {
        let module = CompiledModule::deserialize(bytes)
            .map_err(|e| anyhow::anyhow!("setup module: {e:?}"))?;
        let id = module.self_id();
        ensure!(
            *id.address() == sender && names.insert(id.name().to_string()),
            "invalid setup module id"
        );
        let expected = match id.name().as_str() {
            "fixture_alpha" => "636a4b6dc78035598db6a98826057fc1320d229d004c188377867ddd22f21a21",
            "payment_vault" => "5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb",
            _ => bail!("unexpected setup module {id}"),
        };
        ensure!(
            sha3(bytes) == expected,
            "unexpected setup module hash: {id}"
        );
        ensure!(
            fs::read(std::path::Path::new(artifact_dir).join(format!("{}.mv", id.name())))?
                == *bytes,
            "setup artifact differs: {id}"
        );
    }
    let meta_names: std::collections::BTreeSet<_> =
        metadata.modules.iter().map(|m| m.name.clone()).collect();
    ensure!(
        metadata.modules.len() == names.len() && meta_names == names,
        "package metadata module set mismatch"
    );
    let registry_key = StateKey::resource(&sender, &PackageRegistry::struct_tag())?;
    let registry_value = view
        .values
        .get(&registry_key)
        .context("missing setup package registry")?;
    let registry: PackageRegistry = bcs::from_bytes(registry_value.bytes())?;
    check_test_registry(&registry, &metadata)?;
    let mut wrong_metadata = metadata.clone();
    wrong_metadata.source_digest.push('x');
    ensure!(
        check_test_registry(&registry, &wrong_metadata).is_err(),
        "registry mismatch control did not fail"
    );
    Ok(TestSetupPackage {
        sender,
        metadata,
        code,
    })
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 2 || args.len() == 3 || args.len() == 5,
        "usage: ranvier-genesis-module-audit <parent.bcs> <release.mrb> [--v3|--v3-f2c30c9|--v3-feature-off-800842e|--v3-secondary|--test-setup <signed-setup.bcs> <artifact-dir>]"
    );
    let (profile, parent_hash, bundle_hash, expected_root) =
        match args.get(2).and_then(|v| v.to_str()) {
            None if args.len() == 2 => (
                "chain184-historical",
                "927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923",
                "6d3af271ca05f3b04ac7d0ce924d5e55b85fbc8d10e3db8abce377c75ebf8384",
                "6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26",
            ),
            Some("--v3-f2c30c9") if args.len() == 3 => (
                "chain184-v3-f2c30c9",
                "9f53737d1d81dd7171800effa9f117a1f3ccd6f9ff7efb1b1e47cca2cf2706e9",
                "4af438d3aeb4ac41ae1fb1b3ee25f772c809f1196740a1ea451f646a912556fc",
                "ab0969eaf6979a9ae1137c08a047dbb2bce35bb52875c31699660971b0f441f3",
            ),
            Some("--v3") if args.len() == 3 => (
                "chain184-v3-68c1c76",
                "de4f2915aaaf62d2a2212745c5048afc50aa6816fd1caadce2cec81335c124de",
                "60173a813bce5f687375cd27e041c1fc3fe40016bda18ea0a866c78dde336de1",
                "11bdb3999021f0c2194d9ca8a0935bce46ce3f74295320589ce60dccff8dbac1",
            ),
            Some("--v3-feature-off-800842e") if args.len() == 3 => (
                "chain184-v3-feature-off-800842e",
                "35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e",
                "60173a813bce5f687375cd27e041c1fc3fe40016bda18ea0a866c78dde336de1",
                "a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5",
            ),
            Some("--v3-secondary") if args.len() == 3 => (
                "chain184-v3-secondary-144082c3",
                "15e5b2719e5d0f0e10baff0e864b189af0f7d59138ed2dab53a71bb23bb1801c",
                "5b38f9fbf9e0f9ef58d33b19f1d1d41f9dd1b76e60f611c2f99be1d79a3a1131",
                "e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae",
            ),
            Some("--test-setup") if args.len() == 5 => (
                "chain184-test-setup-6f3ec52",
                "0a471cf349af5907d95a600769ec7a1ab6b4c03dae5bc50fadedced353bf5647",
                "6d3af271ca05f3b04ac7d0ce924d5e55b85fbc8d10e3db8abce377c75ebf8384",
                "ae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7",
            ),
            _ => bail!("unknown audit profile"),
        };
    let parent_bytes = fs::read(&args[0])?;
    let bundle_bytes = fs::read(&args[1])?;
    ensure!(
        sha3(&parent_bytes) == parent_hash,
        "unexpected candidate parent bytes for {profile}"
    );
    ensure!(
        sha3(&bundle_bytes) == bundle_hash,
        "unexpected candidate bundle bytes for {profile}"
    );
    let (view, chain_id, parent_root) = validate_parent(&parent_bytes, expected_root)?;
    let (features, features_bytes) =
        aptos_types::on_chain_config::Features::fetch_config_and_bytes(&view)
            .context("missing features")?;
    if profile == "chain184-v3-feature-off-800842e" {
        use aptos_types::on_chain_config::FeatureFlag;
        ensure!(
            sha3(&features_bytes)
                == "7f0aebd6c00f921c8e88462c0f5394e92ed7dcd849f87049fa01cf09426404f0",
            "feature-off config bytes mismatch"
        );
        for flag in [
            FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS,
            FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
            FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE,
            FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE,
        ] {
            ensure!(
                !features.is_enabled(flag),
                "feature-off profile contains enabled feature {flag:?}"
            );
        }
    }
    ensure!(
        aptos_types::on_chain_config::ConfigurationResource::fetch_config(&view).is_some(),
        "missing reconfiguration time"
    );
    let env = AptosEnvironment::new(&view);
    ensure!(
        env.gas_params().is_ok() && env.storage_gas_params().is_ok(),
        "missing or invalid gas parameters"
    );
    let params = env
        .gas_params()
        .as_ref()
        .map_err(|e| anyhow::anyhow!("gas parameters: {e}"))?;
    let mut native_builder = aptos_native_interface::SafeNativeBuilder::new(
        env.gas_feature_version(),
        params.natives.clone(),
        params.vm.misc.clone(),
        env.timed_features().clone(),
        env.features().clone(),
        None,
    );
    let native_table =
        aptos_vm_environment::natives::aptos_natives_with_builder(&mut native_builder, false);
    let registry = native_table
        .into_iter()
        .map(|(a, m, f, _)| (a, m, f))
        .collect::<std::collections::BTreeSet<_>>();
    let mut genesis_native_builder = aptos_native_interface::SafeNativeBuilder::new(
        aptos_gas_schedule::LATEST_GAS_FEATURE_VERSION,
        aptos_gas_schedule::NativeGasParameters::zeros(),
        aptos_gas_schedule::MiscGasParameters::zeros(),
        aptos_types::on_chain_config::TimedFeaturesBuilder::enable_all().build(),
        aptos_types::on_chain_config::Features::default(),
        None,
    );
    let genesis_registry = aptos_vm_environment::natives::aptos_natives_with_builder(
        &mut genesis_native_builder,
        false,
    )
    .into_iter()
    .map(|(a, m, f, _)| (a, m, f))
    .collect::<std::collections::BTreeSet<_>>();
    let genesis_runtime =
        GenesisRuntimeBuilder::new(ChainId::new(chain_id)).build_genesis_runtime_environment();
    let genesis_config = genesis_runtime.vm_config();
    check_verifier_config(&genesis_config.verifier_config)?;
    RuntimeEnvironment::flush_verified_module_cache();
    let config = env.vm_config();
    check_verifier_config(&config.verifier_config)?;

    let bundle: ReleaseBundle = bcs::from_bytes(&bundle_bytes)?;
    ensure!(
        bcs::to_bytes(&bundle)? == bundle_bytes,
        "noncanonical release bundle"
    );
    let mut modules = BTreeMap::<ModuleId, (CompiledModule, Vec<u8>)>::new();
    for (key, value) in &view.values {
        let StateKeyInner::AccessPath(path) = key.inner() else {
            continue;
        };
        let Some(id) = path.try_get_module_id() else {
            continue;
        };
        let bytes = value.bytes().to_vec();
        let module = CompiledModule::deserialize_with_config(&bytes, &config.deserializer_config)
            .map_err(|e| anyhow::anyhow!("{id}: deserialization: {e:?}"))?;
        verify_module_with_config(&config.verifier_config, &module)
            .map_err(|e| anyhow::anyhow!("{id}: bytecode verification: {e:?}"))?;
        let genesis_module =
            CompiledModule::deserialize_with_config(&bytes, &genesis_config.deserializer_config)
                .map_err(|e| anyhow::anyhow!("{id}: genesis deserialization: {e:?}"))?;
        verify_module_with_config(&genesis_config.verifier_config, &genesis_module)
            .map_err(|e| anyhow::anyhow!("{id}: genesis bytecode verification: {e:?}"))?;
        ensure!(
            module.self_id() == id && path.address == *id.address(),
            "module key mismatch: {id}"
        );
        ensure!(
            module
                .struct_defs()
                .iter()
                .all(|s| s.field_information != StructFieldInformation::Native),
            "{id}: native structs are unsupported"
        );
        ensure!(
            modules.insert(id.clone(), (module, bytes)).is_none(),
            "duplicate module: {id}"
        );
    }
    ensure!(!modules.is_empty(), "genesis has no modules");
    let mut bundle_modules = BTreeMap::new();
    for code in bundle.code() {
        let module = CompiledModule::deserialize_with_config(code, &config.deserializer_config)
            .map_err(|e| anyhow::anyhow!("bundle deserialization: {e:?}"))?;
        verify_module_with_config(&config.verifier_config, &module)
            .map_err(|e| anyhow::anyhow!("bundle bytecode verification: {e:?}"))?;
        let id = module.self_id();
        ensure!(
            bundle_modules.insert(id.clone(), code.to_vec()).is_none(),
            "duplicate bundle module: {id}"
        );
    }
    let test_setup = if profile == "chain184-test-setup-6f3ec52" {
        let package = read_test_setup(&view, &args[3], &args[4])?;
        for code in &package.code {
            let module = CompiledModule::deserialize_with_config(code, &config.deserializer_config)
                .map_err(|e| anyhow::anyhow!("setup module deserialization: {e:?}"))?;
            let id = module.self_id();
            ensure!(
                bundle_modules.insert(id.clone(), code.clone()).is_none(),
                "setup module replaces bundle module: {id}"
            );
        }
        Some(package)
    } else {
        None
    };
    ensure!(
        bundle_modules.len() == modules.len(),
        "bundle/state module counts differ"
    );
    for (id, (_, code)) in &modules {
        ensure!(
            bundle_modules.get(id) == Some(code),
            "bundle/state module mismatch: {id}"
        );
    }

    for (id, (module, _)) in &modules {
        for def in module.function_defs().iter().filter(|def| def.is_native()) {
            let name = module.identifier_at(module.function_handle_at(def.function).name);
            let vector_bytecode = id.address()
                == &move_core_types::language_storage::CORE_CODE_ADDRESS
                && id.name().as_str() == "vector"
                && [
                    "empty",
                    "length",
                    "borrow",
                    "borrow_mut",
                    "push_back",
                    "pop_back",
                    "destroy_empty",
                    "swap",
                ]
                .contains(&name.as_str());
            let key = (*id.address(), id.name().to_owned(), name.to_owned());
            ensure!(
                vector_bytecode || (registry.contains(&key) && genesis_registry.contains(&key)),
                "{id}::{name}: missing genesis or post-genesis production native"
            );
        }
        let deps = resolve_dependencies(id, module, &modules)?;
        dependencies::verify_module(&config.verifier_config, module, deps)
            .map_err(|e| anyhow::anyhow!("{id}: linking: {e:?}"))?;
        for friend in module.immediate_friends() {
            ensure!(
                modules.contains_key(&friend),
                "{id}: missing friend {friend}"
            );
        }
        let lookup_deps = |next: &ModuleId| {
            modules
                .get(next)
                .map(|(m, _)| m.immediate_dependencies())
                .ok_or_else(|| PartialVMError::new(StatusCode::MISSING_DEPENDENCY))
        };
        let lookup_friends = |next: &ModuleId| {
            modules
                .get(next)
                .map(|(m, _)| m.immediate_friends())
                .ok_or_else(|| PartialVMError::new(StatusCode::MISSING_DEPENDENCY))
        };
        cyclic_dependencies::verify_module(module, lookup_deps, lookup_friends)
            .map_err(|e| anyhow::anyhow!("{id}: dependency/friend graph: {e:?}"))?;
    }

    // Exercise the actual verifier and dependency-resolution paths with mutations
    // of the authenticated fixture, rather than only failing its input hashes.
    let mut wrong_config = config.verifier_config.clone();
    wrong_config.max_value_stack_size ^= 1;
    ensure!(
        check_verifier_config(&wrong_config).is_err(),
        "wrong-config control did not fail"
    );
    let (dependent_id, (dependent, _)) = modules
        .iter()
        .find(|(_, (m, _))| !m.immediate_dependencies().is_empty())
        .context("no module available for missing-dependency control")?;
    let missing_id = dependent
        .immediate_dependencies()
        .into_iter()
        .next()
        .unwrap();
    let mut missing_modules = modules.clone();
    ensure!(
        missing_modules.remove(&missing_id).is_some(),
        "negative-control dependency absent initially"
    );
    ensure!(
        resolve_dependencies(dependent_id, dependent, &missing_modules).is_err(),
        "missing-dependency control did not fail"
    );
    let (mutation_id, (original, _)) = modules
        .iter()
        .find(|(_, (m, _))| {
            m.function_defs()
                .iter()
                .any(|f| f.code.as_ref().is_some_and(|c| !c.code.is_empty()))
        })
        .context("no module available for verifier mutation control")?;
    let mut mutated = original.clone();
    let function = mutated
        .function_defs
        .iter_mut()
        .find(|f| f.code.as_ref().is_some_and(|c| !c.code.is_empty()))
        .unwrap();
    function.code.as_mut().unwrap().code[0] = move_binary_format::file_format::Bytecode::Pop;
    ensure!(
        verify_module_with_config(&config.verifier_config, &mutated).is_err(),
        "modified-module control did not fail: {mutation_id}"
    );

    if let Some(package) = &test_setup {
        let vault_id = ModuleId::new(
            package.sender,
            move_core_types::identifier::Identifier::new("payment_vault")?,
        );
        let (vault, _) = modules
            .get(&vault_id)
            .context("missing setup vault for controls")?;
        let missing = vault
            .immediate_dependencies()
            .into_iter()
            .next()
            .context("setup vault has no dependency")?;
        let mut omitted = modules.clone();
        ensure!(
            omitted.remove(&missing).is_some(),
            "setup dependency already missing"
        );
        ensure!(
            resolve_dependencies(&vault_id, vault, &omitted).is_err(),
            "setup missing dependency control did not fail"
        );
        let mut altered_vault = vault.clone();
        let first = altered_vault
            .function_defs
            .iter_mut()
            .find(|f| f.code.as_ref().is_some_and(|c| !c.code.is_empty()))
            .context("no setup vault code")?;
        first.code.as_mut().unwrap().code[0] = move_binary_format::file_format::Bytecode::Pop;
        ensure!(
            verify_module_with_config(&config.verifier_config, &altered_vault).is_err(),
            "setup module mutation control did not fail"
        );
    }

    // Recreate genesis staging with the genesis runtime, not the post-genesis configuration.
    // No modules are present before the first package. A fresh storage view is built
    // for each package, as in vm-genesis; only a successful stage advances the view.
    let mut staged = SnapshotView {
        tag: *b"RVAPAR01",
        version: 0,
        values: StateSnapshot::new(),
    };
    for pack in &bundle.packages {
        let sorted = pack.sorted_code_and_modules();
        ensure!(!sorted.is_empty(), "empty package: {}", pack.name());
        let sender = *sorted[0].1.self_id().address();
        ensure!(
            sorted.iter().all(|(_, m)| *m.self_id().address() == sender),
            "mixed package addresses: {}",
            pack.name()
        );
        let intended = sorted
            .iter()
            .map(|(code, module)| (module.self_id(), bytes::Bytes::copy_from_slice(code)))
            .collect::<BTreeMap<_, _>>();
        let code = sorted
            .iter()
            .map(|(c, _)| bytes::Bytes::copy_from_slice(c))
            .collect();
        let released: BTreeMap<_, _> = {
            let storage = staged.as_aptos_code_storage(&genesis_runtime);
            let staging = StagingModuleStorage::create(&sender, &storage, code)
                .map_err(|e| anyhow::anyhow!("package {} staging: {e:?}", pack.name()))?;
            staging
                .release_verified_module_bundle()
                .into_iter()
                .collect()
        };
        ensure!(
            released == intended,
            "package {} released module set differs from input",
            pack.name()
        );
        for (id, code) in released {
            let key = StateKey::module_id(&id);
            ensure!(
                !staged.values.contains_key(&key),
                "package replaces existing module {id}"
            );
            staged.values.insert(
                key,
                aptos_types::state_store::state_value::StateValue::new_legacy(code),
            );
        }
    }

    if let Some(package) = &test_setup {
        // The fixture package is a signed post-genesis publication, not a genesis package.
        RuntimeEnvironment::flush_verified_module_cache();
        let intended: BTreeMap<_, _> = package
            .code
            .iter()
            .map(|code| {
                let module =
                    CompiledModule::deserialize_with_config(code, &config.deserializer_config)
                        .map_err(|e| anyhow::anyhow!("setup module: {e:?}"))?;
                Ok((module.self_id(), bytes::Bytes::copy_from_slice(code)))
            })
            .collect::<Result<_>>()?;
        let released: BTreeMap<_, _> = {
            let storage = staged.as_aptos_code_storage(&env);
            let code = package
                .code
                .iter()
                .map(|b| bytes::Bytes::copy_from_slice(b))
                .collect();
            StagingModuleStorage::create(&package.sender, &storage, code)
                .map_err(|e| anyhow::anyhow!("post-genesis setup package staging: {e:?}"))?
                .release_verified_module_bundle()
                .into_iter()
                .collect()
        };
        ensure!(
            released == intended,
            "setup released module set differs from signed publication"
        );
        for (id, code) in released {
            let key = StateKey::module_id(&id);
            ensure!(
                !staged.values.contains_key(&key),
                "setup package replaces existing module {id}"
            );
            staged.values.insert(
                key,
                aptos_types::state_store::state_value::StateValue::new_legacy(code),
            );
        }
    }
    RuntimeEnvironment::flush_verified_module_cache();

    // This explicitly uses eager loading even when production chooses lazy loading.
    // The process must be invoked directly, not embedded in a prior genesis run.
    let storage = view.as_aptos_code_storage(&env);
    for (id, (_, expected_code)) in &modules {
        let effective = storage
            .unmetered_get_module_bytes(id.address(), id.name())
            .map_err(|e| anyhow::anyhow!("{id}: effective module bytes: {e:?}"))?
            .with_context(|| format!("{id}: effective module missing"))?;
        ensure!(
            effective.as_ref() == expected_code,
            "{id}: effective module differs from pinned snapshot"
        );
        let loaded = storage
            .unmetered_get_eagerly_verified_module(id.address(), id.name())
            .map_err(|e| anyhow::anyhow!("{id}: eager runtime loading: {e:?}"))?;
        ensure!(loaded.is_some(), "runtime could not load {id}");
    }

    let module_hashes: BTreeMap<String, String> = modules
        .iter()
        .map(|(id, (_, code))| (id.to_string(), sha3(code)))
        .collect();
    let report = serde_json::json!({
        "status": "UNQUALIFIED_DRAFT_NOT_A_CERTIFICATE",
        "profile": profile,
        "aptos_source_revision_claim": APTOS_PIN,
        "parent_bcs_sha3_256": sha3(&parent_bytes),
        "parent_state_root": format!("{parent_root:x}"),
        "chain_id": chain_id,
        "features_bcs_sha3_256": sha3(&features_bytes),
        "release_bundle_sha3_256": sha3(&bundle_bytes),
        "runtime_gas_feature_version": env.gas_feature_version(),
        "runtime_vm_config": serde_json::to_value(config)?,
        "runtime_vm_config_bcs_hex": ranvier_core::sha256::hex(&bcs::to_bytes(config)?),
        "runtime_verifier_config_bcs_hex": ranvier_core::sha256::hex(env.verifier_config_bytes()),
        "genesis_vm_config_bcs_hex": ranvier_core::sha256::hex(&bcs::to_bytes(genesis_config)?),
        "genesis_verifier_config_bcs_hex": ranvier_core::sha256::hex(&bcs::to_bytes(&genesis_config.verifier_config)?),
        "audit_source_sha3_256": sha3(include_bytes!("main.rs")),
        "audit_executable_sha3_256": sha3(&fs::read(std::env::current_exe()?)?),
        "module_sha3_256": module_hashes,
        "test_setup_package": test_setup.as_ref().map(|package| serde_json::json!({
            "publisher": package.sender.to_string(),
            "metadata_name": package.metadata.name,
            "metadata_sha3_256": sha3(&bcs::to_bytes(&package.metadata).expect("metadata serialization")),
            "signed_setup_vector_sha3_256": "3f69e183403e3f83dac57fe4f6236226a6ba49bc146b75e98c974cb06d4255e3",
            "staging_environment": "post-genesis production environment derived from synthetic v0 projection over a synthetic module-only staged store; not actual prepublication state",
            "scope": "signature and byte consistency only; no proof of on-chain key authorization, sequence, admission, inclusion, execution, state projection, or publication write conversion",
            "negative_controls": ["modified signature", "wrong publisher", "metadata registry mismatch", "vault missing dependency pre-link resolver", "modified vault code direct verifier"]
        })),
        "negative_controls": {
            "wrong_verifier_config": "rejected by fixed config pin",
            "missing_dependency": format!("{dependent_id} requires {missing_id}"),
            "invalid_module": format!("{mutation_id}: first instruction replaced with Pop and rejected by verifier")
        },
        "unverified_assumptions": [
            "A single local candidate run does not establish comprehensive validation.",
            "Native table membership checks names only, not native ABI or behavior. VMConfig does not identify the registry; independently authenticate the executable and feature graph.",
            "The separate binary must be independently authenticated.",
            "The source revision string is a claim; executable hash is not a reproducible-build attestation.",
            "The parent state and bundle are assumed to be the intended genesis inputs.",
            "The post-genesis environment and eager loader are not proven equivalent to all production loading paths.",
            "Package staging does not execute initialization or prove all publication write-set behavior and special module rules.",
            "Complete module discovery assumes all code uses canonical access-path keys.",
            "The standalone process is assumed to begin with an empty global verifier cache."
        ]
    });
    eprintln!("{}", serde_json::to_string_pretty(&report)?);
    bail!("unqualified draft: no verifier certificate or admission decision produced")
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::state_store::state_value::StateValue;

    fn parent(chain: u8, module: &[u8]) -> Result<SnapshotView> {
        let mut values = StateSnapshot::new();
        let chain_key = StateKey::on_chain_config::<ChainId>()?;
        values.insert(
            chain_key,
            StateValue::new_legacy(bcs::to_bytes(&ChainId::new(chain))?.into()),
        );
        let module_id: ModuleId = "0x1::test_module".parse()?;
        values.insert(
            StateKey::module_id(&module_id),
            StateValue::new_legacy(module.to_vec().into()),
        );
        Ok(SnapshotView {
            tag: *b"RVAPAR01",
            version: 0,
            values,
        })
    }

    #[test]
    fn rejects_wrong_chain_root_and_modified_module() -> Result<()> {
        let view = parent(184, b"original")?;
        let root = format!("{:x}", state_commitment(&view.values)?);
        assert!(validate_parent(&bcs::to_bytes(&view)?, &root).is_ok());
        assert!(validate_parent(&bcs::to_bytes(&parent(183, b"original")?)?, &root).is_err());
        assert!(validate_parent(&bcs::to_bytes(&view)?, &"00".repeat(32)).is_err());
        assert!(validate_parent(&bcs::to_bytes(&parent(184, b"modified")?)?, &root).is_err());
        Ok(())
    }
}
