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
use ranvier_aptos_executor::{
    proving_work_spec::Calibrated, state_commitment, wire::v3_general::TrustedProfile,
    StateSnapshot, APTOS_PIN,
};
use std::{collections::BTreeMap, fs};

mod native_abi;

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

const PROFILE: &str = "chain184-v3-integration-cbc24b90";
const EXPECTED_ROOT: &str = "cbc24b9062540a17021e7d186acdf86ef3197b8669f950b57294f9022eb474e9";
const PROFILE_SHA3: &str = "d924ba56bca502f1a5b9e7c17489e09ba8358a340389303ba787c3b006dd82f8";
// Pinned to the independently rebuilt candidate; see README.md.
const PARENT_SHA3: &str = "0e668f8b7fd8b16d758665d4185722ca5333c271bd69ca554d2a0bfcd64a8d95";
const BUNDLE_SHA3: &str = "8ff30160ab3fe77eeb295f3f45abef36a7b01261573edb34a94626185f48b6eb";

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

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|a| a == "compare-native-abi") {
        ensure!(
            args.len() == 3,
            "usage: ranvier-genesis-module-audit compare-native-abi <candidate-bundle.bcs> <vendor-head-bundle.bcs>"
        );
        ensure!(
            native_abi::run(
                &fs::read(&args[1])?,
                &fs::read(&args[2])?,
                BUNDLE_SHA3,
                sha3
            )?,
            "native ABI declarations differ from the vendor bundle"
        );
        return Ok(());
    }
    ensure!(
        args.len() == 3,
        "usage: ranvier-genesis-module-audit <parent.bcs> <release-bundle.bcs> <profile.bcs>"
    );
    let (profile, parent_hash, bundle_hash, expected_root) = (
        PROFILE,
        PARENT_SHA3,
        BUNDLE_SHA3,
        EXPECTED_ROOT,
    );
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
    let profile_bytes = fs::read(&args[2])?;
    ensure!(
        sha3(&profile_bytes) == PROFILE_SHA3,
        "unexpected candidate profile bytes"
    );
    let trusted = TrustedProfile::from_bytes_owned(&profile_bytes, HashValue::sha3_256_of(&profile_bytes).as_ref())?;
    let spec = &trusted.data().spec;
    ensure!(
        spec.genesis_state_root == Calibrated::Value(*parent_root.as_ref()),
        "genesis root/profile mismatch"
    );
    ensure!(
        spec.features_bcs == Calibrated::Value(features_bytes.to_vec()),
        "feature/profile mismatch"
    );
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
            let vector_bytecode = native_abi::is_vm_lowered(id, name.as_str());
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

    let cyclic_deps = |next: &ModuleId| {
        if *next == missing_id {
            Ok(vec![dependent_id.clone()])
        } else {
            modules
                .get(next)
                .map(|(m, _)| m.immediate_dependencies())
                .ok_or_else(|| PartialVMError::new(StatusCode::MISSING_DEPENDENCY))
        }
    };
    let no_friends = |_: &ModuleId| Ok(vec![]);
    ensure!(
        cyclic_dependencies::verify_module(dependent, cyclic_deps, no_friends).is_err(),
        "dependency-cycle control did not fail"
    );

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
        "completed": true,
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
        "profile_sha3_256": sha3(&profile_bytes),
        "negative_controls": {
            "wrong_verifier_config": "rejected by fixed config pin",
            "missing_dependency": format!("{dependent_id} requires {missing_id}"),
            "dependency_cycle": format!("{dependent_id} -> {missing_id} -> {dependent_id}"),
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
    println!("{}", serde_json::to_string_pretty(&report)?);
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
