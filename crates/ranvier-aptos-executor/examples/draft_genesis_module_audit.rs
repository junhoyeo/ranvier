// SPDX-License-Identifier: AGPL-3.0-or-later
//! UNQUALIFIED DRAFT, not a verifier certificate or an admission gate.
//!
//! This example has only been exercised once on a local candidate. It deliberately exits with an
//! error even after its diagnostic checks complete. In particular it has not
//! established package-order publication equivalence, special VM-provided
//! modules, or equivalence to every production loader path. The aptos-vm
//! testing feature adds test natives: VMConfig does not identify that registry.
//! Production evidence requires a separately built production-feature executable
//! and a measured build identity. Never use this output as production evidence,
//! a trusted manifest, or a reason to skip runtime verification.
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
use aptos_vm_environment::environment::AptosEnvironment;
use aptos_vm_types::module_and_script_storage::AsAptosCodeStorage;
use move_binary_format::{
    access::ModuleAccess,
    errors::PartialVMError,
    file_format::{CompiledModule, StructFieldInformation},
};
use move_bytecode_verifier::{cyclic_dependencies, dependencies, verify_module_with_config};
use move_core_types::{language_storage::ModuleId, vm_status::StatusCode};
use move_vm_runtime::ModuleStorage;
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
    ensure!(
        args.len() == 2,
        "usage: draft_genesis_module_audit <parent.bcs> <release.mrb>"
    );
    let parent_bytes = fs::read(&args[0])?;
    let bundle_bytes = fs::read(&args[1])?;
    ensure!(
        sha3(&parent_bytes) == "927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923",
        "unexpected candidate parent bytes"
    );
    ensure!(
        sha3(&bundle_bytes) == "6d3af271ca05f3b04ac7d0ce924d5e55b85fbc8d10e3db8abce377c75ebf8384",
        "unexpected candidate bundle bytes"
    );
    let (view, chain_id, parent_root) = validate_parent(
        &parent_bytes,
        "6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26",
    )?;
    let env = AptosEnvironment::new(&view);
    let config = env.vm_config();
    ensure!(
        !config.verifier_config.verify_nothing(),
        "verifier is disabled"
    );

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
        let deps = module
            .immediate_dependencies()
            .into_iter()
            .map(|dep| {
                modules
                    .get(&dep)
                    .map(|(m, _)| m)
                    .with_context(|| format!("{id}: missing dependency {dep}"))
            })
            .collect::<Result<Vec<_>>>()?;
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

    // This explicitly uses eager loading even when production chooses lazy loading.
    // The process must be invoked directly, not embedded in a prior genesis run.
    let storage = view.as_aptos_code_storage(&env);
    for id in modules.keys() {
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
        "aptos_source_revision_claim": APTOS_PIN,
        "parent_bcs_sha3_256": sha3(&parent_bytes),
        "parent_state_root": format!("{parent_root:x}"),
        "chain_id": chain_id,
        "release_bundle_sha3_256": sha3(&bundle_bytes),
        "runtime_gas_feature_version": env.gas_feature_version(),
        "runtime_vm_config": serde_json::to_value(config)?,
        "runtime_vm_config_bcs_hex": ranvier_core::sha256::hex(&bcs::to_bytes(config)?),
        "runtime_verifier_config_bcs_hex": ranvier_core::sha256::hex(env.verifier_config_bytes()),
        "module_sha3_256": module_hashes,
        "unverified_assumptions": [
            "A single local candidate run does not establish comprehensive validation.",
            "The testing feature adds test natives; VMConfig does not identify the native registry. This is not production evidence.",
            "Production evidence requires a separate production-feature executable and measured build identity.",
            "The source revision string is a claim, not a measured binary identity.",
            "The parent state and bundle are assumed to be the intended genesis inputs.",
            "The post-genesis environment and eager loader are not proven equivalent to all production loading paths.",
            "Package-order staging and VM-provided special modules have not been audited.",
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
