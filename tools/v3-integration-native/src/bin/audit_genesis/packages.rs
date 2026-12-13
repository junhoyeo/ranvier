// SPDX-License-Identifier: AGPL-3.0-or-later
//! Compare the release bundle with every PackageRegistry in the pinned genesis state.
use anyhow::{ensure, Context, Result};
use aptos_framework::{natives::code::PackageRegistry, ReleaseBundle};
use aptos_types::state_store::state_key::{inner::StateKeyInner, StateKey};
use move_binary_format::CompiledModule;
use move_core_types::language_storage::ModuleId;
use ranvier_aptos_executor::StateSnapshot;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize)]
pub struct PackagePolicy {
    publisher: String,
    name: String,
    policy: u8,
}

pub struct BundleInventory {
    pub modules: Vec<(ModuleId, Vec<u8>)>,
    pub policies: Vec<PackagePolicy>,
}

pub fn read_bundle(snapshot: &StateSnapshot, bundle: &ReleaseBundle) -> Result<BundleInventory> {
    let registry_tag = "0x1::code::PackageRegistry".parse()?;
    let mut registered = BTreeMap::new();
    for (key, value) in snapshot {
        let StateKeyInner::AccessPath(path) = key.inner() else {
            continue;
        };
        if *key != StateKey::resource(&path.address, &registry_tag)? {
            continue;
        }
        let registry: PackageRegistry =
            bcs::from_bytes(value.bytes()).context("invalid package registry")?;
        for metadata in registry.packages {
            let identity = (path.address, metadata.name.clone());
            ensure!(
                registered.insert(identity, metadata).is_none(),
                "duplicate registered package"
            );
        }
    }

    let mut modules = Vec::new();
    let mut policies = Vec::new();
    for package in &bundle.packages {
        let mut publisher = None;
        let mut names = BTreeSet::new();
        for code in package.code() {
            let module = CompiledModule::deserialize(code)
                .map_err(|err| anyhow::anyhow!("invalid module in release bundle: {err}"))?;
            let id = module.self_id();
            let owner = publisher.get_or_insert(*id.address());
            ensure!(
                owner == id.address(),
                "mixed publishers in package {}",
                package.name()
            );
            ensure!(
                names.insert(id.name().to_string()),
                "duplicate module {id} in release package"
            );
            modules.push((id, code.to_vec()));
        }
        let owner = publisher.context("empty release package")?;
        let metadata = package.package_metadata();
        let declared: BTreeSet<_> = metadata.modules.iter().map(|m| m.name.clone()).collect();
        ensure!(
            declared.len() == metadata.modules.len() && declared == names,
            "module inventory differs from metadata: {}",
            package.name()
        );
        let installed = registered
            .remove(&(owner, metadata.name.clone()))
            .with_context(|| {
                format!(
                    "missing registry entry or duplicate bundle package: {owner}::{}",
                    package.name()
                )
            })?;
        ensure!(
            installed.upgrade_policy == metadata.upgrade_policy,
            "{owner}::{} upgrade policy: registry {}, bundle {}",
            package.name(),
            installed.upgrade_policy.policy,
            metadata.upgrade_policy.policy
        );
        ensure!(
            &installed == metadata,
            "{owner}::{} registry metadata differs from bundle",
            package.name()
        );
        policies.push(PackagePolicy {
            publisher: owner.to_hex_literal(),
            name: installed.name,
            policy: installed.upgrade_policy.policy,
        });
    }
    ensure!(
        registered.is_empty(),
        "registered packages missing from bundle: {:?}",
        registered.keys()
    );
    Ok(BundleInventory { modules, policies })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_framework::{
        natives::code::{ModuleMetadata, PackageMetadata, UpgradePolicy},
        ReleasePackage,
    };
    use aptos_types::state_store::state_value::StateValue;
    use move_binary_format::file_format::basic_test_module;
    use move_core_types::account_address::AccountAddress;

    fn inputs() -> Result<(StateSnapshot, ReleaseBundle)> {
        let module = basic_test_module();
        let id = module.self_id();
        let mut code = Vec::new();
        module.serialize(&mut code)?;
        let meta = PackageMetadata {
            name: "Example".into(),
            upgrade_policy: UpgradePolicy::compat(),
            upgrade_number: 0,
            source_digest: String::new(),
            manifest: vec![],
            modules: vec![ModuleMetadata {
                name: id.name().to_string(),
                source: vec![],
                source_map: vec![],
                extension: None,
            }],
            deps: vec![],
            extension: None,
        };
        let package: ReleasePackage = bcs::from_bytes(&bcs::to_bytes(&(&meta, vec![code]))?)?;
        let key = StateKey::resource(id.address(), &"0x1::code::PackageRegistry".parse()?)?;
        let value = StateValue::new_legacy(
            bcs::to_bytes(&PackageRegistry {
                packages: vec![meta],
            })?
            .into(),
        );
        Ok((
            BTreeMap::from([(key, value)]),
            ReleaseBundle::new(vec![package], vec![]),
        ))
    }

    #[test]
    fn policy_comes_from_installed_metadata_not_the_bundle_label() -> Result<()> {
        let (state, mut bundle) = inputs()?;
        let read = read_bundle(&state, &bundle)?;
        assert_eq!(read.policies.len(), 1);
        assert_eq!(read.policies[0].policy, UpgradePolicy::compat().policy);
        bundle.packages[0].metadata.upgrade_policy = UpgradePolicy::immutable();
        assert!(read_bundle(&state, &bundle)
            .err()
            .unwrap()
            .to_string()
            .contains("upgrade policy"));
        Ok(())
    }

    #[test]
    fn omission_duplicate_and_wrong_publisher_are_not_the_same_inventory() -> Result<()> {
        let (state, mut bundle) = inputs()?;
        assert!(read_bundle(&state, &ReleaseBundle::new(vec![], vec![])).is_err());
        let mut elsewhere = StateSnapshot::new();
        elsewhere.insert(
            StateKey::resource(&AccountAddress::TEN, &"0x1::code::PackageRegistry".parse()?)?,
            state.values().next().unwrap().clone(),
        );
        assert!(read_bundle(&elsewhere, &bundle).is_err());
        bundle.packages.push(bundle.packages[0].clone());
        assert!(read_bundle(&state, &bundle).is_err());
        Ok(())
    }
}
