// SPDX-License-Identifier: AGPL-3.0-or-later
//! Build the instance-independent local genesis from compiled, inventoried sources.
#![allow(dead_code)]
#[path = "../../../../crates/ranvier-aptos-executor/build/v3-integration-vm-genesis/src/genesis_context.rs"]
mod genesis_context;
#[path = "../../../../crates/ranvier-aptos-executor/build/v3-integration-vm-genesis/src/lib.rs"]
mod genesis_host;
use anyhow::{ensure, Context, Result};
use aptos_crypto::{ed25519::Ed25519PublicKey, HashValue};
use aptos_framework::{
    natives::code::{PackageMetadata, UpgradePolicy},
    ReleaseBundle, ReleasePackage,
};
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{FeatureFlag, Features, OnChainConsensusConfig, OnChainExecutionConfig},
    state_store::state_key::inner::StateKeyInner,
};
use move_binary_format::CompiledModule;
use move_core_types::{account_address::AccountAddress, language_storage::StructTag};
use ranvier_aptos_executor::{
    state_commitment,
    wire::{encode_parent, v3_accounting},
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Serialize)]
struct PackageWire {
    metadata: PackageMetadata,
    code: Vec<Vec<u8>>,
}
fn checked_metadata(bytes: &[u8], name: &str, policy: UpgradePolicy) -> Result<PackageMetadata> {
    let metadata: PackageMetadata = bcs::from_bytes(bytes)?;
    ensure!(
        bcs::to_bytes(&metadata)? == bytes,
        "package metadata noncanonical"
    );
    ensure!(
        metadata.name == name,
        "expected package {name}, found {}",
        metadata.name
    );
    ensure!(
        metadata.upgrade_policy == policy,
        "{name}: expected upgrade policy {}, got {}",
        policy.policy,
        metadata.upgrade_policy.policy
    );
    Ok(metadata)
}

fn package(root: &Path, name: &str, policy: UpgradePolicy) -> Result<ReleasePackage> {
    let metadata = checked_metadata(&fs::read(root.join("package-metadata.bcs"))?, name, policy)?;
    let mut code = BTreeMap::new();
    for entry in fs::read_dir(root.join("bytecode_modules"))? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("mv") {
            continue;
        }
        let bytes = fs::read(path)?;
        let module = CompiledModule::deserialize(&bytes)?;
        ensure!(
            code.insert(module.self_id(), bytes).is_none(),
            "duplicate module"
        );
    }
    ensure!(!code.is_empty(), "empty package");
    let wire = PackageWire {
        metadata,
        code: code.into_values().collect(),
    };
    let bytes = bcs::to_bytes(&wire)?;
    let package: ReleasePackage = bcs::from_bytes(&bytes)?;
    ensure!(
        bcs::to_bytes(&package)? == bytes,
        "release package wire mismatch"
    );
    Ok(package)
}
fn hex(bytes: &[u8]) -> String {
    ranvier_core::sha256::hex(bytes)
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    ensure!(
        args.len() == 2,
        "genesis MATERIALIZED_SOURCES NEW_OUTPUT_DIR"
    );
    ensure!(!args[1].exists(), "output exists");
    let manifest: BTreeMap<String, String> =
        serde_json::from_slice(&fs::read(args[0].join("source-sha3.json"))?)?;
    for (path, digest) in &manifest {
        ensure!(
            hex(HashValue::sha3_256_of(&fs::read(args[0].join(path))?).as_ref()) == *digest,
            "materialized source changed: {path}"
        );
    }
    let framework = args[0].join("aptos-move/framework");
    let mut packages = Vec::new();
    for (directory, name) in [
        ("move-stdlib", "MoveStdlib"),
        ("aptos-stdlib", "RanvierStdlib"),
        ("aptos-framework", "RanvierFramework"),
        ("aptos-token", "RanvierToken"),
        ("aptos-token-objects", "RanvierTokenObjects"),
        ("aptos-experimental", "RanvierExperimental"),
    ] {
        packages.push(package(
            &framework.join(directory).join("build").join(name),
            name,
            UpgradePolicy::compat(),
        )?);
    }
    let exit_package = package(
        &args[0].join("exit-recipient/build/RanvierV3ExitRecipient"),
        "RanvierV3ExitRecipient",
        UpgradePolicy::immutable(),
    )?;
    let exit_modules = exit_package.sorted_code_and_modules();
    ensure!(exit_modules.len() == 1
        && exit_modules[0].1.self_id() == "0xa11ce::exit_recipient".parse()?,
        "unexpected exit-recipient module inventory");
    packages.push(exit_package);
    let bundle = ReleaseBundle::new(packages, vec![]);
    let bytes = bcs::to_bytes(&bundle)?;
    let mut features = Features::default();
    for f in [
        FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS,
        FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
        FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE,
        FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE,
    ] {
        features.disable(f);
    }
    features.enable(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE);
    let mut gas = genesis_host::default_gas_schedule();
    let minimum = gas
        .entries
        .iter_mut()
        .find(|(name, _)| name == "txn.min_price_per_gas_unit")
        .context("gas minimum key")?;
    minimum.1 = 1;
    let key = Ed25519PublicKey::try_from(&[0u8; 32][..])?;
    let changes = genesis_host::encode_genesis_change_set(
        &key,
        &[],
        &bundle,
        ChainId::new(184),
        &genesis_host::GenesisConfiguration {
            allow_new_validators: false,
            epoch_duration_secs: 3600,
            is_test: false,
            min_stake: 0,
            min_voting_threshold: 0,
            max_stake: 1_000_000_000,
            recurring_lockup_duration_secs: 7200,
            required_proposer_stake: 0,
            rewards_apy_percentage: 10,
            voting_duration_secs: 3600,
            voting_power_increase_limit: 50,
            employee_vesting_start: 1663456089,
            employee_vesting_period_duration: 300,
            initial_features_override: Some(features),
            randomness_config_override: None,
            jwk_consensus_config_override: None,
            initial_jwks: vec![],
            keyless_groth16_vk: None,
        },
        &OnChainConsensusConfig::default_for_genesis(),
        &OnChainExecutionConfig::default_for_genesis(),
        &gas,
    );
    let state = InMemoryStateStore::new();
    state.apply_write_set(changes.write_set())?;
    v3_accounting::read(&state)?.check_boundary(&Default::default(), [1; 32], true)?;
    let snapshot = state.to_btree_map();
    let mut inventory = Vec::new();
    let mut coins = Vec::new();
    let mut assets = Vec::new();
    let mut authorities = Vec::new();
    for (key, value) in &snapshot {
        ensure!(
            value.metadata().slot_deposit() == 0 && value.metadata().bytes_deposit() == 0,
            "genesis contains refundable principal"
        );
        if let StateKeyInner::AccessPath(path) = key.inner() {
            if let Some(id) = path.try_get_module_id() {
                ensure!(
                    !id.name().as_str().to_ascii_lowercase().contains("alpha"),
                    "Alpha module in genesis"
                );
                inventory.push(serde_json::json!({"module":id.to_string(),"sha3":hex(HashValue::sha3_256_of(value.bytes()).as_ref())}));
            }
            if let Some(tag) = path.get_struct_tag() {
                ensure!(
                    !tag.to_canonical_string().to_ascii_lowercase().contains("alpha"),
                    "Alpha resource in genesis"
                );
                if tag.address == AccountAddress::ONE {
                    let pair = (tag.module.as_str(), tag.name.as_str());
                    ensure!(!matches!(pair,
                        ("aptos_governance", "GovernanceResponsbility")
                        | ("tao_coin", "MintCapStore" | "Delegations")
                        | ("stake", "AptosCoinCapabilities")
                        | ("transaction_fee", "AptosCoinMintCapability")),
                        "unexpected privileged genesis resource: {}", tag.to_canonical_string());
                    if matches!(pair, ("tao_deposit", "Mint") | ("tao_withdraw", "Authority")
                        | ("transaction_fee", "StorageEscrow")) {
                        ensure!(path.address == AccountAddress::ONE, "misplaced protocol capability");
                        authorities.push(tag.to_canonical_string());
                    }
                }
                if tag.address == AccountAddress::ONE
                    && tag.module.as_str() == "coin"
                    && tag.name.as_str() == "CoinInfo"
                {
                    coins.push(tag.to_canonical_string());
                    ensure!(
                        tag == "0x1::coin::CoinInfo<0x1::tao_coin::TaoCoin>".parse()?,
                        "unexpected genesis coin"
                    );
                }
                if tag == "0x1::object::ObjectGroup".parse()? {
                    let group: BTreeMap<StructTag, Vec<u8>> = bcs::from_bytes(value.bytes())?;
                    for member in group.keys() {
                        ensure!(
                            !member.to_canonical_string().to_ascii_lowercase().contains("alpha"),
                            "Alpha group member"
                        );
                        if member == &"0x1::fungible_asset::Metadata".parse()? {
                            ensure!(
                                path.address == AccountAddress::TEN,
                                "unexpected genesis asset metadata"
                            );
                            assets.push(path.address.to_hex_literal());
                        }
                    }
                }
            }
        }
    }
    ensure!(
        coins.len() == 1 && assets.len() == 1,
        "genesis asset inventory differs"
    );
    let mut reserved_accounts = Vec::new();
    for address in [AccountAddress::ONE, AccountAddress::from_hex_literal("0xa11ce")?] {
        let account = state.get_resource::<aptos_types::account_config::AccountResource>(address)?
            .context("missing reserved account resource")?;
        let expected_auth = if address == AccountAddress::ONE { address.into_bytes() } else { [0; 32] };
        ensure!(account.authentication_key() == &expected_auth,
            "reserved account authentication key differs from genesis recipe");
        ensure!(account.rotation_capability_offer().is_none(), "reserved account rotation grant");
        ensure!(account.signer_capability_offer().is_none(), "reserved account signer grant");
        reserved_accounts.push(address.to_hex_literal());
    }
    let root = state_commitment(&snapshot)?;
    ensure!(authorities.len() == 3, "missing protocol capability inventory");
    let parent = encode_parent(0, snapshot)?;
    fs::create_dir(&args[1])?;
    fs::write(args[1].join("bundle.bcs"), &bytes)?;
    fs::write(args[1].join("parent.bcs"), &parent)?;
    fs::write(
        args[1].join("genesis-changes.bcs"),
        bcs::to_bytes(&changes)?,
    )?;
    fs::write(
        args[1].join("manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "scope":"local integration zero genesis; production policy remains provisional",
            "root":hex(root.as_ref()),"version":0,"parent_sha3":hex(HashValue::sha3_256_of(&parent).as_ref()),
            "bundle_sha3":hex(HashValue::sha3_256_of(&bytes).as_ref()),"modules":inventory,"coins":coins,"assets":assets,
            "sources":manifest,"supply":0,"storage_principal":0,"binding":"Unbound",
            "protocol_authorities":authorities,"locked_reserved_accounts":reserved_accounts,
        }))?,
    )?;
    println!("zero genesis root={}", hex(root.as_ref()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_builder_rejects_an_unreviewed_policy_or_name() -> Result<()> {
        let package = PackageMetadata {
            name: "MoveStdlib".into(),
            upgrade_policy: UpgradePolicy::compat(),
            upgrade_number: 0,
            source_digest: String::new(),
            manifest: vec![],
            modules: vec![],
            deps: vec![],
            extension: None,
        };
        let raw = bcs::to_bytes(&package)?;
        assert_eq!(
            checked_metadata(&raw, "MoveStdlib", UpgradePolicy::compat())?,
            package
        );
        assert!(checked_metadata(&raw, "MoveStdlib", UpgradePolicy::immutable()).is_err());
        assert!(checked_metadata(&raw, "OtherPackage", UpgradePolicy::compat()).is_err());
        Ok(())
    }
}
