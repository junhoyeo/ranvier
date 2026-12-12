// SPDX-License-Identifier: AGPL-3.0-or-later
//! Audit #285's secondary-holder invariants and the typed genesis state
//! inventory (#210) against the final v3 parent, release bundle and profile.
//! This is a local readback, not a global capability-closure certificate.
#[path = "audit_genesis/inventory.rs"]
mod inventory;
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_framework::ReleaseBundle;
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{AccountResource, ObjectGroupResource},
    on_chain_config::{FeatureFlag, Features, GasScheduleV2, OnChainConfig},
    state_store::state_key::StateKey,
};
use move_core_types::{account_address::AccountAddress, language_storage::TypeTag};
use ranvier_aptos_executor::{
    proving_work_spec::Calibrated,
    state_commitment,
    wire::{v3_accounting, v3_general::TrustedProfile},
    StateSnapshot,
};
use serde::Deserialize;
use std::{fs, path::PathBuf};

const CANDIDATE_PROFILE_SHA3: &[u8] =
    include_bytes!("../../../../proofs/general-move-v3/profile/profile-sha3.bin");

#[derive(Deserialize, serde::Serialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    ensure!(
        args.len() == 3,
        "audit-genesis PARENT_BCS PROFILE_BCS BUNDLE_BCS"
    );
    let raw = fs::read(&args[0])?;
    let parent: Parent = bcs::from_bytes(&raw)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 0,
        "not zero genesis"
    );
    ensure!(bcs::to_bytes(&parent)? == raw, "noncanonical parent");
    let profile_bytes = fs::read(&args[1])?;
    // The anchor is the committed current-candidate pin, never a digest of the caller's file.
    let pin = HashValue::from_slice(CANDIDATE_PROFILE_SHA3)?;
    ensure!(
        HashValue::sha3_256_of(&profile_bytes) == pin,
        "profile differs from the committed candidate profile pin"
    );
    let profile = TrustedProfile::from_bytes_owned(&profile_bytes, pin.as_ref())?;
    let spec = &profile.data().spec;
    let root = state_commitment(&parent.values)?;
    ensure!(
        spec.genesis_state_root == Calibrated::Value(*root.as_ref()),
        "genesis root/profile mismatch"
    );
    for value in parent.values.values() {
        ensure!(
            value.metadata().slot_deposit() == 0 && value.metadata().bytes_deposit() == 0,
            "nonzero genesis storage principal"
        );
    }
    let state = InMemoryStateStore::new_with_state_values(parent.values);
    let accounting = v3_accounting::read(&state)?;
    accounting.check_boundary(&Default::default(), [1; 32], true)?;
    let holder = accounting.escrow.holder;
    inventory::check_holder_address(holder)?;
    let primary = create_derived_object_address(holder, AccountAddress::TEN);
    ensure!(holder != primary, "holder is its derived primary store");
    ensure!(
        state
            .get_resource_group::<ObjectGroupResource>(primary)?
            .is_none(),
        "unexpected secondary holder primary-store group"
    );
    let features = Features::fetch_config(&state).context("missing features")?;
    ensure!(
        spec.features_bcs == Calibrated::Value(bcs::to_bytes(&features)?),
        "feature/profile mismatch"
    );
    for flag in [
        FeatureFlag::STORAGE_DELETION_REFUND,
        FeatureFlag::OPERATIONS_DEFAULT_TO_FA_APT_STORE,
        FeatureFlag::DEFAULT_ACCOUNT_RESOURCE,
    ] {
        ensure!(features.is_enabled(flag), "required feature disabled");
    }
    for flag in [
        FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS,
        FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
        FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE,
        FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE,
    ] {
        ensure!(!features.is_enabled(flag), "unsupported concurrent feature");
    }
    let gas = GasScheduleV2::fetch_config(&state).context("missing gas schedule")?;
    ensure!(
        gas.into_btree_map().get("txn.min_price_per_gas_unit") == Some(&1),
        "gas-price minimum"
    );
    for (module, function, types, args) in [
        (
            "coin",
            "supply",
            vec!["0x1::tao_coin::TaoCoin".parse::<TypeTag>()?],
            vec![],
        ),
        (
            "coin",
            "coin_supply",
            vec!["0x1::tao_coin::TaoCoin".parse::<TypeTag>()?],
            vec![],
        ),
        (
            "fungible_asset",
            "supply",
            vec!["0x1::fungible_asset::Metadata".parse::<TypeTag>()?],
            vec![bcs::to_bytes(&AccountAddress::TEN)?],
        ),
    ] {
        let result = aptos_vm::AptosVM::execute_view_function(
            &state,
            format!("0x1::{module}").parse()?,
            function.parse()?,
            types,
            args,
            2_000_000,
        )
        .values
        .map_err(|error| anyhow::anyhow!("{module}::{function}: {error:?}"))?;
        ensure!(
            result == vec![bcs::to_bytes(&Some(0u128))?],
            "nonzero supply view"
        );
    }
    let bundle_bytes = fs::read(&args[2])?;
    let bundle: ReleaseBundle = bcs::from_bytes(&bundle_bytes)?;
    ensure!(bcs::to_bytes(&bundle)? == bundle_bytes, "noncanonical bundle");
    let bundle_modules: Vec<_> = bundle
        .code()
        .into_iter()
        .map(|code| {
            let module = move_binary_format::CompiledModule::deserialize(code)
                .map_err(|err| anyhow::anyhow!("invalid module in release bundle: {err}"))?;
            Ok((module.self_id(), code.to_vec()))
        })
        .collect::<Result<Vec<_>>>()?;
    let snapshot = state.to_btree_map();
    let compared = inventory::check_installed_modules(&bundle_modules, |id| {
        inventory::installed_module_bytes(&snapshot, id)
    })?;
    let state_inventory = inventory::inventory(snapshot.clone())?;
    let publisher: AccountAddress = "0xa11ce".parse()?;
    let account = state
        .get_resource::<AccountResource>(publisher)?
        .context("missing publisher")?;
    ensure!(
        account.authentication_key() == &[0; 32]
            && account.signer_capability_offer().is_none()
            && account.rotation_capability_offer().is_none(),
        "publisher authority differs"
    );
    let registry_key = StateKey::resource(&publisher, &"0x1::code::PackageRegistry".parse()?)?;
    let registry: aptos_framework::natives::code::PackageRegistry = bcs::from_bytes(
        snapshot
            .get(&registry_key)
            .context("publisher package registry absent")?
            .bytes(),
    )?;
    ensure!(
        registry.packages.len() == 1 && registry.packages[0].upgrade_policy.policy == 2,
        "publisher package must be immutable: {:?}",
        registry
            .packages
            .iter()
            .map(|p| (&p.name, p.upgrade_policy.policy))
            .collect::<Vec<_>>()
    );
    let module = state
        .get_module(&"0xa11ce::exit_recipient".parse()?)?
        .context("exit module absent")?;
    let mut bytes = Vec::new();
    module.serialize(&mut bytes)?;
    let expected = profile
        .data()
        .framework_modules
        .iter()
        .find(|pin| pin.id == module.self_id())
        .context("exit module not profile-pinned")?;
    ensure!(
        *HashValue::sha3_256_of(&bytes).as_ref() == expected.sha3_256,
        "exit module/profile mismatch"
    );
    println!(
        "{}",
        serde_json::json!({
            "scope":"final-profile local genesis readback; not global capability closure",
            "root":format!("{root:x}"), "holder":holder.to_hex_literal(),
            "distinct_primary":primary.to_hex_literal(), "holder_balance":accounting.holding,
            "reserved":accounting.escrow.reserved, "earned":accounting.escrow.earned,
            "supply_views_zero":3, "storage_principal":0, "binding":"Unbound",
            "required_features":[28,65,91], "disabled_features":[36,50,67,68],
            "publisher_immutable":true,
            "holder_seed_derived":true, "bundle_sha3":format!("{:x}",HashValue::sha3_256_of(&bundle_bytes)),
            "bundle_compared_modules":compared.iter().map(|(id,b)| (id.to_string(), format!("{:x}",HashValue::sha3_256_of(b)))).collect::<Vec<_>>(),
            "state_inventory":state_inventory, "profile_sha3":format!("{:x}",HashValue::sha3_256_of(&profile_bytes)),
        })
    );
    Ok(())
}
