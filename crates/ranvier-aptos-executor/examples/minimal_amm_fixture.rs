// SPDX-License-Identifier: AGPL-3.0-or-later
//! Full-state native oracle for the minimal initial CLMM publication: the final
//! staged upload of the pool package, then a distinct caller's state write.
//! This fixture is diagnostic; it is not an authenticated guest witness.
use anyhow::{ensure, Context, Result};
use aptos_transaction_simulation::SimulationStateStore;
use aptos_types::{
    account_config::AccountResource, on_chain_config::FeatureFlag,
    state_store::state_key::StateKey, write_set::TransactionWrite,
};
use ranvier_aptos_executor::{wire::encode_parent, APTOS_PIN};
use std::fs;

#[path = "support/amm_fixture.rs"]
mod amm_fixture;
use amm_fixture::{
    accounts, load_build, module_id, parse_args, setup, write_config_pins, write_parent, Setup,
    Window, BLOCK_GAS, FUND, STAGE_GROUP, TX_GAS,
};

fn main() -> Result<()> {
    let Some((source, dir)) = parse_args("minimal_amm_fixture")? else {
        return Ok(());
    };
    let (publisher, caller) = accounts();
    let build = load_build(&source, publisher.address())?;
    build.create_export(&dir)?;
    let Setup {
        mut lab,
        roots: setup_roots,
        account_resources_present,
    } = setup(&dir, &publisher, &caller)?;
    // Account funding precedes all package staging, and is retained separately.
    let funded = lab.state.clone();
    let (funded_root, _) = write_parent(&dir, "funded-parent.bcs", 2, &funded)?;
    let packages = &build.packages;
    let mut prefix = Window::default();
    let mut pseq = 0u64;
    lab.publish(&publisher, &mut pseq, &packages["assets"], &mut prefix)?;
    lab.publish(&publisher, &mut pseq, &packages["staging"], &mut prefix)?;
    let staging = module_id(publisher.address(), "large_packages")?;
    let clmm = &packages["clmm"];
    lab.stage_metadata(&publisher, &mut pseq, &staging, clmm, &mut prefix)?;
    let modules = clmm.module_bytes();
    let groups: Vec<&[Vec<u8>]> = modules.chunks(STAGE_GROUP).collect();
    ensure!(!groups.is_empty(), "empty CLMM group list");
    let last = groups.len() - 1;
    for n in 0..last {
        lab.stage_group(&publisher, &mut pseq, &staging, &groups, n, &mut prefix)?;
    }
    ensure!(
        lab.replay(&funded, 2, &prefix.txns)? == prefix.outputs,
        "signed prerequisite batch differs from stepwise native results"
    );
    let prefix_reads = lab.take_reads();
    ensure!(
        prefix_reads.len() == prefix.txns.len(),
        "prerequisite trace length mismatch"
    );
    fs::write(
        dir.join("prerequisite-transactions.bcs"),
        bcs::to_bytes(&prefix.txns)?,
    )?;
    fs::write(
        dir.join("prerequisite-outputs.bcs"),
        bcs::to_bytes(&prefix.outputs)?,
    )?;
    fs::write(
        dir.join("prerequisite-reads.bcs"),
        bcs::to_bytes(&prefix_reads)?,
    )?;
    fs::write(
        dir.join("prerequisite-roots.json"),
        serde_json::to_vec(&prefix.roots)?,
    )?;

    let parent_version = 2 + prefix.txns.len() as u64;
    let parent = lab.state.clone();
    let (parent_root, parent_rows) = write_parent(&dir, "parent.bcs", parent_version, &parent)?;
    ensure!(
        setup_roots.last() == Some(&format!("{funded_root:x}"))
            && prefix.roots.last() == Some(&format!("{parent_root:x}")),
        "prerequisite root chain mismatch"
    );
    // The cut occurs before the first CLMM publication, not before a later upgrade.
    for (_, module) in &clmm.modules {
        let id = move_binary_format::CompiledModule::deserialize(module)?.self_id();
        ensure!(
            *id.address() == *publisher.address(),
            "wrong CLMM module address"
        );
        ensure!(
            !parent_rows.contains_key(&StateKey::module_id(&id)),
            "CLMM already published in parent: {id}"
        );
    }
    let publisher_resource = parent
        .get_resource::<AccountResource>(*publisher.address())?
        .context("publisher account missing")?;
    ensure!(
        publisher_resource.sequence_number() == pseq
            && publisher_resource.authentication_key() == publisher.auth_key(),
        "wrong staged publisher sequence or key"
    );
    ensure!(
        parent.get_apt_balance(*caller.address())? == FUND,
        "caller funding changed"
    );
    let caller_resource = parent.get_resource::<AccountResource>(*caller.address())?;
    if let Some(resource) = &caller_resource {
        ensure!(
            resource.sequence_number() == 0 && resource.authentication_key() == caller.auth_key(),
            "caller parent authentication key or sequence mismatch"
        );
    } else {
        ensure!(
            parent
                .get_features()?
                .is_enabled(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE)
                && caller.auth_key() == caller.address().to_vec(),
            "caller default authentication mismatch"
        );
    }
    let caller_resource_present_at_parent = caller_resource.is_some();
    let mut window = Window::default();
    lab.stage_group(&publisher, &mut pseq, &staging, &groups, last, &mut window)?;
    let published = lab.state.to_btree_map();
    for (_, module) in &clmm.modules {
        let id = move_binary_format::CompiledModule::deserialize(module)?.self_id();
        let value = published
            .get(&StateKey::module_id(&id))
            .context("published CLMM module missing")?;
        ensure!(
            value.bytes().as_ref() == module.as_slice(),
            "published module byte mismatch: {id}"
        );
    }
    let pool = module_id(publisher.address(), "pool")?;
    let mut cseq = 0u64;
    lab.call(
        &caller,
        &mut cseq,
        pool,
        "record_tick_zero",
        vec![],
        &mut window,
    )?;
    ensure!(
        window.txns.len() == 2
            && window.outputs.len() == 2
            && window.txns[0].sender() == *publisher.address()
            && window.txns[1].sender() == *caller.address(),
        "unexpected minimal batch shape"
    );
    let tag = format!(
        "{}::pool::TickDiagnostic",
        publisher.address().to_hex_literal()
    )
    .parse()?;
    let result_key = StateKey::resource(caller.address(), &tag)?;
    ensure!(
        !parent_rows.contains_key(&result_key),
        "caller diagnostic resource preexists"
    );
    let expected_bytes = bcs::to_bytes(&18_446_744_073_709_551_616u128)?;
    let after = lab.state.to_btree_map();
    ensure!(
        after
            .get(&result_key)
            .context("caller tick result missing")?
            .bytes()
            .as_ref()
            == expected_bytes,
        "incorrect caller tick result"
    );
    let writes: Vec<_> = window.outputs[1]
        .write_set()
        .write_op_iter()
        .filter(|(k, _)| *k == &result_key)
        .collect();
    ensure!(
        writes.len() == 1
            && writes[0].1.is_creation()
            && writes[0].1.bytes().map(|b| b.as_ref()) == Some(expected_bytes.as_slice()),
        "caller transaction did not create exact diagnostic resource"
    );
    ensure!(
        window.roots.len() == 2 && window.roots[0] != window.roots[1],
        "caller did not change state root"
    );
    ensure!(
        lab.replay(&parent, parent_version, &window.txns)? == window.outputs,
        "minimal ordered batch differs from stepwise native outputs"
    );
    let reads = lab.take_reads();
    ensure!(reads.len() == window.txns.len(), "trace length mismatch");
    fs::write(dir.join("transactions.bcs"), bcs::to_bytes(&window.txns)?)?;
    fs::write(dir.join("outputs.bcs"), bcs::to_bytes(&window.outputs)?)?;
    fs::write(dir.join("reads.bcs"), bcs::to_bytes(&reads)?)?;
    fs::write(
        dir.join("final-parent.bcs"),
        encode_parent(parent_version + 2, after)?,
    )?;
    let config_hashes = write_config_pins(&dir, &parent_rows)?;
    let info = serde_json::json!({"scope":"minimal-initial-clmm-no-delayed-fields-lab", "aptos_pin":APTOS_PIN,
        "publisher":publisher.address().to_hex_literal(), "caller":caller.address().to_hex_literal(),
        "chain_id":parent.get_chain_id()?.id(), "lab_features_disabled":[36], "feature_41_enabled":true,
        "delayed_field_optimization_enabled":false, "parent_version":parent_version, "parent_root":format!("{parent_root:x}"),
        "funded_parent_version":2, "funded_parent_root":format!("{funded_root:x}"),
        "setup_roots":setup_roots, "setup_account_resources_present":account_resources_present,
        "prerequisite_count":prefix.txns.len(), "publisher_sequence_at_parent":window.txns[0].sequence_number(),
        "caller_sequence_at_parent":window.txns[1].sequence_number(), "caller_resource_present_at_parent":caller_resource_present_at_parent,
        "transaction_count":window.txns.len(), "roots_after":window.roots,
        "final_version":parent_version+2, "result_struct":format!("{}::pool::TickDiagnostic", publisher.address().to_hex_literal()),
        "result_key_bcs_hex":ranvier_core::sha256::hex(&bcs::to_bytes(&result_key)?), "result_bcs_hex":ranvier_core::sha256::hex(&expected_bytes),
        "block_gas_cap":BLOCK_GAS, "transaction_max_gas":TX_GAS, "parent_config":config_hashes});
    fs::write(dir.join("manifest.json"), serde_json::to_vec_pretty(&info)?)?;
    Ok(())
}
