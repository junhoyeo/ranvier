// SPDX-License-Identifier: AGPL-3.0-or-later
//! Full-state native oracle for a local, key-derived CLMM publication corpus.
//! This fixture is diagnostic; it is not an authenticated guest witness.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_config::AccountResource,
    on_chain_config::{Features, GasSchedule, GasScheduleV2},
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{ExecutionStatus, TransactionStatus},
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use ranvier_aptos_executor::{wire::encode_parent, APTOS_PIN};
use std::{collections::BTreeMap, fs};

#[path = "support/amm_fixture.rs"]
mod amm_fixture;
use amm_fixture::{
    accounts, load_build, module_id, parse_args, setup, stage_group_tx, write_config_pins,
    write_parent, Lab, Package, Setup, Window, BLOCK_GAS, STAGE_GROUP, TX_GAS,
};

#[allow(dead_code)]
#[derive(serde::Deserialize)]
struct Observation {
    timestamp_s: u64,
    tick_cumulative: u64,
    seconds_per_liquidity: [u8; 32],
    initialized: bool,
}
#[allow(dead_code)]
#[derive(serde::Deserialize)]
struct PoolState {
    signer_ref: AccountAddress,
    asset_x: AccountAddress,
    asset_y: AccountAddress,
    fee_rate: u64,
    tick_spacing: u32,
    max_liquidity_per_tick: u128,
    sqrt_price: u128,
    tick: u32,
    liquidity: u128,
    fee_growth_x: u128,
    fee_growth_y: u128,
    ticks: AccountAddress,
    bitmap: AccountAddress,
    observations: Vec<Observation>,
    observation_index: u64,
    observation_cardinality: u64,
    observation_cardinality_next: u64,
}
fn snapshot(
    state: &InMemoryStateStore,
    fixture: &ModuleId,
    publisher: &AccountAddress,
    caller: &AccountAddress,
) -> Result<(Vec<Vec<u8>>, u128)> {
    let values = aptos_vm::AptosVM::execute_view_function(
        state,
        fixture.clone(),
        Identifier::new("snapshot")?,
        vec![],
        vec![bcs::to_bytes(caller)?],
        TX_GAS,
    )
    .values
    .map_err(|e| anyhow::anyhow!("snapshot: {e:?}"))?;
    ensure!(values.len() == 5, "snapshot arity");
    let pool: AccountAddress = bcs::from_bytes(&values[0])?;
    let tag = format!("{}::pool::Pool", publisher.to_hex_literal()).parse()?;
    let key = StateKey::resource(&pool, &tag)?;
    let rows = state.to_btree_map();
    let bytes = rows.get(&key).context("missing pool resource")?.bytes();
    let pool: PoolState = bcs::from_bytes(bytes)?;
    Ok((values, pool.sqrt_price))
}
fn check_swap(before: &(Vec<Vec<u8>>, u128), after: &(Vec<Vec<u8>>, u128)) -> Result<()> {
    let balances = |v: &[Vec<u8>]| -> Result<[u64; 4]> {
        Ok([
            bcs::from_bytes(&v[1])?,
            bcs::from_bytes(&v[2])?,
            bcs::from_bytes(&v[3])?,
            bcs::from_bytes(&v[4])?,
        ])
    };
    ensure!(before.0[0] == after.0[0], "pool address changed");
    let [px0, py0, ux0, uy0] = balances(&before.0)?;
    let [px1, py1, ux1, uy1] = balances(&after.0)?;
    ensure!(
        px1.checked_sub(px0) == Some(100) && ux0.checked_sub(ux1) == Some(100),
        "wrong X movement"
    );
    let out = py0.checked_sub(py1).context("pool Y increased")?;
    ensure!(
        out > 0 && uy1.checked_sub(uy0) == Some(out),
        "wrong Y movement"
    );
    ensure!(after.1 < before.1, "pool price did not decrease");
    Ok(())
}
fn config_sha3(rows: &BTreeMap<StateKey, StateValue>, key: &StateKey) -> Option<String> {
    rows.get(key)
        .map(|v| format!("{:x}", HashValue::sha3_256_of(v.bytes())))
}
fn module_bytes<'a>(package: &'a Package, name: &str) -> Result<&'a [u8]> {
    package
        .modules
        .iter()
        .find(|(file, _)| file == name)
        .map(|(_, bytes)| bytes.as_slice())
        .context("required compiled module missing")
}
/// Stage every module group of `package`; the last one publishes it.
fn staged(
    lab: &mut Lab,
    who: &Account,
    seq: &mut u64,
    package: &Package,
    staging: &ModuleId,
    window: &mut Window,
) -> Result<()> {
    lab.stage_metadata(who, seq, staging, package, window)?;
    let modules = package.module_bytes();
    let groups: Vec<&[Vec<u8>]> = modules.chunks(STAGE_GROUP).collect();
    for n in 0..groups.len() {
        lab.stage_group(who, seq, staging, &groups, n, window)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let Some((source, dir)) = parse_args("amm_guest_fixture")? else {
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
    let parent = lab.state.clone();
    let (parent_root, parent_rows) = write_parent(&dir, "parent.bcs", 2, &parent)?;
    let packages = &build.packages;
    let mut window = Window::default();
    let mut pseq = 0;
    let mut cseq = 0;
    let mid = |name: &str| module_id(publisher.address(), name);
    lab.publish(&publisher, &mut pseq, &packages["assets"], &mut window)?;
    lab.publish(&publisher, &mut pseq, &packages["staging"], &mut window)?;
    let staging = mid("large_packages")?;
    staged(
        &mut lab,
        &publisher,
        &mut pseq,
        &packages["clmm"],
        &staging,
        &mut window,
    )?;
    lab.publish(&publisher, &mut pseq, &packages["fixture"], &mut window)?;
    let fixture = mid("fixture")?;
    lab.call(
        &publisher,
        &mut pseq,
        fixture.clone(),
        "approve",
        vec![],
        &mut window,
    )?;
    let x = aptos_vm::AptosVM::execute_view_function(
        &lab.state,
        fixture.clone(),
        Identifier::new("x")?,
        vec![],
        vec![],
        TX_GAS,
    )
    .values
    .map_err(|e| anyhow::anyhow!("view x: {e:?}"))?;
    let x: AccountAddress = bcs::from_bytes(x.first().context("missing x")?)?;
    lab.call(
        &publisher,
        &mut pseq,
        mid("assets")?,
        "mint",
        vec![
            bcs::to_bytes(&x)?,
            bcs::to_bytes(caller.address())?,
            bcs::to_bytes(&1_000_000u64)?,
        ],
        &mut window,
    )?;
    lab.call(
        &publisher,
        &mut pseq,
        fixture.clone(),
        "mint_y",
        vec![
            bcs::to_bytes(caller.address())?,
            bcs::to_bytes(&1_000_000u64)?,
        ],
        &mut window,
    )?;
    lab.call(
        &caller,
        &mut cseq,
        fixture.clone(),
        "setup",
        vec![],
        &mut window,
    )?;
    let before = snapshot(&lab.state, &fixture, publisher.address(), caller.address())?;
    lab.call(
        &caller,
        &mut cseq,
        fixture.clone(),
        "swap",
        vec![],
        &mut window,
    )?;
    check_swap(
        &before,
        &snapshot(&lab.state, &fixture, publisher.address(), caller.address())?,
    )?;
    lab.call(
        &caller,
        &mut cseq,
        fixture.clone(),
        "assert_pool_version",
        vec![bcs::to_bytes(&1u64)?],
        &mut window,
    )?;
    let pool_key = StateKey::module(publisher.address(), &Identifier::new("pool")?);
    let old_pool = module_bytes(&packages["clmm"], "pool.mv")?;
    let new_pool = module_bytes(&packages["upgrade"], "pool.mv")?;
    ensure!(
        old_pool != new_pool,
        "upgrade must change pool module bytes"
    );
    ensure!(
        lab.state
            .to_btree_map()
            .get(&pool_key)
            .context("initial pool module missing")?
            .bytes()
            .as_ref()
            == old_pool,
        "initial pool module bytes mismatch"
    );
    staged(
        &mut lab,
        &publisher,
        &mut pseq,
        &packages["upgrade"],
        &staging,
        &mut window,
    )?;
    ensure!(
        lab.state
            .to_btree_map()
            .get(&pool_key)
            .context("upgraded pool module missing")?
            .bytes()
            .as_ref()
            == new_pool,
        "upgraded pool module bytes mismatch"
    );
    lab.call(
        &caller,
        &mut cseq,
        fixture.clone(),
        "assert_pool_version",
        vec![bcs::to_bytes(&2u64)?],
        &mut window,
    )?;
    let probe = StateKey::module(publisher.address(), &Identifier::new("upgrade_probe")?);
    let expected_probe = module_bytes(&packages["upgrade"], "upgrade_probe.mv")?;
    ensure!(
        lab.state
            .to_btree_map()
            .get(&probe)
            .context("upgrade probe missing")?
            .bytes()
            .as_ref()
            == expected_probe,
        "wrong upgraded bytecode"
    );
    let before = snapshot(&lab.state, &fixture, publisher.address(), caller.address())?;
    lab.call(
        &caller,
        &mut cseq,
        fixture.clone(),
        "swap",
        vec![],
        &mut window,
    )?;
    check_swap(
        &before,
        &snapshot(&lab.state, &fixture, publisher.address(), caller.address())?,
    )?;
    // Sending transactions materializes the default account resource through
    // the VM epilogue. Check actual stored keys and sequence after both actors act.
    for (account, expected_seq) in [(&publisher, pseq), (&caller, cseq)] {
        let resource = lab
            .state
            .get_resource::<AccountResource>(*account.address())?
            .context("signed sender account resource not materialized")?;
        ensure!(
            resource.sequence_number() == expected_seq
                && resource.authentication_key() == account.auth_key(),
            "materialized sender key or sequence mismatch"
        );
    }
    ensure!(
        window.outputs == lab.replay(&parent, 2, &window.txns)?,
        "single ordered batch differs from serial oracle"
    );
    let reads = lab.take_reads();
    ensure!(
        reads.len() == window.txns.len(),
        "read capture count mismatch"
    );
    fs::write(dir.join("reads.bcs"), bcs::to_bytes(&reads)?)?;
    fs::write(dir.join("transactions.bcs"), bcs::to_bytes(&window.txns)?)?;
    fs::write(dir.join("outputs.bcs"), bcs::to_bytes(&window.outputs)?)?;
    fs::write(
        dir.join("final-parent.bcs"),
        encode_parent(2 + window.txns.len() as u64, lab.state.to_btree_map())?,
    )?;
    // Separate negative window: stage an incompatible revision and require the
    // exact VM compatibility failure, without changing any published module.
    let negative_parent = lab.state.clone();
    let negative_parent_version = 2 + window.txns.len() as u64;
    let module_rows = |state: &InMemoryStateStore| -> BTreeMap<StateKey, StateValue> {
        state.to_btree_map().into_iter().filter(|(key, _)| {
            matches!(key.inner(), aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(path) if path.try_get_module_id().is_some())
        }).collect()
    };
    let previous_modules = module_rows(&negative_parent);
    let mut negative = Window::default();
    let incompatible = &packages["incompatible"];
    lab.stage_metadata(&publisher, &mut pseq, &staging, incompatible, &mut negative)?;
    let modules = incompatible.module_bytes();
    let groups: Vec<&[Vec<u8>]> = modules.chunks(STAGE_GROUP).collect();
    let last = groups.len() - 1;
    for n in 0..last {
        lab.stage_group(&publisher, &mut pseq, &staging, &groups, n, &mut negative)?;
    }
    lab.execute(
        stage_group_tx(&publisher, pseq, &staging, &groups, last)?,
        &mut negative,
        &TransactionStatus::Keep(ExecutionStatus::MiscellaneousError(Some(
            move_core_types::vm_status::StatusCode::BACKWARD_INCOMPATIBLE_MODULE_UPDATE,
        ))),
    )?;
    ensure!(
        module_rows(&lab.state) == previous_modules,
        "rejected upgrade changed published module bytes"
    );
    ensure!(
        lab.replay(&negative_parent, negative_parent_version, &negative.txns)? == negative.outputs,
        "incompatible batch differs from serial oracle"
    );
    let negative_reads = lab.take_reads();
    ensure!(
        negative_reads.len() == negative.txns.len(),
        "negative read capture count mismatch"
    );
    fs::write(
        dir.join("incompatible-parent.bcs"),
        encode_parent(negative_parent_version, negative_parent.to_btree_map())?,
    )?;
    fs::write(
        dir.join("incompatible-transactions.bcs"),
        bcs::to_bytes(&negative.txns)?,
    )?;
    fs::write(
        dir.join("incompatible-outputs.bcs"),
        bcs::to_bytes(&negative.outputs)?,
    )?;
    fs::write(
        dir.join("incompatible-reads.bcs"),
        bcs::to_bytes(&negative_reads)?,
    )?;
    fs::write(
        dir.join("incompatible-final-parent.bcs"),
        encode_parent(
            negative_parent_version + negative.txns.len() as u64,
            lab.state.to_btree_map(),
        )?,
    )?;
    fs::write(
        dir.join("incompatible-roots.json"),
        serde_json::to_vec(&negative.roots)?,
    )?;
    let config_hashes = write_config_pins(&dir, &parent_rows)?;
    let info = serde_json::json!({"scope":"local-full-state-no-delayed-fields-diagnostic", "aptos_pin":APTOS_PIN,
        "lab_features_disabled":[36], "feature_41_enabled":true, "delayed_field_optimization_enabled":false,
        "original_features_sha256":ranvier_core::sha256::sha256_hex(&fs::read(dir.join("original-features.bcs"))?),
        "publisher":publisher.address().to_hex_literal(), "caller":caller.address().to_hex_literal(),
        "chain_id":lab.state.get_chain_id()?.id(), "parent_version":2, "parent_root":format!("{parent_root:x}"),
        "final_version":2 + window.txns.len(), "roots_after":window.roots, "setup_roots":setup_roots,
        "setup_account_resources_present":account_resources_present,
        "transaction_count":window.txns.len(), "block_gas_cap":BLOCK_GAS, "transaction_max_gas":TX_GAS,
        "parent_config":config_hashes,
        "features_sha3":config_sha3(&parent_rows, &StateKey::on_chain_config::<Features>()?),
        "gas_v1_sha3":config_sha3(&parent_rows, &StateKey::on_chain_config::<GasSchedule>()?),
        "gas_v2_sha3":config_sha3(&parent_rows, &StateKey::on_chain_config::<GasScheduleV2>()?)});
    fs::write(dir.join("manifest.json"), serde_json::to_vec_pretty(&info)?)?;
    Ok(())
}
