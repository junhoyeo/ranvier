//! Measure the Move supply views on one snapshot. This is not a proof or an authenticated head.
use anyhow::{anyhow, ensure, Context, Result};
use aptos_transaction_simulation::InMemoryStateStore;
use aptos_vm::AptosVM;
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use ranvier_aptos_executor::{wire::decode_snapshot, StateSnapshot};
use serde::de::DeserializeOwned;
use std::{env, fs};

fn view<T: DeserializeOwned>(
    state: &InMemoryStateStore,
    module: &str,
    function: &str,
    ty: TypeTag,
    args: Vec<Vec<u8>>,
) -> Result<T> {
    let id = ModuleId::new(AccountAddress::ONE, Identifier::new(module)?);
    let values = AptosVM::execute_view_function(
        state,
        id,
        Identifier::new(function)?,
        vec![ty],
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow!("Move view {module}::{function}: {e:?}"))?;
    ensure!(values.len() == 1, "unexpected view result count");
    Ok(bcs::from_bytes(&values[0])?)
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [path, expected_root, asset] = args.as_slice() else {
        anyhow::bail!(
            "usage: alpha_supply_diagnostic SNAPSHOT.bcs EXPECTED_ROOT_HEX COIN_TYPE_TAG"
        );
    };
    let snap = decode_snapshot(&fs::read(path)?)?;
    ensure!(snap.root == *expected_root, "snapshot root mismatch");
    let profile = snap.test_tao.context("not a test TaoCoin snapshot")?;
    let rows = snap
        .entries
        .into_iter()
        .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
        .collect::<Result<StateSnapshot>>()?;
    let state = InMemoryStateStore::new_with_state_values(rows);
    let asset: TypeTag = asset.parse()?;
    let total: Option<u128> = view(&state, "coin", "supply", asset.clone(), vec![])?;
    let coin: Option<u128> = view(&state, "coin", "coin_supply", asset.clone(), vec![])?;
    let paired: Option<AccountAddress> = view(&state, "coin", "paired_metadata", asset, vec![])?;
    let metadata = paired.context("coin has no paired metadata")?;
    let fa: Option<u128> = view(
        &state,
        "fungible_asset",
        "supply",
        "0x1::fungible_asset::Metadata".parse()?,
        vec![bcs::to_bytes(&metadata)?],
    )?;
    if let (Some(c), Some(f), Some(t)) = (coin, fa, total) {
        ensure!(c.checked_add(f) == Some(t), "supply views disagree");
    }
    println!(
        "version={} root={} execution_spec={} metadata={} coin={:?} fa={:?} total={:?}",
        snap.version,
        snap.root,
        profile.execution_spec_id,
        metadata.to_hex_literal(),
        coin,
        fa,
        total
    );
    ensure!(
        coin.is_some() && fa.is_some() && total.is_some(),
        "untracked supply; complete supply check unavailable"
    );
    Ok(())
}
