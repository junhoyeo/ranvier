//! Read both parts of the tracked TaoCoin supply from the actual framework views.
//! A self-consistent snapshot is not by itself an authenticated rollup head.
use anyhow::{anyhow, ensure, Context, Result};
use aptos_transaction_simulation::InMemoryStateStore;
use aptos_vm::AptosVM;
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use ranvier_aptos_executor::{profile::TAO_TYPE, wire::decode_snapshot, StateSnapshot};
use std::{env, fs, path::Path};

fn tracked(
    state: &InMemoryStateStore,
    module: &str,
    function: &str,
    ty: TypeTag,
    args: Vec<Vec<u8>>,
) -> Result<u128> {
    let id = ModuleId::new(AccountAddress::ONE, Identifier::new(module)?);
    let output = AptosVM::execute_view_function(
        state,
        id,
        Identifier::new(function)?,
        vec![ty],
        args,
        2_000_000,
    );
    let vals = output
        .values
        .map_err(|e| anyhow!("{module}::{function}: {e:?}"))?;
    ensure!(vals.len() == 1, "expected one view return value");
    bcs::from_bytes::<Option<u128>>(&vals[0])?.context("missing tracked supply")
}

fn read(path: &Path) -> Result<serde_json::Value> {
    let snap = decode_snapshot(&fs::read(path)?)?;
    let spec = snap
        .test_tao
        .context("not the local test TaoCoin profile")?;
    let map = snap
        .entries
        .into_iter()
        .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
        .collect::<Result<StateSnapshot>>()?;
    let state = InMemoryStateStore::new_with_state_values(map);
    let tao: TypeTag = TAO_TYPE.parse()?;
    let total = tracked(&state, "coin", "supply", tao.clone(), vec![])?;
    let coin = tracked(&state, "coin", "coin_supply", tao, vec![])?;
    let fa = tracked(
        &state,
        "fungible_asset",
        "supply",
        "0x1::fungible_asset::Metadata".parse()?,
        vec![bcs::to_bytes(&AccountAddress::TEN)?],
    )?;
    ensure!(
        coin.checked_add(fa) == Some(total),
        "Move total differs from coin + paired FA supply"
    );
    Ok(
        serde_json::json!({"execution_spec_id":spec.execution_spec_id,"version":snap.version,"root":snap.root,
       "coin_rao":coin.to_string(),"fa_rao":fa.to_string(),"total_rao":total.to_string()}),
    )
}
fn main() -> Result<()> {
    let paths = env::args_os().skip(1).collect::<Vec<_>>();
    ensure!(
        !paths.is_empty(),
        "usage: tao_supply_readback SNAPSHOT.bcs [...]"
    );
    for path in paths {
        println!("{}", read(Path::new(&path))?);
    }
    Ok(())
}
