// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared, local AMM diagnostic observations. Not proof admission.
use anyhow::Result;
use aptos_crypto::HashValue;
use aptos_types::{
    state_store::{state_key::StateKey, state_value::StateValue, TStateView},
    transaction::TransactionOutput,
};
use move_core_types::{account_address::AccountAddress, ident_str};

/// View gas for the fixed #235 local diagnostic fixture, not a product limit.
pub const AMM_FIXTURE_VIEW_GAS: u64 = 2_000_000;

#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct Observation {
    timestamp_s: u64,
    tick_cumulative: u64,
    seconds_per_liquidity: [u8; 32],
    initialized: bool,
}
#[derive(serde::Deserialize)]
#[allow(dead_code)]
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

pub type Snapshot = (Vec<Vec<u8>>, u128);
fn snapshot<S: TStateView<Key = StateKey>>(
    state: &S,
    publisher: AccountAddress,
    caller: AccountAddress,
    gas: u64,
) -> Result<Snapshot> {
    use anyhow::{ensure, Context};
    use move_core_types::{
        identifier::Identifier,
        language_storage::{ModuleId, StructTag},
    };
    let fixture = ModuleId::new(publisher, Identifier::new("fixture")?);
    let values = aptos_vm::AptosVM::execute_view_function(
        state,
        fixture,
        Identifier::new("snapshot")?,
        vec![],
        vec![bcs::to_bytes(&caller)?],
        gas,
    )
    .values
    .map_err(|err| anyhow::anyhow!("snapshot view: {err:?}"))?;
    ensure!(values.len() == 5, "snapshot arity");
    let pool: AccountAddress = bcs::from_bytes(&values[0])?;
    let tag: StructTag = format!("{}::pool::Pool", publisher.to_hex_literal()).parse()?;
    let key = StateKey::resource(&pool, &tag)?;
    let value = state
        .get_state_value(&key)?
        .context("missing pool resource")?;
    let pool: PoolState = bcs::from_bytes(value.bytes())?;
    Ok((values, pool.sqrt_price))
}
pub fn observe<O, F>(
    overlay: &mut O,
    outputs: &[TransactionOutput],
    swaps: [usize; 2],
    version_calls: [usize; 2],
    publisher: AccountAddress,
    caller: AccountAddress,
    gas: u64,
    mut apply: F,
) -> Result<(
    Vec<(Snapshot, Snapshot)>,
    Option<StateValue>,
    Vec<HashValue>,
)>
where
    O: TStateView<Key = StateKey>,
    F: FnMut(&mut O, &TransactionOutput) -> Result<()>,
{
    use anyhow::Context;
    let mut observations = Vec::new();
    let mut pool_hashes = Vec::new();
    let pool_key = StateKey::module(&publisher, ident_str!("pool"));
    for (i, out) in outputs.iter().enumerate() {
        if version_calls.contains(&i) {
            let module = overlay
                .get_state_value(&pool_key)?
                .context("missing pool module")?;
            pool_hashes.push(HashValue::sha3_256_of(module.bytes()));
        }
        let before = if swaps.contains(&i) {
            Some(snapshot(overlay, publisher, caller, gas)?)
        } else {
            None
        };
        apply(overlay, out)?;
        if let Some(before) = before {
            observations.push((before, snapshot(overlay, publisher, caller, gas)?));
        }
    }
    let probe = StateKey::module(&publisher, ident_str!("upgrade_probe"));
    Ok((observations, overlay.get_state_value(&probe)?, pool_hashes))
}
pub fn check_swap(before: &Snapshot, after: &Snapshot) -> Result<()> {
    use anyhow::{ensure, Context};
    let balances = |v: &[Vec<u8>]| -> Result<[u64; 4]> {
        Ok([
            bcs::from_bytes(&v[1])?,
            bcs::from_bytes(&v[2])?,
            bcs::from_bytes(&v[3])?,
            bcs::from_bytes(&v[4])?,
        ])
    };
    ensure!(before.0[0] == after.0[0], "pool changed");
    let [px0, py0, ux0, uy0] = balances(&before.0)?;
    let [px1, py1, ux1, uy1] = balances(&after.0)?;
    ensure!(
        px1.checked_sub(px0) == Some(100) && ux0.checked_sub(ux1) == Some(100),
        "wrong X movement"
    );
    let y = py0.checked_sub(py1).context("pool Y increased")?;
    ensure!(y > 0 && uy1.checked_sub(uy0) == Some(y), "wrong Y movement");
    ensure!(after.1 < before.1, "pool price did not decrease");
    Ok(())
}
