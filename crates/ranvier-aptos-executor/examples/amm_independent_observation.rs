// SPDX-License-Identifier: AGPL-3.0-or-later
//! Reconstruct the frozen #235 local full-state observations without the #237 observer.
//! This is diagnostic evidence, not proof admission or transaction re-execution.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{
        ExecutionStatus, SignedTransaction, TransactionOutput, TransactionPayload,
        TransactionStatus,
    },
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use ranvier_aptos_executor::{
    state_commitment,
    wire::{decode_snapshot, encode_parent},
};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};
const TX_GAS: u64 = 2_000_000;
#[derive(serde::Deserialize)]
struct Observation {
    timestamp_s: u64,
    tick_cumulative: u64,
    seconds_per_liquidity: [u8; 32],
    initialized: bool,
}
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

fn read_pin(dir: &Path, name: &str, digest: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(dir.join(name))?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes)) == digest,
        "{name} pin mismatch"
    );
    Ok(bytes)
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 2,
        "usage: amm_independent_observation <frozen-export-dir> <new-observation-file>"
    );
    let dir = Path::new(&args[0]);
    let parent = read_pin(
        dir,
        "parent.bcs",
        "1334c49544b3cb8f9231bc76cf59f9c4e5608c4814886a73718c9ab4301b9800",
    )?;
    let output_bytes = read_pin(
        dir,
        "outputs.bcs",
        "ec0a67f06e3213ee03a229bed57a6582dfd58ebeae63a95c87693c98f07e8316",
    )?;
    let tx_bytes = read_pin(
        dir,
        "transactions.bcs",
        "e92dda86ff523ba9906055712dd2eb0ac17f03486ca45a2750256e8118952997",
    )?;
    let manifest_bytes = read_pin(
        dir,
        "manifest.json",
        "279346b33f6bf58f84b5c38335ff5e51a9e0ebb21bf0c945b46514f3a23a7179",
    )?;
    let final_bytes = read_pin(
        dir,
        "final-parent.bcs",
        "96789d4cb0757cd8824ea7de4b86810d59e4b3bf57d8ce4fd0ac9dd26e85a7e3",
    )?;
    let parent = decode_snapshot(&parent)?;
    ensure!(
        parent.version == 2
            && parent.chain_id == 4
            && parent.root == "3a437d36ed6a9b9dfd35b983f9026c41bf096ffc75cb60d1ca429cd0be42ce86",
        "wrong parent"
    );
    let rows: BTreeMap<StateKey, StateValue> = parent
        .entries
        .into_iter()
        .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
        .collect::<Result<_>>()?;
    let state = InMemoryStateStore::new_with_state_values(rows);
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&output_bytes)?;
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&tx_bytes)?;
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)?;
    let roots = manifest["roots_after"]
        .as_array()
        .context("missing roots")?;
    ensure!(
        outputs.len() == 24 && txs.len() == 24 && roots.len() == 24,
        "wrong corpus size"
    );
    let publisher: AccountAddress =
        "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042".parse()?;
    let caller: AccountAddress =
        "0xbc32ee337dfdad33665506717850c880865de9d97261bfbe0aea08c2b75c2718".parse()?;
    let fixture = ModuleId::new(publisher, Identifier::new("fixture")?);
    let pool_key = StateKey::module(&publisher, &Identifier::new("pool")?);
    let probe_key = StateKey::module(&publisher, &Identifier::new("upgrade_probe")?);
    let mut observations = Vec::new();
    let mut hashes: Vec<Vec<u8>> = Vec::new();
    let mut swap_indices = Vec::new();
    let mut version_indices = Vec::new();
    for (i, (tx, out)) in txs.iter().zip(outputs.iter()).enumerate() {
        ensure!(
            out.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
            "non-success output {i}"
        );
        let entry = match tx.payload() {
            TransactionPayload::EntryFunction(entry) => entry,
            _ => anyhow::bail!("non-entry transaction {i}"),
        };
        let is_fixture = entry.module() == &fixture && tx.sender() == caller;
        let is_swap = is_fixture && entry.function().as_str() == "swap";
        if is_fixture && entry.function().as_str() == "assert_pool_version" {
            ensure!(entry.args().len() == 1, "wrong version args");
            let version: u64 = bcs::from_bytes(&entry.args()[0])?;
            ensure!(
                version == hashes.len() as u64 + 1,
                "unexpected version assertion"
            );
            let rows = state.to_btree_map();
            let module = rows.get(&pool_key).context("missing pool module")?;
            hashes.push(HashValue::sha3_256_of(module.bytes()).as_ref().to_vec());
            version_indices.push(i);
        }
        let before = if is_swap {
            Some(snapshot(&state, &fixture, &publisher, &caller)?)
        } else {
            None
        };
        state.apply_write_set(out.write_set())?;
        let root = format!("{:x}", state_commitment(&state.to_btree_map())?);
        ensure!(
            roots[i].as_str() == Some(root.as_str()),
            "root mismatch after output {i}"
        );
        if let Some(before) = before {
            let after = snapshot(&state, &fixture, &publisher, &caller)?;
            check_swap(&before, &after)?;
            swap_indices.push(i);
            observations.push((before, after));
        }
    }
    ensure!(
        swap_indices.len() == 2
            && version_indices.len() == 2
            && swap_indices[0] < version_indices[0]
            && version_indices[0] < version_indices[1]
            && version_indices[1] < swap_indices[1],
        "unexpected transaction order"
    );
    ensure!(hashes[0] != hashes[1], "pool module did not change");
    ensure!(
        observations[0].1 .0[0] == observations[1].0 .0[0],
        "pool identity changed across upgrade"
    );
    ensure!(
        encode_parent(26, state.to_btree_map())? == final_bytes,
        "final snapshot differs"
    );
    let rows = state.to_btree_map();
    let probe = rows.get(&probe_key).context("missing upgrade probe")?;
    let probe_hash = HashValue::sha3_256_of(probe.bytes()).as_ref().to_vec();
    let observation_bytes = bcs::to_bytes(&(observations, hashes, probe_hash))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(Path::new(&args[1]))?;
    file.write_all(&observation_bytes)?;
    println!("swap_indices={swap_indices:?} version_indices={version_indices:?}");
    println!(
        "observation_bytes={} sha3={:x}",
        observation_bytes.len(),
        HashValue::sha3_256_of(&observation_bytes)
    );
    Ok(())
}
