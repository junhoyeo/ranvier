// SPDX-License-Identifier: AGPL-3.0-or-later
//! Full-state native oracle for a local, key-derived CLMM publication corpus.
//! This fixture is diagnostic; it is not an authenticated guest witness.
use anyhow::{ensure, Context, Result};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_config::AccountResource,
    on_chain_config::{CurrentTimeMicroseconds, Features, GasSchedule, GasScheduleV2},
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{
        EntryFunction, ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus,
    },
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use ranvier_aptos_executor::{
    state_commitment, wire::encode_parent, AptosExecutor, ExecutionSettings, APTOS_PIN,
};
use ranvier_core::Mode;
use std::{
    fs,
    path::{Path, PathBuf},
};

const BLOCK_GAS: u64 = 100_000_000;
const TX_GAS: u64 = 2_000_000;
const FUND: u64 = 1_000_000_000;
const SEED: [u8; 32] = [71; 32];

fn accounts() -> (Account, Account) {
    let mut keys = aptos_keygen::KeyGen::from_seed(SEED);
    (
        Account::new_from_seed(&mut keys),
        Account::new_from_seed(&mut keys),
    )
}
fn signed(
    who: &Account,
    seq: u64,
    module: ModuleId,
    name: &str,
    args: Vec<Vec<u8>>,
) -> Result<SignedTransaction> {
    Ok(who
        .transaction()
        .sequence_number(seq)
        .gas_unit_price(100)
        .max_gas_amount(TX_GAS)
        .entry_function(EntryFunction::new(
            module,
            Identifier::new(name)?,
            vec![],
            args,
        ))
        .sign())
}
fn execute(
    vm: &AptosExecutor,
    state: &InMemoryStateStore,
    txn: SignedTransaction,
    txns: &mut Vec<SignedTransaction>,
    outputs: &mut Vec<TransactionOutput>,
    roots: &mut Vec<String>,
) -> Result<()> {
    let out = vm
        .execute(state, vec![txn.clone()], Mode::SequentialOnly)?
        .remove(0);
    ensure!(
        out.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "transaction {} failed: {:?}",
        txns.len(),
        out.status()
    );
    state.apply_write_set(out.write_set())?;
    roots.push(format!("{:x}", state_commitment(&state.to_btree_map())?));
    txns.push(txn);
    outputs.push(out);
    Ok(())
}
fn package(path: &Path) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let metadata = fs::read(path.join("package-metadata.bcs"))?;
    let mut files = fs::read_dir(path.join("bytecode_modules"))?
        .map(|e| e.map(|x| x.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    files.retain(|p| p.extension().is_some_and(|e| e == "mv"));
    files.sort();
    let modules = files
        .iter()
        .map(fs::read)
        .collect::<std::io::Result<Vec<_>>>()?;
    ensure!(!modules.is_empty(), "empty package {}", path.display());
    Ok((metadata, modules))
}
fn call(
    vm: &AptosExecutor,
    state: &InMemoryStateStore,
    who: &Account,
    seq: &mut u64,
    module: ModuleId,
    name: &str,
    args: Vec<Vec<u8>>,
    txns: &mut Vec<SignedTransaction>,
    outputs: &mut Vec<TransactionOutput>,
    roots: &mut Vec<String>,
) -> Result<()> {
    let tx = signed(who, *seq, module, name, args)?;
    execute(vm, state, tx, txns, outputs, roots)?;
    *seq += 1;
    Ok(())
}
fn publish(
    vm: &AptosExecutor,
    state: &InMemoryStateStore,
    who: &Account,
    seq: &mut u64,
    path: &Path,
    txns: &mut Vec<SignedTransaction>,
    outputs: &mut Vec<TransactionOutput>,
    roots: &mut Vec<String>,
) -> Result<()> {
    let (metadata, modules) = package(path)?;
    call(
        vm,
        state,
        who,
        seq,
        "0x1::code".parse()?,
        "publish_package_txn",
        vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&modules)?],
        txns,
        outputs,
        roots,
    )
}
fn staged(
    vm: &AptosExecutor,
    state: &InMemoryStateStore,
    who: &Account,
    seq: &mut u64,
    path: &Path,
    staging: &ModuleId,
    txns: &mut Vec<SignedTransaction>,
    outputs: &mut Vec<TransactionOutput>,
    roots: &mut Vec<String>,
) -> Result<()> {
    let (metadata, modules) = package(path)?;
    call(
        vm,
        state,
        who,
        seq,
        staging.clone(),
        "stage_code_chunk",
        vec![
            bcs::to_bytes(&metadata)?,
            bcs::to_bytes(&Vec::<u16>::new())?,
            bcs::to_bytes(&Vec::<Vec<u8>>::new())?,
        ],
        txns,
        outputs,
        roots,
    )?;
    let groups: Vec<_> = modules.chunks(4).collect();
    for (n, group) in groups.iter().enumerate() {
        let indices: Vec<u16> = (n * 4..n * 4 + group.len()).map(|i| i as u16).collect();
        let name = if n + 1 == groups.len() {
            "stage_code_chunk_and_publish_to_account"
        } else {
            "stage_code_chunk"
        };
        call(
            vm,
            state,
            who,
            seq,
            staging.clone(),
            name,
            vec![
                bcs::to_bytes(&Vec::<u8>::new())?,
                bcs::to_bytes(&indices)?,
                bcs::to_bytes(group)?,
            ],
            txns,
            outputs,
            roots,
        )?;
    }
    Ok(())
}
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
fn config_bytes(state: &InMemoryStateStore, key: &StateKey) -> Option<String> {
    state
        .to_btree_map()
        .get(key)
        .map(|v| format!("{:x}", aptos_crypto::HashValue::sha3_256_of(v.bytes())))
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (publisher, caller) = accounts();
    if args.len() == 1 && args[0] == "addresses" {
        println!(
            "publisher={} caller={}",
            publisher.address().to_hex_literal(),
            caller.address().to_hex_literal()
        );
        return Ok(());
    }
    ensure!(
        args.len() == 2,
        "usage: amm_guest_fixture addresses | <generated-source-root> <new-export-dir>"
    );
    let source = PathBuf::from(&args[0]);
    let dir = PathBuf::from(&args[1]);
    fs::create_dir(&dir)?;
    ensure!(
        publisher.address() != caller.address() && *publisher.address() > AccountAddress::TEN,
        "invalid account identities"
    );
    let genesis = InMemoryStateStore::from_head_genesis();
    let mut values = genesis.to_btree_map();
    let clock_key = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
    let old = values.get(&clock_key).context("clock")?;
    let mut clock: CurrentTimeMicroseconds = bcs::from_bytes(old.bytes())?;
    clock.microseconds = 1_000_000;
    values.insert(
        clock_key,
        StateValue::new_with_metadata(bcs::to_bytes(&clock)?.into(), old.metadata().clone()),
    );
    let state = InMemoryStateStore::new_with_state_values(values);
    let faucet = Account::new_genesis_account(AccountAddress::from_hex_literal("0xa11ce")?);
    state.store_and_fund_account(faucet.clone(), 5_000_000_000, 0)?;
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: BLOCK_GAS,
    })?;
    let mut setup_txns = vec![];
    let mut setup_outputs = vec![];
    let mut setup_roots = vec![];
    fs::write(
        dir.join("setup-parent.bcs"),
        encode_parent(0, state.to_btree_map())?,
    )?;
    for (seq, account) in [&publisher, &caller].iter().enumerate() {
        let tx = signed(
            &faucet,
            seq as u64,
            "0x1::aptos_account".parse()?,
            "transfer",
            vec![bcs::to_bytes(account.address())?, bcs::to_bytes(&FUND)?],
        )?;
        execute(
            &vm,
            &state,
            tx,
            &mut setup_txns,
            &mut setup_outputs,
            &mut setup_roots,
        )?;
        let resource = state
            .get_resource::<AccountResource>(*account.address())?
            .context("created account missing")?;
        ensure!(
            resource.sequence_number() == 0,
            "new account sequence mismatch"
        );
    }
    fs::write(
        dir.join("setup-transactions.bcs"),
        bcs::to_bytes(&setup_txns)?,
    )?;
    fs::write(
        dir.join("setup-outputs.bcs"),
        bcs::to_bytes(&setup_outputs)?,
    )?;
    let parent = state.clone();
    let parent_rows = parent.to_btree_map();
    let parent_root = state_commitment(&parent_rows)?;
    fs::write(dir.join("parent.bcs"), encode_parent(2, parent_rows)?)?;
    let mut txns = vec![];
    let mut outputs = vec![];
    let mut roots = vec![];
    let mut pseq = 0;
    let mut cseq = 0;
    let mid = |name: &str| -> Result<ModuleId> {
        Ok(ModuleId::new(*publisher.address(), Identifier::new(name)?))
    };
    publish(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        &source.join("assets/build/RanvierDefiLocal"),
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    publish(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        &source.join("staging/build/Staging"),
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    let staging = mid("large_packages")?;
    staged(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        &source.join("clmm/build/RanvierCLMM"),
        &staging,
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    publish(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        &source.join("fixture/build/CLMMRollbackFixture"),
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    let fixture = mid("fixture")?;
    call(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        fixture.clone(),
        "approve",
        vec![],
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    let x = aptos_vm::AptosVM::execute_view_function(
        &state,
        fixture.clone(),
        Identifier::new("x")?,
        vec![],
        vec![],
        TX_GAS,
    )
    .values
    .map_err(|e| anyhow::anyhow!("view x: {e:?}"))?;
    let x: AccountAddress = bcs::from_bytes(x.first().context("missing x")?)?;
    call(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        mid("assets")?,
        "mint",
        vec![
            bcs::to_bytes(&x)?,
            bcs::to_bytes(caller.address())?,
            bcs::to_bytes(&1_000_000u64)?,
        ],
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    call(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        fixture.clone(),
        "mint_y",
        vec![
            bcs::to_bytes(caller.address())?,
            bcs::to_bytes(&1_000_000u64)?,
        ],
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    call(
        &vm,
        &state,
        &caller,
        &mut cseq,
        fixture.clone(),
        "setup",
        vec![],
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    let before = snapshot(&state, &fixture, publisher.address(), caller.address())?;
    call(
        &vm,
        &state,
        &caller,
        &mut cseq,
        fixture.clone(),
        "swap",
        vec![],
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    check_swap(
        &before,
        &snapshot(&state, &fixture, publisher.address(), caller.address())?,
    )?;
    staged(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        &source.join("upgrade/build/RanvierCLMM"),
        &staging,
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    let probe = StateKey::module(publisher.address(), &Identifier::new("upgrade_probe")?);
    let expected_probe =
        fs::read(source.join("upgrade/build/RanvierCLMM/bytecode_modules/upgrade_probe.mv"))?;
    ensure!(
        state
            .to_btree_map()
            .get(&probe)
            .context("upgrade probe missing")?
            .bytes()
            .as_ref()
            == expected_probe,
        "wrong upgraded bytecode"
    );
    let before = snapshot(&state, &fixture, publisher.address(), caller.address())?;
    call(
        &vm,
        &state,
        &caller,
        &mut cseq,
        fixture.clone(),
        "swap",
        vec![],
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    check_swap(
        &before,
        &snapshot(&state, &fixture, publisher.address(), caller.address())?,
    )?;
    let batched = vm.execute(&parent, txns.clone(), Mode::SequentialOnly)?;
    ensure!(
        outputs == batched,
        "single ordered batch differs from serial oracle"
    );
    fs::write(dir.join("transactions.bcs"), bcs::to_bytes(&txns)?)?;
    fs::write(dir.join("outputs.bcs"), bcs::to_bytes(&outputs)?)?;
    fs::write(
        dir.join("final-parent.bcs"),
        encode_parent(2 + txns.len() as u64, state.to_btree_map())?,
    )?;
    let parent_values = parent.to_btree_map();
    for (name, key) in [
        ("features.bcs", StateKey::on_chain_config::<Features>()?),
        ("gas-v1.bcs", StateKey::on_chain_config::<GasSchedule>()?),
        ("gas-v2.bcs", StateKey::on_chain_config::<GasScheduleV2>()?),
    ] {
        if let Some(value) = parent_values.get(&key) {
            fs::write(dir.join(name), value.bytes())?;
        }
    }
    let info = serde_json::json!({"scope":"local-full-state-diagnostic", "aptos_pin":APTOS_PIN,
        "publisher":publisher.address().to_hex_literal(), "caller":caller.address().to_hex_literal(),
        "chain_id":state.get_chain_id()?.id(), "parent_version":2, "parent_root":format!("{parent_root:x}"),
        "final_version":2 + txns.len(), "roots_after":roots, "setup_roots":setup_roots,
        "transaction_count":txns.len(), "block_gas_cap":BLOCK_GAS, "transaction_max_gas":TX_GAS,
        "features_sha3":config_bytes(&parent, &StateKey::on_chain_config::<Features>()?),
        "gas_v1_sha3":config_bytes(&parent, &StateKey::on_chain_config::<GasSchedule>()?),
        "gas_v2_sha3":config_bytes(&parent, &StateKey::on_chain_config::<GasScheduleV2>()?)});
    fs::write(dir.join("manifest.json"), serde_json::to_vec_pretty(&info)?)?;
    Ok(())
}
