//! Multi-transaction CLMM rollback check on the local Aptos VM.
use anyhow::{ensure, Context, Result};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    state_store::state_key::StateKey,
    transaction::{EntryFunction, ExecutionStatus, TransactionOutput, TransactionStatus},
};
use aptos_vm::AptosVM;
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use ranvier_aptos_executor::{AptosExecutor, ExecutionSettings};
use ranvier_core::Mode;
use std::{fs, path::Path};

fn run(
    vm: &AptosExecutor,
    state: &InMemoryStateStore,
    who: &Account,
    seq: u64,
    module: &str,
    function: &str,
    args: Vec<Vec<u8>>,
) -> Result<TransactionOutput> {
    let entry = EntryFunction::new(module.parse()?, Identifier::new(function)?, vec![], args);
    let tx = who
        .transaction()
        .sequence_number(seq)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(entry)
        .sign();
    let output = vm.execute(state, vec![tx], Mode::SequentialOnly)?.remove(0);
    state.apply_write_set(output.write_set())?;
    Ok(output)
}
fn ok(output: &TransactionOutput, label: &str) -> Result<()> {
    ensure!(
        output.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "{label}: {:?}",
        output.status()
    );
    Ok(())
}
fn publish(
    vm: &AptosExecutor,
    state: &InMemoryStateStore,
    owner: &Account,
    seq: u64,
    path: &Path,
) -> Result<()> {
    let metadata = fs::read(path.join("package-metadata.bcs"))?;
    let mut paths = fs::read_dir(path.join("bytecode_modules"))?
        .map(|x| x.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.retain(|p| p.extension().is_some_and(|e| e == "mv"));
    paths.sort();
    let modules = paths
        .iter()
        .map(fs::read)
        .collect::<std::io::Result<Vec<_>>>()?;
    ok(
        &run(
            vm,
            state,
            owner,
            seq,
            "0x1::code",
            "publish_package_txn",
            vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&modules)?],
        )?,
        "publish",
    )
}
fn publish_chunked(
    vm: &AptosExecutor,
    state: &InMemoryStateStore,
    owner: &Account,
    path: &Path,
) -> Result<u64> {
    let metadata = fs::read(path.join("package-metadata.bcs"))?;
    let mut paths = fs::read_dir(path.join("bytecode_modules"))?
        .map(|x| x.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.retain(|p| p.extension().is_some_and(|e| e == "mv"));
    paths.sort();
    let modules = paths
        .iter()
        .map(fs::read)
        .collect::<std::io::Result<Vec<_>>>()?;
    ensure!(!modules.is_empty(), "empty package");
    let empty_indices: Vec<u16> = vec![];
    let empty_modules: Vec<Vec<u8>> = vec![];
    ok(
        &run(
            vm,
            state,
            owner,
            0,
            "0xcafe::large_packages",
            "stage_code_chunk",
            vec![
                bcs::to_bytes(&metadata)?,
                bcs::to_bytes(&empty_indices)?,
                bcs::to_bytes(&empty_modules)?,
            ],
        )?,
        "stage metadata",
    )?;
    let groups: Vec<_> = modules.chunks(4).collect();
    for (n, group) in groups.iter().enumerate() {
        let indices: Vec<u16> = (n * 4..n * 4 + group.len()).map(|i| i as u16).collect();
        let f = if n + 1 == groups.len() {
            "stage_code_chunk_and_publish_to_account"
        } else {
            "stage_code_chunk"
        };
        ok(
            &run(
                vm,
                state,
                owner,
                n as u64 + 1,
                "0xcafe::large_packages",
                f,
                vec![
                    bcs::to_bytes(&Vec::<u8>::new())?,
                    bcs::to_bytes(&indices)?,
                    bcs::to_bytes(group)?,
                ],
            )?,
            f,
        )?;
    }
    Ok(groups.len() as u64 + 1)
}
fn view(state: &InMemoryStateStore, function: &str, args: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
    AptosVM::execute_view_function(
        state,
        "0xf17::fixture".parse::<ModuleId>()?,
        Identifier::new(function)?,
        vec![],
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("view {function}: {e:?}"))
}
fn snapshot(state: &InMemoryStateStore, user: AccountAddress) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
    let values = view(state, "snapshot", vec![bcs::to_bytes(&user)?])?;
    ensure!(values.len() == 5, "snapshot arity");
    let pool: AccountAddress = bcs::from_bytes(&values[0])?;
    let key = StateKey::resource(&pool, &"0xc1aa::pool::Pool".parse()?)?;
    let map = state.to_btree_map();
    let pool_bytes = map
        .get(&key)
        .context("missing pool resource")?
        .bytes()
        .to_vec();
    Ok((values, pool_bytes))
}
fn main() -> Result<()> {
    let paths: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        paths.len() == 4,
        "usage: clmm_rollback <asset-build> <clmm-build> <fixture-build> <staging-build>"
    );
    let state = InMemoryStateStore::from_head_genesis();
    let assets = Account::new_genesis_account(AccountAddress::from_hex_literal("0xd3f1")?);
    let clmm = Account::new_genesis_account(AccountAddress::from_hex_literal("0xc1aa")?);
    let fixture = Account::new_genesis_account(AccountAddress::from_hex_literal("0xf17")?);
    let staging = Account::new_genesis_account(AccountAddress::from_hex_literal("0xcafe")?);
    let user = Account::new_genesis_account(AccountAddress::from_hex_literal("0x42")?);
    for a in [&assets, &clmm, &fixture, &user, &staging] {
        state.store_and_fund_account(a.clone(), 1_000_000_000, 0)?;
    }
    let vm = AptosExecutor::new(ExecutionSettings::default())?;
    publish(&vm, &state, &assets, 0, Path::new(&paths[0]))?;
    publish(&vm, &state, &staging, 0, Path::new(&paths[3]))?;
    let clmm_seq = publish_chunked(&vm, &state, &clmm, Path::new(&paths[1]))?;
    publish(&vm, &state, &fixture, 0, Path::new(&paths[2]))?;
    ok(
        &run(
            &vm,
            &state,
            &clmm,
            clmm_seq,
            "0xf17::fixture",
            "approve",
            vec![],
        )?,
        "approve",
    )?;
    let x: AccountAddress = bcs::from_bytes(&view(&state, "x", vec![])?[0])?;
    ok(
        &run(
            &vm,
            &state,
            &assets,
            1,
            "0xd3f1::assets",
            "mint",
            vec![
                bcs::to_bytes(&x)?,
                bcs::to_bytes(user.address())?,
                bcs::to_bytes(&1_000_000u64)?,
            ],
        )?,
        "mint x",
    )?;
    ok(
        &run(
            &vm,
            &state,
            &fixture,
            1,
            "0xf17::fixture",
            "mint_y",
            vec![
                bcs::to_bytes(user.address())?,
                bcs::to_bytes(&1_000_000u64)?,
            ],
        )?,
        "mint y",
    )?;
    ok(
        &run(&vm, &state, &user, 0, "0xf17::fixture", "setup", vec![])?,
        "setup",
    )?;
    let initial = snapshot(&state, *user.address())?;
    ok(
        &run(&vm, &state, &user, 1, "0xf17::fixture", "swap", vec![])?,
        "initial swap",
    )?;
    let control = snapshot(&state, *user.address())?;
    ensure!(
        initial.0[1..]
            .iter()
            .zip(&control.0[1..])
            .all(|(a, b)| a != b)
            && initial.1 != control.1,
        "control did not change pool and balances"
    );
    ok(
        &run(
            &vm,
            &state,
            &fixture,
            2,
            "0xf17::fixture",
            "set_frozen",
            vec![bcs::to_bytes(user.address())?, bcs::to_bytes(&true)?],
        )?,
        "freeze",
    )?;
    let before = snapshot(&state, *user.address())?;
    let out = run(&vm, &state, &user, 2, "0xf17::fixture", "swap", vec![])?;
    println!("frozen swap: {:?}", out.status());
    let expected: ModuleId = "0x1::fungible_asset".parse()?;
    ensure!(
        matches!(out.status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort { location: move_core_types::vm_status::AbortLocation::Module(module), code: 0x50003, .. }) if *module == expected),
        "expected frozen-store abort from fungible_asset"
    );
    ensure!(
        snapshot(&state, *user.address())? == before,
        "abort changed reserves, user balances, or pool resource"
    );
    ok(
        &run(
            &vm,
            &state,
            &fixture,
            3,
            "0xf17::fixture",
            "set_frozen",
            vec![bcs::to_bytes(user.address())?, bcs::to_bytes(&false)?],
        )?,
        "unfreeze",
    )?;
    ok(
        &run(&vm, &state, &user, 3, "0xf17::fixture", "swap", vec![])?,
        "unfrozen swap",
    )?;
    ensure!(
        snapshot(&state, *user.address())? != before,
        "unfrozen swap made no change"
    );
    println!("PASS: pool resource, reserves, and user balances unchanged after kept abort; both success controls passed");
    Ok(())
}
