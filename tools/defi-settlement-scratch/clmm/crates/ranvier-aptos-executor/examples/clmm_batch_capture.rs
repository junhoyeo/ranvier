//! Multi-transaction CLMM rollback check on the local Aptos VM.
use anyhow::{ensure, Context, Result};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    on_chain_config::CurrentTimeMicroseconds,
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_value::StateValue,
    },
    transaction::{EntryFunction, ExecutionStatus, TransactionOutput, TransactionStatus},
};
use aptos_vm::AptosVM;
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use ranvier_aptos_executor::{AptosExecutor, ExecutionSettings};
use ranvier_core::Mode;
use std::{collections::BTreeMap, fs, path::Path};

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
// Scratch-only native capture: the complete pre-state is not an authenticated witness.
// Each artifact is created exclusively to avoid overwriting an earlier measurement.
fn capture_cross_swap(
    vm: &AptosExecutor,
    state: &InMemoryStateStore,
    user: &Account,
    seq: u64,
    dir: &Path,
    label: &str,
    module: &str,
    function: &str,
    args: Vec<Vec<u8>>,
) -> Result<TransactionOutput> {
    use std::io::Write;
    let entry = EntryFunction::new(
        module.parse()?, Identifier::new(function)?, vec![], args,
    );
    let tx = user.transaction().sequence_number(seq).gas_unit_price(100)
        .max_gas_amount(2_000_000).entry_function(entry).sign();
    let before = state.to_btree_map();
    let root = ranvier_aptos_executor::state_commitment(&before)?;
    let output = vm.execute(state, vec![tx.clone()], Mode::SequentialOnly)?.remove(0);
    for (suffix, bytes) in [
        ("parent.bcs", bcs::to_bytes(&before)?),
        ("transaction.bcs", bcs::to_bytes(&tx)?),
        ("output.bcs", bcs::to_bytes(&output)?),
        ("root.bcs", bcs::to_bytes(&root)?),
    ] {
        fs::OpenOptions::new().write(true).create_new(true)
            .open(dir.join(format!("{label}.{suffix}")))?.write_all(&bytes)?;
    }
    state.apply_write_set(output.write_set())?;
    println!("{label}: pre_root={root} gas={} status={:?}", output.gas_used(), output.status());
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
#[allow(dead_code)]
#[derive(Debug, serde::Deserialize)]
struct Observation {
    timestamp_s: u64,
    tick_cumulative: u64,
    seconds_per_liquidity: [u8; 32],
    initialized: bool,
}
#[allow(dead_code)]
#[derive(Debug, serde::Deserialize)]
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

// Capture full resource bytes and every row in both pool tables, not only the
// pool's table handles. Position resources are independent state keys.
fn application_rows(
    state: &InMemoryStateStore,
    user: AccountAddress,
) -> Result<(Vec<Vec<u8>>, BTreeMap<StateKey, Vec<u8>>)> {
    let positions: Vec<AccountAddress> = bcs::from_bytes(&view(state, "positions", vec![])?[0])?;
    let pool_bytes = snapshot(state, user)?.1;
    let pool: PoolState = bcs::from_bytes(&pool_bytes)?;
    let map = state.to_btree_map();
    let position_bytes = positions
        .iter()
        .map(|p| -> Result<Vec<u8>> {
            let key = StateKey::resource(p, &"0xc1aa::pool::Position".parse()?)?;
            Ok(map.get(&key).context("missing position")?.bytes().to_vec())
        })
        .collect::<Result<Vec<_>>>()?;
    let rows = map
        .iter()
        .filter_map(|(key, value)| match key.inner() {
            StateKeyInner::TableItem { handle, .. }
                if handle.0 == pool.ticks || handle.0 == pool.bitmap =>
            {
                Some((key.clone(), value.bytes().to_vec()))
            }
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    ensure!(!rows.is_empty(), "missing tick/bitmap rows");
    Ok((position_bytes, rows))
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
struct Position {
    pool: AccountAddress,
    lower: u32,
    upper: u32,
    liquidity: u128,
    fee_growth_x: u128,
    fee_growth_y: u128,
    owed_x: u64,
    owed_y: u64,
    rewards: Vec<(u128, u64)>,
}

fn position(state: &InMemoryStateStore, address: AccountAddress) -> Result<Position> {
    let key = StateKey::resource(&address, &"0xc1aa::pool::Position".parse()?)?;
    let values = state.to_btree_map();
    Ok(bcs::from_bytes(
        values.get(&key).context("missing position")?.bytes(),
    )?)
}

fn crossing_rollback(
    vm: &AptosExecutor,
    initial: &InMemoryStateStore,
    user: &Account,
    fixture: &Account,
    capture_dir: &Path,
) -> Result<()> {
    // Fork immediately after the first position was minted, before any swaps.
    let state = InMemoryStateStore::new_with_state_values(initial.to_btree_map());
    ok(
        &run(
            vm,
            &state,
            user,
            1,
            "0xf17::fixture",
            "add_crossing_ranges",
            vec![],
        )?,
        "crossing ranges",
    )?;
    ok(
        &run(
            vm,
            &state,
            fixture,
            2,
            "0xf17::fixture",
            "set_frozen",
            vec![bcs::to_bytes(user.address())?, bcs::to_bytes(&true)?],
        )?,
        "freeze crossing output",
    )?;
    // Simulate a later ledger time before submitting the next signed transaction.
    let mut map = state.to_btree_map();
    let key = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
    let old = map.get(&key).context("missing clock")?;
    let mut clock: CurrentTimeMicroseconds = bcs::from_bytes(old.bytes())?;
    ensure!(clock.microseconds == 1_000_000, "unexpected initial clock");
    clock.microseconds = 11_000_000;
    map.insert(
        key,
        StateValue::new_with_metadata(bcs::to_bytes(&clock)?.into(), old.metadata().clone()),
    );
    let state = InMemoryStateStore::new_with_state_values(map);
    let before = snapshot(&state, *user.address())?;
    let pool: PoolState = bcs::from_bytes(&before.1)?;
    ensure!(
        pool.observations[0].timestamp_s == 1,
        "oracle not initialized at setup time"
    );
    let rows = application_rows(&state, *user.address())?;
    ensure!(rows.0.len() == 3, "expected three positions");
    let tick_rows = rows.1.keys().filter(|key| matches!(key.inner(), StateKeyInner::TableItem{handle, ..} if handle.0 == pool.ticks)).count();
    let bitmap_rows = rows.1.len() - tick_rows;
    ensure!(
        tick_rows >= 4 && bitmap_rows > 0,
        "missing initialized tick or bitmap rows"
    );
    let out = capture_cross_swap(vm, &state, user, 2, capture_dir, "cross-abort", "0xf17::fixture", "cross_swap", vec![])?;
    let expected: ModuleId = "0x1::fungible_asset".parse()?;
    ensure!(
        matches!(out.status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort { location: move_core_types::vm_status::AbortLocation::Module(m), code: 0x50003, .. }) if *m == expected),
        "crossing frozen output: {:?}",
        out.status()
    );
    ensure!(
        snapshot(&state, *user.address())? == before
            && application_rows(&state, *user.address())? == rows,
        "crossing abort changed pool, balances, positions, ticks, or bitmap"
    );
    ok(
        &run(
            vm,
            &state,
            fixture,
            3,
            "0xf17::fixture",
            "set_frozen",
            vec![bcs::to_bytes(user.address())?, bcs::to_bytes(&false)?],
        )?,
        "unfreeze crossing output",
    )?;
    ok(
        &capture_cross_swap(vm, &state, user, 3, capture_dir, "cross-success", "0xf17::fixture", "cross_swap", vec![])?,
        "crossing success",
    )?;
    let after = snapshot(&state, *user.address())?;
    let after_pool: PoolState = bcs::from_bytes(&after.1)?;
    ensure!(
        after_pool.tick == (-147i32) as u32
            && after_pool.liquidity == 3_000_000
            && after_pool.sqrt_price == 18_312_572_719_614_527_194
            && after_pool.fee_growth_x > 0,
        "control did not cross expected initialized ticks: {after_pool:?}"
    );
    ensure!(
        after_pool.observations[after_pool.observation_index as usize].timestamp_s == 11,
        "control did not write advanced-time oracle"
    );
    let after_rows = application_rows(&state, *user.address())?;
    let changed_ticks = rows
        .1
        .iter()
        .filter(|(key, value)| {
            matches!(key.inner(), StateKeyInner::TableItem {handle, ..} if handle.0 == pool.ticks)
                && after_rows.1.get(*key) != Some(*value)
        })
        .count();
    ensure!(
        changed_ticks >= 2,
        "control did not change crossed tick rows"
    );
    ensure!(rows.1.iter().filter(|(key, _)| matches!(key.inner(), StateKeyInner::TableItem {handle, ..} if handle.0 == pool.bitmap)).all(|(key, value)| after_rows.1.get(key) == Some(value)), "unexpected bitmap mutation");
    let y_before: u64 = bcs::from_bytes(&before.0[4])?;
    let y_after: u64 = bcs::from_bytes(&after.0[4])?;
    ensure!(y_after - y_before == 12_842, "unexpected cross output");
    println!("PASS frozen crossing: {tick_rows} tick rows, {bitmap_rows} bitmap rows, 3 positions and oracle unchanged; unfrozen control crossed 2 ticks and wrote oracle at t=11");
    Ok(())
}

fn router_smoke(vm: &AptosExecutor, state: &InMemoryStateStore, user: &Account) -> Result<()> {
    let pool: AccountAddress = bcs::from_bytes(&snapshot(state, *user.address())?.0[0])?;
    let pos: AccountAddress = bcs::from_bytes(&view(state, "position", vec![])?[0])?;
    let limit: u128 = bcs::from_bytes(&view(state, "price_limit", vec![])?[0])?;
    let a = bcs::to_bytes(&pool)?;
    let b = bcs::to_bytes(&pos)?;
    let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
        (
            "swap_exact_in",
            vec![
                a.clone(),
                bcs::to_bytes(&true)?,
                bcs::to_bytes(&100u64)?,
                bcs::to_bytes(&limit)?,
                bcs::to_bytes(&1u64)?,
                bcs::to_bytes(&u64::MAX)?,
            ],
        ),
        (
            "swap_exact_out",
            vec![
                a.clone(),
                bcs::to_bytes(&true)?,
                bcs::to_bytes(&50u64)?,
                bcs::to_bytes(&limit)?,
                bcs::to_bytes(&100u64)?,
                bcs::to_bytes(&u64::MAX)?,
            ],
        ),
        (
            "increase_liquidity",
            vec![
                a.clone(),
                b.clone(),
                bcs::to_bytes(&100_000u128)?,
                bcs::to_bytes(&1_000_000u64)?,
                bcs::to_bytes(&1_000_000u64)?,
                bcs::to_bytes(&0u128)?,
                bcs::to_bytes(&u128::MAX)?,
                bcs::to_bytes(&u64::MAX)?,
            ],
        ),
        (
            "decrease_liquidity",
            vec![
                a.clone(),
                b.clone(),
                bcs::to_bytes(&50_000u128)?,
                bcs::to_bytes(&0u64)?,
                bcs::to_bytes(&0u64)?,
                bcs::to_bytes(&u64::MAX)?,
            ],
        ),
        (
            "collect",
            vec![
                a,
                b,
                bcs::to_bytes(&1_000_000u64)?,
                bcs::to_bytes(&1_000_000u64)?,
                bcs::to_bytes(&u64::MAX)?,
            ],
        ),
    ];
    // Golden values for this fixed fixture, in router call order. Balances are
    // pool X/Y followed by trader X/Y; position fields include accrued fees.
    let expected = [
        ([3296, 2702, 996704, 997298], (1_000_000, 0, 0, 0)),
        ([3348, 2652, 996652, 997348], (1_000_000, 0, 0, 0)),
        (
            [3683, 2917, 996317, 997083],
            (1_100_000, 73_786_976_294_836, 3, 0),
        ),
        (
            [3683, 2917, 996317, 997083],
            (1_050_000, 73_786_976_294_836, 170, 132),
        ),
        (
            [3513, 2785, 996487, 997215],
            (1_050_000, 73_786_976_294_836, 0, 0),
        ),
    ];
    let mut seq = 4;
    for ((name, args), (expected_balances, (liquidity, fee_growth_x, owed_x, owed_y))) in
        cases.into_iter().zip(expected)
    {
        let before = snapshot(state, *user.address())?;
        let before_pos = position(state, pos)?;
        let mut expired = args.clone();
        *expired.last_mut().context("missing deadline")? = bcs::to_bytes(&0u64)?;
        let rejected = run(vm, state, user, seq, "0xc1aa::router", name, expired)?;
        seq += 1;
        let router: ModuleId = "0xc1aa::router".parse()?;
        ensure!(
            matches!(rejected.status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort { location: move_core_types::vm_status::AbortLocation::Module(m), code: 0, .. }) if *m == router),
            "{name} expired: {:?}",
            rejected.status()
        );
        ensure!(
            snapshot(state, *user.address())? == before && position(state, pos)? == before_pos,
            "{name} expired changed state"
        );
        let output = run(vm, state, user, seq, "0xc1aa::router", name, args)?;
        seq += 1;
        ok(&output, name)?;
        let after = snapshot(state, *user.address())?;
        let balances = after.0[1..]
            .iter()
            .map(|v| bcs::from_bytes::<u64>(v))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let expected_position = Position {
            pool,
            lower: (-60i32) as u32,
            upper: 60,
            liquidity,
            fee_growth_x,
            fee_growth_y: 0,
            owed_x,
            owed_y,
            rewards: vec![],
        };
        ensure!(
            balances == expected_balances,
            "{name} unexpected balances: {balances:?}"
        );
        let actual_position = position(state, pos)?;
        ensure!(
            actual_position == expected_position,
            "{name} unexpected position: {actual_position:?}"
        );
        println!("PASS router {name}: exact balances and position; expired call unchanged");
    }
    Ok(())
}

fn measure_liquidity_operations(
    vm: &AptosExecutor, initial: &InMemoryStateStore, user: &Account, dir: &Path,
) -> Result<()> {
    let state = InMemoryStateStore::new_with_state_values(initial.to_btree_map());
    ok(&capture_cross_swap(vm, &state, user, 0, dir, "pool-create", "0xf17::fixture", "create_only", vec![])?, "pool create")?;
    let pool: AccountAddress = bcs::from_bytes(&snapshot(&state, *user.address())?.0[0])?;
    let pool_before: PoolState = bcs::from_bytes(&snapshot(&state, *user.address())?.1)?;
    ensure!(pool_before.liquidity == 0, "created pool was not empty");
    ok(&capture_cross_swap(vm, &state, user, 1, dir, "mint", "0xf17::fixture", "mint_initial", vec![])?, "mint")?;
    let pos: AccountAddress = bcs::from_bytes(&view(&state, "position", vec![])?[0])?;
    ensure!(position(&state, pos)?.liquidity == 1_000_000, "mint liquidity mismatch");
    ok(&run(vm, &state, user, 2, "0xf17::fixture", "swap", vec![])?, "prepare collect fees")?;
    let args = vec![bcs::to_bytes(&pool)?, bcs::to_bytes(&pos)?, bcs::to_bytes(&50_000u128)?,
        bcs::to_bytes(&0u64)?, bcs::to_bytes(&0u64)?, bcs::to_bytes(&u64::MAX)?];
    ok(&capture_cross_swap(vm, &state, user, 3, dir, "burn", "0xc1aa::router", "decrease_liquidity", args)?, "burn")?;
    let burned = position(&state, pos)?;
    ensure!(burned.liquidity == 950_000 && (burned.owed_x > 0 || burned.owed_y > 0), "burn mismatch");
    let args = vec![bcs::to_bytes(&pool)?, bcs::to_bytes(&pos)?, bcs::to_bytes(&1_000_000u64)?,
        bcs::to_bytes(&1_000_000u64)?, bcs::to_bytes(&u64::MAX)?];
    ok(&capture_cross_swap(vm, &state, user, 4, dir, "collect", "0xc1aa::router", "collect", args)?, "collect")?;
    let collected = position(&state, pos)?;
    ensure!(collected.liquidity == burned.liquidity && collected.owed_x == 0 && collected.owed_y == 0, "collect mismatch");
    println!("PASS pool create, mint, burn and collect state assertions");
    Ok(())
}
// Each batch starts at the same parent and contains the same signed prefix.
// Amount 10 keeps 100 X->Y swaps inside the initial initialized range.
fn measure_batch(vm: &AptosExecutor, initial: &InMemoryStateStore, user: &Account, dir: &Path) -> Result<()> {
    use std::io::Write;
    let prepared = InMemoryStateStore::new_with_state_values(initial.to_btree_map());
    ok(&run(vm, &prepared, user, 1, "0xf17::fixture", "add_crossing_ranges", vec![])?, "ranges")?;
    let entry = EntryFunction::new("0xf17::fixture".parse()?, Identifier::new("measure_swap")?, vec![], vec![bcs::to_bytes(&10u64)?]);
    for n in [1usize, 10, 100] {
        let state = InMemoryStateStore::new_with_state_values(prepared.to_btree_map());
        let before = state.to_btree_map();
        let root = ranvier_aptos_executor::state_commitment(&before)?;
        let rows = application_rows(&state, *user.address())?;
        let pool: PoolState = bcs::from_bytes(&snapshot(&state, *user.address())?.1)?;
        let txs = (0..n).map(|i| user.transaction().sequence_number(2+i as u64)
            .gas_unit_price(100).max_gas_amount(2_000_000).entry_function(entry.clone()).sign())
            .collect::<Vec<_>>();
        let outputs = vm.execute(&state, txs.clone(), Mode::SequentialOnly)?;
        ensure!(outputs.len() == n, "wrong batch output count");
        for (i, output) in outputs.iter().enumerate() {
            ok(output, &format!("batch transaction {i}"))?;
            state.apply_write_set(output.write_set())?;
            let after_pool: PoolState = bcs::from_bytes(&snapshot(&state, *user.address())?.1)?;
            let tick = after_pool.tick as i32;
            ensure!((-60..=0).contains(&tick) && after_pool.liquidity == pool.liquidity,
                "swap {i} crossed a tick: {tick}");
        }
        let after_rows = application_rows(&state, *user.address())?;
        ensure!(rows.1 == after_rows.1, "batch changed tick or bitmap rows");
        for (suffix, bytes) in [("parent.bcs", bcs::to_bytes(&before)?),
            ("transactions.bcs", bcs::to_bytes(&txs)?), ("outputs.bcs", bcs::to_bytes(&outputs)?),
            ("root.bcs", bcs::to_bytes(&root)?)] {
            fs::OpenOptions::new().write(true).create_new(true)
                .open(dir.join(format!("batch-{n}.{suffix}")))?.write_all(&bytes)?;
        }
        println!("PASS batch {n}: all success, no initialized ticks crossed, root={root}");
    }
    Ok(())
}
fn measure_crossings(
    vm: &AptosExecutor,
    initial: &InMemoryStateStore,
    user: &Account,
    dir: &Path,
) -> Result<()> {
    // Independently fork the same initialized parent for each amount.
    let prepared = InMemoryStateStore::new_with_state_values(initial.to_btree_map());
    ok(&run(vm, &prepared, user, 1, "0xf17::fixture", "add_crossing_ranges", vec![])?, "ranges")?;
    for (count, amount) in [(0usize, 100u64), (1, 5_000), (2, 13_000)] {
        let state = InMemoryStateStore::new_with_state_values(prepared.to_btree_map());
        let before = snapshot(&state, *user.address())?;
        let pool: PoolState = bcs::from_bytes(&before.1)?;
        let rows = application_rows(&state, *user.address())?;
        let output = capture_cross_swap(vm, &state, user, 2, dir, &format!("ticks-{count}"),
            "0xf17::fixture", "measure_swap", vec![bcs::to_bytes(&amount)?])?;
        ok(&output, "measurement swap")?;
        let after = application_rows(&state, *user.address())?;
        let changed = rows.1.iter().filter(|(key, value)| {
            matches!(key.inner(), StateKeyInner::TableItem {handle, ..} if handle.0 == pool.ticks)
                && after.1.get(*key) != Some(*value)
        }).count();
        ensure!(changed == count, "expected {count} tick crossings, observed {changed}");
    }
    Ok(())
}
fn main() -> Result<()> {
    let paths: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        paths.len() == 5,
        "usage: clmm_signed_capture <asset-build> <clmm-build> <fixture-build> <staging-build> <existing-output-dir>"
    );
    // Seed a nonzero local clock so deadline=0 is unambiguously expired.
    let genesis = InMemoryStateStore::from_head_genesis();
    let mut values = genesis.to_btree_map();
    // The scratch guest VM does not support delayed-field optimization.
    // This is a fixture profile choice, not a statement about a deployed chain.
    let feature_key = StateKey::on_chain_config::<aptos_types::on_chain_config::Features>()?;
    let old_features = values.get(&feature_key).context("missing genesis features")?;
    let mut features: aptos_types::on_chain_config::Features = bcs::from_bytes(old_features.bytes())?;
    features.disable(aptos_types::on_chain_config::FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
    values.insert(feature_key, StateValue::new_with_metadata(
        bcs::to_bytes(&features)?.into(), old_features.metadata().clone()));
    let key = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
    let old = values.get(&key).context("missing genesis clock")?;
    let mut clock: CurrentTimeMicroseconds = bcs::from_bytes(old.bytes())?;
    clock.microseconds = 1_000_000;
    values.insert(
        key,
        StateValue::new_with_metadata(bcs::to_bytes(&clock)?.into(), old.metadata().clone()),
    );
    let state = InMemoryStateStore::new_with_state_values(values);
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
    measure_liquidity_operations(&vm, &state, &user, Path::new(&paths[4]))?;
    ok(
        &run(&vm, &state, &user, 0, "0xf17::fixture", "setup", vec![])?,
        "setup",
    )?;
    measure_batch(&vm, &state, &user, Path::new(&paths[4]))?;
    measure_crossings(&vm, &state, &user, Path::new(&paths[4]))?;
    crossing_rollback(&vm, &state, &user, &fixture, Path::new(&paths[4]))?;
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
    let before_rows = application_rows(&state, *user.address())?;
    let out = run(&vm, &state, &user, 2, "0xf17::fixture", "swap", vec![])?;
    println!("frozen swap: {:?}", out.status());
    let expected: ModuleId = "0x1::fungible_asset".parse()?;
    ensure!(
        matches!(out.status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort { location: move_core_types::vm_status::AbortLocation::Module(module), code: 0x50003, .. }) if *module == expected),
        "expected frozen-store abort from fungible_asset"
    );
    ensure!(
        snapshot(&state, *user.address())? == before
            && application_rows(&state, *user.address())? == before_rows,
        "abort changed reserves, user balances, pool, positions, or tick/bitmap rows"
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
    router_smoke(&vm, &state, &user)?;
    Ok(())
}
