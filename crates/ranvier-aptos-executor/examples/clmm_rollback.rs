// SPDX-License-Identifier: AGPL-3.0-or-later
//! Multi-transaction CLMM rollback check on the local Aptos VM.
use anyhow::{ensure, Context, Result};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    on_chain_config::CurrentTimeMicroseconds,
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_slot::StateSlot,
        state_storage_usage::StateStorageUsage,
        state_value::StateValue,
        StateViewResult, TStateView,
    },
    transaction::{EntryFunction, ExecutionStatus, TransactionOutput, TransactionStatus},
};
use aptos_vm::AptosVM;
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use ranvier_aptos_executor::{
    state_commitment,
    wire::{encode_batch, encode_parent},
    AptosExecutor, ExecutionSettings,
};
use ranvier_core::Mode;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex,
    },
};

static NEXT_METRIC_ID: AtomicUsize = AtomicUsize::new(1);
static EXPECT_INCOMPATIBLE: AtomicBool = AtomicBool::new(false);

// The exporter is used only by the local ledger/HTTP acceptance test. Each
// batch contains exactly one signed transaction and starts at the prior head.
static EXPORT: Mutex<Option<Export>> = Mutex::new(None);

struct Export {
    dir: std::path::PathBuf,
    version: u64,
    chain_id: u8,
    steps: Vec<serde_json::Value>,
}

impl Export {
    fn start(dir: std::path::PathBuf, state: &InMemoryStateStore) -> Result<Self> {
        fs::create_dir(&dir)?;
        let root = state_commitment(&state.to_btree_map())?;
        let chain_id = state.get_chain_id()?.id();
        let anchor = serde_json::json!({"domain":"ranvier-local-ledger-v1", "epoch":0,
            "chain_id":chain_id, "genesis_version":0, "genesis_root":format!("{root:x}")});
        fs::write(dir.join("anchor.json"), serde_json::to_vec(&anchor)?)?;
        fs::write(
            dir.join("parent.bcs"),
            encode_parent(0, state.to_btree_map())?,
        )?;
        fs::write(
            dir.join("head-0.json"),
            serde_json::to_vec(&serde_json::json!({
                "epoch":0, "sequence":0, "version":0, "state_root":format!("{root:x}")
            }))?,
        )?;
        Ok(Self {
            dir,
            version: 0,
            chain_id,
            steps: Vec::new(),
        })
    }

    fn record(
        &mut self,
        state: &InMemoryStateStore,
        tx: &aptos_types::transaction::SignedTransaction,
        output: &TransactionOutput,
        module: &str,
        function: &str,
    ) -> Result<()> {
        let expected = if EXPECT_INCOMPATIBLE.load(Ordering::Relaxed) {
            TransactionStatus::Keep(ExecutionStatus::MiscellaneousError(Some(
                move_core_types::vm_status::StatusCode::BACKWARD_INCOMPATIBLE_MODULE_UPDATE,
            )))
        } else {
            TransactionStatus::Keep(ExecutionStatus::Success)
        };
        ensure!(
            output.status() == &expected,
            "export transaction {module}::{function}: {:?}, expected {:?}",
            output.status(),
            expected
        );
        let n = self.steps.len();
        let root = state_commitment(&state.to_btree_map())?;
        fs::write(
            self.dir.join(format!("batch-{n}.bcs")),
            encode_batch(self.version, root, self.chain_id, std::slice::from_ref(tx))?,
        )?;
        fs::write(
            self.dir.join(format!("output-{n}.bcs")),
            bcs::to_bytes(&vec![output])?,
        )?;
        self.steps
            .push(serde_json::json!({"module":module, "function":function,
            "sender":tx.sender().to_hex_literal()}));
        Ok(())
    }

    fn finish_step(&mut self, state: &InMemoryStateStore) -> Result<()> {
        self.version += 1;
        let root = state_commitment(&state.to_btree_map())?;
        fs::write(
            self.dir.join(format!("head-{}.json", self.steps.len())),
            serde_json::to_vec(&serde_json::json!({"epoch":0, "sequence":self.steps.len(),
                "version":self.version, "state_root":format!("{root:x}")}))?,
        )?;
        Ok(())
    }

    fn finish(&self, state: &InMemoryStateStore) -> Result<()> {
        fs::write(
            self.dir.join("final.bcs"),
            encode_parent(self.version, state.to_btree_map())?,
        )?;
        fs::write(
            self.dir.join("steps.json"),
            serde_json::to_vec(&self.steps)?,
        )?;
        Ok(())
    }
}

struct RecordingView<'a> {
    parent: &'a InMemoryStateStore,
    reads: Mutex<BTreeSet<StateKey>>,
}

impl TStateView for RecordingView<'_> {
    type Key = StateKey;

    fn next_version(&self) -> u64 {
        self.parent.next_version()
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        self.parent.get_usage()
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        self.reads
            .lock()
            .map_err(|_| {
                aptos_types::state_store::errors::StateViewError::Other("read lock poisoned".into())
            })?
            .insert(key.clone());
        self.parent.get_state_slot(key)
    }
}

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
    let tx_bytes = bcs::to_bytes(&tx)?.len();
    let recording = RecordingView {
        parent: state,
        reads: Mutex::new(BTreeSet::new()),
    };
    let output = vm
        .execute(&recording, vec![tx.clone()], Mode::SequentialOnly)?
        .remove(0);
    let reads = recording
        .reads
        .lock()
        .map_err(|_| anyhow::anyhow!("read lock poisoned"))?;
    let parent = state.to_btree_map();
    let present = reads.iter().filter(|key| parent.contains_key(*key)).count();
    let table_reads = reads
        .iter()
        .filter(|key| matches!(key.inner(), StateKeyInner::TableItem { .. }))
        .count();
    let parent_value_bytes: usize = reads
        .iter()
        .filter_map(|key| parent.get(key))
        .map(|v| v.bytes().len())
        .sum();
    let write_rows = output.write_set().write_op_iter().count();
    let write_value_bytes: usize = output
        .write_set()
        .write_op_iter()
        .map(|(_, op)| op.bytes().map_or(0, |v| v.len()))
        .sum();
    println!(
        "METRIC {}",
        serde_json::json!({
            "record_id": NEXT_METRIC_ID.fetch_add(1, Ordering::Relaxed),
        "module": module, "function": function, "seq": seq,
            "status": format!("{:?}", output.status()), "gas_units": output.gas_used(),
            "signed_tx_bcs_bytes": tx_bytes, "read_keys": reads.len(), "read_present": present,
            "read_absent": reads.len() - present, "read_table_keys": table_reads,
            "read_parent_value_bytes": parent_value_bytes, "write_rows": write_rows,
            "write_value_bytes": write_value_bytes, "write_set_bcs_bytes": bcs::to_bytes(output.write_set())?.len()
        })
    );
    drop(reads);
    let mut export = EXPORT
        .lock()
        .map_err(|_| anyhow::anyhow!("export lock poisoned"))?;
    if let Some(export) = export.as_mut() {
        export.record(state, &tx, &output, module, function)?;
    }
    state.apply_write_set(output.write_set())?;
    if let Some(export) = export.as_mut() {
        export.finish_step(state)?;
    }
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
    first_seq: u64,
    incompatible: bool,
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
            first_seq,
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
        let rejecting = incompatible && n + 1 == groups.len();
        EXPECT_INCOMPATIBLE.store(rejecting, Ordering::Relaxed);
        let out = run(
            vm,
            state,
            owner,
            first_seq + n as u64 + 1,
            "0xcafe::large_packages",
            f,
            vec![
                bcs::to_bytes(&Vec::<u8>::new())?,
                bcs::to_bytes(&indices)?,
                bcs::to_bytes(group)?,
            ],
        );
        EXPECT_INCOMPATIBLE.store(false, Ordering::Relaxed);
        let out = out?;
        if rejecting {
            ensure!(
                out.status()
                    == &TransactionStatus::Keep(ExecutionStatus::MiscellaneousError(Some(
                        move_core_types::vm_status::StatusCode::BACKWARD_INCOMPATIBLE_MODULE_UPDATE,
                    ))),
                "wrong upgrade rejection: {:?}",
                out.status()
            );
        } else {
            ok(&out, f)?;
        }
    }
    Ok(first_seq + groups.len() as u64 + 1)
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
    protected_owner: Option<AccountAddress>,
    protected_swappers: Vec<AccountAddress>,
}

fn check_exported_swap(
    before: &(Vec<Vec<u8>>, Vec<u8>),
    after: &(Vec<Vec<u8>>, Vec<u8>),
) -> Result<()> {
    let balances = |values: &[Vec<u8>]| -> Result<[u64; 4]> {
        ensure!(values.len() == 5, "snapshot arity");
        Ok([
            bcs::from_bytes(&values[1])?,
            bcs::from_bytes(&values[2])?,
            bcs::from_bytes(&values[3])?,
            bcs::from_bytes(&values[4])?,
        ])
    };
    ensure!(before.0[0] == after.0[0], "pool address changed");
    let [pool_x_before, pool_y_before, user_x_before, user_y_before] = balances(&before.0)?;
    let [pool_x_after, pool_y_after, user_x_after, user_y_after] = balances(&after.0)?;
    ensure!(
        pool_x_after.checked_sub(pool_x_before) == Some(100)
            && user_x_before.checked_sub(user_x_after) == Some(100),
        "wrong x movement"
    );
    let y_out = pool_y_before
        .checked_sub(pool_y_after)
        .context("pool y increased")?;
    ensure!(
        y_out > 0 && user_y_after.checked_sub(user_y_before) == Some(y_out),
        "wrong y movement"
    );
    let old_pool: PoolState = bcs::from_bytes(&before.1)?;
    let new_pool: PoolState = bcs::from_bytes(&after.1)?;
    ensure!(
        new_pool.sqrt_price < old_pool.sqrt_price,
        "swap did not lower pool price"
    );
    Ok(())
}

// Capture full resource bytes and every row in both pool tables, not only the
// pool's table handles. Position resources are independent state keys.
/// Read-back view of a user's positions and their resource bytes.
type PositionsView = (Vec<Vec<u8>>, BTreeMap<StateKey, Vec<u8>>);

fn application_rows(state: &InMemoryStateStore, user: AccountAddress) -> Result<PositionsView> {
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
    protected: bool,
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
    let out = run(vm, &state, user, 2, "0xf17::fixture", "cross_swap", vec![])?;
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
        &run(vm, &state, user, 3, "0xf17::fixture", "cross_swap", vec![])?,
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

fn measure_lifecycle(
    vm: &AptosExecutor,
    initial: &InMemoryStateStore,
    user: &Account,
) -> Result<()> {
    let state = InMemoryStateStore::new_with_state_values(initial.to_btree_map());
    ok(
        &run(vm, &state, user, 0, "0xf17::fixture", "setup_pool", vec![])?,
        "measure pool create",
    )?;
    ok(
        &run(
            vm,
            &state,
            user,
            1,
            "0xf17::fixture",
            "open_first_position",
            vec![],
        )?,
        "measure position open",
    )?;
    let pool: AccountAddress = bcs::from_bytes(&view(&state, "pool", vec![])?[0])?;
    let pos: AccountAddress = bcs::from_bytes(&view(&state, "position", vec![])?[0])?;
    let limit: u128 = bcs::from_bytes(&view(&state, "price_limit", vec![])?[0])?;
    let pool_arg = bcs::to_bytes(&pool)?;
    let pos_arg = bcs::to_bytes(&pos)?;
    ok(
        &run(
            vm,
            &state,
            user,
            2,
            "0xc1aa::router",
            "increase_liquidity",
            vec![
                pool_arg.clone(),
                pos_arg.clone(),
                bcs::to_bytes(&1_000_000u128)?,
                bcs::to_bytes(&1_000_000u64)?,
                bcs::to_bytes(&1_000_000u64)?,
                bcs::to_bytes(&0u128)?,
                bcs::to_bytes(&u128::MAX)?,
                bcs::to_bytes(&u64::MAX)?,
            ],
        )?,
        "measure mint",
    )?;

    let no_cross = InMemoryStateStore::new_with_state_values(state.to_btree_map());
    ok(
        &run(
            vm,
            &no_cross,
            user,
            3,
            "0xc1aa::router",
            "swap_exact_in",
            vec![
                pool_arg.clone(),
                bcs::to_bytes(&true)?,
                bcs::to_bytes(&100u64)?,
                bcs::to_bytes(&limit)?,
                bcs::to_bytes(&1u64)?,
                bcs::to_bytes(&u64::MAX)?,
            ],
        )?,
        "measure no-cross swap",
    )?;
    let no_cross_state: PoolState = bcs::from_bytes(&snapshot(&no_cross, *user.address())?.1)?;
    ensure!(
        (no_cross_state.tick as i32) > -60,
        "no-cross swap crossed a tick"
    );

    let ranges = InMemoryStateStore::new_with_state_values(state.to_btree_map());
    ok(
        &run(
            vm,
            &ranges,
            user,
            3,
            "0xf17::fixture",
            "add_crossing_ranges",
            vec![],
        )?,
        "measure crossing ranges",
    )?;
    let one = InMemoryStateStore::new_with_state_values(ranges.to_btree_map());
    ok(
        &run(
            vm,
            &one,
            user,
            4,
            "0xf17::fixture",
            "one_cross_swap",
            vec![],
        )?,
        "measure one-cross swap",
    )?;
    let one_state: PoolState = bcs::from_bytes(&snapshot(&one, *user.address())?.1)?;
    ensure!(
        (one_state.tick as i32) < -60
            && (one_state.tick as i32) >= -120
            && one_state.liquidity == 2_000_000,
        "one-cross state mismatch"
    );
    let two = InMemoryStateStore::new_with_state_values(ranges.to_btree_map());
    ok(
        &run(vm, &two, user, 4, "0xf17::fixture", "cross_swap", vec![])?,
        "measure two-cross swap",
    )?;
    let two_state: PoolState = bcs::from_bytes(&snapshot(&two, *user.address())?.1)?;
    ensure!(
        (two_state.tick as i32) == -147 && two_state.liquidity == 3_000_000,
        "two-cross state mismatch"
    );

    ok(
        &run(
            vm,
            &state,
            user,
            3,
            "0xc1aa::router",
            "decrease_liquidity",
            vec![
                pool_arg.clone(),
                pos_arg.clone(),
                bcs::to_bytes(&1_000_000u128)?,
                bcs::to_bytes(&0u64)?,
                bcs::to_bytes(&0u64)?,
                bcs::to_bytes(&u64::MAX)?,
            ],
        )?,
        "measure burn",
    )?;
    ok(
        &run(
            vm,
            &state,
            user,
            4,
            "0xc1aa::router",
            "collect",
            vec![
                pool_arg,
                pos_arg,
                bcs::to_bytes(&1_000_000u64)?,
                bcs::to_bytes(&1_000_000u64)?,
                bcs::to_bytes(&u64::MAX)?,
            ],
        )?,
        "measure collect",
    )?;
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
            protected: false,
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

fn main() -> Result<()> {
    let paths: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        paths.len() == 4 || paths.len() == 6,
        "usage: clmm_rollback <asset-build> <clmm-build> <fixture-build> <staging-build> [<compatible-build> <incompatible-build>]"
    );
    // Seed a nonzero local clock so deadline=0 is unambiguously expired.
    let genesis = InMemoryStateStore::from_head_genesis();
    let mut values = genesis.to_btree_map();
    let key = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
    let old = values.get(&key).context("missing genesis clock")?;
    let mut clock: CurrentTimeMicroseconds = bcs::from_bytes(old.bytes())?;
    clock.microseconds = 1_000_000;
    values.insert(
        key,
        StateValue::new_with_metadata(bcs::to_bytes(&clock)?.into(), old.metadata().clone()),
    );
    let state = InMemoryStateStore::new_with_state_values(values);
    // Fixed module addresses require provisioned accounts whose authentication
    // keys differ from their addresses. The caller has a key-derived address.
    // Neither is a genesis-key signer or an on-chain account-creation test.
    let export_enabled = std::env::var_os("RANVIER_CLMM_EXPORT").is_some();
    ensure!(
        paths.len() == 4 || export_enabled,
        "upgrade requires RANVIER_CLMM_EXPORT"
    );
    let mut keys = aptos_keygen::KeyGen::from_seed([37; 32]);
    let mut account = |address: &str| -> Result<Account> {
        let address = AccountAddress::from_hex_literal(address)?;
        Ok(if export_enabled {
            Account::new_from_addr_with_new_keypair_from_seed(address, &mut keys)
        } else {
            Account::new_genesis_account(address)
        })
    };
    let assets = account("0xd3f1")?;
    let clmm = account("0xc1aa")?;
    let fixture = account("0xf17")?;
    let staging = account("0xcafe")?;
    let user = if export_enabled {
        Account::new_from_seed(&mut keys)
    } else {
        Account::new_genesis_account(AccountAddress::from_hex_literal("0x42")?)
    };
    ensure!(
        clmm.address() != user.address(),
        "publisher and caller must differ"
    );
    for a in [&assets, &clmm, &fixture, &user, &staging] {
        state.store_and_fund_account(a.clone(), 1_000_000_000, 0)?;
    }
    let vm = AptosExecutor::new(ExecutionSettings::default())?;
    if let Some(dir) = std::env::var_os("RANVIER_CLMM_EXPORT") {
        *EXPORT
            .lock()
            .map_err(|_| anyhow::anyhow!("export lock poisoned"))? =
            Some(Export::start(dir.into(), &state)?);
    }
    publish(&vm, &state, &assets, 0, Path::new(&paths[0]))?;
    publish(&vm, &state, &staging, 0, Path::new(&paths[3]))?;
    let clmm_seq = publish_chunked(&vm, &state, &clmm, Path::new(&paths[1]), 0, false)?;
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
    if EXPORT
        .lock()
        .map_err(|_| anyhow::anyhow!("export lock poisoned"))?
        .is_some()
    {
        ok(
            &run(&vm, &state, &user, 0, "0xf17::fixture", "setup", vec![])?,
            "setup",
        )?;
        let before = snapshot(&state, *user.address())?;
        ok(
            &run(&vm, &state, &user, 1, "0xf17::fixture", "swap", vec![])?,
            "swap",
        )?;
        check_exported_swap(&before, &snapshot(&state, *user.address())?)?;
        if paths.len() == 6 {
            let compatible = Path::new(&paths[4]);
            let incompatible = Path::new(&paths[5]);
            let expected_probe = fs::read(compatible.join("bytecode_modules/upgrade_probe.mv"))?;
            let rejected_probe = fs::read(incompatible.join("bytecode_modules/upgrade_probe.mv"))?;
            ensure!(
                expected_probe != rejected_probe,
                "upgrade probe bytecode must differ"
            );
            let next_seq = publish_chunked(&vm, &state, &clmm, compatible, clmm_seq + 1, false)?;
            let probe_key = StateKey::module(clmm.address(), &Identifier::new("upgrade_probe")?);
            let module_bytes = |state: &InMemoryStateStore| -> Result<Vec<u8>> {
                Ok(state
                    .to_btree_map()
                    .get(&probe_key)
                    .context("missing upgrade probe")?
                    .bytes()
                    .to_vec())
            };
            ensure!(
                module_bytes(&state)? == expected_probe,
                "compatible module not published exactly"
            );
            publish_chunked(&vm, &state, &clmm, incompatible, next_seq, true)?;
            ensure!(
                module_bytes(&state)? == expected_probe,
                "rejected upgrade changed module"
            );
            let before = snapshot(&state, *user.address())?;
            ok(
                &run(&vm, &state, &user, 2, "0xf17::fixture", "swap", vec![])?,
                "post-upgrade swap",
            )?;
            check_exported_swap(&before, &snapshot(&state, *user.address())?)?;
        }
        EXPORT
            .lock()
            .map_err(|_| anyhow::anyhow!("export lock poisoned"))?
            .as_ref()
            .unwrap()
            .finish(&state)?;
        return Ok(());
    }
    measure_lifecycle(&vm, &state, &user)?;
    ok(
        &run(&vm, &state, &user, 0, "0xf17::fixture", "setup", vec![])?,
        "setup",
    )?;
    crossing_rollback(&vm, &state, &user, &fixture)?;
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
