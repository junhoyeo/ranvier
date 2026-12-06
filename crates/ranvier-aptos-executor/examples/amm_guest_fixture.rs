// SPDX-License-Identifier: AGPL-3.0-or-later
//! Full-state native oracle for a local, key-derived CLMM publication corpus.
//! This fixture is diagnostic; it is not an authenticated guest witness.
use anyhow::{ensure, Context, Result};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_config::AccountResource,
    on_chain_config::{CurrentTimeMicroseconds, FeatureFlag, Features, GasSchedule, GasScheduleV2},
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        state_value::StateValue, StateViewResult, TStateView,
    },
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
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

const BLOCK_GAS: u64 = 100_000_000;
const TX_GAS: u64 = 2_000_000;
const FUND: u64 = 1_000_000_000;
const SEED: [u8; 32] = [71; 32];
static READS: Mutex<Vec<Vec<StateKey>>> = Mutex::new(Vec::new());
static VERSION: AtomicU64 = AtomicU64::new(0);

struct RecordingView<'a> {
    parent: &'a InMemoryStateStore,
    version: u64,
    keys: Mutex<BTreeSet<StateKey>>,
}
impl TStateView for RecordingView<'_> {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        self.parent.get_usage()
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        self.keys
            .lock()
            .map_err(|_| {
                aptos_types::state_store::errors::StateViewError::Other("read lock poisoned".into())
            })?
            .insert(key.clone());
        Ok(StateSlot::from_db_get(
            self.parent.get_state_value(key)?.map(|v| (self.version, v)),
        ))
    }
}

struct Package {
    metadata: Vec<u8>,
    modules: Vec<(String, Vec<u8>)>,
}
impl Package {
    fn module(&self, name: &str) -> Result<&[u8]> {
        self.modules
            .iter()
            .find(|(file, _)| file == name)
            .map(|(_, bytes)| bytes.as_slice())
            .context("required compiled module missing")
    }
}
fn verify_build_provenance(
    source: &Path,
    publisher: &AccountAddress,
) -> Result<(
    std::collections::BTreeMap<String, Package>,
    Vec<u8>,
    Vec<u8>,
)> {
    let source_info = fs::read(source.join("source-info.json"))?;
    let info: serde_json::Value = serde_json::from_slice(&source_info)?;
    let address: AccountAddress = info["publisher"]
        .as_str()
        .context("missing source publisher")?
        .parse()?;
    ensure!(address == *publisher, "compiled source publisher mismatch");
    let staging = fs::read(source.join("staging/sources/large_packages.move"))?;
    ensure!(
        ranvier_core::sha256::sha256_hex(&staging)
            == "442da1dbe4c71c641501afdc34fb295785279e15795eeb8bb0e2a9d01d2fdfae",
        "staging source mismatch"
    );
    let compiler_info = fs::read(source.join("compiler.json"))?;
    let build: serde_json::Value = serde_json::from_slice(&compiler_info)?;
    let expected = "d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1";
    ensure!(
        build["version"] == "aptos 7.11.1" && build["compiler_sha256"] == expected,
        "wrong compiler provenance"
    );
    let compiler = Path::new(
        build["compiler"]
            .as_str()
            .context("missing compiler path")?,
    );
    ensure!(
        compiler.is_absolute()
            && ranvier_core::sha256::sha256_hex(&fs::read(compiler)?) == expected,
        "compiler bytes differ from pinned compiler"
    );
    let artifacts = build["artifacts_sha256"]
        .as_object()
        .context("missing artifact hashes")?;
    let package_paths = [
        ("assets", "assets/build/RanvierDefiLocal"),
        ("clmm", "clmm/build/RanvierCLMM"),
        ("staging", "staging/build/Staging"),
        ("fixture", "fixture/build/CLMMRollbackFixture"),
        ("upgrade", "upgrade/build/RanvierCLMM"),
        ("incompatible", "incompatible/build/RanvierCLMM"),
    ];
    let mut packages = std::collections::BTreeMap::new();
    let mut consumed = BTreeSet::new();
    let mut read_checked = |path: &Path| -> Result<Vec<u8>> {
        let relative = path
            .strip_prefix(source)?
            .to_str()
            .context("non-UTF8 artifact path")?
            .to_owned();
        let bytes = fs::read(path)?;
        let digest = ranvier_core::sha256::sha256_hex(&bytes);
        ensure!(
            artifacts.get(&relative).and_then(|v| v.as_str()) == Some(digest.as_str()),
            "missing or changed artifact: {relative}"
        );
        ensure!(consumed.insert(relative), "duplicate artifact path");
        Ok(bytes)
    };
    for (name, relative) in package_paths {
        let build = source.join(relative);
        let metadata = read_checked(&build.join("package-metadata.bcs"))?;
        let mut files = fs::read_dir(build.join("bytecode_modules"))?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        files.retain(|path| path.extension().is_some_and(|ext| ext == "mv"));
        files.sort();
        ensure!(!files.is_empty(), "empty package {name}");
        let modules = files
            .into_iter()
            .map(|path| -> Result<_> {
                let filename = path
                    .file_name()
                    .context("module filename")?
                    .to_str()
                    .context("non-UTF8 filename")?
                    .to_owned();
                Ok((filename, read_checked(&path)?))
            })
            .collect::<Result<Vec<_>>>()?;
        packages.insert(name.to_owned(), Package { metadata, modules });
    }
    ensure!(
        consumed == artifacts.keys().cloned().collect(),
        "artifact manifest/consumed set mismatch"
    );
    Ok((packages, source_info, compiler_info))
}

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
    let recording = RecordingView {
        parent: state,
        version: VERSION.load(Ordering::Relaxed),
        keys: Mutex::new(BTreeSet::new()),
    };
    let out = vm
        .execute(&recording, vec![txn.clone()], Mode::SequentialOnly)?
        .remove(0);
    let keys = recording
        .keys
        .into_inner()
        .map_err(|_| anyhow::anyhow!("read lock poisoned"))?;
    READS
        .lock()
        .map_err(|_| anyhow::anyhow!("capture lock poisoned"))?
        .push(keys.into_iter().collect());
    ensure!(
        out.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "transaction {} failed: {:?}",
        txns.len(),
        out.status()
    );
    state.apply_write_set(out.write_set())?;
    VERSION.fetch_add(1, Ordering::Relaxed);
    roots.push(format!("{:x}", state_commitment(&state.to_btree_map())?));
    txns.push(txn);
    outputs.push(out);
    Ok(())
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
    package: &Package,
    txns: &mut Vec<SignedTransaction>,
    outputs: &mut Vec<TransactionOutput>,
    roots: &mut Vec<String>,
) -> Result<()> {
    let metadata = &package.metadata;
    let modules: Vec<_> = package
        .modules
        .iter()
        .map(|(_, bytes)| bytes.clone())
        .collect();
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
    package: &Package,
    staging: &ModuleId,
    txns: &mut Vec<SignedTransaction>,
    outputs: &mut Vec<TransactionOutput>,
    roots: &mut Vec<String>,
) -> Result<()> {
    let metadata = &package.metadata;
    let modules: Vec<_> = package
        .modules
        .iter()
        .map(|(_, bytes)| bytes.clone())
        .collect();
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
    let (packages, source_info, compiler_info) =
        verify_build_provenance(&source, publisher.address())?;
    fs::create_dir(&dir)?;
    fs::write(dir.join("source-info.json"), source_info)?;
    fs::write(dir.join("compiler.json"), compiler_info)?;
    ensure!(
        publisher.address() != caller.address() && *publisher.address() > AccountAddress::TEN,
        "invalid account identities"
    );
    let genesis = InMemoryStateStore::from_head_genesis();
    let mut values = genesis.to_btree_map();
    // This is a new lab genesis/profile, not a mutation of an accepted parent.
    // Keep all features except delayed fields exactly as in upstream test genesis.
    let features_key = StateKey::on_chain_config::<Features>()?;
    let old_features = values
        .get(&features_key)
        .context("missing genesis features")?;
    let original_features = old_features.bytes().to_vec();
    let mut features: Features = bcs::from_bytes(&original_features)?;
    ensure!(
        features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "original feature 36 was not on"
    );
    ensure!(
        features.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET),
        "original feature 41 was not on"
    );
    let original_vector = features.features.clone();
    features.disable(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
    let mut expected_vector = original_vector;
    expected_vector[36 / 8] &= !(1 << (36 % 8));
    ensure!(
        features.features == expected_vector
            && !features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS)
            && features.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET),
        "unexpected feature mutation"
    );
    values.insert(
        features_key,
        StateValue::new_with_metadata(
            bcs::to_bytes(&features)?.into(),
            old_features.metadata().clone(),
        ),
    );
    fs::write(dir.join("original-features.bcs"), &original_features)?;
    let clock_key = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
    let old = values.get(&clock_key).context("clock")?;
    let mut clock: CurrentTimeMicroseconds = bcs::from_bytes(old.bytes())?;
    clock.microseconds = 1_000_000;
    values.insert(
        clock_key,
        StateValue::new_with_metadata(bcs::to_bytes(&clock)?.into(), old.metadata().clone()),
    );
    let state = InMemoryStateStore::new_with_state_values(values);
    let environment = aptos_vm_environment::environment::AptosEnvironment::new_with_delayed_field_optimization_enabled(&state);
    ensure!(
        !environment.vm_config().delayed_field_optimization_enabled,
        "delayed-field optimization must be off"
    );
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
    let mut setup_account_resources = Vec::new();
    for (seq, account) in [&publisher, &caller].iter().enumerate() {
        ensure!(
            state
                .get_resource::<AccountResource>(*account.address())?
                .is_none()
                && state.get_apt_balance(*account.address())? == 0,
            "key-derived address already exists or is funded"
        );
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
        ensure!(
            state.get_apt_balance(*account.address())? == FUND,
            "incorrect funded balance"
        );
        let resource = state.get_resource::<AccountResource>(*account.address())?;
        if let Some(resource) = &resource {
            ensure!(
                resource.sequence_number() == 0
                    && resource.authentication_key() == account.auth_key(),
                "new account resource has wrong key or sequence"
            );
        } else {
            ensure!(
                state.get_features()?.is_enabled(
                    aptos_types::on_chain_config::FeatureFlag::DEFAULT_ACCOUNT_RESOURCE
                ) && account.auth_key() == account.address().to_vec(),
                "missing non-default account resource"
            );
        }
        setup_account_resources.push(resource.is_some());
    }
    fs::write(
        dir.join("setup-transactions.bcs"),
        bcs::to_bytes(&setup_txns)?,
    )?;
    fs::write(
        dir.join("setup-outputs.bcs"),
        bcs::to_bytes(&setup_outputs)?,
    )?;
    let setup_reads = std::mem::take(
        &mut *READS
            .lock()
            .map_err(|_| anyhow::anyhow!("capture lock poisoned"))?,
    );
    fs::write(dir.join("setup-reads.bcs"), bcs::to_bytes(&setup_reads)?)?;
    let parent = state.clone();
    let parent_rows = parent.to_btree_map();
    let parent_root = state_commitment(&parent_rows)?;
    let parent_bytes = encode_parent(2, parent_rows)?;
    let verified_parent = ranvier_aptos_executor::wire::decode_snapshot(&parent_bytes)?;
    ensure!(
        verified_parent.version == 2
            && verified_parent.root == format!("{parent_root:x}")
            && verified_parent.chain_id == parent.get_chain_id()?.id(),
        "parent snapshot mismatch"
    );
    let verified_rows: std::collections::BTreeMap<StateKey, StateValue> = verified_parent
        .entries
        .into_iter()
        .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
        .collect::<Result<_>>()?;
    fs::write(dir.join("parent.bcs"), &parent_bytes)?;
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
        &packages["assets"],
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    publish(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        &packages["staging"],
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
        &packages["clmm"],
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
        &packages["fixture"],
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
    call(
        &vm,
        &state,
        &caller,
        &mut cseq,
        fixture.clone(),
        "assert_pool_version",
        vec![bcs::to_bytes(&1u64)?],
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    let pool_key = StateKey::module(publisher.address(), &Identifier::new("pool")?);
    let old_pool = packages["clmm"].module("pool.mv")?;
    let new_pool = packages["upgrade"].module("pool.mv")?;
    ensure!(
        old_pool != new_pool,
        "upgrade must change pool module bytes"
    );
    ensure!(
        state
            .to_btree_map()
            .get(&pool_key)
            .context("initial pool module missing")?
            .bytes()
            .as_ref()
            == old_pool,
        "initial pool module bytes mismatch"
    );
    staged(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        &packages["upgrade"],
        &staging,
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    ensure!(
        state
            .to_btree_map()
            .get(&pool_key)
            .context("upgraded pool module missing")?
            .bytes()
            .as_ref()
            == new_pool,
        "upgraded pool module bytes mismatch"
    );
    call(
        &vm,
        &state,
        &caller,
        &mut cseq,
        fixture.clone(),
        "assert_pool_version",
        vec![bcs::to_bytes(&2u64)?],
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    let probe = StateKey::module(publisher.address(), &Identifier::new("upgrade_probe")?);
    let expected_probe = packages["upgrade"].module("upgrade_probe.mv")?;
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
    // Sending transactions materializes the default account resource through
    // the VM epilogue. Check actual stored keys and sequence after both actors act.
    for (account, expected_seq) in [(&publisher, pseq), (&caller, cseq)] {
        let resource = state
            .get_resource::<AccountResource>(*account.address())?
            .context("signed sender account resource not materialized")?;
        ensure!(
            resource.sequence_number() == expected_seq
                && resource.authentication_key() == account.auth_key(),
            "materialized sender key or sequence mismatch"
        );
    }
    let batch_view = RecordingView {
        parent: &parent,
        version: 2,
        keys: Mutex::new(BTreeSet::new()),
    };
    let batched = vm.execute(&batch_view, txns.clone(), Mode::SequentialOnly)?;
    ensure!(
        outputs == batched,
        "single ordered batch differs from serial oracle"
    );
    let reads = std::mem::take(
        &mut *READS
            .lock()
            .map_err(|_| anyhow::anyhow!("capture lock poisoned"))?,
    );
    ensure!(reads.len() == txns.len(), "read capture count mismatch");
    fs::write(dir.join("reads.bcs"), bcs::to_bytes(&reads)?)?;
    fs::write(dir.join("transactions.bcs"), bcs::to_bytes(&txns)?)?;
    fs::write(dir.join("outputs.bcs"), bcs::to_bytes(&outputs)?)?;
    fs::write(
        dir.join("final-parent.bcs"),
        encode_parent(2 + txns.len() as u64, state.to_btree_map())?,
    )?;
    // Separate negative window: stage an incompatible revision and require the
    // exact VM compatibility failure, without changing any published module.
    let negative_parent = state.clone();
    let negative_parent_version = 2 + txns.len() as u64;
    let module_rows =
        |state: &InMemoryStateStore| -> std::collections::BTreeMap<StateKey, StateValue> {
            state.to_btree_map().into_iter().filter(|(key, _)| {
            matches!(key.inner(), aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(path) if path.try_get_module_id().is_some())
        }).collect()
        };
    let previous_modules = module_rows(&negative_parent);
    let mut negative_txns = vec![];
    let mut negative_outputs = vec![];
    let mut negative_roots = vec![];
    let incompatible = &packages["incompatible"];
    let metadata = &incompatible.metadata;
    let modules: Vec<_> = incompatible
        .modules
        .iter()
        .map(|(_, bytes)| bytes.clone())
        .collect();
    call(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        staging.clone(),
        "stage_code_chunk",
        vec![
            bcs::to_bytes(&metadata)?,
            bcs::to_bytes(&Vec::<u16>::new())?,
            bcs::to_bytes(&Vec::<Vec<u8>>::new())?,
        ],
        &mut negative_txns,
        &mut negative_outputs,
        &mut negative_roots,
    )?;
    let groups: Vec<_> = modules.chunks(4).collect();
    for (n, group) in groups.iter().enumerate() {
        let indices: Vec<u16> = (n * 4..n * 4 + group.len()).map(|i| i as u16).collect();
        let args = vec![
            bcs::to_bytes(&Vec::<u8>::new())?,
            bcs::to_bytes(&indices)?,
            bcs::to_bytes(group)?,
        ];
        if n + 1 != groups.len() {
            call(
                &vm,
                &state,
                &publisher,
                &mut pseq,
                staging.clone(),
                "stage_code_chunk",
                args,
                &mut negative_txns,
                &mut negative_outputs,
                &mut negative_roots,
            )?;
            continue;
        }
        let tx = signed(
            &publisher,
            pseq,
            staging.clone(),
            "stage_code_chunk_and_publish_to_account",
            args,
        )?;
        let recording = RecordingView {
            parent: &state,
            version: VERSION.load(Ordering::Relaxed),
            keys: Mutex::new(BTreeSet::new()),
        };
        let out = vm
            .execute(&recording, vec![tx.clone()], Mode::SequentialOnly)?
            .remove(0);
        let keys = recording
            .keys
            .into_inner()
            .map_err(|_| anyhow::anyhow!("read lock poisoned"))?;
        READS
            .lock()
            .map_err(|_| anyhow::anyhow!("capture lock poisoned"))?
            .push(keys.into_iter().collect());
        ensure!(
            out.status()
                == &TransactionStatus::Keep(ExecutionStatus::MiscellaneousError(Some(
                    move_core_types::vm_status::StatusCode::BACKWARD_INCOMPATIBLE_MODULE_UPDATE
                ))),
            "wrong incompatible upgrade status: {:?}",
            out.status()
        );
        state.apply_write_set(out.write_set())?;
        VERSION.fetch_add(1, Ordering::Relaxed);
        negative_roots.push(format!("{:x}", state_commitment(&state.to_btree_map())?));
        negative_txns.push(tx);
        negative_outputs.push(out);
    }
    ensure!(
        module_rows(&state) == previous_modules,
        "rejected upgrade changed published module bytes"
    );
    let negative_view = RecordingView {
        parent: &negative_parent,
        version: negative_parent_version,
        keys: Mutex::new(BTreeSet::new()),
    };
    ensure!(
        vm.execute(&negative_view, negative_txns.clone(), Mode::SequentialOnly)?
            == negative_outputs,
        "incompatible batch differs from serial oracle"
    );
    let negative_reads = std::mem::take(
        &mut *READS
            .lock()
            .map_err(|_| anyhow::anyhow!("capture lock poisoned"))?,
    );
    ensure!(
        negative_reads.len() == negative_txns.len(),
        "negative read capture count mismatch"
    );
    fs::write(
        dir.join("incompatible-parent.bcs"),
        encode_parent(negative_parent_version, negative_parent.to_btree_map())?,
    )?;
    fs::write(
        dir.join("incompatible-transactions.bcs"),
        bcs::to_bytes(&negative_txns)?,
    )?;
    fs::write(
        dir.join("incompatible-outputs.bcs"),
        bcs::to_bytes(&negative_outputs)?,
    )?;
    fs::write(
        dir.join("incompatible-reads.bcs"),
        bcs::to_bytes(&negative_reads)?,
    )?;
    fs::write(
        dir.join("incompatible-final-parent.bcs"),
        encode_parent(
            negative_parent_version + negative_txns.len() as u64,
            state.to_btree_map(),
        )?,
    )?;
    fs::write(
        dir.join("incompatible-roots.json"),
        serde_json::to_vec(&negative_roots)?,
    )?;
    let mut config_hashes = serde_json::Map::new();
    for (name, key) in [
        ("features.bcs", StateKey::on_chain_config::<Features>()?),
        ("gas-v1.bcs", StateKey::on_chain_config::<GasSchedule>()?),
        ("gas-v2.bcs", StateKey::on_chain_config::<GasScheduleV2>()?),
    ] {
        if let Some(value) = verified_rows.get(&key) {
            fs::write(dir.join(name), value.bytes())?;
            config_hashes.insert(
                name.into(),
                serde_json::json!({
                    "present": true, "sha256": ranvier_core::sha256::sha256_hex(value.bytes()),
                    "sha3_256": format!("{:x}", aptos_crypto::HashValue::sha3_256_of(value.bytes()))
                }),
            );
        } else {
            ensure!(
                name == "gas-v1.bcs",
                "required parent config {name} missing"
            );
            config_hashes.insert(name.into(), serde_json::json!({"present":false}));
        }
    }
    let info = serde_json::json!({"scope":"local-full-state-no-delayed-fields-diagnostic", "aptos_pin":APTOS_PIN,
        "lab_features_disabled":[36], "feature_41_enabled":true, "delayed_field_optimization_enabled":false,
        "original_features_sha256":ranvier_core::sha256::sha256_hex(&original_features),
        "publisher":publisher.address().to_hex_literal(), "caller":caller.address().to_hex_literal(),
        "chain_id":state.get_chain_id()?.id(), "parent_version":2, "parent_root":format!("{parent_root:x}"),
        "final_version":2 + txns.len(), "roots_after":roots, "setup_roots":setup_roots,
        "setup_account_resources_present":setup_account_resources,
        "transaction_count":txns.len(), "block_gas_cap":BLOCK_GAS, "transaction_max_gas":TX_GAS,
        "parent_config":config_hashes,
        "features_sha3":config_bytes(&parent, &StateKey::on_chain_config::<Features>()?),
        "gas_v1_sha3":config_bytes(&parent, &StateKey::on_chain_config::<GasSchedule>()?),
        "gas_v2_sha3":config_bytes(&parent, &StateKey::on_chain_config::<GasScheduleV2>()?)});
    fs::write(dir.join("manifest.json"), serde_json::to_vec_pretty(&info)?)?;
    Ok(())
}
