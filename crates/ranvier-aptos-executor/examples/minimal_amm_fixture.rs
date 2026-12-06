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
        args.len() == 2 || args.len() == 3,
        "usage: minimal_amm_fixture addresses | <generated-source-root> <new-export-dir> [blob-bytes]"
    );
    let source = PathBuf::from(&args[0]);
    let dir = PathBuf::from(&args[1]);
    // Supplying a size selects the separate witness-size research corpus.
    // It requires sources from generate_witness_size_sources.py.
    let blob_bytes = args.get(2).map(|value| -> Result<u64> {
        let size: u64 = value.to_str().context("non-UTF8 blob size")?.parse()?;
        ensure!(size > 0, "blob size must be positive");
        Ok(size)
    }).transpose()?;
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
    // Account funding precedes all package staging, and is retained separately.
    let funded = state.clone();
    let funded_root = state_commitment(&funded.to_btree_map())?;
    fs::write(
        dir.join("funded-parent.bcs"),
        encode_parent(2, funded.to_btree_map())?,
    )?;
    let mut prefix_txns = vec![];
    let mut prefix_outputs = vec![];
    let mut prefix_roots = vec![];
    let mut pseq = 0u64;
    publish(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        &packages["assets"],
        &mut prefix_txns,
        &mut prefix_outputs,
        &mut prefix_roots,
    )?;
    if let Some(size) = blob_bytes {
        let probe = ModuleId::new(*publisher.address(), Identifier::new("read_probe")?);
        call(
            &vm, &state, &publisher, &mut pseq, probe, "seed",
            vec![bcs::to_bytes(&size)?],
            &mut prefix_txns, &mut prefix_outputs, &mut prefix_roots,
        )?;
    }
    publish(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        &packages["staging"],
        &mut prefix_txns,
        &mut prefix_outputs,
        &mut prefix_roots,
    )?;
    let staging = ModuleId::new(*publisher.address(), Identifier::new("large_packages")?);
    let clmm = &packages["clmm"];
    let metadata = &clmm.metadata;
    let modules: Vec<_> = clmm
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
            bcs::to_bytes(metadata)?,
            bcs::to_bytes(&Vec::<u16>::new())?,
            bcs::to_bytes(&Vec::<Vec<u8>>::new())?,
        ],
        &mut prefix_txns,
        &mut prefix_outputs,
        &mut prefix_roots,
    )?;
    let groups: Vec<_> = modules.chunks(4).collect();
    ensure!(!groups.is_empty(), "empty CLMM group list");
    for (n, group) in groups.iter().enumerate().take(groups.len() - 1) {
        let indices: Vec<u16> = (n * 4..n * 4 + group.len()).map(|i| i as u16).collect();
        call(
            &vm,
            &state,
            &publisher,
            &mut pseq,
            staging.clone(),
            "stage_code_chunk",
            vec![
                bcs::to_bytes(&Vec::<u8>::new())?,
                bcs::to_bytes(&indices)?,
                bcs::to_bytes(group)?,
            ],
            &mut prefix_txns,
            &mut prefix_outputs,
            &mut prefix_roots,
        )?;
    }
    let prefix_view = RecordingView {
        parent: &funded,
        version: 2,
        keys: Mutex::new(BTreeSet::new()),
    };
    ensure!(
        vm.execute(&prefix_view, prefix_txns.clone(), Mode::SequentialOnly)? == prefix_outputs,
        "signed prerequisite batch differs from stepwise native results"
    );
    let prefix_reads = std::mem::take(
        &mut *READS
            .lock()
            .map_err(|_| anyhow::anyhow!("capture lock poisoned"))?,
    );
    ensure!(
        prefix_reads.len() == prefix_txns.len(),
        "prerequisite trace length mismatch"
    );
    fs::write(
        dir.join("prerequisite-transactions.bcs"),
        bcs::to_bytes(&prefix_txns)?,
    )?;
    fs::write(
        dir.join("prerequisite-outputs.bcs"),
        bcs::to_bytes(&prefix_outputs)?,
    )?;
    fs::write(
        dir.join("prerequisite-reads.bcs"),
        bcs::to_bytes(&prefix_reads)?,
    )?;
    fs::write(
        dir.join("prerequisite-roots.json"),
        serde_json::to_vec(&prefix_roots)?,
    )?;

    let parent_version = 2 + prefix_txns.len() as u64;
    let parent = state.clone();
    let parent_values = parent.to_btree_map();
    let parent_root = state_commitment(&parent_values)?;
    ensure!(
        setup_roots.last() == Some(&format!("{funded_root:x}"))
            && prefix_roots.last() == Some(&format!("{parent_root:x}")),
        "prerequisite root chain mismatch"
    );
    // The cut occurs before the first CLMM publication, not before a later upgrade.
    for (_, module) in &clmm.modules {
        let id = move_binary_format::CompiledModule::deserialize(module)?.self_id();
        ensure!(
            *id.address() == *publisher.address(),
            "wrong CLMM module address"
        );
        ensure!(
            !parent_values.contains_key(&StateKey::module_id(&id)),
            "CLMM already published in parent: {id}"
        );
    }
    let publisher_resource = state
        .get_resource::<AccountResource>(*publisher.address())?
        .context("publisher account missing")?;
    ensure!(
        publisher_resource.sequence_number() == pseq
            && publisher_resource.authentication_key() == publisher.auth_key(),
        "wrong staged publisher sequence or key"
    );
    ensure!(
        parent.get_apt_balance(*caller.address())? == FUND,
        "caller funding changed"
    );
    let caller_resource = parent.get_resource::<AccountResource>(*caller.address())?;
    if let Some(resource) = &caller_resource {
        ensure!(
            resource.sequence_number() == 0 && resource.authentication_key() == caller.auth_key(),
            "caller parent authentication key or sequence mismatch"
        );
    } else {
        ensure!(
            parent
                .get_features()?
                .is_enabled(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE)
                && caller.auth_key() == caller.address().to_vec(),
            "caller default authentication mismatch"
        );
    }
    let caller_resource_present_at_parent = caller_resource.is_some();
    let parent_bytes = encode_parent(parent_version, parent_values)?;
    let verified_parent = ranvier_aptos_executor::wire::decode_snapshot(&parent_bytes)?;
    ensure!(
        verified_parent.version == parent_version
            && verified_parent.root == format!("{parent_root:x}")
            && verified_parent.chain_id == parent.get_chain_id()?.id(),
        "parent snapshot mismatch"
    );
    let verified_rows: std::collections::BTreeMap<StateKey, StateValue> = verified_parent
        .entries
        .into_iter()
        .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
        .collect::<Result<_>>()?;
    let blob_key = if let Some(size) = blob_bytes {
        let tag = format!("{}::read_probe::Blob", publisher.address().to_hex_literal()).parse()?;
        let key = StateKey::resource(publisher.address(), &tag)?;
        let value = verified_rows.get(&key).context("seeded blob resource missing")?;
        let data: Vec<u8> = bcs::from_bytes(value.bytes())?;
        ensure!(data.len() == usize::try_from(size)? && data.iter().all(|byte| *byte == 7),
            "seeded blob content mismatch");
        Some(key)
    } else {
        None
    };
    fs::write(dir.join("parent.bcs"), &parent_bytes)?;
    let mut txns = vec![];
    let mut outputs = vec![];
    let mut roots = vec![];
    let n = groups.len() - 1;
    let group = groups[n];
    let indices: Vec<u16> = (n * 4..n * 4 + group.len()).map(|i| i as u16).collect();
    call(
        &vm,
        &state,
        &publisher,
        &mut pseq,
        staging,
        "stage_code_chunk_and_publish_to_account",
        vec![
            bcs::to_bytes(&Vec::<u8>::new())?,
            bcs::to_bytes(&indices)?,
            bcs::to_bytes(group)?,
        ],
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    let published = state.to_btree_map();
    for (_, module) in &clmm.modules {
        let id = move_binary_format::CompiledModule::deserialize(module)?.self_id();
        let value = published
            .get(&StateKey::module_id(&id))
            .context("published CLMM module missing")?;
        ensure!(
            value.bytes().as_ref() == module.as_slice(),
            "published module byte mismatch: {id}"
        );
    }
    let pool = ModuleId::new(*publisher.address(), Identifier::new("pool")?);
    let mut cseq = 0u64;
    call(
        &vm,
        &state,
        &caller,
        &mut cseq,
        pool,
        "record_tick_zero",
        vec![],
        &mut txns,
        &mut outputs,
        &mut roots,
    )?;
    ensure!(
        txns.len() == 2
            && outputs.len() == 2
            && txns[0].sender() == *publisher.address()
            && txns[1].sender() == *caller.address(),
        "unexpected minimal batch shape"
    );
    let tag = format!(
        "{}::pool::TickDiagnostic",
        publisher.address().to_hex_literal()
    )
    .parse()?;
    let result_key = StateKey::resource(caller.address(), &tag)?;
    ensure!(
        !verified_rows.contains_key(&result_key),
        "caller diagnostic resource preexists"
    );
    let expected_bytes = bcs::to_bytes(&18_446_744_073_709_551_616u128)?;
    let after = state.to_btree_map();
    ensure!(
        after
            .get(&result_key)
            .context("caller tick result missing")?
            .bytes()
            .as_ref()
            == expected_bytes,
        "incorrect caller tick result"
    );
    use aptos_types::write_set::TransactionWrite;
    let writes: Vec<_> = outputs[1]
        .write_set()
        .write_op_iter()
        .filter(|(k, _)| *k == &result_key)
        .collect();
    ensure!(
        writes.len() == 1
            && writes[0].1.is_creation()
            && writes[0].1.bytes().map(|b| b.as_ref()) == Some(expected_bytes.as_slice()),
        "caller transaction did not create exact diagnostic resource"
    );
    ensure!(
        roots.len() == 2 && roots[0] != roots[1],
        "caller did not change state root"
    );
    let replay_view = RecordingView {
        parent: &parent,
        version: parent_version,
        keys: Mutex::new(BTreeSet::new()),
    };
    ensure!(
        vm.execute(&replay_view, txns.clone(), Mode::SequentialOnly)? == outputs,
        "minimal ordered batch differs from stepwise native outputs"
    );
    let reads = std::mem::take(
        &mut *READS
            .lock()
            .map_err(|_| anyhow::anyhow!("capture lock poisoned"))?,
    );
    ensure!(reads.len() == txns.len(), "trace length mismatch");
    if let Some(key) = &blob_key {
        ensure!(reads[1].contains(key), "caller did not read the seeded blob");
    }
    fs::write(dir.join("transactions.bcs"), bcs::to_bytes(&txns)?)?;
    fs::write(dir.join("outputs.bcs"), bcs::to_bytes(&outputs)?)?;
    fs::write(dir.join("reads.bcs"), bcs::to_bytes(&reads)?)?;
    fs::write(
        dir.join("final-parent.bcs"),
        encode_parent(parent_version + 2, after)?,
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
                serde_json::json!({"present":true,
                "sha256":ranvier_core::sha256::sha256_hex(value.bytes()),
                "sha3_256":format!("{:x}", aptos_crypto::HashValue::sha3_256_of(value.bytes()))}),
            );
        } else {
            ensure!(name == "gas-v1.bcs", "missing required {name}");
            config_hashes.insert(name.into(), serde_json::json!({"present":false}));
        }
    }
    let mut info = serde_json::json!({"scope":"minimal-initial-clmm-no-delayed-fields-lab", "aptos_pin":APTOS_PIN,
        "publisher":publisher.address().to_hex_literal(), "caller":caller.address().to_hex_literal(),
        "chain_id":parent.get_chain_id()?.id(), "lab_features_disabled":[36], "feature_41_enabled":true,
        "delayed_field_optimization_enabled":false, "parent_version":parent_version, "parent_root":format!("{parent_root:x}"),
        "funded_parent_version":2, "funded_parent_root":format!("{funded_root:x}"),
        "setup_roots":setup_roots, "setup_account_resources_present":setup_account_resources,
        "prerequisite_count":prefix_txns.len(), "publisher_sequence_at_parent":txns[0].sequence_number(),
        "caller_sequence_at_parent":txns[1].sequence_number(), "caller_resource_present_at_parent":caller_resource_present_at_parent,
        "transaction_count":txns.len(), "roots_after":roots,
        "final_version":parent_version+2, "result_struct":format!("{}::pool::TickDiagnostic", publisher.address().to_hex_literal()),
        "result_key_bcs_hex":ranvier_core::sha256::hex(&bcs::to_bytes(&result_key)?), "result_bcs_hex":ranvier_core::sha256::hex(&expected_bytes),
        "block_gas_cap":BLOCK_GAS, "transaction_max_gas":TX_GAS, "parent_config":config_hashes});
    if let (Some(size), Some(key)) = (blob_bytes, &blob_key) {
        let value = verified_rows.get(key).context("seeded blob vanished")?;
        info["scope"] = serde_json::json!("witness-size-calibration-no-delayed-fields-lab");
        info["blob"] = serde_json::json!({
            "requested_bytes": size,
            "state_key_bcs_hex": ranvier_core::sha256::hex(&bcs::to_bytes(key)?),
            "value_bytes": value.bytes().len(),
            "value_sha3": format!("{:x}", aptos_crypto::HashValue::sha3_256_of(value.bytes())),
            "caller_read": true,
        });
        info["gas_used"] = serde_json::json!(outputs.iter().map(|out| out.gas_used()).collect::<Vec<_>>());
        info["read_key_counts"] = serde_json::json!(reads.iter().map(Vec::len).collect::<Vec<_>>());
        info["write_key_counts"] = serde_json::json!(outputs.iter().map(|out|
            out.write_set().write_op_iter().count()).collect::<Vec<_>>());
    }
    fs::write(dir.join("manifest.json"), serde_json::to_vec_pretty(&info)?)?;
    Ok(())
}
