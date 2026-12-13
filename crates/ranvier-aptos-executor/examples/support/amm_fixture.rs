// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared builder for the local AMM lab fixtures (`amm_guest_fixture` and
//! `minimal_amm_fixture`). The exports are diagnostic full-state oracles built
//! from deterministic test keys, not authenticated guest witnesses.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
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
    state_commitment,
    wire::{decode_snapshot, encode_parent},
    AptosExecutor, ExecutionSettings,
};
use ranvier_core::Mode;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
};

pub(crate) const BLOCK_GAS: u64 = 100_000_000;
pub(crate) const TX_GAS: u64 = 2_000_000;
pub(crate) const FUND: u64 = 1_000_000_000;
/// Modules per staged upload transaction.
pub(crate) const STAGE_GROUP: usize = 4;
const SEED: [u8; 32] = [71; 32];
const STAGING_SHA256: &str = "442da1dbe4c71c641501afdc34fb295785279e15795eeb8bb0e2a9d01d2fdfae";
const COMPILER_SHA256: &str = "d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1";
const COMPILER_VERSION: &str = "aptos 7.11.1";

/// A state view that fixes the reported version and records every key read.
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

pub(crate) struct Package {
    pub(crate) metadata: Vec<u8>,
    pub(crate) modules: Vec<(String, Vec<u8>)>,
}
impl Package {
    pub(crate) fn module_bytes(&self) -> Vec<Vec<u8>> {
        self.modules
            .iter()
            .map(|(_, bytes)| bytes.clone())
            .collect()
    }
}

/// Compiled packages, checked against the generator and compiler records.
pub(crate) struct Build {
    pub(crate) packages: BTreeMap<String, Package>,
    source_info: Vec<u8>,
    compiler_info: Vec<u8>,
}
impl Build {
    /// Create the new export directory and copy the provenance records into it.
    pub(crate) fn create_export(&self, dir: &Path) -> Result<()> {
        fs::create_dir(dir)?;
        fs::write(dir.join("source-info.json"), &self.source_info)?;
        fs::write(dir.join("compiler.json"), &self.compiler_info)?;
        Ok(())
    }
}

/// Read the compiled packages of a generated source root. Every artifact must
/// match `compiler.json`, and every recorded artifact must be consumed.
pub(crate) fn load_build(source: &Path, publisher: &AccountAddress) -> Result<Build> {
    let source_info = fs::read(source.join("source-info.json"))?;
    let info: serde_json::Value = serde_json::from_slice(&source_info)?;
    let address: AccountAddress = info["publisher"]
        .as_str()
        .context("missing source publisher")?
        .parse()?;
    ensure!(address == *publisher, "compiled source publisher mismatch");
    let staging = fs::read(source.join("staging/sources/large_packages.move"))?;
    ensure!(
        ranvier_core::sha256::sha256_hex(&staging) == STAGING_SHA256,
        "staging source mismatch"
    );
    let compiler_info = fs::read(source.join("compiler.json"))?;
    let record: serde_json::Value = serde_json::from_slice(&compiler_info)?;
    ensure!(
        record["version"] == COMPILER_VERSION && record["compiler_sha256"] == COMPILER_SHA256,
        "wrong compiler provenance"
    );
    let artifacts = record["artifacts_sha256"]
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
    let mut packages = BTreeMap::new();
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
    Ok(Build {
        packages,
        source_info,
        compiler_info,
    })
}

/// The publisher and caller are derived from a fixed test seed. The keys are
/// public lab constants and must never hold value.
pub(crate) fn accounts() -> (Account, Account) {
    let mut keys = aptos_keygen::KeyGen::from_seed(SEED);
    (
        Account::new_from_seed(&mut keys),
        Account::new_from_seed(&mut keys),
    )
}

/// Parse the command line. `addresses` prints the derived addresses and
/// returns `None`; otherwise returns the generated source root and the new
/// export directory.
pub(crate) fn parse_args(program: &str) -> Result<Option<(PathBuf, PathBuf)>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "addresses" {
        let (publisher, caller) = accounts();
        println!(
            "publisher={} caller={}",
            publisher.address().to_hex_literal(),
            caller.address().to_hex_literal()
        );
        return Ok(None);
    }
    ensure!(
        args.len() == 2,
        "usage: {program} addresses | <generated-source-root> <new-export-dir>"
    );
    Ok(Some((PathBuf::from(&args[0]), PathBuf::from(&args[1]))))
}

pub(crate) fn module_id(address: &AccountAddress, name: &str) -> Result<ModuleId> {
    Ok(ModuleId::new(*address, Identifier::new(name)?))
}

pub(crate) fn signed(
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

/// The signed upload of the `n`-th group of modules. The last group publishes.
pub(crate) fn stage_group_tx(
    who: &Account,
    seq: u64,
    staging: &ModuleId,
    groups: &[&[Vec<u8>]],
    n: usize,
) -> Result<SignedTransaction> {
    let group = groups[n];
    let indices: Vec<u16> = (n * STAGE_GROUP..n * STAGE_GROUP + group.len())
        .map(|i| i as u16)
        .collect();
    let name = if n + 1 == groups.len() {
        "stage_code_chunk_and_publish_to_account"
    } else {
        "stage_code_chunk"
    };
    signed(
        who,
        seq,
        staging.clone(),
        name,
        vec![
            bcs::to_bytes(&Vec::<u8>::new())?,
            bcs::to_bytes(&indices)?,
            bcs::to_bytes(group)?,
        ],
    )
}

/// One ordered run of signed transactions with their outputs and state roots.
#[derive(Default)]
pub(crate) struct Window {
    pub(crate) txns: Vec<SignedTransaction>,
    pub(crate) outputs: Vec<TransactionOutput>,
    pub(crate) roots: Vec<String>,
}

/// A serial native executor over a mutable full state. Every transaction is
/// executed on the current state, applied, and recorded with its state reads.
pub(crate) struct Lab {
    vm: AptosExecutor,
    pub(crate) state: InMemoryStateStore,
    version: u64,
    reads: Vec<Vec<StateKey>>,
}
impl Lab {
    pub(crate) fn execute(
        &mut self,
        txn: SignedTransaction,
        window: &mut Window,
        expected: &TransactionStatus,
    ) -> Result<()> {
        let recording = RecordingView {
            parent: &self.state,
            version: self.version,
            keys: Mutex::new(BTreeSet::new()),
        };
        let out = self
            .vm
            .execute(&recording, vec![txn.clone()], Mode::SequentialOnly)?
            .remove(0);
        let keys = recording
            .keys
            .into_inner()
            .map_err(|_| anyhow::anyhow!("read lock poisoned"))?;
        self.reads.push(keys.into_iter().collect());
        ensure!(
            out.status() == expected,
            "transaction {} has status {:?}, expected {expected:?}",
            window.txns.len(),
            out.status()
        );
        self.state.apply_write_set(out.write_set())?;
        self.version += 1;
        window.roots.push(format!(
            "{:x}",
            state_commitment(&self.state.to_btree_map())?
        ));
        window.txns.push(txn);
        window.outputs.push(out);
        Ok(())
    }

    pub(crate) fn call(
        &mut self,
        who: &Account,
        seq: &mut u64,
        module: ModuleId,
        name: &str,
        args: Vec<Vec<u8>>,
        window: &mut Window,
    ) -> Result<()> {
        let tx = signed(who, *seq, module, name, args)?;
        self.execute(
            tx,
            window,
            &TransactionStatus::Keep(ExecutionStatus::Success),
        )?;
        *seq += 1;
        Ok(())
    }

    pub(crate) fn publish(
        &mut self,
        who: &Account,
        seq: &mut u64,
        package: &Package,
        window: &mut Window,
    ) -> Result<()> {
        self.call(
            who,
            seq,
            "0x1::code".parse()?,
            "publish_package_txn",
            vec![
                bcs::to_bytes(&package.metadata)?,
                bcs::to_bytes(&package.module_bytes())?,
            ],
            window,
        )
    }

    /// Stage the package metadata. The module groups follow with `stage_group`.
    pub(crate) fn stage_metadata(
        &mut self,
        who: &Account,
        seq: &mut u64,
        staging: &ModuleId,
        package: &Package,
        window: &mut Window,
    ) -> Result<()> {
        self.call(
            who,
            seq,
            staging.clone(),
            "stage_code_chunk",
            vec![
                bcs::to_bytes(&package.metadata)?,
                bcs::to_bytes(&Vec::<u16>::new())?,
                bcs::to_bytes(&Vec::<Vec<u8>>::new())?,
            ],
            window,
        )
    }

    pub(crate) fn stage_group(
        &mut self,
        who: &Account,
        seq: &mut u64,
        staging: &ModuleId,
        groups: &[&[Vec<u8>]],
        n: usize,
        window: &mut Window,
    ) -> Result<()> {
        let tx = stage_group_tx(who, *seq, staging, groups, n)?;
        self.execute(
            tx,
            window,
            &TransactionStatus::Keep(ExecutionStatus::Success),
        )?;
        *seq += 1;
        Ok(())
    }

    /// Execute `txns` as one serial batch on `parent` at `version`.
    pub(crate) fn replay(
        &self,
        parent: &InMemoryStateStore,
        version: u64,
        txns: &[SignedTransaction],
    ) -> Result<Vec<TransactionOutput>> {
        let view = RecordingView {
            parent,
            version,
            keys: Mutex::new(BTreeSet::new()),
        };
        self.vm.execute(&view, txns.to_vec(), Mode::SequentialOnly)
    }

    /// The per-transaction state reads recorded since the last call.
    pub(crate) fn take_reads(&mut self) -> Vec<Vec<StateKey>> {
        std::mem::take(&mut self.reads)
    }
}

pub(crate) struct Setup {
    pub(crate) lab: Lab,
    /// State roots after each funding transfer.
    pub(crate) roots: Vec<String>,
    pub(crate) account_resources_present: Vec<bool>,
}

/// Build the lab genesis (upstream test genesis with feature 36 off), fund the
/// publisher and caller by signed transfers from a test faucet, and write the
/// `setup-*` files and `original-features.bcs`. The result is at version 2.
pub(crate) fn setup(dir: &Path, publisher: &Account, caller: &Account) -> Result<Setup> {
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
    fs::write(
        dir.join("setup-parent.bcs"),
        encode_parent(0, state.to_btree_map())?,
    )?;
    let mut lab = Lab {
        vm,
        state,
        version: 0,
        reads: Vec::new(),
    };
    let mut window = Window::default();
    let mut account_resources_present = Vec::new();
    for (seq, account) in [publisher, caller].iter().enumerate() {
        ensure!(
            lab.state
                .get_resource::<AccountResource>(*account.address())?
                .is_none()
                && lab.state.get_apt_balance(*account.address())? == 0,
            "key-derived address already exists or is funded"
        );
        let tx = signed(
            &faucet,
            seq as u64,
            "0x1::aptos_account".parse()?,
            "transfer",
            vec![bcs::to_bytes(account.address())?, bcs::to_bytes(&FUND)?],
        )?;
        lab.execute(
            tx,
            &mut window,
            &TransactionStatus::Keep(ExecutionStatus::Success),
        )?;
        ensure!(
            lab.state.get_apt_balance(*account.address())? == FUND,
            "incorrect funded balance"
        );
        let resource = lab
            .state
            .get_resource::<AccountResource>(*account.address())?;
        if let Some(resource) = &resource {
            ensure!(
                resource.sequence_number() == 0
                    && resource.authentication_key() == account.auth_key(),
                "new account resource has wrong key or sequence"
            );
        } else {
            ensure!(
                lab.state
                    .get_features()?
                    .is_enabled(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE)
                    && account.auth_key() == account.address().to_vec(),
                "missing non-default account resource"
            );
        }
        account_resources_present.push(resource.is_some());
    }
    fs::write(
        dir.join("setup-transactions.bcs"),
        bcs::to_bytes(&window.txns)?,
    )?;
    fs::write(
        dir.join("setup-outputs.bcs"),
        bcs::to_bytes(&window.outputs)?,
    )?;
    fs::write(
        dir.join("setup-reads.bcs"),
        bcs::to_bytes(&lab.take_reads())?,
    )?;
    Ok(Setup {
        lab,
        roots: window.roots,
        account_resources_present,
    })
}

/// Write `name` as a parent snapshot of `parent` at `version` and read it back
/// through the wire decoder. Returns the root and the decoded rows.
pub(crate) fn write_parent(
    dir: &Path,
    name: &str,
    version: u64,
    parent: &InMemoryStateStore,
) -> Result<(HashValue, BTreeMap<StateKey, StateValue>)> {
    let rows = parent.to_btree_map();
    let root = state_commitment(&rows)?;
    let bytes = encode_parent(version, rows)?;
    let verified = decode_snapshot(&bytes)?;
    ensure!(
        verified.version == version
            && verified.root == format!("{root:x}")
            && verified.chain_id == parent.get_chain_id()?.id(),
        "parent snapshot mismatch"
    );
    let rows = verified
        .entries
        .into_iter()
        .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
        .collect::<Result<_>>()?;
    fs::write(dir.join(name), &bytes)?;
    Ok((root, rows))
}

/// Write the parent's feature and gas configuration as separate files and
/// return their hashes for the manifest. Features and gas V2 must be present.
pub(crate) fn write_config_pins(
    dir: &Path,
    parent_rows: &BTreeMap<StateKey, StateValue>,
) -> Result<serde_json::Map<String, serde_json::Value>> {
    let mut hashes = serde_json::Map::new();
    for (name, key) in [
        ("features.bcs", StateKey::on_chain_config::<Features>()?),
        ("gas-v1.bcs", StateKey::on_chain_config::<GasSchedule>()?),
        ("gas-v2.bcs", StateKey::on_chain_config::<GasScheduleV2>()?),
    ] {
        if let Some(value) = parent_rows.get(&key) {
            fs::write(dir.join(name), value.bytes())?;
            hashes.insert(
                name.into(),
                serde_json::json!({
                    "present": true, "sha256": ranvier_core::sha256::sha256_hex(value.bytes()),
                    "sha3_256": format!("{:x}", HashValue::sha3_256_of(value.bytes()))
                }),
            );
        } else {
            ensure!(
                name == "gas-v1.bcs",
                "required parent config {name} missing"
            );
            hashes.insert(name.into(), serde_json::json!({"present":false}));
        }
    }
    Ok(hashes)
}
