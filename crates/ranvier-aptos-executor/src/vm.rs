use crate::ExecutionSettings;
use anyhow::{ensure, Result};
use aptos_block_executor::{
    code_cache_global_manager::AptosModuleCacheManager, txn_commit_hook::NoOpTransactionCommitHook,
    txn_provider::default::DefaultTxnProvider,
};
use aptos_types::{
    block_executor::{
        config::BlockExecutorConfig, transaction_slice_metadata::TransactionSliceMetadata,
    },
    state_store::StateView,
    transaction::{
        signature_verified_transaction::SignatureVerifiedTransaction, AuxiliaryInfo,
        PersistedAuxiliaryInfo, SignatureCheckedTransaction, SignedTransaction, Transaction,
        TransactionOutput,
    },
    vm_status::VMStatus,
};
use aptos_vm::block_executor::AptosVMBlockExecutorWrapper;
use std::sync::Arc;
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
use move_vm_runtime::{AssumedVerifiedParentModules, VerifierIdentity};
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
use crate::authenticated_state::WitnessState;

#[derive(Clone)]
enum ParentExecution {
    Cold,
    #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
    Assumed(AssumedVerifiedParentModules),
}

#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
fn reject_module_and_verifier_config_writes(outputs: &[TransactionOutput]) -> Result<()> {
    use aptos_types::{
        on_chain_config::{Features, GasSchedule, GasScheduleV2},
        state_store::state_key::{inner::StateKeyInner, StateKey},
    };
    let feature_key = StateKey::on_chain_config::<Features>()?;
    let gas_v1_key = StateKey::on_chain_config::<GasSchedule>()?;
    let gas_v2_key = StateKey::on_chain_config::<GasScheduleV2>()?;
    for output in outputs {
        for (key, _) in output.write_set().write_op_iter() {
            ensure!(key != &feature_key && key != &gas_v1_key && key != &gas_v2_key,
                "verifier configuration write in assumed-parent range");
            if let StateKeyInner::AccessPath(path) = key.inner() {
                ensure!(path.try_get_module_id().is_none(),
                    "module write in assumed-parent range");
            }
        }
    }
    Ok(())
}

/// A lab parent whose state rows and inventory are derived together.
/// The expected root/version must come from an independent trusted lab pin;
/// this wrapper alone does not prove accepted-chain or genesis provenance.
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
pub(crate) struct AuthenticatedParent<'a, S: StateView + Sync> {
    state: &'a S,
    root: [u8; 32],
    version: u64,
    present_modules: Vec<(move_core_types::language_storage::ModuleId, [u8; 32])>,
    absent_modules: Vec<move_core_types::language_storage::ModuleId>,
    module_metadata: Vec<(move_core_types::language_storage::ModuleId, Vec<u8>)>,
}

#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
impl<'a> AuthenticatedParent<'a, WitnessState> {
    pub(crate) fn from_witness(
        state: &'a WitnessState,
        expected_root: [u8; 32],
        expected_version: u64,
    ) -> Result<Self> {
        ensure!(state.root().as_ref() == &expected_root && state.version() == expected_version,
            "authenticated parent does not match the independent pin");
        let (present_modules, absent_modules, module_metadata) = state.strict_module_inventory()?;
        Ok(Self { state, root: expected_root, version: expected_version, present_modules, absent_modules, module_metadata })
    }
}

/// Test-only complete parent snapshot which owns the state it records.
/// Its root must match an independently supplied lab pin.
#[cfg(test)]
pub(crate) struct AuthenticatedFullRecordingView {
    values: crate::StateSnapshot,
    version: u64,
    root: [u8; 32],
    reads: std::sync::Mutex<std::collections::BTreeSet<aptos_types::state_store::state_key::StateKey>>,
}

#[cfg(test)]
impl AuthenticatedFullRecordingView {
    pub(crate) fn new(values: crate::StateSnapshot, version: u64, expected_root: [u8; 32]) -> Result<Self> {
        ensure!(version < u64::MAX, "parent version exhausted");
        ensure!(crate::state_commitment(&values)?.as_ref() == &expected_root, "full parent root mismatch");
        Ok(Self { values, version, root: expected_root, reads: std::sync::Mutex::new(Default::default()) })
    }

    pub(crate) fn accessed_keys(&self) -> Result<std::collections::BTreeSet<aptos_types::state_store::state_key::StateKey>> {
        Ok(self.reads.lock().map_err(|_| anyhow::anyhow!("poisoned read set"))?.clone())
    }

    pub(crate) fn snapshot(&self) -> &crate::StateSnapshot { &self.values }

    fn record_postcheck_reads(&self, keys: std::collections::BTreeSet<aptos_types::state_store::state_key::StateKey>) -> Result<()> {
        self.reads.lock().map_err(|_| anyhow::anyhow!("poisoned read set"))?.extend(keys);
        Ok(())
    }
}

#[cfg(test)]
impl aptos_types::state_store::TStateView for AuthenticatedFullRecordingView {
    type Key = aptos_types::state_store::state_key::StateKey;
    fn next_version(&self) -> u64 { self.version + 1 }
    fn get_usage(&self) -> aptos_types::state_store::StateViewResult<aptos_types::state_store::state_storage_usage::StateStorageUsage> {
        Ok(aptos_types::state_store::state_storage_usage::StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &Self::Key) -> aptos_types::state_store::StateViewResult<aptos_types::state_store::state_slot::StateSlot> {
        self.reads.lock().map_err(|_| aptos_types::state_store::errors::StateViewError::Other("poisoned read set".into()))?.insert(key.clone());
        Ok(aptos_types::state_store::state_slot::StateSlot::from_db_get(
            self.values.get(key).cloned().map(|value| (self.version, value)),
        ))
    }
}

#[cfg(test)]
impl<'a> AuthenticatedParent<'a, AuthenticatedFullRecordingView> {
    /// Each requested absence is checked against the same complete owned snapshot.
    pub(crate) fn from_full_recording(
        state: &'a AuthenticatedFullRecordingView,
        absent_modules: Vec<move_core_types::language_storage::ModuleId>,
    ) -> Result<Self> {
        use aptos_types::state_store::state_key::StateKey;
        let mut present_modules = Vec::new();
        let mut module_metadata = Vec::new();
        for (key, value) in &state.values {
            if let Some(id) = crate::authenticated_state::strict_module_id(key)? {
                present_modules.push((id.clone(), *aptos_crypto::HashValue::sha3_256_of(value.bytes()).as_ref()));
                module_metadata.push((id, bcs::to_bytes(&value.metadata().clone().into_persistable())?));
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for id in &absent_modules {
            ensure!(seen.insert(id.clone()) && !state.values.contains_key(&StateKey::module_id(id)),
                "full parent module absence is duplicate or false");
        }
        Ok(Self { state, root: state.root, version: state.version, present_modules, absent_modules, module_metadata })
    }
}

/// Independently pinned laboratory config. This type is deliberately not
/// deserializable from a witness and does not establish production authority.
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
pub(crate) struct LabPinnedConfig {
    root: [u8; 32],
    version: u64,
    chain_id: u8,
    features: Vec<u8>,
    gas_v1: Option<Vec<u8>>,
    gas_v2: Vec<u8>,
    identity: VerifierIdentity,
    override_pins: move_vm_runtime::StrictOverridePins,
}

#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
impl LabPinnedConfig {
    /// Inputs must be independently fixed by the lab executable/harness.
    pub(crate) fn new(
        root: [u8; 32], version: u64, chain_id: u8, features: Vec<u8>,
        gas_v1: Option<Vec<u8>>, gas_v2: Vec<u8>,
        override_pins: move_vm_runtime::StrictOverridePins,
    ) -> Result<Self> {
        use aptos_types::on_chain_config::{FeatureFlag, Features, GasSchedule, GasScheduleV2};
        ensure!(chain_id != 0, "zero chain id is invalid");
        let fixed_features: Features = bcs::from_bytes(&features)?;
        ensure!(!fixed_features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
            "unsupported lab profile: delayed-field feature enabled");
        let fixed_gas: GasScheduleV2 = bcs::from_bytes(&gas_v2)?;
        ensure!(bcs::to_bytes(&fixed_features)? == features && bcs::to_bytes(&fixed_gas)? == gas_v2,
            "noncanonical pinned features or gas v2");
        if let Some(bytes) = &gas_v1 {
            let fixed: GasSchedule = bcs::from_bytes(bytes)?;
            ensure!(bcs::to_bytes(&fixed)? == *bytes, "noncanonical pinned gas v1");
        }
        let identity = VerifierIdentity::new(
            aptos_vm_environment::prod_configs::aptos_prod_verifier_config(fixed_gas.feature_version, &fixed_features),
            aptos_vm_environment::prod_configs::aptos_prod_deserializer_config(&fixed_features),
        );
        Ok(Self { root, version, chain_id, features, gas_v1, gas_v2, identity, override_pins })
    }
}

/// Authenticate exact fixed keys against the attempt's own view before VM work.
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
fn preflight_lab_config<S: StateView + Sync>(parent: &AuthenticatedParent<'_, S>, pins: &LabPinnedConfig) -> Result<()> {
    use aptos_types::{chain_id::ChainId, on_chain_config::{Features, GasSchedule, GasScheduleV2}, state_store::state_key::StateKey};
    ensure!(parent.root == pins.root && parent.version == pins.version, "lab parent pin mismatch");
    let get = |key: StateKey| -> Result<Option<Vec<u8>>> {
        Ok(parent.state.get_state_value(&key)?.map(|value| value.bytes().to_vec()))
    };
    let chain_bytes = get(StateKey::on_chain_config::<ChainId>()?)?
        .ok_or_else(|| anyhow::anyhow!("missing chain id"))?;
    let chain: ChainId = bcs::from_bytes(&chain_bytes)?;
    ensure!(bcs::to_bytes(&chain)? == chain_bytes && chain.id() == pins.chain_id, "chain pin mismatch");
    ensure!(get(StateKey::on_chain_config::<Features>()?)?.as_deref() == Some(pins.features.as_slice()), "features pin mismatch");
    ensure!(get(StateKey::on_chain_config::<GasSchedule>()?)?.as_deref() == pins.gas_v1.as_deref(), "gas v1 pin mismatch");
    ensure!(get(StateKey::on_chain_config::<GasScheduleV2>()?)?.as_deref() == Some(pins.gas_v2.as_slice()), "gas v2 pin mismatch");
    Ok(())
}

/// VM-derived laboratory output. This is not a settlement statement.
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
pub(crate) struct LabPublishOutput {
    pub(crate) outputs: Vec<TransactionOutput>,
    pub(crate) roots: Vec<aptos_crypto::HashValue>,
    pub(crate) post_version: u64,
}

/// A witness execution owns its fresh audit tracker. All later observations
/// and final witness closure must use this attempt, not the caller's view.
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
pub(crate) struct LabWitnessPublishOutput {
    pub(crate) execution: LabPublishOutput,
    pub(crate) witness: WitnessState,
}

/// Output checks below are not publish authority. They must only be called
/// after the sequential same-transaction evidence gate.
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
fn lab_protected_keys() -> Result<[aptos_types::state_store::state_key::StateKey; 5]> {
    use aptos_types::{
        on_chain_config::{CurrentTimeMicroseconds, Features, GasSchedule, GasScheduleV2},
        state_store::state_key::StateKey,
    };
    use move_core_types::account_address::AccountAddress;
    Ok([
        StateKey::on_chain_config::<Features>()?,
        StateKey::on_chain_config::<GasSchedule>()?,
        StateKey::on_chain_config::<GasScheduleV2>()?,
        StateKey::on_chain_config::<CurrentTimeMicroseconds>()?,
        StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?,
    ])
}

#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
fn check_lab_output_policy(
    before: &impl aptos_types::state_store::TStateView<Key = aptos_types::state_store::state_key::StateKey>,
    output: &TransactionOutput,
    protected: &[aptos_types::state_store::state_key::StateKey],
) -> Result<()> {
    for (key, _) in output.write_set().write_op_iter() {
        ensure!(!protected.contains(key), "lab profile, clock or deposit cursor write");
    }
    crate::wire::general_user_output::check_user_output(before, output, &[])
}

#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
fn validate_lab_publish_outputs(state: &WitnessState, outputs: &[TransactionOutput]) -> Result<Vec<aptos_crypto::HashValue>> {
    let protected = lab_protected_keys()?;
    let mut overlay = crate::authenticated_state::CumulativeOverlay::new(state);
    for output in outputs {
        check_lab_output_policy(&overlay, output, &protected)?;
        overlay.apply(output)?;
    }
    let roots = state.roots_after(outputs)?;
    ensure!(state.missing_keys()?.is_empty(), "state witness read was missing");
    Ok(roots)
}

/// Full parent version of the same per-output laboratory policy.
#[cfg(test)]
fn validate_full_lab_publish_outputs(state: &AuthenticatedFullRecordingView, outputs: &[TransactionOutput]) -> Result<Vec<aptos_crypto::HashValue>> {
    use aptos_types::{transaction::TransactionStatus, write_set::TransactionWrite};
    let protected = lab_protected_keys()?;
    let mut overlay = AuthenticatedFullRecordingView::new(state.values.clone(), state.version, state.root)?;
    let mut roots = Vec::with_capacity(outputs.len());
    for output in outputs {
        ensure!(matches!(output.status(), TransactionStatus::Keep(_)) && !output.has_new_epoch_event(), "unsupported output");
        check_lab_output_policy(&overlay, output, &protected)?;
        let mut seen = std::collections::BTreeSet::new();
        for (key, op) in output.write_set().write_op_iter() {
            ensure!(seen.insert(key.clone()), "duplicate write key");
            let exists = overlay.values.contains_key(key);
            ensure!((op.is_creation() && !exists) || ((op.is_modification() || op.is_deletion()) && exists),
                "write operation disagrees with full parent state");
        }
        crate::apply_outputs(&mut overlay.values, std::slice::from_ref(output));
        roots.push(crate::state_commitment(&overlay.values)?);
    }
    state.record_postcheck_reads(overlay.accessed_keys()?)?;
    Ok(roots)
}

/// A transaction checked by Ranvier at the qualification boundary.
/// Unlike the upstream checked type, this cannot be constructed from a signing
/// helper that accepts an unrelated public key.
pub(crate) struct CheckedForExecution(SignatureCheckedTransaction);

impl CheckedForExecution {
    pub(crate) fn check(transaction: SignedTransaction) -> Result<Self> {
        Ok(Self(transaction.check_signature()?))
    }
}

/// In-memory execution only. The execution mode selects the sequential and/or
/// Block-STM path. A parallel failure cannot silently fall back
/// to sequential execution (upstream treats such failures as fatal).
pub struct AptosExecutor {
    pool: Arc<rayon::ThreadPool>,
    config: BlockExecutorConfig,
    #[cfg(test)]
    vm_executions: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    txn_start_observer: Option<Arc<move_vm_runtime::ScopedTxnStartObserver>>,
}

impl AptosExecutor {
    /// Stable name for explicit backend selection by callers.
    pub const BACKEND: &'static str = "Aptos";

    pub fn new(settings: ExecutionSettings) -> Result<Self> {
        let workers = settings.concurrency_level;
        ensure!(
            (1..=num_cpus::get()).contains(&workers),
            "unsupported executor concurrency: {workers}"
        );
        #[cfg(not(target_os = "zkvm"))]
        let pool = Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()?,
        );
        #[cfg(target_os = "zkvm")]
        let pool = {
            use std::sync::OnceLock;
            ensure!(workers == 1, "zkVM execution requires one worker");
            static POOL: OnceLock<Result<Arc<rayon::ThreadPool>, String>> = OnceLock::new();
            POOL.get_or_init(|| {
                rayon::ThreadPoolBuilder::new()
                    .num_threads(1)
                    .use_current_thread()
                    .spawn_handler(|_| {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            "zkVM cannot spawn Rayon workers",
                        ))
                    })
                    .build()
                    .map(Arc::new)
                    .map_err(|error| error.to_string())
            })
            .as_ref()
            .map_err(|error| anyhow::anyhow!("zkVM Rayon pool: {error}"))?
            .clone()
        };
        let mut config =
            BlockExecutorConfig::new_maybe_block_limit(workers, Some(settings.max_gas_per_block));
        config.local.allow_fallback = false;
        Ok(Self {
            pool,
            config,
            #[cfg(test)]
            vm_executions: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            txn_start_observer: None,
        })
    }

    /// Install an execution-owned test observer; it does not affect admission.
    #[cfg(test)]
    pub(crate) fn with_test_txn_start_observer(
        mut self,
        observer: Arc<move_vm_runtime::ScopedTxnStartObserver>,
    ) -> Self {
        self.txn_start_observer = Some(observer);
        self
    }

    /// Local sparse qualification only: use the same upstream on-demand module
    /// loading as the zkVM candidate. Native production defaults are unchanged.
    /// Public so the native direct-read comparison test can drive the exact
    /// guest execution path without framework prefetch.
    pub fn new_local_sparse_qualification(settings: ExecutionSettings) -> Result<Self> {
        let mut executor = Self::new(settings)?;
        executor
            .config
            .local
            .module_cache_config
            .prefetch_framework_code = false;
        Ok(executor)
    }

    /// Verify signatures and execute a slice of user transactions. The parent
    /// state must remain unchanged throughout this call (and both calls when
    /// comparing modes). Raw outputs preserve writes, events and VM statuses.
    pub fn execute(
        &self,
        state: &(impl StateView + Sync),
        transactions: Vec<SignedTransaction>,
        mode: ranvier_core::Mode,
    ) -> Result<Vec<TransactionOutput>> {
        let count = u32::try_from(transactions.len())?;
        let verified = transactions
            .into_iter()
            .map(Transaction::UserTransaction)
            .map(SignatureVerifiedTransaction::from)
            .collect();
        self.execute_verified(state, verified, count, mode, ParentExecution::Cold)
    }

    /// Diagnostic execution under the explicit assumption that every
    /// authenticated parent module was verified under `verifier_config`.
    /// A root alone does not establish that assumption. General production
    /// activation requires the genesis and execution-spec binding described
    /// in `docs/design/VERIFY-ONCE.md`. Module and verifier-config writes in
    /// outputs are rejected until proven publishing is supported.
    #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
    pub fn execute_assuming_verified_parent(
        &self,
        state: &WitnessState,
        transactions: Vec<SignedTransaction>,
        mode: ranvier_core::Mode,
        verifier_config: VerifierIdentity,
    ) -> Result<Vec<TransactionOutput>> {
        let count = u32::try_from(transactions.len())?;
        let verified = transactions.into_iter()
            .map(Transaction::UserTransaction)
            .map(SignatureVerifiedTransaction::from)
            .collect();
        let assumption = AssumedVerifiedParentModules::new(
            verifier_config, state.authenticated_module_rows(),
        );
        let outputs = self.execute_verified(state, verified, count, mode, ParentExecution::Assumed(assumption))?;
        reject_module_and_verifier_config_writes(&outputs)?;
        Ok(outputs)
    }

    /// Reuse only transactions checked at the qualification boundary.
    pub(crate) fn execute_checked(
        &self,
        state: &(impl StateView + Sync),
        transactions: Vec<CheckedForExecution>,
        mode: ranvier_core::Mode,
    ) -> Result<Vec<TransactionOutput>> {
        let count = u32::try_from(transactions.len())?;
        let verified = transactions
            .into_iter()
            .map(|transaction| {
                SignatureVerifiedTransaction::Valid(Transaction::UserTransaction(
                    transaction.0.into_inner(),
                ))
            })
            .collect();
        self.execute_verified(state, verified, count, mode, ParentExecution::Cold)
    }

    /// Shared strict VM core. Its output is not yet an authorized lab result:
    /// callers must run the same complete per-output and root validation.
    #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
    fn execute_lab_publish_core<S: StateView + Sync>(
        &self,
        parent: &AuthenticatedParent<'_, S>,
        transactions: Vec<CheckedForExecution>,
        pins: &LabPinnedConfig,
    ) -> Result<Vec<TransactionOutput>> {
        ensure!(
            !self.config.local.module_cache_config.prefetch_framework_code,
            "strict parent execution requires on-demand module loading"
        );
        preflight_lab_config(parent, pins)?;
        let count = u32::try_from(transactions.len())?;
        ensure!(count > 0, "empty lab batch");
        #[cfg(test)]
        if let Some(observer) = &self.txn_start_observer {
            ensure!(
                observer.try_claim(),
                "transaction-start observer already used"
            );
        }
        let verified = transactions.into_iter()
            .map(|transaction| SignatureVerifiedTransaction::Valid(Transaction::UserTransaction(transaction.0.into_inner())))
            .collect();
        let assumption = AssumedVerifiedParentModules::new(pins.identity.clone(), parent.present_modules.clone())
            .with_authenticated_parent(parent.root, parent.absent_modules.clone(), parent.module_metadata.clone(), pins.override_pins)
            .require_matching_config()
            .reject_unqualified_modules();
        #[cfg(test)]
        let assumption = match &self.txn_start_observer {
            Some(observer) => assumption.with_test_txn_start_observer(Arc::clone(observer)),
            None => assumption,
        };
        let outputs = self.execute_verified(parent.state, verified, count, ranvier_core::Mode::SequentialOnly, ParentExecution::Assumed(assumption))?;
        ensure!(outputs.len() == usize::try_from(count)?, "VM output count mismatch");
        Ok(outputs)
    }

    /// Inactive laboratory seam for a root-pinned authenticated witness.
    /// Parent verification, fixed G and accepted-chain provenance remain
    /// independent assumptions. This does not establish supply/issuance rules,
    /// proof eligibility or production admission.
    #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
    pub(crate) fn execute_checked_assuming_verified_publishes(
        &self,
        parent: &AuthenticatedParent<'_, WitnessState>,
        transactions: Vec<CheckedForExecution>,
        pins: &LabPinnedConfig,
    ) -> Result<LabWitnessPublishOutput> {
        let witness = parent.state.fresh_execution();
        let attempt_parent = AuthenticatedParent {
            state: &witness,
            root: parent.root,
            version: parent.version,
            present_modules: parent.present_modules.clone(),
            absent_modules: parent.absent_modules.clone(),
            module_metadata: parent.module_metadata.clone(),
        };
        let outputs = self.execute_lab_publish_core(&attempt_parent, transactions, pins)?;
        let roots = validate_lab_publish_outputs(&witness, &outputs)?;
        let post_version = witness.version().checked_add(u64::try_from(outputs.len())?)
            .ok_or_else(|| anyhow::anyhow!("parent version overflow"))?;
        Ok(LabWitnessPublishOutput { execution: LabPublishOutput { outputs, roots, post_version }, witness })
    }

    /// Test-only full-state driver using the same strict VM and output policy.
    #[cfg(test)]
    pub(crate) fn execute_checked_full_assuming_verified_publishes(
        &self,
        parent: &AuthenticatedParent<'_, AuthenticatedFullRecordingView>,
        transactions: Vec<CheckedForExecution>,
        pins: &LabPinnedConfig,
    ) -> Result<LabPublishOutput> {
        let outputs = self.execute_lab_publish_core(parent, transactions, pins)?;
        let roots = validate_full_lab_publish_outputs(parent.state, &outputs)?;
        let post_version = parent.state.version.checked_add(u64::try_from(outputs.len())?)
            .ok_or_else(|| anyhow::anyhow!("parent version overflow"))?;
        Ok(LabPublishOutput { outputs, roots, post_version })
    }

    #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
    pub(crate) fn execute_checked_assuming_verified_parent(
        &self,
        state: &WitnessState,
        transactions: Vec<CheckedForExecution>,
        mode: ranvier_core::Mode,
        verifier_config: VerifierIdentity,
    ) -> Result<Vec<TransactionOutput>> {
        let count = u32::try_from(transactions.len())?;
        let verified = transactions.into_iter()
            .map(|transaction| SignatureVerifiedTransaction::Valid(Transaction::UserTransaction(transaction.0.into_inner())))
            .collect();
        let assumption = AssumedVerifiedParentModules::new(verifier_config, state.authenticated_module_rows())
            .require_matching_config();
        let outputs = self.execute_verified(state, verified, count, mode, ParentExecution::Assumed(assumption))?;
        reject_module_and_verifier_config_writes(&outputs)?;
        Ok(outputs)
    }

    fn execute_verified(
        &self,
        state: &(impl StateView + Sync),
        verified: Vec<SignatureVerifiedTransaction>,
        count: u32,
        mode: ranvier_core::Mode,
        assumption: ParentExecution,
    ) -> Result<Vec<TransactionOutput>> {
        #[cfg(test)]
        self.vm_executions.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let info = (0..count)
            .map(|transaction_index| {
                AuxiliaryInfo::new(PersistedAuxiliaryInfo::V1 { transaction_index }, None)
            })
            .collect();
        let block = DefaultTxnProvider::new(verified, info);
        let parallelism = self.pool.current_num_threads();
        if mode != ranvier_core::Mode::SequentialOnly {
            ensure!(
                parallelism > 1,
                "parallel execution requires at least two workers"
            );
        }
        match mode {
            ranvier_core::Mode::SequentialOnly => self.run(state, &block, 1, assumption),
            ranvier_core::Mode::ParallelOnly => self.run(state, &block, parallelism, assumption),
            ranvier_core::Mode::BothComparison => {
                let sequential = self.run(state, &block, 1, assumption.clone())?;
                let parallel = self.run(state, &block, parallelism, assumption)?;
                ensure!(
                    sequential.len() == parallel.len(),
                    "Aptos output count diverged"
                );
                if let Some(index) = sequential.iter().zip(&parallel).position(|(a, b)| a != b) {
                    anyhow::bail!("Aptos execution diverged at transaction {index}");
                }
                Ok(sequential)
            }
        }
    }

    fn run(
        &self,
        state: &(impl StateView + Sync),
        block: &DefaultTxnProvider<SignatureVerifiedTransaction, AuxiliaryInfo>,
        workers: usize,
        assumption: ParentExecution,
    ) -> Result<Vec<TransactionOutput>> {
        let mut config = self.config.clone();
        config.local.concurrency_level = workers;
        let manager = match assumption {
            ParentExecution::Cold => AptosModuleCacheManager::new(),
            #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
            ParentExecution::Assumed(qualification) => AptosModuleCacheManager::new_assuming_verified_parent(qualification),
        };
        let output = AptosVMBlockExecutorWrapper::execute_block_on_thread_pool::<
            _,
            NoOpTransactionCommitHook<VMStatus>,
            _,
        >(
            Arc::clone(&self.pool),
            block,
            state,
            &manager,
            config,
            TransactionSliceMetadata::unknown(),
            None,
        )?;
        Ok(output.into_transaction_outputs_forced())
    }
}

#[cfg(test)]
mod assumed_parent_output_tests {
    use super::*;
    use aptos_types::{
        on_chain_config::{Features, GasSchedule, GasScheduleV2},
        state_store::state_key::StateKey,
        write_set::{WriteOp, WriteSetMut},
    };
    use move_core_types::{account_address::AccountAddress, identifier::Identifier};

    fn write(key: StateKey, value: u8) -> TransactionOutput {
        TransactionOutput::new_success_with_write_set(
            WriteSetMut::new(vec![(key, WriteOp::legacy_modification(vec![value].into()))])
                .freeze().unwrap(),
        )
    }

    #[test]
    fn authenticated_parent_requires_independent_root_and_version_pin() {
        let root = aptos_crypto::HashValue::from_hex("093ca30c7397760039de7f22b83946b4273a4684578219bf7d54eae3ed7ca9cc").unwrap();
        let witness = WitnessState::new(root, 7, include_bytes!("../fixtures/chain184-batch-warm/witness.bcs")).unwrap();
        assert!(AuthenticatedParent::from_witness(&witness, *root.as_ref(), 7).is_ok());
        assert!(AuthenticatedParent::from_witness(&witness, [0; 32], 7).is_err());
        assert!(AuthenticatedParent::from_witness(&witness, *root.as_ref(), 8).is_err());

        let id: move_core_types::language_storage::ModuleId = "0x10::present".parse().unwrap();
        let key = StateKey::module_id(&id);
        let mut values = crate::StateSnapshot::new();
        values.insert(key, aptos_types::state_store::state_value::StateValue::new_legacy(vec![1].into()));
        let full_root = *crate::state_commitment(&values).unwrap().as_ref();
        assert!(AuthenticatedFullRecordingView::new(values.clone(), 0, [0; 32]).is_err());
        let full = AuthenticatedFullRecordingView::new(values, 0, full_root).unwrap();
        assert!(AuthenticatedParent::from_full_recording(&full, vec![id]).is_err());
        let absent: move_core_types::language_storage::ModuleId = "0x10::absent".parse().unwrap();
        assert!(AuthenticatedParent::from_full_recording(&full, vec![absent.clone()]).is_ok());
        assert!(AuthenticatedParent::from_full_recording(&full, vec![absent.clone(), absent]).is_err());
    }

    #[test]
    fn lab_output_policy_rejects_reserved_config_clock_cursor_and_raw_keys() {
        use aptos_types::on_chain_config::CurrentTimeMicroseconds;
        use move_core_types::language_storage::ModuleId;
        let root = aptos_crypto::HashValue::from_hex("093ca30c7397760039de7f22b83946b4273a4684578219bf7d54eae3ed7ca9cc").unwrap();
        let witness = WitnessState::new(root, 7, include_bytes!("../fixtures/chain184-batch-warm/witness.bcs")).unwrap();
        let cursor = StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse().unwrap()).unwrap();
        let clock = StateKey::on_chain_config::<CurrentTimeMicroseconds>().unwrap();
        let features = StateKey::on_chain_config::<Features>().unwrap();
        let gas_v1 = StateKey::on_chain_config::<GasSchedule>().unwrap();
        let gas_v2 = StateKey::on_chain_config::<GasScheduleV2>().unwrap();
        let reserved = ["0x0::m", "0xf::m", "0xa11ce::m"]
            .map(|id| StateKey::module_id(&id.parse::<ModuleId>().unwrap()));
        for key in [features, gas_v1, gas_v2, clock, cursor, StateKey::raw(b"unsupported")]
            .into_iter().chain(reserved)
        {
            assert!(validate_lab_publish_outputs(&witness, &[write(key, 1)]).is_err());
        }
        let empty = TransactionOutput::new_success_with_write_set(WriteSetMut::new(vec![]).freeze().unwrap());
        assert_eq!(validate_lab_publish_outputs(&witness, &[empty]).unwrap(), vec![root]);
    }

    #[test]
    fn rejects_intermediate_module_and_config_writes_even_if_restored() {
        let module_name = Identifier::new("example").unwrap();
        let module = StateKey::module(&AccountAddress::ONE, module_name.as_ident_str());
        let features = StateKey::on_chain_config::<Features>().unwrap();
        let gas_v1 = StateKey::on_chain_config::<GasSchedule>().unwrap();
        let gas = StateKey::on_chain_config::<GasScheduleV2>().unwrap();
        for key in [module, features, gas_v1, gas] {
            let outputs = [write(key.clone(), 1), write(key, 0)];
            assert!(reject_module_and_verifier_config_writes(&outputs).is_err());
        }
        let ordinary = [write(StateKey::raw(b"ordinary"), 1)];
        assert!(reject_module_and_verifier_config_writes(&ordinary).is_ok());
    }

    // Opt-in: the local-test MRB is generated separately from pinned sources.
    // This is not a hermetic CI test and does not establish production authority.
    #[test]
    #[ignore = "requires pinned local-test bundle and a new scratch directory"]
    fn regenerate_reserved_profile_from_pinned_bundle() {
        use aptos_crypto::HashValue;
        use std::{fs, path::PathBuf};
        let bundle = PathBuf::from(
            std::env::var_os("RANVIER_LOCAL_TEST_BUNDLE").expect("set test bundle path"),
        );
        let scratch = PathBuf::from(
            std::env::var_os("RANVIER_DIAGNOSTIC_SCRATCH").expect("set new scratch path"),
        );
        fs::create_dir(&scratch).expect("scratch must be new");
        let package = scratch.join("package");
        let output = scratch.join("output");
        crate::test_reserved_profile_generator::generate(&bundle, &package, &output).unwrap();
        for (name, expected) in [
            (
                "genesis.bcs",
                "0f7beed923891a5617891e2dfc4a0d3bc829a98906da7e6b8adbeb720474c253",
            ),
            (
                "parent.bcs",
                "9e3c3b2c25830d42e69be28ae9319f667e80422a332e511c2bf2dea9f2512749",
            ),
            (
                "funding.bcs",
                "8a3e028853a30766f9cd3c32c66c74eb94303361b27320795c27abfd590e127d",
            ),
            (
                "control.bcs",
                "a3fd2115e2686421ec6961a1c86afc8bb5a209707b8f1743e8951698af6351ab",
            ),
            (
                "control-outputs.bcs",
                "7726a16bd2fc91ea4ec4fa753f0f85ae944635eb6a3849a26bafde8f4ddcc35d",
            ),
            (
                "publish.bcs",
                "92641817088787741b88b4294e188977070e9ce89d846e9fcc1a43d56bcc779b",
            ),
            (
                "raw-outputs.bcs",
                "541c22e578f48ab41bd442df64b81a297f58e8d5462b2dba92f92d66350e1682",
            ),
        ] {
            let bytes = fs::read(output.join(name)).unwrap();
            assert_eq!(
                format!("{:x}", HashValue::sha3_256_of(&bytes)),
                expected,
                "{name}"
            );
        }
        reserved_profile_strict_gate_diagnostic(&output);
    }

    // Test-only profile pins are local diagnostic observations, not production authority.
    fn reserved_profile_strict_gate_diagnostic(output: &std::path::Path) {
        use aptos_crypto::{ed25519::Ed25519PrivateKey, PrivateKey};
        use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
        use aptos_types::{
            account_config::AccountResource,
            on_chain_config::FeatureFlag,
            state_store::TStateView,
            transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
        };
        use aptos_vm_environment::environment::AptosEnvironment;
        use move_core_types::vm_status::StatusCode;
        use move_vm_runtime::WithRuntimeEnvironment;
        use std::{collections::BTreeSet, fs};
        #[derive(serde::Deserialize)]
        struct Parent {
            tag: [u8; 8],
            version: u64,
            values: crate::StateSnapshot,
        }
        let bytes = fs::read(output.join("parent.bcs")).unwrap();
        let parent: Parent = bcs::from_bytes(&bytes).unwrap();
        assert_eq!(parent.tag, *b"RVAPAR01");
        assert_eq!(parent.version, 1);
        assert_eq!(
            crate::wire::encode_parent(parent.version, parent.values.clone()).unwrap(),
            bytes
        );
        let root = aptos_crypto::HashValue::from_hex(
            "6b95c95fcdb75e0ec8e11b4d95992d4f4981ec32d5075dde098775a45a5c0994",
        )
        .unwrap();
        assert_eq!(crate::state_commitment(&parent.values).unwrap(), root);
        let full_root = *root.as_ref();
        let state = InMemoryStateStore::new_with_state_values(parent.values.clone());
        assert_eq!(state.get_chain_id().unwrap().id(), 79);
        let feature_key = StateKey::on_chain_config::<Features>().unwrap();
        let gas1_key = StateKey::on_chain_config::<GasSchedule>().unwrap();
        let gas2_key = StateKey::on_chain_config::<GasScheduleV2>().unwrap();
        let value = |key: &StateKey| parent.values.get(key).map(|v| v.bytes().to_vec());
        let feature_bytes = value(&feature_key).unwrap();
        assert_eq!(
            format!("{:x}", aptos_crypto::HashValue::sha3_256_of(&feature_bytes)),
            "20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316"
        );
        assert!(
            value(&gas1_key).is_none(),
            "gas v1 presence differs from independent pin"
        );
        let gas_v2 = value(&gas2_key).unwrap();
        assert_eq!(
            format!("{:x}", aptos_crypto::HashValue::sha3_256_of(&gas_v2)),
            "55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc"
        );
        let features: Features = bcs::from_bytes(&feature_bytes).unwrap();
        assert!(!features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS));
        assert!(features.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET));
        let env = AptosEnvironment::new_with_delayed_field_optimization_enabled(&state);
        assert!(!env.vm_config().delayed_field_optimization_enabled);
        let overrides = move_vm_runtime::StrictOverridePins {
            enable_enum_option: env.vm_config().enable_enum_option,
            enable_framework_for_option: env.vm_config().enable_framework_for_option,
            option_builtin_hash: move_vm_types::sha3_256(
                &env.runtime_environment().get_option_module_bytes(),
            ),
            mem_builtin_hash: move_vm_types::sha3_256(
                &env.runtime_environment().get_mem_module_bytes(),
            ),
        };
        assert!(overrides.enable_enum_option && overrides.enable_framework_for_option);
        assert_eq!(
            format!(
                "{:x}",
                aptos_crypto::HashValue::new(overrides.option_builtin_hash)
            ),
            "4ce5980ecbbb1c3e6e791609dac6d37f4cca1dbe2d9a1b00b517dcd095a12aae"
        );
        assert_eq!(
            format!(
                "{:x}",
                aptos_crypto::HashValue::new(overrides.mem_builtin_hash)
            ),
            "2bfb709b92928d7749b65e6f62e2203f51599bb51fdc97340907d9c3a18be2ea"
        );
        let pins =
            LabPinnedConfig::new(full_root, 1, 79, feature_bytes, None, gas_v2, overrides).unwrap();
        let publish: SignedTransaction =
            bcs::from_bytes(&fs::read(output.join("publish.bcs")).unwrap()).unwrap();
        let expected: Vec<TransactionOutput> =
            bcs::from_bytes(&fs::read(output.join("raw-outputs.bcs")).unwrap()).unwrap();
        let key = Ed25519PrivateKey::try_from(&[157u8; 32][..]).unwrap();
        let pubkey = key.public_key();
        let sponsor = Account::with_keypair(key, pubkey);
        assert_eq!(sponsor.auth_key(), sponsor.address().to_vec());
        assert!(
            !sponsor.address().is_special() && *sponsor.address() != "0xa11ce".parse().unwrap()
        );
        let account = state
            .get_resource::<AccountResource>(*sponsor.address())
            .unwrap()
            .unwrap();
        assert_eq!(account.authentication_key(), sponsor.auth_key());
        assert_eq!(account.sequence_number(), 1);
        let sentinel = sponsor
            .transaction()
            .sequence_number(1)
            .chain_id(state.get_chain_id().unwrap())
            .gas_unit_price(100)
            .max_gas_amount(2_000_000)
            .entry_function(EntryFunction::new(
                "0x1::aptos_account".parse().unwrap(),
                Identifier::new("transfer_coins").unwrap(),
                vec!["0x1::tao_coin::TaoCoin".parse().unwrap()],
                vec![
                    bcs::to_bytes(sponsor.address()).unwrap(),
                    bcs::to_bytes(&1u64).unwrap(),
                ],
            ))
            .sign();
        sentinel.verify_signature().unwrap();
        assert_eq!(
            format!(
                "{:x}",
                aptos_crypto::HashValue::sha3_256_of(&bcs::to_bytes(&sentinel).unwrap())
            ),
            "f56e9af0a24fb5477d8060ff1ea9f1137a83fb050d4315bfa821418d42dd9023"
        );
        let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
            concurrency_level: 1,
            max_gas_per_block: 8_000_000,
        })
        .unwrap();
        let cold =
            AuthenticatedFullRecordingView::new(parent.values.clone(), 1, full_root).unwrap();
        let raw = executor
            .execute(
                &cold,
                vec![publish.clone(), sentinel.clone()],
                ranvier_core::Mode::SequentialOnly,
            )
            .unwrap();
        assert_eq!(raw[0], expected[0]);
        assert_eq!(
            raw[1].status(),
            &TransactionStatus::Keep(ExecutionStatus::Success)
        );
        let mut keys = cold.accessed_keys().unwrap();
        for out in &raw {
            keys.extend(out.write_set().write_op_iter().map(|(key, _)| key.clone()));
        }
        let mut absent = BTreeSet::new();
        for key in keys {
            if !parent.values.contains_key(&key) {
                if let Some(id) = crate::authenticated_state::strict_module_id(&key).unwrap() {
                    absent.insert(id);
                }
            }
        }
        let strict =
            AuthenticatedFullRecordingView::new(parent.values.clone(), 1, full_root).unwrap();
        let authenticated =
            AuthenticatedParent::from_full_recording(&strict, absent.into_iter().collect())
                .unwrap();
        let checked = vec![publish.clone(), sentinel.clone()]
            .into_iter()
            .map(CheckedForExecution::check)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let reserved_starts = Arc::new(move_vm_runtime::ScopedTxnStartObserver::new());
        let reserved_executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
            concurrency_level: 1,
            max_gas_per_block: 8_000_000,
        })
        .unwrap()
        .with_test_txn_start_observer(Arc::clone(&reserved_starts));
        let err = match reserved_executor.execute_checked_full_assuming_verified_publishes(
            &authenticated,
            checked,
            &pins,
        ) {
            Err(err) => err,
            Ok(_) => panic!("reserved publish unexpectedly passed strict gate"),
        };
        match err.downcast_ref::<VMStatus>() {
            Some(VMStatus::Error {
                status_code,
                sub_status: None,
                message: Some(message),
            }) => {
                assert_eq!(
                    *status_code,
                    StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR
                );
                assert!(
                    message.contains("module write targets a reserved address"),
                    "{message}"
                );
            }
            _ => panic!("unexpected strict gate error: {err:?}"),
        }
        // The observer covers scoped dispatch, not hypothetical work before
        // attachment. The high-level counter and source ordering are separate
        // checks; neither alone proves production scheduling behavior.
        assert_eq!(
            reserved_executor
                .vm_executions
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(
            reserved_starts.starts(),
            vec![0],
            "reserved failure must precede transaction N+1"
        );
        assert_eq!(crate::state_commitment(strict.snapshot()).unwrap(), root);
        let after = executor
            .execute(&strict, vec![sentinel], ranvier_core::Mode::SequentialOnly)
            .unwrap();
        assert_eq!(
            after[0].status(),
            &TransactionStatus::Keep(ExecutionStatus::Success)
        );
        // Same signed package-publish shape, metadata and module bytecode as
        // the reserved case, relocated only to the genuine sponsor address.
        // The second signed transaction calls its public function via a Move
        // script because the original function is public but not an entry.
        use aptos_types::transaction::{Script, TransactionPayload};
        use move_binary_format::file_format::{basic_test_script, Bytecode, FunctionHandleIndex};
        let entry = match publish.payload() {
            TransactionPayload::EntryFunction(entry) => entry,
            _ => panic!("unexpected publish payload"),
        };
        let mut modules: Vec<Vec<u8>> = bcs::from_bytes(&entry.args()[1]).unwrap();
        assert_eq!(modules.len(), 1);
        let mut module = move_binary_format::CompiledModule::deserialize(&modules[0]).unwrap();
        let self_handle = module.module_handles[module.self_module_handle_idx.0 as usize].clone();
        module.address_identifiers[self_handle.address.0 as usize] = *sponsor.address();
        let positive_id = module.self_id();
        assert_eq!(*positive_id.address(), *sponsor.address());
        let positive_key = StateKey::module_id(&positive_id);
        assert!(
            !parent.values.contains_key(&positive_key),
            "positive module must be absent at the parent"
        );
        let function_index = module
            .function_handles
            .iter()
            .position(|handle| module.identifiers[handle.name.0 as usize].as_str() == "value")
            .expect("missing public value function");
        let value_handle = &module.function_handles[function_index];
        assert_eq!(value_handle.module, module.self_module_handle_idx);
        assert!(module.signatures[value_handle.parameters.0 as usize]
            .0
            .is_empty());
        assert_eq!(
            module.signatures[value_handle.return_.0 as usize].0,
            vec![move_binary_format::file_format::SignatureToken::U64]
        );
        let mut module_bytes = Vec::new();
        module.serialize(&mut module_bytes).unwrap();
        modules[0] = module_bytes;
        let positive_publish = sponsor
            .transaction()
            .sequence_number(1)
            .chain_id(state.get_chain_id().unwrap())
            .gas_unit_price(100)
            .max_gas_amount(2_000_000)
            .entry_function(EntryFunction::new(
                "0x1::code".parse().unwrap(),
                Identifier::new("publish_package_txn").unwrap(),
                vec![],
                vec![entry.args()[0].clone(), bcs::to_bytes(&modules).unwrap()],
            ))
            .sign();
        let mut script = basic_test_script();
        script.version = module.version;
        script.module_handles = module.module_handles.clone();
        script.function_handles = module.function_handles.clone();
        script.signatures = module.signatures.clone();
        script.identifiers = module.identifiers.clone();
        script.address_identifiers = module.address_identifiers.clone();
        script.parameters = module.function_handles[function_index].parameters;
        script.code.locals = script.parameters;
        script.code.code = vec![
            Bytecode::Call(FunctionHandleIndex(function_index as u16)),
            Bytecode::Pop,
            Bytecode::Ret,
        ];
        let mut script_bytes = Vec::new();
        script.serialize(&mut script_bytes).unwrap();
        let call = sponsor
            .transaction()
            .sequence_number(2)
            .chain_id(state.get_chain_id().unwrap())
            .gas_unit_price(100)
            .max_gas_amount(2_000_000)
            .script(Script::new(script_bytes, vec![], vec![]))
            .sign();
        positive_publish.verify_signature().unwrap();
        call.verify_signature().unwrap();
        let positive_cold =
            AuthenticatedFullRecordingView::new(parent.values.clone(), 1, full_root).unwrap();
        let positive_raw = executor
            .execute(
                &positive_cold,
                vec![positive_publish.clone(), call.clone()],
                ranvier_core::Mode::SequentialOnly,
            )
            .unwrap();
        assert_eq!(positive_raw.len(), 2);
        assert!(positive_raw
            .iter()
            .all(|out| out.status() == &TransactionStatus::Keep(ExecutionStatus::Success)));
        use aptos_types::write_set::TransactionWrite;
        let writes: Vec<_> = positive_raw[0]
            .write_set()
            .write_op_iter()
            .filter(|(key, _)| *key == &positive_key)
            .collect();
        assert_eq!(
            writes.len(),
            1,
            "positive publish must write the exact module key"
        );
        assert!(
            writes[0].1.is_creation(),
            "positive module write must be a creation"
        );
        assert_eq!(
            writes[0].1.bytes().unwrap().as_ref(),
            modules[0].as_slice(),
            "positive module bytes differ"
        );
        let mut positive_keys = positive_cold.accessed_keys().unwrap();
        for out in &positive_raw {
            positive_keys.extend(out.write_set().write_op_iter().map(|(key, _)| key.clone()));
        }
        let mut positive_absent = BTreeSet::new();
        for key in positive_keys {
            if !parent.values.contains_key(&key) {
                if let Some(id) = crate::authenticated_state::strict_module_id(&key).unwrap() {
                    positive_absent.insert(id);
                }
            }
        }
        let mut cold_state = parent.values.clone();
        let mut cold_roots = Vec::new();
        for out in &positive_raw {
            crate::apply_outputs(&mut cold_state, std::slice::from_ref(out));
            cold_roots.push(crate::state_commitment(&cold_state).unwrap());
        }
        let positive_view =
            AuthenticatedFullRecordingView::new(parent.values, 1, full_root).unwrap();
        let positive_parent = AuthenticatedParent::from_full_recording(
            &positive_view,
            positive_absent.into_iter().collect(),
        )
        .unwrap();
        let checked = vec![positive_publish, call]
            .into_iter()
            .map(CheckedForExecution::check)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let positive_starts = Arc::new(move_vm_runtime::ScopedTxnStartObserver::new());
        let positive_executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
            concurrency_level: 1,
            max_gas_per_block: 8_000_000,
        })
        .unwrap()
        .with_test_txn_start_observer(Arc::clone(&positive_starts));
        let positive = positive_executor
            .execute_checked_full_assuming_verified_publishes(&positive_parent, checked, &pins)
            .unwrap();
        assert_eq!(
            positive_executor
                .vm_executions
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(positive_starts.starts(), vec![0, 1]);
        assert_eq!(positive.outputs, positive_raw);
        assert_eq!(positive.roots, cold_roots);
        assert_eq!(positive.post_version, 3);
    }

    #[test]
    fn scoped_real_publish_call_upgrade_and_aborted_publish() {
        use aptos_framework::natives::code::{ModuleMetadata, PackageMetadata, UpgradePolicy};
        use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
        use aptos_types::transaction::{EntryFunction, ExecutionStatus, TransactionStatus};
        use aptos_vm_environment::environment::AptosEnvironment;
        use move_binary_format::file_format::{
            basic_test_module, Bytecode, CodeUnit, FunctionDefinition, FunctionHandle,
            FunctionHandleIndex, IdentifierIndex, ModuleHandleIndex, Signature, SignatureIndex,
            SignatureToken, Visibility,
        };
        use move_core_types::language_storage::ModuleId;
        use move_vm_runtime::WithRuntimeEnvironment;

        let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let state = InMemoryStateStore::from_head_genesis();
        // This is a new local no-delayed profile, fixed before any setup. Keep
        // all other feature bits and state-value metadata unchanged.
        use aptos_types::{on_chain_config::FeatureFlag, state_store::TStateView};
        let feature_key = StateKey::on_chain_config::<Features>().unwrap();
        let mut feature_value = state.get_state_value(&feature_key).unwrap().unwrap();
        let mut features: Features = bcs::from_bytes(feature_value.bytes()).unwrap();
        assert!(features.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET));
        features.disable(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
        assert!(features.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET));
        feature_value.set_bytes(bcs::to_bytes(&features).unwrap().into());
        state.set_state_value(feature_key, feature_value).unwrap();
        let sender = Account::new();
        state.store_and_fund_account(sender.clone(), 1_000_000_000, 0).unwrap();
        let environment = AptosEnvironment::new_with_delayed_field_optimization_enabled(&state);
        assert!(!environment.vm_config().delayed_field_optimization_enabled);
        let identity = VerifierIdentity::new(
            environment.vm_config().verifier_config.clone(),
            environment.vm_config().deserializer_config.clone(),
        );
        let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
            concurrency_level: 1,
            max_gas_per_block: 8_000_000,
        }).unwrap();

        let module = |name: &str, abort_init: bool, upgraded: bool| {
            let mut module = basic_test_module();
            module.address_identifiers[0] = *sender.address();
            module.identifiers[0] = Identifier::new(name).unwrap();
            module.function_defs[0].visibility = Visibility::Public;
            module.function_defs[0].is_entry = true;
            if upgraded {
                module.function_defs[0].code.as_mut().unwrap().code =
                    vec![Bytecode::LdU64(9), Bytecode::Pop, Bytecode::Ret];
            }
            if abort_init {
                let init_name = IdentifierIndex(module.identifiers.len() as u16);
                module.identifiers.push(Identifier::new("init_module").unwrap());
                let params = SignatureIndex(module.signatures.len() as u16);
                module.signatures.push(Signature(vec![SignatureToken::Reference(Box::new(SignatureToken::Signer))]));
                let handle = FunctionHandleIndex(module.function_handles.len() as u16);
                module.function_handles.push(FunctionHandle {
                    module: ModuleHandleIndex(0), name: init_name, parameters: params,
                    return_: SignatureIndex(0), type_parameters: vec![], access_specifiers: None,
                    attributes: vec![],
                });
                module.function_defs.push(FunctionDefinition {
                    function: handle, visibility: Visibility::Private, is_entry: false,
                    acquires_global_resources: vec![],
                    code: Some(CodeUnit { locals: SignatureIndex(0), code: vec![Bytecode::LdU64(73), Bytecode::Abort] }),
                });
            }
            let mut bytes = Vec::new();
            module.serialize(&mut bytes).unwrap();
            bytes
        };
        let publish = |seq: u64, name: &str, bytes: Vec<u8>| {
            let metadata = PackageMetadata {
                name: name.into(), upgrade_policy: UpgradePolicy::compat(), upgrade_number: 0,
                source_digest: String::new(), manifest: vec![],
                modules: vec![ModuleMetadata { name: name.into(), source: vec![], source_map: vec![], extension: None }],
                deps: vec![], extension: None,
            };
            let entry = EntryFunction::new(
                "0x1::code".parse().unwrap(), Identifier::new("publish_package_txn").unwrap(),
                vec![], vec![bcs::to_bytes(&bcs::to_bytes(&metadata).unwrap()).unwrap(), bcs::to_bytes(&vec![bytes]).unwrap()],
            );
            sender.transaction().sequence_number(seq).gas_unit_price(100).max_gas_amount(2_000_000).entry_function(entry).sign()
        };
        let call = |seq: u64, name: &str| {
            let entry = EntryFunction::new(
                ModuleId::new(*sender.address(), Identifier::new(name).unwrap()),
                Identifier::new("foo").unwrap(), vec![], vec![],
            );
            sender.transaction().sequence_number(seq).gas_unit_price(100).max_gas_amount(2_000_000).entry_function(entry).sign()
        };
        let original = module("scoped_fixture", false, false);
        let upgrade = module("scoped_fixture", false, true);
        let original_hash = move_vm_types::sha3_256(&original);
        let upgrade_hash = move_vm_types::sha3_256(&upgrade);
        let txns = vec![publish(0, "scoped_fixture", original), call(1, "scoped_fixture"), publish(2, "scoped_fixture", upgrade), call(3, "scoped_fixture")];
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let _ = move_vm_runtime::take_verified_module_cache_misses();
        let cold = executor.execute(&state, txns.clone(), ranvier_core::Mode::SequentialOnly).unwrap();
        let cold_misses = move_vm_runtime::take_verified_module_cache_misses();
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let verified = txns.iter().cloned().map(Transaction::UserTransaction).map(SignatureVerifiedTransaction::from).collect();
        let original_id = ModuleId::new(*sender.address(), Identifier::new("scoped_fixture").unwrap());
        let positive_observer = Arc::new(move_vm_runtime::ScopedModuleObserver::new(original_id.clone(), original_hash));
        let assumed = AssumedVerifiedParentModules::new(identity.clone(), []).with_test_observer(Arc::clone(&positive_observer));
        let warm = executor.execute_verified(&state, verified, 4, ranvier_core::Mode::SequentialOnly, ParentExecution::Assumed(assumed)).unwrap();
        let warm_misses = move_vm_runtime::take_verified_module_cache_misses();
        assert_eq!(warm, cold);
        assert_eq!(positive_observer.observations(), vec![(0, true), (1, true), (2, false), (3, false)]);
        assert!(warm.iter().all(|output| output.status() == &TransactionStatus::Keep(ExecutionStatus::Success)), "{warm:?}");
        assert!(warm_misses.contains(&original_hash) && warm_misses.contains(&upgrade_hash));
        for hash in [original_hash, upgrade_hash] {
            assert!(warm_misses.iter().filter(|miss| **miss == hash).count()
                < cold_misses.iter().filter(|miss| **miss == hash).count(), "hash={hash:?}, warm={warm_misses:?}, cold={cold_misses:?}");
        }
        // Exercise the same strict scoped core on an owned full-parent view.
        // Its root is a local consistency pin, not accepted-chain authority.
        let snapshot = state.to_btree_map();
        let full_root = *crate::state_commitment(&snapshot).unwrap().as_ref();
        let cold_full_view = AuthenticatedFullRecordingView::new(snapshot.clone(), 0, full_root).unwrap();
        let strict_full_view = AuthenticatedFullRecordingView::new(snapshot, 0, full_root).unwrap();
        let pins = move_vm_runtime::StrictOverridePins {
            enable_enum_option: environment.vm_config().enable_enum_option,
            enable_framework_for_option: environment.vm_config().enable_framework_for_option,
            option_builtin_hash: move_vm_types::sha3_256(&environment.runtime_environment().get_option_module_bytes()),
            mem_builtin_hash: move_vm_types::sha3_256(&environment.runtime_environment().get_mem_module_bytes()),
        };
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let cold_full = executor.execute(&cold_full_view, txns.clone(), ranvier_core::Mode::SequentialOnly).unwrap();
        let mut absences = std::collections::BTreeSet::from([original_id.clone()]);
        for key in cold_full_view.accessed_keys().unwrap() {
            if !cold_full_view.values.contains_key(&key) {
                if let Some(id) = crate::authenticated_state::strict_module_id(&key).unwrap() {
                    absences.insert(id);
                }
            }
        }
        let full_parent = AuthenticatedParent::from_full_recording(&strict_full_view, absences.into_iter().collect()).unwrap();
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let strict_observer = Arc::new(move_vm_runtime::ScopedModuleObserver::new(original_id.clone(), original_hash));
        let qualification = AssumedVerifiedParentModules::new(identity.clone(), full_parent.present_modules.clone())
            .with_authenticated_parent(full_parent.root, full_parent.absent_modules.clone(), full_parent.module_metadata.clone(), pins)
            .require_matching_config().reject_unqualified_modules().with_test_observer(Arc::clone(&strict_observer));
        let verified = txns.iter().cloned().map(Transaction::UserTransaction).map(SignatureVerifiedTransaction::from).collect();
        let strict = executor.execute_verified(&strict_full_view, verified, 4, ranvier_core::Mode::SequentialOnly, ParentExecution::Assumed(qualification)).unwrap();
        assert_eq!(strict, cold_full);
        assert_eq!(strict_observer.observations(), vec![(0, true), (1, true), (2, false), (3, false)]);
        assert!(strict.iter().all(|output| output.status() == &TransactionStatus::Keep(ExecutionStatus::Success)), "{strict:?}");
        assert!(!strict_full_view.accessed_keys().unwrap().is_empty());
        let mut expected_state = cold_full_view.values.clone();
        let mut strict_state = strict_full_view.values.clone();
        for (expected, actual) in cold_full.iter().zip(&strict) {
            crate::apply_outputs(&mut expected_state, std::slice::from_ref(expected));
            crate::apply_outputs(&mut strict_state, std::slice::from_ref(actual));
            assert_eq!(crate::state_commitment(&expected_state).unwrap(), crate::state_commitment(&strict_state).unwrap());
        }
        // Exercise the actual lab seams against the same full parent and an
        // independently opened sparse witness. This remains local evidence,
        // not a trusted genesis or settlement statement.
        let lab_full_view = AuthenticatedFullRecordingView::new(
            strict_full_view.snapshot().clone(), 0, full_root,
        ).unwrap();
        let lab_full_parent = AuthenticatedParent::from_full_recording(
            &lab_full_view, full_parent.absent_modules.clone(),
        ).unwrap();
        // Fixture values are fixed from the separately root-checked full parent;
        // production callers must obtain their pins from trusted spec, not input.
        let fixed = |key: StateKey| lab_full_view.snapshot().get(&key).map(|value| value.bytes().to_vec());
        let lab_pins = LabPinnedConfig::new(
            full_root, 0, aptos_types::chain_id::ChainId::test().id(),
            fixed(StateKey::on_chain_config::<Features>().unwrap()).unwrap(),
            fixed(StateKey::on_chain_config::<GasSchedule>().unwrap()),
            fixed(StateKey::on_chain_config::<GasScheduleV2>().unwrap()).unwrap(), pins,
        ).unwrap();
        // Each mismatched but canonical fixed profile must fail before the VM
        // is invoked, on the same owned full view used by the lab seam.
        let make_pins = |root, version, chain_id, features: Vec<u8>, gas_v1: Option<Vec<u8>>, gas_v2: Vec<u8>| {
            LabPinnedConfig::new(root, version, chain_id, features, gas_v1, gas_v2, pins).unwrap()
        };
        let mut other_features: Features = bcs::from_bytes(&lab_pins.features).unwrap();
        if other_features.features.is_empty() { other_features.features.push(1); } else { other_features.features[0] ^= 1; }
        let mut other_gas: GasScheduleV2 = bcs::from_bytes(&lab_pins.gas_v2).unwrap();
        other_gas.feature_version ^= 1;
        let other_v1 = if lab_pins.gas_v1.is_some() { None } else {
            Some(bcs::to_bytes(&GasSchedule { entries: vec![] }).unwrap())
        };
        let invalid_pins = vec![
            make_pins([0; 32], 0, lab_pins.chain_id, lab_pins.features.clone(), lab_pins.gas_v1.clone(), lab_pins.gas_v2.clone()),
            make_pins(full_root, 1, lab_pins.chain_id, lab_pins.features.clone(), lab_pins.gas_v1.clone(), lab_pins.gas_v2.clone()),
            make_pins(full_root, 0, lab_pins.chain_id ^ 1, lab_pins.features.clone(), lab_pins.gas_v1.clone(), lab_pins.gas_v2.clone()),
            make_pins(full_root, 0, lab_pins.chain_id, bcs::to_bytes(&other_features).unwrap(), lab_pins.gas_v1.clone(), lab_pins.gas_v2.clone()),
            make_pins(full_root, 0, lab_pins.chain_id, lab_pins.features.clone(), other_v1, lab_pins.gas_v2.clone()),
            make_pins(full_root, 0, lab_pins.chain_id, lab_pins.features.clone(), lab_pins.gas_v1.clone(), bcs::to_bytes(&other_gas).unwrap()),
        ];
        assert!(LabPinnedConfig::new(full_root, 0, lab_pins.chain_id, vec![0xff], lab_pins.gas_v1.clone(), lab_pins.gas_v2.clone(), pins).is_err());
        assert!(LabPinnedConfig::new(full_root, 0, 0, lab_pins.features.clone(), lab_pins.gas_v1.clone(), lab_pins.gas_v2.clone(), pins).is_err());
        let mut delayed_features: Features = bcs::from_bytes(&lab_pins.features).unwrap();
        delayed_features.enable(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
        assert!(delayed_features.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET));
        assert!(LabPinnedConfig::new(full_root, 0, lab_pins.chain_id, bcs::to_bytes(&delayed_features).unwrap(), lab_pins.gas_v1.clone(), lab_pins.gas_v2.clone(), pins).is_err());
        let failure_view = AuthenticatedFullRecordingView::new(lab_full_view.snapshot().clone(), 0, full_root).unwrap();
        let failure_parent = AuthenticatedParent::from_full_recording(&failure_view, full_parent.absent_modules.clone()).unwrap();
        let starts = Arc::new(move_vm_runtime::ScopedTxnStartObserver::new());
        let observed_executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
            concurrency_level: 1,
            max_gas_per_block: 8_000_000,
        })
        .unwrap()
        .with_test_txn_start_observer(Arc::clone(&starts));
        let vm_calls = observed_executor
            .vm_executions
            .load(std::sync::atomic::Ordering::Relaxed);
        for bad in &invalid_pins {
            let checked = txns.iter().cloned().map(CheckedForExecution::check).collect::<Result<Vec<_>>>().unwrap();
            assert!(observed_executor.execute_checked_full_assuming_verified_publishes(&failure_parent, checked, bad).is_err());
            assert_eq!(observed_executor.vm_executions.load(std::sync::atomic::Ordering::Relaxed), vm_calls);
            assert!(starts.starts().is_empty());
        }
        let code_id: ModuleId = "0x1::code".parse().unwrap();
        assert!(!failure_view.accessed_keys().unwrap().contains(&StateKey::module_id(&code_id)));
        assert!(lab_full_view.accessed_keys().unwrap().is_empty());
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let checked = txns.iter().cloned().map(CheckedForExecution::check).collect::<Result<Vec<_>>>().unwrap();
        let full_lab = observed_executor.execute_checked_full_assuming_verified_publishes(
            &lab_full_parent, checked, &lab_pins,
        ).unwrap();
        assert_eq!(starts.starts(), vec![0, 1, 2, 3]);
        let checked = txns
            .iter()
            .cloned()
            .map(CheckedForExecution::check)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert!(observed_executor
            .execute_checked_full_assuming_verified_publishes(&lab_full_parent, checked, &lab_pins,)
            .is_err());
        assert_eq!(starts.starts(), vec![0, 1, 2, 3]);
        assert_eq!(full_lab.outputs, strict);
        assert_eq!(full_lab.post_version, 4);
        let mut needed = lab_full_view.accessed_keys().unwrap();
        for output in &full_lab.outputs {
            needed.extend(output.write_set().write_op_iter().map(|(key, _)| key.clone()));
        }
        let root = aptos_crypto::HashValue::new(full_root);
        let leaves = crate::test_sparse_openings::leaves(lab_full_view.snapshot()).unwrap();
        let rows = needed.iter().cloned().map(|key| {
            crate::test_sparse_openings::opening(lab_full_view.snapshot(), &leaves, root, key).unwrap()
        }).collect::<Vec<_>>();
        let witness_bytes = bcs::to_bytes(&rows).unwrap();
        let gas_v1_key = StateKey::on_chain_config::<GasSchedule>().unwrap();
        assert!(rows.iter().any(|row| row.key == gas_v1_key));
        let missing_v1_rows = rows.iter().filter(|row| row.key != gas_v1_key).cloned().collect::<Vec<_>>();
        let missing_v1 = WitnessState::new(root, 0, &bcs::to_bytes(&missing_v1_rows).unwrap()).unwrap();
        let missing_parent = AuthenticatedParent::from_witness(&missing_v1, full_root, 0).unwrap();
        let vm_calls = executor.vm_executions.load(std::sync::atomic::Ordering::Relaxed);
        let checked = txns.iter().cloned().map(CheckedForExecution::check).collect::<Result<Vec<_>>>().unwrap();
        assert!(executor.execute_checked_assuming_verified_publishes(&missing_parent, checked, &lab_pins).is_err());
        assert_eq!(executor.vm_executions.load(std::sync::atomic::Ordering::Relaxed), vm_calls);
        let witness = WitnessState::new(root, 0, &witness_bytes).unwrap();
        let sparse_parent = AuthenticatedParent::from_witness(&witness, full_root, 0).unwrap();
        let vm_calls = executor.vm_executions.load(std::sync::atomic::Ordering::Relaxed);
        for bad in &invalid_pins {
            let checked = txns.iter().cloned().map(CheckedForExecution::check).collect::<Result<Vec<_>>>().unwrap();
            assert!(executor.execute_checked_assuming_verified_publishes(&sparse_parent, checked, bad).is_err());
            assert_eq!(executor.vm_executions.load(std::sync::atomic::Ordering::Relaxed), vm_calls);
        }
        assert!(witness.accessed_keys().unwrap().is_empty());
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let checked = txns.iter().cloned().map(CheckedForExecution::check).collect::<Result<Vec<_>>>().unwrap();
        let sparse_lab = executor.execute_checked_assuming_verified_publishes(
            &sparse_parent, checked, &lab_pins,
        ).unwrap();
        assert_eq!(sparse_lab.execution.outputs, full_lab.outputs);
        assert_eq!(sparse_lab.execution.roots, full_lab.roots);
        assert_eq!(sparse_lab.execution.post_version, full_lab.post_version);
        sparse_lab.witness.ensure_no_extra().unwrap();

        // Use a separate view for this synthetic denied-output rollback test.
        let synthetic_witness = WitnessState::new(root, 0, &witness_bytes).unwrap();
        let clock = StateKey::on_chain_config::<aptos_types::on_chain_config::CurrentTimeMicroseconds>().unwrap();
        let later_denied = vec![full_lab.outputs[0].clone(), write(clock, 1)];
        assert!(validate_lab_publish_outputs(&synthetic_witness, &later_denied).is_err());
        assert_eq!(synthetic_witness.root(), root);

        // A caller pre-read cannot satisfy another attempt's closure. The
        // independent postcheck below intentionally reads a distinct proven
        // absent account resource; this is not a supply or settlement check.
        let audit_owner: AccountAddress = "0xd00d".parse().unwrap();
        let audit_key = StateKey::resource(&audit_owner, &"0x1::account::Account".parse().unwrap()).unwrap();
        assert!(!needed.contains(&audit_key) && !lab_full_view.snapshot().contains_key(&audit_key));
        let mut extra_rows = rows.clone();
        extra_rows.push(crate::test_sparse_openings::opening(lab_full_view.snapshot(), &leaves, root, audit_key.clone()).unwrap());
        extra_rows.sort_by(|a, b| a.key.cmp(&b.key));
        let extra_bytes = bcs::to_bytes(&extra_rows).unwrap();
        let pre_read_witness = WitnessState::new(root, 0, &extra_bytes).unwrap();
        assert!(pre_read_witness.get_state_value(&audit_key).unwrap().is_none());
        let extra_parent = AuthenticatedParent::from_witness(&pre_read_witness, full_root, 0).unwrap();
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let checked = txns.iter().cloned().map(CheckedForExecution::check).collect::<Result<Vec<_>>>().unwrap();
        let extra_lab = executor.execute_checked_assuming_verified_publishes(
            &extra_parent, checked, &lab_pins,
        ).unwrap();
        assert_eq!(extra_lab.execution.outputs, full_lab.outputs);
        assert!(extra_lab.witness.ensure_no_extra().is_err());
        assert!(extra_lab.witness.get_state_value(&audit_key).unwrap().is_none());
        assert!(extra_lab.witness.missing_keys().unwrap().is_empty());
        extra_lab.witness.ensure_no_extra().unwrap();

        // Withhold a required parent module from the same signed batch: strict
        // execution must reject, even if a loader error could become a VM status.
        let required: ModuleId = "0x1::code".parse().unwrap();
        assert!(full_parent.present_modules.iter().any(|(id, _)| id == &required));
        let withheld = full_parent.present_modules.iter().filter(|(id, _)| id != &required).cloned().collect::<Vec<_>>();
        let withheld_metadata = full_parent.module_metadata.iter().filter(|(id, _)| id != &required).cloned().collect::<Vec<_>>();
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let qualification = AssumedVerifiedParentModules::new(identity.clone(), withheld)
            .with_authenticated_parent(full_parent.root, full_parent.absent_modules.clone(), withheld_metadata, pins)
            .require_matching_config().reject_unqualified_modules();
        let verified = txns.iter().cloned().map(Transaction::UserTransaction).map(SignatureVerifiedTransaction::from).collect();
        assert!(executor.execute_verified(&strict_full_view, verified, 4, ranvier_core::Mode::SequentialOnly, ParentExecution::Assumed(qualification)).is_err());
        // All existing public diagnostic wrappers remain closed to module writes.
        assert!(reject_module_and_verifier_config_writes(&strict).is_err());

        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let aborted_bytes = module("aborted_fixture", true, false);
        let aborted_hash = move_vm_types::sha3_256(&aborted_bytes);
        let aborted_id = ModuleId::new(*sender.address(), Identifier::new("aborted_fixture").unwrap());
        let observer = Arc::new(move_vm_runtime::ScopedModuleObserver::new(aborted_id.clone(), aborted_hash));
        let abort_txns = vec![
            publish(0, "aborted_fixture", aborted_bytes),
            call(1, "aborted_fixture"),
            publish(2, "aborted_fixture", module("aborted_fixture", false, false)),
            call(3, "aborted_fixture"),
        ];
        let cold_aborted = executor.execute(&state, abort_txns.clone(), ranvier_core::Mode::SequentialOnly).unwrap();
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let verified = abort_txns.iter().cloned().map(Transaction::UserTransaction).map(SignatureVerifiedTransaction::from).collect();
        let assumed = AssumedVerifiedParentModules::new(identity.clone(), []).with_test_observer(Arc::clone(&observer));
        let aborted = executor.execute_verified(&state, verified, 4, ranvier_core::Mode::SequentialOnly, ParentExecution::Assumed(assumed)).unwrap();
        assert_eq!(aborted, cold_aborted);
        assert_eq!(observer.observations(), vec![(0, false), (1, false), (2, false), (3, false)]);
        assert!(matches!(aborted[0].status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort { location: move_core_types::vm_status::AbortLocation::Module(id), code: 73, .. }) if id == &aborted_id), "{:?}", aborted[0].status());
        assert!(!aborted[0].write_set().write_op_iter().any(|(key, _)| matches!(key.inner(), aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(path) if path.try_get_module_id().is_some())));
        assert_eq!(aborted[1].status(), &TransactionStatus::Keep(ExecutionStatus::MiscellaneousError(Some(move_core_types::vm_status::StatusCode::LINKER_ERROR))));
        assert_eq!(aborted[2].status(), &TransactionStatus::Keep(ExecutionStatus::Success));
        assert_eq!(aborted[3].status(), &TransactionStatus::Keep(ExecutionStatus::Success));

        // Strict scope also checks that the exact aborted hash never becomes
        // authorized, including after a later successful same-ID publish.
        let cold_abort_view = AuthenticatedFullRecordingView::new(cold_full_view.values.clone(), 0, full_root).unwrap();
        let strict_abort_view = AuthenticatedFullRecordingView::new(cold_full_view.values.clone(), 0, full_root).unwrap();
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let expected_abort = executor.execute(&cold_abort_view, abort_txns.clone(), ranvier_core::Mode::SequentialOnly).unwrap();
        let mut absences = std::collections::BTreeSet::from([aborted_id.clone()]);
        for key in cold_abort_view.accessed_keys().unwrap() {
            if !cold_abort_view.values.contains_key(&key) {
                if let Some(id) = crate::authenticated_state::strict_module_id(&key).unwrap() { absences.insert(id); }
            }
        }
        let abort_parent = AuthenticatedParent::from_full_recording(&strict_abort_view, absences.into_iter().collect()).unwrap();
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let strict_abort_observer = Arc::new(move_vm_runtime::ScopedModuleObserver::new(aborted_id.clone(), aborted_hash));
        let qualification = AssumedVerifiedParentModules::new(identity, abort_parent.present_modules.clone())
            .with_authenticated_parent(abort_parent.root, abort_parent.absent_modules.clone(), abort_parent.module_metadata.clone(), pins)
            .require_matching_config().reject_unqualified_modules().with_test_observer(Arc::clone(&strict_abort_observer));
        let verified = abort_txns.into_iter().map(Transaction::UserTransaction).map(SignatureVerifiedTransaction::from).collect();
        let strict_abort = executor.execute_verified(&strict_abort_view, verified, 4, ranvier_core::Mode::SequentialOnly, ParentExecution::Assumed(qualification)).unwrap();
        assert_eq!(strict_abort, expected_abort);
        assert!(matches!(expected_abort[0].status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort { location: move_core_types::vm_status::AbortLocation::Module(id), code: 73, .. }) if id == &aborted_id), "{:?}", expected_abort[0].status());
        assert!(!expected_abort[0].write_set().write_op_iter().any(|(key, _)| matches!(key.inner(), aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(path) if path.try_get_module_id().is_some())));
        assert_eq!(expected_abort[1].status(), &TransactionStatus::Keep(ExecutionStatus::MiscellaneousError(Some(move_core_types::vm_status::StatusCode::LINKER_ERROR))));
        assert_eq!(expected_abort[2].status(), &TransactionStatus::Keep(ExecutionStatus::Success));
        assert_eq!(expected_abort[3].status(), &TransactionStatus::Keep(ExecutionStatus::Success));
        assert_eq!(strict_abort_observer.observations(), vec![(0, false), (1, false), (2, false), (3, false)]);
    }
}
