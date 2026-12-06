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
        Ok(Self {
            state,
            root: expected_root,
            present_modules: state.authenticated_module_rows(),
            absent_modules: state.authenticated_absent_module_rows(),
            module_metadata: state.authenticated_module_metadata()?,
        })
    }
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
        Ok(Self { pool, config })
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

    /// Diagnostic integration seam. The parent wrapper ties the view and its
    /// module rows together, but accepted-chain provenance remains an explicit
    /// lab assumption. Module writes remain rejected until full qualification.
    #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
    pub(crate) fn execute_checked_assuming_verified_publishes<S: StateView + Sync>(
        &self,
        parent: &AuthenticatedParent<'_, S>,
        transactions: Vec<CheckedForExecution>,
        verifier_identity: VerifierIdentity,
        override_pins: move_vm_runtime::StrictOverridePins,
    ) -> Result<Vec<TransactionOutput>> {
        ensure!(
            !self.config.local.module_cache_config.prefetch_framework_code,
            "strict parent execution requires on-demand module loading"
        );
        let count = u32::try_from(transactions.len())?;
        let verified = transactions.into_iter()
            .map(|transaction| SignatureVerifiedTransaction::Valid(Transaction::UserTransaction(transaction.0.into_inner())))
            .collect();
        let assumption = AssumedVerifiedParentModules::new(verifier_identity, parent.present_modules.clone())
            .with_authenticated_parent(parent.root, parent.absent_modules.clone(), parent.module_metadata.clone(), override_pins)
            .require_matching_config()
            .reject_unqualified_modules();
        let outputs = self.execute_verified(parent.state, verified, count, ranvier_core::Mode::SequentialOnly, ParentExecution::Assumed(assumption))?;
        reject_module_and_verifier_config_writes(&outputs)?;
        Ok(outputs)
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

        let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let state = InMemoryStateStore::from_head_genesis();
        let sender = Account::new();
        state.store_and_fund_account(sender.clone(), 1_000_000_000, 0).unwrap();
        let environment = AptosEnvironment::new(&state);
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
        let verified = txns.into_iter().map(Transaction::UserTransaction).map(SignatureVerifiedTransaction::from).collect();
        let original_id = ModuleId::new(*sender.address(), Identifier::new("scoped_fixture").unwrap());
        let positive_observer = Arc::new(move_vm_runtime::ScopedModuleObserver::new(original_id, original_hash));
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
        // The diagnostic wrapper remains closed to module writes until production induction is proven.
        assert!(reject_module_and_verifier_config_writes(&warm).is_err());

        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let aborted_bytes = module("aborted_fixture", true, false);
        let aborted_id = ModuleId::new(*sender.address(), Identifier::new("aborted_fixture").unwrap());
        let observer = Arc::new(move_vm_runtime::ScopedModuleObserver::new(
            aborted_id.clone(), move_vm_types::sha3_256(&aborted_bytes),
        ));
        let abort_txns = vec![
            publish(0, "aborted_fixture", aborted_bytes),
            call(1, "aborted_fixture"),
            publish(2, "aborted_fixture", module("aborted_fixture", false, false)),
            call(3, "aborted_fixture"),
        ];
        let cold_aborted = executor.execute(&state, abort_txns.clone(), ranvier_core::Mode::SequentialOnly).unwrap();
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let verified = abort_txns.into_iter().map(Transaction::UserTransaction).map(SignatureVerifiedTransaction::from).collect();
        let assumed = AssumedVerifiedParentModules::new(identity, []).with_test_observer(Arc::clone(&observer));
        let aborted = executor.execute_verified(&state, verified, 4, ranvier_core::Mode::SequentialOnly, ParentExecution::Assumed(assumed)).unwrap();
        assert_eq!(aborted, cold_aborted);
        assert_eq!(observer.observations(), vec![(0, false), (1, false), (2, false), (3, false)]);
        assert!(matches!(aborted[0].status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort { location: move_core_types::vm_status::AbortLocation::Module(id), code: 73, .. }) if id == &aborted_id), "{:?}", aborted[0].status());
        assert!(!aborted[0].write_set().write_op_iter().any(|(key, _)| matches!(key.inner(), aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(path) if path.try_get_module_id().is_some())));
        assert_eq!(aborted[1].status(), &TransactionStatus::Keep(ExecutionStatus::MiscellaneousError(Some(move_core_types::vm_status::StatusCode::LINKER_ERROR))));
        assert_eq!(aborted[2].status(), &TransactionStatus::Keep(ExecutionStatus::Success));
        assert_eq!(aborted[3].status(), &TransactionStatus::Keep(ExecutionStatus::Success));
    }
}
