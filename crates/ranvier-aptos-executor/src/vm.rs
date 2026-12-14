// SPDX-License-Identifier: AGPL-3.0-or-later
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
use crate::authenticated_state::WitnessState;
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
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
use move_vm_runtime::{AssumedVerifiedParentModules, VerifierIdentity};
use std::sync::Arc;

#[derive(Clone)]
#[allow(clippy::large_enum_variant)] // assumed-parent payload is config-sized; boxing would
                                     // change allocation behavior on the consensus path for a lint preference
enum ParentExecution {
    // The assumed-parent payload is config-sized and cloned with the executor on the
    // consensus path; boxing it would change allocation behavior for a lint preference.
    Cold,
    #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
    Assumed(AssumedVerifiedParentModules),
}

#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
pub(crate) fn reject_module_and_verifier_config_writes(
    outputs: &[TransactionOutput],
) -> Result<()> {
    use aptos_types::{
        on_chain_config::{Features, GasSchedule, GasScheduleV2},
        state_store::state_key::{inner::StateKeyInner, StateKey},
    };
    let feature_key = StateKey::on_chain_config::<Features>()?;
    let gas_v1_key = StateKey::on_chain_config::<GasSchedule>()?;
    let gas_v2_key = StateKey::on_chain_config::<GasScheduleV2>()?;
    for output in outputs {
        for (key, _) in output.write_set().write_op_iter() {
            ensure!(
                key != &feature_key && key != &gas_v1_key && key != &gas_v2_key,
                "verifier configuration write in assumed-parent range"
            );
            if let StateKeyInner::AccessPath(path) = key.inner() {
                ensure!(
                    path.try_get_module_id().is_none(),
                    "module write in assumed-parent range"
                );
            }
        }
    }
    Ok(())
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
    draft_v3_verifier: Option<move_bytecode_verifier::verifier::VerifierConfig>,
    v3_storage_escrow: bool,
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
            draft_v3_verifier: None,
            v3_storage_escrow: false,
        })
    }

    /// Construct v3 execution only from the same qualified spec used by
    /// admission and cost evaluation. Qualification is currently unavailable.
    pub fn new_v3(
        settings: ExecutionSettings,
        spec: &crate::execution_spec::QualifiedExecutionSpecV1,
    ) -> Result<Self> {
        Self::new_v3_draft(settings, spec.spec(), spec.digest())
    }

    /// Draft-only v3 execution. The pin must come from trusted local code or
    /// configuration, never from a transaction or witness. This does not qualify
    /// a profile, validate finalization, or establish genesis provenance.
    pub fn new_v3_draft(
        settings: ExecutionSettings,
        spec: &crate::execution_spec::ExecutionSpecV1,
        trusted_pin: &[u8; 32],
    ) -> Result<Self> {
        ensure!(
            spec.version == 1 && spec.matches_trusted_pin(trusted_pin)?,
            "untrusted execution spec"
        );
        let verifier = spec.v3_verifier_config()?;
        let mut executor = Self::new(settings)?;
        executor.draft_v3_verifier = Some(verifier);
        Ok(executor)
    }

    /// The selected dependency graph must provide the actual v3 Move epilogue.
    #[cfg(feature = "v3-escrow-vm")]
    pub fn new_v3_escrow(
        settings: ExecutionSettings,
        spec: &crate::execution_spec::ExecutionSpecV1,
        trusted_pin: &[u8; 32],
    ) -> Result<Self> {
        const _: () = assert!(aptos_vm::RANVIER_V3_ESCROW_ABI_VERSION == 1);
        ensure!(
            settings.concurrency_level == 1,
            "v3 requires serial execution"
        );
        let mut executor = Self::new_v3_draft(settings, spec, trusted_pin)?;
        executor.v3_storage_escrow = true;
        executor
            .config
            .local
            .module_cache_config
            .prefetch_framework_code = false;
        Ok(executor)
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
        let verified = transactions
            .into_iter()
            .map(Transaction::UserTransaction)
            .map(SignatureVerifiedTransaction::from)
            .collect();
        let assumption =
            AssumedVerifiedParentModules::new(verifier_config, state.authenticated_module_rows());
        let outputs = self.execute_verified(
            state,
            verified,
            count,
            mode,
            ParentExecution::Assumed(assumption),
        )?;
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

    #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
    pub(crate) fn execute_checked_assuming_verified_parent(
        &self,
        state: &WitnessState,
        transactions: Vec<CheckedForExecution>,
        mode: ranvier_core::Mode,
        verifier_config: VerifierIdentity,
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
        let assumption =
            AssumedVerifiedParentModules::new(verifier_config, state.authenticated_module_rows())
                .require_matching_config();
        let outputs = self.execute_verified(
            state,
            verified,
            count,
            mode,
            ParentExecution::Assumed(assumption),
        )?;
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
            ParentExecution::Cold => {
                if let Some(config) = &self.draft_v3_verifier {
                    if self.v3_storage_escrow {
                        AptosModuleCacheManager::new_with_v3_escrow_verifier(config.clone())
                    } else {
                        AptosModuleCacheManager::new_with_spec_verifier(config.clone())
                    }
                } else {
                    AptosModuleCacheManager::new()
                }
            }
            #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
            ParentExecution::Assumed(qualification) => {
                ensure!(
                    self.draft_v3_verifier.is_none(),
                    "v3 assumed-parent execution is not implemented"
                );
                AptosModuleCacheManager::new_assuming_verified_parent(qualification)
            }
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
            WriteSetMut::new(vec![(
                key,
                WriteOp::legacy_modification(vec![value].into()),
            )])
            .freeze()
            .unwrap(),
        )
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
}
