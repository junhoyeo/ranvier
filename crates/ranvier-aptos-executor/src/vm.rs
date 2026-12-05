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
        self.execute_verified(state, verified, count, mode)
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
        self.execute_verified(state, verified, count, mode)
    }

    fn execute_verified(
        &self,
        state: &(impl StateView + Sync),
        verified: Vec<SignatureVerifiedTransaction>,
        count: u32,
        mode: ranvier_core::Mode,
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
            ranvier_core::Mode::SequentialOnly => self.run(state, &block, 1),
            ranvier_core::Mode::ParallelOnly => self.run(state, &block, parallelism),
            ranvier_core::Mode::BothComparison => {
                let sequential = self.run(state, &block, 1)?;
                let parallel = self.run(state, &block, parallelism)?;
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
    ) -> Result<Vec<TransactionOutput>> {
        let mut config = self.config.clone();
        config.local.concurrency_level = workers;
        let output = AptosVMBlockExecutorWrapper::execute_block_on_thread_pool::<
            _,
            NoOpTransactionCommitHook<VMStatus>,
            _,
        >(
            Arc::clone(&self.pool),
            block,
            state,
            &AptosModuleCacheManager::new(),
            config,
            TransactionSliceMetadata::unknown(),
            None,
        )?;
        Ok(output.into_transaction_outputs_forced())
    }
}
