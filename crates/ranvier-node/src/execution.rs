//! In-process execution for the reference protocol roles and the `execute` command.
//!
//! The roles use [`ExecutionBackend`] with JSON state and manifests. The Aptos
//! implementation uses a native state image and signed batch instead, for local
//! `execute` and `benchmark` commands built with `aptos-backend`.

use ranvier_core::executor::{
    ExecError, ExecutionOutcome, Mode, ReferenceExecutor, TracedOutcome, TransactionTrace,
};
use ranvier_core::json::Json;
use ranvier_core::models::{InputManifest, Transaction, TransactionResult};
use std::fmt;
use std::sync::Arc;
use std::time::Instant;

/// An immutable single-transaction runner bound to one backend, batch and wave state.
/// It is shared among the wave workers, not rebuilt per transaction.
pub type WaveRunner<'a> = Box<
    dyn Fn(&Transaction) -> Result<(TransactionResult, TransactionTrace), ExecError> + Sync + 'a,
>;

/// In-process execution with backend-specific inputs and results. The defaults
/// are the JSON manifest, state and receipt used by the network roles. Replaying
/// a batch must reproduce its commitments; diagnostics such as timing may vary.
pub trait ExecutionBackend<Batch = InputManifest, State = Json, Outcome = ExecutionOutcome>:
    Send + Sync + fmt::Debug
{
    fn name(&self) -> &str;
    fn version(&self) -> &str;
    fn execute(&self, batch: &Batch, state: &State, mode: Mode) -> Result<Outcome, ExecError>;

    /// Execute and report the keys each transaction read and wrote.
    ///
    /// A backend that can observe its own access sets implements this so miners can
    /// publish an execution hint and validators can build or check a schedule. The
    /// default refuses, which makes the capability explicit instead of silently
    /// returning an empty trace that would look like a conflict free batch.
    fn execute_traced(
        &self,
        batch: &Batch,
        state: &State,
        mode: Mode,
    ) -> Result<TracedOutcome, ExecError> {
        let _ = (batch, state, mode);
        Err(ExecError::new(format!(
            "{}: this execution backend does not report an access trace",
            self.name()
        )))
    }

    /// Prepare a shared wave once. Backends without snapshot-wide validation may
    /// delegate to standalone execution. Unsupported backends still return an error.
    fn prepare_wave<'a>(
        &'a self,
        batch: &'a Batch,
        state: &'a State,
    ) -> Result<WaveRunner<'a>, ExecError>
    where
        Batch: Sync,
        State: Sync,
    {
        Ok(Box::new(move |tx| self.execute_single(batch, tx, state)))
    }

    /// Execute a standalone transaction, including validation of its input state.
    fn execute_single(
        &self,
        batch: &Batch,
        transaction: &Transaction,
        state: &State,
    ) -> Result<(TransactionResult, TransactionTrace), ExecError> {
        let _ = (batch, transaction, state);
        Err(ExecError::new(format!(
            "{}: this execution backend cannot execute a single transaction",
            self.name()
        )))
    }
}

/// The reference executor from the protocol core, called in process.
#[derive(Debug, Clone, Default)]
pub struct InProcessBackend {
    executor: ReferenceExecutor,
}

impl InProcessBackend {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            executor: ReferenceExecutor::new(name, version),
        }
    }
}

impl ExecutionBackend for InProcessBackend {
    fn name(&self) -> &str {
        &self.executor.name
    }

    fn version(&self) -> &str {
        &self.executor.version
    }

    fn execute(
        &self,
        manifest: &InputManifest,
        state: &Json,
        mode: Mode,
    ) -> Result<ExecutionOutcome, ExecError> {
        self.executor.execute(manifest, state, mode)
    }

    fn execute_traced(
        &self,
        manifest: &InputManifest,
        state: &Json,
        mode: Mode,
    ) -> Result<TracedOutcome, ExecError> {
        self.executor.execute_traced(manifest, state, mode)
    }

    fn prepare_wave<'a>(
        &'a self,
        batch: &'a InputManifest,
        state: &'a Json,
    ) -> Result<WaveRunner<'a>, ExecError> {
        let run = self.executor.prepare_wave(batch, state)?;
        Ok(Box::new(move |tx| Ok(run(tx))))
    }

    fn execute_single(
        &self,
        manifest: &InputManifest,
        transaction: &Transaction,
        state: &Json,
    ) -> Result<(TransactionResult, TransactionTrace), ExecError> {
        self.executor.execute_single(manifest, transaction, state)
    }
}

/// Native profiles use different batch tags and execution identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeProfile {
    Aptos,
    Ranvier,
}

/// The native backend takes BCS file contents. Its outcome is the native JSON
/// report, not a reference receipt. The wire adapter decodes and validates both
/// inputs before passing them to the pinned Aptos VM.
#[cfg(feature = "aptos-backend")]
pub mod aptos {
    use super::{ExecError, ExecutionBackend, Mode, NativeProfile};
    use ranvier_aptos_executor::{wire, AptosExecutor, APTOS_PIN};

    pub struct AptosBatch(pub Vec<u8>);
    pub struct AptosParent(pub Vec<u8>);

    impl NativeProfile {
        fn name(self) -> &'static str {
            match self {
                Self::Aptos => AptosExecutor::BACKEND,
                Self::Ranvier => "Ranvier",
            }
        }
    }

    #[derive(Debug)]
    pub struct NativeInProcessBackend {
        pub workers: usize,
        pub profile: NativeProfile,
    }

    impl ExecutionBackend<AptosBatch, AptosParent, String> for NativeInProcessBackend {
        fn name(&self) -> &str {
            self.profile.name()
        }

        fn version(&self) -> &str {
            APTOS_PIN
        }

        fn execute(
            &self,
            batch: &AptosBatch,
            state: &AptosParent,
            mode: Mode,
        ) -> Result<String, ExecError> {
            self.check_batch(batch)?;
            wire::execute(&state.0, &batch.0, mode, self.workers)
                .map_err(|error| ExecError::new(format!("{error:#}")))
        }
    }

    impl NativeInProcessBackend {
        fn check_batch(&self, batch: &AptosBatch) -> Result<(), ExecError> {
            if wire::is_test_tao_batch(&batch.0) != (self.profile == NativeProfile::Ranvier) {
                return Err(ExecError::new(format!(
                    "batch does not match requested {} profile",
                    self.name()
                )));
            }
            Ok(())
        }

        /// Measure paired runs on one prepared batch and executor pool.
        pub fn benchmark(
            &self,
            batch: &AptosBatch,
            state: &AptosParent,
            rounds: usize,
            warmup: usize,
        ) -> Result<String, ExecError> {
            self.check_batch(batch)?;
            wire::benchmark(&state.0, &batch.0, self.workers, rounds, warmup)
                .map_err(|error| ExecError::new(format!("{error:#}")))
        }
    }
}

/// The shared handle every role holds. `Arc` instead of a lock: the reference
/// executor is immutable, so concurrent batches cannot interfere.
pub type SharedBackend = Arc<dyn ExecutionBackend>;

pub fn reference_backend() -> SharedBackend {
    Arc::new(InProcessBackend::default())
}

/// Execute an existing reference manifest against its pinned parent state.
/// The reference executor verifies the VM identity and parent root before execution.
pub(crate) fn execute_reference(
    parent: &str,
    batch: &str,
    mode: Mode,
) -> crate::error::Result<String> {
    let state = ranvier_core::json::parse(parent)?;
    for section in ranvier_core::state::SECTIONS {
        if state.get(section).and_then(Json::as_object).is_none() {
            return Err(crate::error::Error::validation(format!(
                "--state: expected an object for section {section}"
            )));
        }
    }
    let manifest = InputManifest::from_json(&ranvier_core::json::parse(batch)?)?;
    let outcome = reference_backend().execute(&manifest, &state, mode)?;
    Ok(Json::Object(std::collections::BTreeMap::from([
        ("backend".into(), Json::Str("Reference".into())),
        ("mode".into(), Json::Str(mode.as_str().into())),
        ("receipt".into(), outcome.receipt.to_json()),
        ("final_state".into(), outcome.final_state),
    ]))
    .encode())
}

/// A measured execution: the outcome plus how long the backend took, in
/// microseconds. The timing never enters the receipt commitment.
#[derive(Debug, Clone)]
pub struct TimedExecution {
    pub outcome: ExecutionOutcome,
    pub micros: u64,
}

pub fn execute_timed(
    backend: &dyn ExecutionBackend,
    manifest: &InputManifest,
    state: &Json,
    mode: Mode,
) -> Result<TimedExecution, ExecError> {
    let started = Instant::now();
    let outcome = backend.execute(manifest, state, mode)?;
    let micros = started.elapsed().as_micros() as u64;
    Ok(TimedExecution { outcome, micros })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ranvier_core::json::parse;
    use ranvier_core::models::{
        BlockContext, GasParameters, PolicyModuleDescriptor, Transaction, VmDescriptor,
    };
    use ranvier_core::state;
    use std::collections::BTreeMap;

    pub fn fixture_state() -> Json {
        parse(
            r#"{
                "accounts": {"alice": {"balance": 1000}, "bob": {"balance": 0}},
                "capabilities": {},
                "objects": {},
                "sequences": {"alice": 0, "bob": 0}
            }"#,
        )
        .unwrap()
    }

    pub fn fixture_manifest(state: &Json, amount: i64) -> InputManifest {
        let mut payload = BTreeMap::new();
        payload.insert("kind".to_string(), Json::Str("transfer".to_string()));
        payload.insert("to".to_string(), Json::Str("bob".to_string()));
        payload.insert("amount".to_string(), Json::Int(amount));
        InputManifest {
            version: 1,
            network_domain: "ranvier-testnet".to_string(),
            epoch: 0,
            round: 0,
            parent_state_root: state::state_root(state),
            gas_parameters: GasParameters {
                max_gas_per_tx: 200_000,
                gas_unit_price: 100,
            },
            vm: VmDescriptor {
                name: "ranvier-reference".to_string(),
                version: "0.1.0".to_string(),
            },
            policy_module: PolicyModuleDescriptor {
                address: "0xranvier".to_string(),
                module: "payment_vault".to_string(),
                version: 1,
            },
            block_context: BlockContext {
                height: 1,
                hash: "ab".repeat(32),
                timestamp_secs: 1_800_000_000,
            },
            transactions: vec![Transaction {
                index: 0,
                sender: "alice".to_string(),
                sequence_number: 0,
                payload: Json::Object(payload),
            }],
        }
    }

    #[test]
    fn the_trait_returns_the_core_outcome() {
        let state = fixture_state();
        let manifest = fixture_manifest(&state, 100);
        let backend = reference_backend();
        assert_eq!(backend.name(), "ranvier-reference");
        let outcome = backend
            .execute(&manifest, &state, Mode::SequentialOnly)
            .unwrap();
        assert_eq!(state::balance(&outcome.final_state, "alice"), Some(900));
    }

    #[test]
    fn timing_is_recorded_outside_the_commitment() {
        let state = fixture_state();
        let manifest = fixture_manifest(&state, 1);
        let backend = reference_backend();
        let first =
            execute_timed(backend.as_ref(), &manifest, &state, Mode::SequentialOnly).unwrap();
        let second =
            execute_timed(backend.as_ref(), &manifest, &state, Mode::SequentialOnly).unwrap();
        assert_eq!(
            first.outcome.receipt.digest(),
            second.outcome.receipt.digest()
        );
    }

    #[test]
    fn a_shared_backend_is_usable_from_several_tasks() {
        let state = fixture_state();
        let manifest = fixture_manifest(&state, 5);
        let backend = reference_backend();
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let backend = backend.clone();
                let manifest = manifest.clone();
                let state = state.clone();
                std::thread::spawn(move || {
                    backend
                        .execute(&manifest, &state, Mode::SequentialOnly)
                        .unwrap()
                        .receipt
                        .digest()
                })
            })
            .collect();
        let digests: Vec<String> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        assert!(digests.windows(2).all(|pair| pair[0] == pair[1]));
    }
}
