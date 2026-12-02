//! The execution boundary.
//!
//! The node calls the deterministic reference executor in `ranvier-core` directly
//! through this trait. There is no subprocess and no JSON-RPC hop, so a batch goes
//! from bytes to receipt inside one process with one memory model and one
//! commitment encoder.
//!
//! The production Move backend implements the same trait, which is the whole
//! reason the trait exists: `ranvier-aptos-executor` wraps the pinned Block-STM
//! engine and returns the same `ExecutionOutcome`, so nothing above this module
//! changes when the backend changes. The `aptos-backend` feature flag in this
//! crate is where that adapter is wired.

use ranvier_core::executor::{
    ExecError, ExecutionOutcome, Mode, ReferenceExecutor, TracedOutcome, TransactionTrace,
};
use ranvier_core::json::Json;
use ranvier_core::models::{InputManifest, Transaction, TransactionResult};
use std::fmt;
use std::sync::Arc;
use std::time::Instant;

/// One execution backend. Implementations must be deterministic and must not
/// retain per-batch state: two calls with the same inputs must produce the same
/// receipt, because a validator replays the batch and compares the commitment.
pub trait ExecutionBackend: Send + Sync + fmt::Debug {
    fn name(&self) -> &str;
    fn version(&self) -> &str;
    fn execute(
        &self,
        manifest: &InputManifest,
        state: &Json,
        mode: Mode,
    ) -> Result<ExecutionOutcome, ExecError>;

    /// Execute and report the keys each transaction read and wrote.
    ///
    /// A backend that can observe its own access sets implements this so miners can
    /// publish an execution hint and validators can build or check a schedule. The
    /// default refuses, which makes the capability explicit instead of silently
    /// returning an empty trace that would look like a conflict free batch.
    fn execute_traced(
        &self,
        manifest: &InputManifest,
        state: &Json,
        mode: Mode,
    ) -> Result<TracedOutcome, ExecError> {
        let _ = (manifest, state, mode);
        Err(ExecError::new(format!(
            "{}: this execution backend does not report an access trace",
            self.name()
        )))
    }

    /// Execute one transaction and report its access set. A hinted replay calls
    /// this once per wave member, so it must not clone the state or build a receipt.
    fn execute_single(
        &self,
        manifest: &InputManifest,
        transaction: &Transaction,
        state: &Json,
    ) -> Result<(TransactionResult, TransactionTrace), ExecError> {
        let _ = (manifest, transaction, state);
        Err(ExecError::new(format!(
            "{}: this execution backend cannot execute a single transaction",
            self.name()
        )))
    }
}

/// The reference executor from the protocol core, called in process.
#[derive(Debug, Clone)]
pub struct InProcessBackend {
    executor: ReferenceExecutor,
}

impl Default for InProcessBackend {
    fn default() -> Self {
        Self {
            executor: ReferenceExecutor::default(),
        }
    }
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

    fn execute_single(
        &self,
        manifest: &InputManifest,
        transaction: &Transaction,
        state: &Json,
    ) -> Result<(TransactionResult, TransactionTrace), ExecError> {
        self.executor.execute_single(manifest, transaction, state)
    }
}

/// The shared handle every role holds. `Arc` instead of a lock: the reference
/// executor is immutable, so concurrent batches cannot interfere, and the Move
/// backend is expected to keep its own internal pools.
pub type SharedBackend = Arc<dyn ExecutionBackend>;

pub fn reference_backend() -> SharedBackend {
    Arc::new(InProcessBackend::default())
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
        let outcome = backend.execute(&manifest, &state, Mode::SequentialOnly).unwrap();
        assert_eq!(state::balance(&outcome.final_state, "alice"), Some(900));
    }

    #[test]
    fn timing_is_recorded_outside_the_commitment() {
        let state = fixture_state();
        let manifest = fixture_manifest(&state, 1);
        let backend = reference_backend();
        let first = execute_timed(backend.as_ref(), &manifest, &state, Mode::SequentialOnly).unwrap();
        let second = execute_timed(backend.as_ref(), &manifest, &state, Mode::SequentialOnly).unwrap();
        assert_eq!(first.outcome.receipt.digest(), second.outcome.receipt.digest());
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
        let digests: Vec<String> = handles.into_iter().map(|handle| handle.join().unwrap()).collect();
        assert!(digests.windows(2).all(|pair| pair[0] == pair[1]));
    }
}
