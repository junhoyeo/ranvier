//! Ranvier protocol core.
//!
//! This crate holds the parts of the network that must be bit exact across every
//! implementation: the canonical JSON encoding, SHA-256 commitments, the manifest
//! and receipt models, the hierarchical state machine, and the reference executor
//! with its Block-STM shaped optimistic pass. It has no third party dependencies
//! so it can be audited and built on any host, including the ones that only run
//! the coordination layer.

pub mod alpha_effects;
pub mod eip712;
pub mod executor;
pub mod json;
pub mod keccak256;
pub mod lending;
pub mod models;
pub mod proving_work;
pub mod rpc;
pub mod settlement;
pub mod settlement_v2;
pub mod sha256;
pub mod state;
pub mod tao_deposit_witness;
pub mod tao_deposits;
pub mod tao_reserves;
pub mod tao_statement;
pub mod v3_aggregate;
pub mod v3_transition;

pub use executor::{
    ExecError, ExecutionOutcome, Mode, ReferenceExecutor, TracedOutcome, TransactionTrace,
};
pub use json::Json;
pub use models::{
    BlockContext, EventRecord, GasParameters, InputManifest, PolicyModuleDescriptor, ResultReceipt,
    StateWrite, Transaction, TransactionResult, VmDescriptor,
};
pub use state::{apply_writes, empty_state, state_root};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
