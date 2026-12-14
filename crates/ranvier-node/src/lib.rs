//! The Ranvier mainnet node.
//!
//! One binary, four roles, one protocol core:
//!
//! * [`coordinator`] compiles immutable manifests, owns the canonical head, and
//!   runs the serial baseline.
//! * [`miner`] executes batches in process and attests the receipts.
//! * [`validator`] replays, compares every semantic field, scores with the bounded
//!   latency utility, and builds local checkpoints and weight commitments. It does
//!   not submit them to Subtensor.
//! * [`benchmark`] measures the node against the coordinator only baseline.
//!
//! [`execution`] separates the reference manifest/state contract used by network
//! roles from native signed Aptos batches accepted by `execute` and `benchmark`.
//! An `aptos-backend` build executes those batches in process. Network roles do
//! not accept native batches or silently substitute reference results.
//! [`transport`] provides signed HTTP, [`subtensor`] encodes unsigned calls, and
//! [`archive`] stores the reference ledger and local checkpoints.

pub mod archive;
pub mod benchmark;
pub mod checkpoint;
pub mod cli;
pub mod coordinator;
pub mod error;
pub mod execution;
pub mod hint;
pub mod keys;
pub mod miner;
#[cfg(feature = "aptos-backend")]
pub mod native_ledger;
pub mod scale;
pub mod subtensor;
pub mod transport;
pub mod validator;
pub mod workload;

pub use checkpoint::{CheckpointEntry, CheckpointManifest};
pub use coordinator::{
    Coordinator, CoordinatorConfig, Head, IdempotencyKey, Submission, TransactionSpec,
};
pub use error::{Error, ErrorKind, Result};
pub use execution::{reference_backend, ExecutionBackend, InProcessBackend, SharedBackend};
pub use hint::ExecutionHint;
pub use keys::{Hotkey, Scheme};
pub use miner::{Miner, SignedReceipt};
pub use subtensor::{Call, CallIndices};
pub use validator::{
    BatchScore, CheckpointPublisher, ReplayMode, ReplaySummary, Validator, VerificationOutcome,
};

/// The node version, reported in health responses and benchmark reports.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The protocol version the signed transport speaks.
pub const TRANSPORT_PROTOCOL: i64 = 1;
