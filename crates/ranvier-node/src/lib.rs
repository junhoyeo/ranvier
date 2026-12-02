//! The Ranvier mainnet node.
//!
//! One binary, four roles, one protocol core:
//!
//! * [`coordinator`] compiles immutable manifests, owns the canonical head, and
//!   runs the serial baseline.
//! * [`miner`] executes batches in process and attests the receipts.
//! * [`validator`] replays, compares every semantic field, scores with the bounded
//!   latency utility, and publishes checkpoints and weight commitments.
//! * [`benchmark`] measures the node against the coordinator only baseline.
//!
//! [`execution`] holds the boundary that lets the Move Block-STM backend replace
//! the reference executor without touching any of them, [`transport`] is the
//! signed HTTP channel the roles speak, [`subtensor`] writes the extrinsics, and
//! [`archive`] is the content addressed store every role reads from.
//!
//! The binary has no Python and no subprocess on the execution path: a manifest is
//! executed by calling `ranvier-core` directly through an `Arc`, so there is no
//! serialization hop and no interpreter pause between the batch and the receipt.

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
pub mod scale;
pub mod subtensor;
pub mod transport;
pub mod validator;
pub mod workload;

pub use checkpoint::{CheckpointEntry, CheckpointManifest};
pub use coordinator::{Coordinator, CoordinatorConfig, Head, IdempotencyKey, Submission, TransactionSpec};
pub use error::{Error, ErrorKind, Result};
pub use execution::{ExecutionBackend, InProcessBackend, SharedBackend, reference_backend};
pub use keys::{Hotkey, Scheme};
pub use hint::ExecutionHint;
pub use miner::{Miner, SignedReceipt};
pub use subtensor::{Call, CallIndices, SubtensorClient};
pub use validator::{
    BatchScore, CheckpointPublisher, ReplayMode, ReplaySummary, Validator, VerificationOutcome,
};

/// The node version, reported in health responses and benchmark reports.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The protocol version the signed transport speaks.
pub const TRANSPORT_PROTOCOL: i64 = 1;
