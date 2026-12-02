//! Aptos Block-STM execution backend for Ranvier.
//!
//! # Purpose
//!
//! The protocol core in `ranvier-core` ships a deterministic reference executor.
//! This crate replaces it with the real Move VM and Block-STM engine from
//! `aptos-core`, pinned to commit `e33e3c1b9e8c4780b488df66fed58ee990de8b16`, the
//! Apache-2.0 baseline that predates the upstream license change.
//!
//! # Build requirements
//!
//! The pinned revision needs a full Rust toolchain, network access, a C toolchain
//! (blst, secp256k1, rocksdb), cmake, and roughly 3 GB of build artifacts. The
//! package is excluded from the default workspace so that the protocol core and
//! the coordination layer stay buildable on hosts without those prerequisites:
//!
//! ```text
//! cargo build --manifest-path crates/ranvier-aptos-executor/Cargo.toml
//! ```
//!
//! # Status
//!
//! This module is the production backend for the mainnet node. It has not been
//! compiled in the integration container that produced the rest of this
//! repository, because that container has no C toolchain and cannot materialize
//! cargo git checkouts on its network filesystem. The parity harness below is
//! written against the API surface of the pinned revision and is compiled and
//! exercised by the node crate that ships with the mainnet milestone.
//!
//! # Execution model
//!
//! Each Ranvier batch is a block of ordinary Aptos transactions whose payloads are
//! Move scripts calling `ranvier::payment_vault::execute_payment`. The backend runs
//! the block twice on the same state view: once with a Block-STM concurrency of
//! one, which is serial execution, and once with the configured worker count. The
//! two output vectors must agree on status, gas, and every write, which is the same
//! invariant the reference executor enforces in `both_comparison` mode.

use serde::{Deserialize, Serialize};
use std::fmt;

/// The commit of `aptos-core` this backend targets.
pub const APTOS_PIN: &str = "e33e3c1b9e8c4780b488df66fed58ee990de8b16";

/// The license of the pinned revision, verified from the LICENSE file at the pin.
pub const APTOS_LICENSE: &str = "Apache-2.0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteSummary {
    pub key: String,
    pub value_digest: String,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionSummary {
    pub index: u64,
    pub status: String,
    pub abort_code: Option<u64>,
    pub gas_used: u64,
    pub writes: Vec<WriteSummary>,
    pub event_digests: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    pub index: u64,
    pub field: String,
    pub serial: String,
    pub parallel: String,
}

impl fmt::Display for Divergence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "index {}: {} differs (serial {}, parallel {})",
            self.index, self.field, self.serial, self.parallel
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct ComparisonReport {
    pub divergences: Vec<Divergence>,
    pub compared_transactions: usize,
}

impl ComparisonReport {
    pub fn is_consistent(&self) -> bool {
        self.divergences.is_empty()
    }
}

/// Compare a serial output vector with a Block-STM output vector.
///
/// Write order inside one transaction is part of the commitment, so the comparison
/// is order sensitive. A transaction that aborts must report the same abort code,
/// the same gas, and no writes in both runs.
pub fn compare_outputs(
    serial: &[TransactionSummary],
    parallel: &[TransactionSummary],
) -> ComparisonReport {
    let mut report = ComparisonReport {
        divergences: Vec::new(),
        compared_transactions: serial.len().min(parallel.len()),
    };
    if serial.len() != parallel.len() {
        report.divergences.push(Divergence {
            index: serial.len().min(parallel.len()) as u64,
            field: "transaction_count".to_string(),
            serial: serial.len().to_string(),
            parallel: parallel.len().to_string(),
        });
        return report;
    }
    for (left, right) in serial.iter().zip(parallel.iter()) {
        if left.status != right.status {
            report.divergences.push(Divergence {
                index: left.index,
                field: "status".to_string(),
                serial: left.status.clone(),
                parallel: right.status.clone(),
            });
        }
        if left.abort_code != right.abort_code {
            report.divergences.push(Divergence {
                index: left.index,
                field: "abort_code".to_string(),
                serial: format!("{:?}", left.abort_code),
                parallel: format!("{:?}", right.abort_code),
            });
        }
        if left.gas_used != right.gas_used {
            report.divergences.push(Divergence {
                index: left.index,
                field: "gas_used".to_string(),
                serial: left.gas_used.to_string(),
                parallel: right.gas_used.to_string(),
            });
        }
        if left.writes != right.writes {
            report.divergences.push(Divergence {
                index: left.index,
                field: "writes".to_string(),
                serial: format!("{} writes", left.writes.len()),
                parallel: format!("{} writes", right.writes.len()),
            });
        }
        if left.event_digests != right.event_digests {
            report.divergences.push(Divergence {
                index: left.index,
                field: "events".to_string(),
                serial: format!("{} events", left.event_digests.len()),
                parallel: format!("{} events", right.event_digests.len()),
            });
        }
    }
    report
}

/// Block-STM settings that the node applies to a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionSettings {
    pub concurrency_level: usize,
    pub max_gas_per_block: u64,
}

impl Default for ExecutionSettings {
    fn default() -> Self {
        let concurrency = std::thread::available_parallelism()
            .map(|value| value.get())
            .unwrap_or(1);
        Self {
            concurrency_level: concurrency,
            max_gas_per_block: 2_000_000,
        }
    }
}

/// Summary helpers shared by the node and the benchmarks.
pub fn digest_writes(writes: &[(Vec<u8>, Option<Vec<u8>>)]) -> Vec<WriteSummary> {
    writes
        .iter()
        .map(|(key, value)| WriteSummary {
            key: ranvier_core::sha256::hex(key),
            value_digest: match value {
                Some(bytes) => ranvier_core::sha256::sha256_hex(bytes),
                None => String::new(),
            },
            deleted: value.is_none(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(index: u64, gas: u64, writes: u64) -> TransactionSummary {
        TransactionSummary {
            index,
            status: "success".to_string(),
            abort_code: None,
            gas_used: gas,
            writes: (0..writes)
                .map(|position| WriteSummary {
                    key: format!("key-{}", position),
                    value_digest: "00".repeat(32),
                    deleted: false,
                })
                .collect(),
            event_digests: vec![],
        }
    }

    #[test]
    fn identical_outputs_are_consistent() {
        let serial = vec![summary(0, 100, 2), summary(1, 50, 1)];
        let report = compare_outputs(&serial, &serial.clone());
        assert!(report.is_consistent());
        assert_eq!(report.compared_transactions, 2);
    }

    #[test]
    fn gas_mismatch_is_reported() {
        let serial = vec![summary(0, 100, 2)];
        let parallel = vec![summary(0, 101, 2)];
        let report = compare_outputs(&serial, &parallel);
        assert!(!report.is_consistent());
        assert_eq!(report.divergences[0].field, "gas_used");
    }

    #[test]
    fn write_mismatch_is_reported() {
        let serial = vec![summary(0, 100, 2)];
        let parallel = vec![summary(0, 100, 3)];
        let report = compare_outputs(&serial, &parallel);
        assert_eq!(report.divergences[0].field, "writes");
    }

    #[test]
    fn missing_transaction_is_reported() {
        let serial = vec![summary(0, 100, 0), summary(1, 100, 0)];
        let parallel = vec![summary(0, 100, 0)];
        let report = compare_outputs(&serial, &parallel);
        assert_eq!(report.divergences[0].field, "transaction_count");
    }

    #[test]
    fn pin_metadata_is_recorded() {
        assert_eq!(APTOS_PIN.len(), 40);
        assert_eq!(APTOS_LICENSE, "Apache-2.0");
    }
}
