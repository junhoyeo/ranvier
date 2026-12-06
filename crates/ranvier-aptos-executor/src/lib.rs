//! Execute signed Move transactions against a caller-supplied Aptos state view.
//!
//! [`AptosExecutor`] runs the pinned VM in memory. [`apply_outputs`] materializes
//! its writes and [`state_commitment`] computes the Aptos sparse Merkle root.
//! This crate does not submit transactions on-chain.
//! See this crate's README for the native build instructions.

#[cfg(test)]
extern crate self as ranvier_aptos_executor;
#[cfg(test)]
#[path = "../examples/support/sparse_openings.rs"]
mod test_sparse_openings;

#[cfg(test)]
pub(crate) static VERIFIER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[cfg(test)]
mod verify_once_tests;
#[cfg(test)]
mod lab_public_compare;
#[cfg(test)]
mod lab_minimal_public_compare;

pub mod authenticated_state;
pub mod diagnostic_batch;
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
pub mod lab_publish_batch;
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
pub mod lab_amm_observation;
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
pub mod lab_minimal_amm_observation;
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
mod fast_witness;
pub mod profile;
mod snapshot;
pub mod sparse_openings;
pub mod storage_principal;
pub mod tao_system_dispatch;
pub mod fee_allocation;
mod vm;
pub mod wire;
pub mod withdrawal_effects;
pub use snapshot::{apply_outputs, state_commitment, StateSnapshot};
pub use vm::AptosExecutor;
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
pub use move_vm_runtime::VerifierIdentity;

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
/// is order sensitive. A kept Move abort can still incur gas and sequence-number
/// writes; those writes must also match.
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
    }
    for (left, right) in serial.iter().zip(parallel.iter()) {
        if left.index != right.index {
            report.divergences.push(Divergence {
                index: left.index,
                field: "index".to_string(),
                serial: left.index.to_string(),
                parallel: right.index.to_string(),
            });
        }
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
    fn mismatched_index_is_reported_even_on_a_short_block() {
        let report = compare_outputs(
            &[summary(0, 100, 1), summary(1, 200, 1)],
            &[summary(1, 100, 1)],
        );
        assert_eq!(report.compared_transactions, 1);
        assert!(report
            .divergences
            .iter()
            .any(|difference| difference.field == "index"));
    }

    #[test]
    fn pin_metadata_is_recorded() {
        assert_eq!(APTOS_PIN.len(), 40);
        assert_eq!(APTOS_LICENSE, "Apache-2.0");
    }
}
