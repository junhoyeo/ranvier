// SPDX-License-Identifier: AGPL-3.0-or-later
//! Inert accounting primitives for a caller-defined proving-work model.
//!
//! This module is not connected to execution, admission, or enforcement. The
//! caller must version its spec and kind identifiers, emit deterministic event
//! cardinalities, and coordinate meter changes atomically with measured work.
//! A rejected event does not change the meter, but cannot undo external work.
//! Refunds are not provided. Publish verification is a structural charge, not
//! a measurement of actual verifier work. The caller must bound input before
//! parsing, derive counts by bounded, authenticated parsing, and record the
//! charge before invoking the verifier. The caller must validate the pinned
//! verifier configuration: limits must be finite and representable, and
//! max_per_fun_meter_units must equal max_per_mod_meter_units. Full verification is
//! required. This module neither enforces these obligations nor validates the
//! caller-supplied fixed cost. Once accepted, the full charge remains whether
//! verification succeeds or fails. Governance-wide re-verification is a future
//! transition, not a transaction event. Fixed and intrinsic events
//! are caller-supplied and can be omitted or duplicated; this API enforces
//! neither their presence nor their cardinality. A failed charge retains all
//! previously accepted charges. Batch splitting therefore requires the caller
//! to preflight, replay, or stage the meter and work together. Native input
//! units and allocation bytes are caller-defined logical quantities, not actual
//! allocator or verifier measurements. The caller must conservatively attribute
//! batch allocations, including setup, witness decoding, and finalization. No
//! actual guest allocation bound, production bounds, or calibration are
//! established; finalization must remain disabled until integration and calibration.

use std::collections::BTreeMap;

/// Spec-defined, stable identifiers. A kind missing from its table is rejected.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct KindId(pub u32);

/// Independent per-transaction and per-batch caps for one precompile kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrecompileSpec {
    pub cost_per_call: u64,
    pub max_calls_per_transaction: u64,
    pub max_calls_per_batch: u64,
}

/// Pricing for a native kind; input units aggregate over all reported calls.
/// The caller defines the input unit for each kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeSpec {
    pub per_call: u64,
    pub per_input_unit: u64,
}

/// Units charged per event or logical unit. No coefficients are implied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Weights {
    pub batch_fixed: u64,
    pub witness_byte: u64,
    pub witness_row: u64,
    pub witness_node: u64,
    pub transaction_intrinsic: u64,
    pub read_base: u64,
    pub read_byte: u64,
    pub write_base: u64,
    pub write_byte: u64,
    pub module_load_base: u64,
    pub module_load_byte: u64,
    pub publish_verification_fixed: u64,
    pub publish_verification_module_byte: u64,
    pub publish_verification_function: u64,
    pub publish_verification_dependency: u64,
    pub publish_verification_imported_handle: u64,
    pub bytecodes: BTreeMap<KindId, u64>,
    pub natives: BTreeMap<KindId, NativeSpec>,
    pub precompiles: BTreeMap<KindId, PrecompileSpec>,
    pub allocation_byte: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub batch: u64,
    pub transaction: u64,
    pub batch_allocation_bytes: u64,
    pub transaction_allocation_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Spec {
    pub weights: Weights,
    pub limits: Limits,
}

/// Batch-scoped events can be recorded only between transactions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchEvent {
    Fixed,
    WitnessBytes(u64),
    WitnessRows(u64),
    WitnessNodes(u64),
    /// Logical bytes allocated outside a transaction, charged to the batch.
    AllocationBytes(u64),
}

/// Transaction-scoped events can be recorded only during a transaction.
/// Read, write and load events each describe one operation and its logical bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionEvent {
    Intrinsic,
    Read {
        bytes: u64,
    },
    Write {
        bytes: u64,
    },
    ModuleLoad {
        bytes: u64,
    },
    Bytecode {
        kind: KindId,
        count: u64,
    },
    /// `input_units` is the caller-defined aggregate across these calls.
    Native {
        kind: KindId,
        calls: u64,
        input_units: u64,
    },
    Precompile {
        kind: KindId,
        calls: u64,
    },
    /// One attempted module. The caller records this before verification and
    /// retains the full charge regardless of whether verification succeeds.
    PublishVerification {
        module_bytes: u64,
        functions: u64,
        dependencies: u64,
        imported_handles: u64,
    },
    AllocationBytes(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MeterError {
    InvalidState,
    UnknownKind,
    ArithmeticOverflow,
    TransactionPrecompileCapExceeded,
    BatchPrecompileCapExceeded,
    TransactionLimitExceeded,
    BatchLimitExceeded,
    TransactionAllocationLimitExceeded,
    BatchAllocationLimitExceeded,
}

/// A single batch with sequential transactions. Finishing a transaction keeps
/// its charges in the batch total; it does not commit caller-side effects.
#[derive(Debug)]
pub struct Meter {
    spec: Spec,
    batch_used: u64,
    transaction_used: Option<u64>,
    transaction_allocation_bytes: u64,
    batch_allocation_bytes: u64,
    precompile_calls: BTreeMap<KindId, u64>,
    batch_precompile_calls: BTreeMap<KindId, u64>,
    finished: bool,
}

impl Meter {
    pub fn new(spec: Spec) -> Self {
        Self {
            spec,
            batch_used: 0,
            transaction_used: None,
            transaction_allocation_bytes: 0,
            batch_allocation_bytes: 0,
            precompile_calls: BTreeMap::new(),
            batch_precompile_calls: BTreeMap::new(),
            finished: false,
        }
    }

    pub fn batch_used(&self) -> u64 {
        self.batch_used
    }
    pub fn transaction_used(&self) -> Option<u64> {
        self.transaction_used
    }

    pub fn batch_allocation_bytes(&self) -> u64 {
        self.batch_allocation_bytes
    }
    pub fn transaction_allocation_bytes(&self) -> Option<u64> {
        self.transaction_used
            .map(|_| self.transaction_allocation_bytes)
    }

    pub fn begin_transaction(&mut self) -> Result<(), MeterError> {
        if self.finished || self.transaction_used.is_some() {
            return Err(MeterError::InvalidState);
        }
        self.precompile_calls.clear();
        self.transaction_allocation_bytes = 0;
        self.transaction_used = Some(0);
        Ok(())
    }

    pub fn finish_transaction(&mut self) -> Result<u64, MeterError> {
        if self.finished {
            return Err(MeterError::InvalidState);
        }
        self.transaction_used.take().ok_or(MeterError::InvalidState)
    }

    pub fn finish_batch(&mut self) -> Result<u64, MeterError> {
        if self.finished || self.transaction_used.is_some() {
            return Err(MeterError::InvalidState);
        }
        self.finished = true;
        Ok(self.batch_used)
    }

    pub fn record_batch(&mut self, event: BatchEvent) -> Result<(), MeterError> {
        if self.finished || self.transaction_used.is_some() {
            return Err(MeterError::InvalidState);
        }
        let w = &self.spec.weights;
        let mut pending_allocation = None;
        let (count, weight) = match event {
            BatchEvent::Fixed => (1, w.batch_fixed),
            BatchEvent::WitnessBytes(n) => (n, w.witness_byte),
            BatchEvent::WitnessRows(n) => (n, w.witness_row),
            BatchEvent::WitnessNodes(n) => (n, w.witness_node),
            BatchEvent::AllocationBytes(n) => {
                let total = add(self.batch_allocation_bytes, n)?;
                if total > self.spec.limits.batch_allocation_bytes {
                    return Err(MeterError::BatchAllocationLimitExceeded);
                }
                pending_allocation = Some(total);
                (n, w.allocation_byte)
            }
        };
        let batch = add(self.batch_used, mul(count, weight)?)?;
        if batch > self.spec.limits.batch {
            return Err(MeterError::BatchLimitExceeded);
        }
        if let Some(total) = pending_allocation {
            self.batch_allocation_bytes = total;
        }
        self.batch_used = batch;
        Ok(())
    }

    pub fn record_transaction(&mut self, event: TransactionEvent) -> Result<(), MeterError> {
        let used = self
            .transaction_used
            .filter(|_| !self.finished)
            .ok_or(MeterError::InvalidState)?;
        let w = &self.spec.weights;
        let mut pending_calls = None;
        let mut pending_allocation = None;
        let cost = match event {
            TransactionEvent::Intrinsic => w.transaction_intrinsic,
            TransactionEvent::Read { bytes } => add(w.read_base, mul(bytes, w.read_byte)?)?,
            TransactionEvent::Write { bytes } => add(w.write_base, mul(bytes, w.write_byte)?)?,
            TransactionEvent::ModuleLoad { bytes } => {
                add(w.module_load_base, mul(bytes, w.module_load_byte)?)?
            }
            TransactionEvent::Bytecode { kind, count } => mul(
                count,
                *w.bytecodes.get(&kind).ok_or(MeterError::UnknownKind)?,
            )?,
            TransactionEvent::Native {
                kind,
                calls,
                input_units,
            } => {
                let native = w.natives.get(&kind).ok_or(MeterError::UnknownKind)?;
                add(
                    mul(calls, native.per_call)?,
                    mul(input_units, native.per_input_unit)?,
                )?
            }
            TransactionEvent::Precompile { kind, calls } => {
                let config = w.precompiles.get(&kind).ok_or(MeterError::UnknownKind)?;
                let total = add(*self.precompile_calls.get(&kind).unwrap_or(&0), calls)?;
                let batch_total =
                    add(*self.batch_precompile_calls.get(&kind).unwrap_or(&0), calls)?;
                if total > config.max_calls_per_transaction {
                    return Err(MeterError::TransactionPrecompileCapExceeded);
                }
                if batch_total > config.max_calls_per_batch {
                    return Err(MeterError::BatchPrecompileCapExceeded);
                }
                pending_calls = Some((kind, total, batch_total));
                mul(calls, config.cost_per_call)?
            }
            TransactionEvent::PublishVerification {
                module_bytes,
                functions,
                dependencies,
                imported_handles,
            } => {
                let cost = add(
                    w.publish_verification_fixed,
                    mul(module_bytes, w.publish_verification_module_byte)?,
                )?;
                let cost = add(cost, mul(functions, w.publish_verification_function)?)?;
                let cost = add(cost, mul(dependencies, w.publish_verification_dependency)?)?;
                add(
                    cost,
                    mul(imported_handles, w.publish_verification_imported_handle)?,
                )?
            }
            TransactionEvent::AllocationBytes(n) => {
                let transaction_bytes = add(self.transaction_allocation_bytes, n)?;
                let batch_bytes = add(self.batch_allocation_bytes, n)?;
                if transaction_bytes > self.spec.limits.transaction_allocation_bytes {
                    return Err(MeterError::TransactionAllocationLimitExceeded);
                }
                if batch_bytes > self.spec.limits.batch_allocation_bytes {
                    return Err(MeterError::BatchAllocationLimitExceeded);
                }
                pending_allocation = Some((transaction_bytes, batch_bytes));
                mul(n, w.allocation_byte)?
            }
        };
        let transaction = add(used, cost)?;
        let batch = add(self.batch_used, cost)?;
        if transaction > self.spec.limits.transaction {
            return Err(MeterError::TransactionLimitExceeded);
        }
        if batch > self.spec.limits.batch {
            return Err(MeterError::BatchLimitExceeded);
        }
        if let Some((transaction_bytes, batch_bytes)) = pending_allocation {
            self.transaction_allocation_bytes = transaction_bytes;
            self.batch_allocation_bytes = batch_bytes;
        }
        if let Some((kind, calls, batch_calls)) = pending_calls {
            self.precompile_calls.insert(kind, calls);
            self.batch_precompile_calls.insert(kind, batch_calls);
        }
        self.transaction_used = Some(transaction);
        self.batch_used = batch;
        Ok(())
    }
}

fn mul(a: u64, b: u64) -> Result<u64, MeterError> {
    a.checked_mul(b).ok_or(MeterError::ArithmeticOverflow)
}
fn add(a: u64, b: u64) -> Result<u64, MeterError> {
    a.checked_add(b).ok_or(MeterError::ArithmeticOverflow)
}

#[cfg(test)]
mod tests {
    use super::*;
    const K: KindId = KindId(7);
    fn spec() -> Spec {
        Spec {
            weights: Weights {
                batch_fixed: 1,
                witness_byte: 2,
                witness_row: 3,
                witness_node: 4,
                transaction_intrinsic: 5,
                read_base: 1,
                read_byte: 2,
                write_base: 2,
                write_byte: 3,
                module_load_base: 3,
                module_load_byte: 4,
                bytecodes: [(K, 5)].into_iter().collect(),
                natives: [(
                    K,
                    NativeSpec {
                        per_call: 6,
                        per_input_unit: 3,
                    },
                )]
                .into_iter()
                .collect(),
                precompiles: [(
                    K,
                    PrecompileSpec {
                        cost_per_call: 7,
                        max_calls_per_transaction: 2,
                        max_calls_per_batch: 4,
                    },
                )]
                .into_iter()
                .collect(),
                publish_verification_fixed: 1,
                publish_verification_module_byte: 2,
                publish_verification_function: 3,
                publish_verification_dependency: 4,
                publish_verification_imported_handle: 5,
                allocation_byte: 8,
            },
            limits: Limits {
                batch: 1000,
                transaction: 500,
                batch_allocation_bytes: 1000,
                transaction_allocation_bytes: 500,
            },
        }
    }

    #[test]
    fn lifecycle_and_weighted_totals() {
        let mut m = Meter::new(spec());
        assert_eq!(
            m.record_transaction(TransactionEvent::Intrinsic),
            Err(MeterError::InvalidState)
        );
        for e in [
            BatchEvent::Fixed,
            BatchEvent::WitnessBytes(2),
            BatchEvent::WitnessRows(1),
            BatchEvent::WitnessNodes(1),
        ] {
            m.record_batch(e).unwrap();
        }
        m.begin_transaction().unwrap();
        assert_eq!(m.begin_transaction(), Err(MeterError::InvalidState));
        assert_eq!(m.finish_batch(), Err(MeterError::InvalidState));
        assert_eq!(
            m.record_batch(BatchEvent::Fixed),
            Err(MeterError::InvalidState)
        );
        for e in [
            TransactionEvent::Intrinsic,
            TransactionEvent::Read { bytes: 1 },
            TransactionEvent::Write { bytes: 1 },
            TransactionEvent::ModuleLoad { bytes: 1 },
            TransactionEvent::Bytecode { kind: K, count: 1 },
            TransactionEvent::Native {
                kind: K,
                calls: 1,
                input_units: 0,
            },
            TransactionEvent::Precompile { kind: K, calls: 1 },
            TransactionEvent::AllocationBytes(1),
        ] {
            m.record_transaction(e).unwrap();
        }
        assert_eq!(m.finish_transaction(), Ok(46));
        assert_eq!(m.finish_batch(), Ok(58));
        assert_eq!(m.finish_batch(), Err(MeterError::InvalidState));
        assert_eq!(m.begin_transaction(), Err(MeterError::InvalidState));
    }

    #[test]
    fn kinds_and_caps_fail_closed_and_reset_each_transaction() {
        let mut m = Meter::new(spec());
        m.begin_transaction().unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::Bytecode {
                kind: KindId(8),
                count: 0
            }),
            Err(MeterError::UnknownKind)
        );
        m.record_transaction(TransactionEvent::Precompile { kind: K, calls: 2 })
            .unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::Precompile { kind: K, calls: 1 }),
            Err(MeterError::TransactionPrecompileCapExceeded)
        );
        assert_eq!(m.transaction_used(), Some(14));
        m.finish_transaction().unwrap();
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::Precompile { kind: K, calls: 2 })
            .unwrap();
        assert_eq!(m.batch_used(), 28);
        m.finish_transaction().unwrap();
        m.begin_transaction().unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::Precompile { kind: K, calls: 1 }),
            Err(MeterError::BatchPrecompileCapExceeded)
        );
        assert_eq!(m.batch_precompile_calls.get(&K), Some(&4));
        assert!(m.precompile_calls.is_empty());
        assert_eq!((m.batch_used(), m.transaction_used()), (28, Some(0)));
    }

    #[test]
    fn failures_leave_totals_and_precompile_counts_unchanged() {
        let mut s = spec();
        s.limits = Limits {
            batch: 12,
            transaction: 10,
            ..spec().limits
        };
        let mut m = Meter::new(s);
        m.record_batch(BatchEvent::Fixed).unwrap();
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::Intrinsic).unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::Precompile { kind: K, calls: 1 }),
            Err(MeterError::TransactionLimitExceeded)
        );
        assert!(m.precompile_calls.is_empty());
        assert!(m.batch_precompile_calls.is_empty());
        assert_eq!(
            m.record_transaction(TransactionEvent::Read { bytes: u64::MAX }),
            Err(MeterError::ArithmeticOverflow)
        );
        assert_eq!((m.batch_used(), m.transaction_used()), (6, Some(5)));
        m.finish_transaction().unwrap();
        m.begin_transaction().unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::Precompile { kind: K, calls: 1 }),
            Err(MeterError::BatchLimitExceeded)
        );
        assert!(m.precompile_calls.is_empty());
        assert!(m.batch_precompile_calls.is_empty());
        assert_eq!((m.batch_used(), m.transaction_used()), (6, Some(0)));
    }

    #[test]
    fn exact_aggregate_limits_succeed() {
        let mut s = spec();
        s.limits = Limits {
            batch: 15,
            transaction: 14,
            ..spec().limits
        };
        let mut m = Meter::new(s);
        m.record_batch(BatchEvent::Fixed).unwrap();
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::Precompile { kind: K, calls: 2 })
            .unwrap();
        assert_eq!((m.batch_used(), m.transaction_used()), (15, Some(14)));
        assert_eq!(m.finish_transaction(), Ok(14));
        assert_eq!(m.finish_batch(), Ok(15));
    }

    #[test]
    fn zero_cost_calls_still_check_cumulative_count_overflow() {
        let mut s = spec();
        s.weights.precompiles.insert(
            K,
            PrecompileSpec {
                cost_per_call: 0,
                max_calls_per_transaction: u64::MAX,
                max_calls_per_batch: u64::MAX,
            },
        );
        let mut m = Meter::new(s);
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::Precompile {
            kind: K,
            calls: u64::MAX,
        })
        .unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::Precompile { kind: K, calls: 1 }),
            Err(MeterError::ArithmeticOverflow)
        );
        assert_eq!(m.precompile_calls.get(&K), Some(&u64::MAX));
        assert_eq!(m.batch_precompile_calls.get(&K), Some(&u64::MAX));
        assert_eq!((m.batch_used(), m.transaction_used()), (0, Some(0)));
        m.finish_transaction().unwrap();
        m.begin_transaction().unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::Precompile { kind: K, calls: 1 }),
            Err(MeterError::ArithmeticOverflow)
        );
        assert!(m.precompile_calls.is_empty());
        assert_eq!(m.batch_precompile_calls.get(&K), Some(&u64::MAX));
    }

    #[test]
    fn precompile_caps_are_isolated_by_kind() {
        let other = KindId(8);
        let mut s = spec();
        s.weights.precompiles.insert(
            other,
            PrecompileSpec {
                cost_per_call: 1,
                max_calls_per_transaction: 1,
                max_calls_per_batch: 1,
            },
        );
        let mut m = Meter::new(s);
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::Precompile { kind: K, calls: 2 })
            .unwrap();
        m.record_transaction(TransactionEvent::Precompile {
            kind: other,
            calls: 1,
        })
        .unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::Precompile {
                kind: other,
                calls: 1
            }),
            Err(MeterError::TransactionPrecompileCapExceeded)
        );
        assert_eq!(m.precompile_calls.get(&K), Some(&2));
        assert_eq!(m.precompile_calls.get(&other), Some(&1));
        m.finish_transaction().unwrap();
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::Precompile { kind: K, calls: 2 })
            .unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::Precompile {
                kind: other,
                calls: 1
            }),
            Err(MeterError::BatchPrecompileCapExceeded)
        );
        assert_eq!(m.batch_precompile_calls.get(&K), Some(&4));
        assert_eq!(m.batch_precompile_calls.get(&other), Some(&1));
        assert_eq!(m.precompile_calls.get(&K), Some(&2));
        assert_eq!(m.precompile_calls.get(&other), None);
    }

    #[test]
    fn publish_verification_charges_structure_at_exact_limits() {
        let mut s = spec();
        s.limits = Limits {
            batch: 56,
            transaction: 55,
            ..spec().limits
        };
        let mut m = Meter::new(s);
        m.record_batch(BatchEvent::Fixed).unwrap();
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::PublishVerification {
            module_bytes: 2,
            functions: 3,
            dependencies: 4,
            imported_handles: 5,
        })
        .unwrap();
        assert_eq!(m.transaction_used(), Some(55));
        assert_eq!(m.finish_transaction(), Ok(55));
        assert_eq!(m.finish_batch(), Ok(56));
    }

    #[test]
    fn publish_verification_rejection_is_atomic() {
        let event = TransactionEvent::PublishVerification {
            module_bytes: 2,
            functions: 3,
            dependencies: 4,
            imported_handles: 5,
        };
        let mut s = spec();
        s.limits = Limits {
            batch: 100,
            transaction: 59,
            ..spec().limits
        };
        let mut m = Meter::new(s);
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::Intrinsic).unwrap();
        assert_eq!(
            m.record_transaction(event),
            Err(MeterError::TransactionLimitExceeded)
        );
        assert_eq!((m.batch_used(), m.transaction_used()), (5, Some(5)));
        assert_eq!(
            m.record_transaction(TransactionEvent::PublishVerification {
                module_bytes: u64::MAX,
                functions: 0,
                dependencies: 0,
                imported_handles: 0,
            }),
            Err(MeterError::ArithmeticOverflow)
        );
        assert_eq!((m.batch_used(), m.transaction_used()), (5, Some(5)));

        let mut s = spec();
        s.weights.publish_verification_fixed = u64::MAX;
        let mut m = Meter::new(s);
        m.begin_transaction().unwrap();
        assert_eq!(
            m.record_transaction(event),
            Err(MeterError::ArithmeticOverflow)
        );
        assert_eq!((m.batch_used(), m.transaction_used()), (0, Some(0)));

        let mut s = spec();
        s.limits = Limits {
            batch: 59,
            transaction: 100,
            ..spec().limits
        };
        let mut m = Meter::new(s);
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::Intrinsic).unwrap();
        assert_eq!(
            m.record_transaction(event),
            Err(MeterError::BatchLimitExceeded)
        );
        assert_eq!((m.batch_used(), m.transaction_used()), (5, Some(5)));
    }

    #[test]
    fn native_prices_calls_and_aggregate_input_with_checked_arithmetic() {
        let mut m = Meter::new(spec());
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::Native {
            kind: K,
            calls: 2,
            input_units: 3,
        })
        .unwrap();
        assert_eq!(m.transaction_used(), Some(21));
        assert_eq!(
            m.record_transaction(TransactionEvent::Native {
                kind: KindId(99),
                calls: 0,
                input_units: 0
            }),
            Err(MeterError::UnknownKind)
        );
        assert_eq!(
            m.record_transaction(TransactionEvent::Native {
                kind: K,
                calls: 0,
                input_units: u64::MAX
            }),
            Err(MeterError::ArithmeticOverflow)
        );
        assert_eq!((m.batch_used(), m.transaction_used()), (21, Some(21)));

        let mut s = spec();
        s.weights.natives.insert(
            K,
            NativeSpec {
                per_call: u64::MAX,
                per_input_unit: 1,
            },
        );
        let mut m = Meter::new(s);
        m.begin_transaction().unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::Native {
                kind: K,
                calls: 1,
                input_units: 1
            }),
            Err(MeterError::ArithmeticOverflow)
        );
        assert_eq!((m.batch_used(), m.transaction_used()), (0, Some(0)));
    }

    #[test]
    fn allocation_caps_accumulate_independently_across_transactions() {
        let mut s = spec();
        s.limits.transaction_allocation_bytes = 3;
        s.limits.batch_allocation_bytes = 5;
        let mut m = Meter::new(s);
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::AllocationBytes(3))
            .unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::AllocationBytes(1)),
            Err(MeterError::TransactionAllocationLimitExceeded)
        );
        assert_eq!(
            (m.transaction_allocation_bytes(), m.batch_allocation_bytes()),
            (Some(3), 3)
        );
        m.finish_transaction().unwrap();
        assert_eq!(m.transaction_allocation_bytes(), None);
        m.begin_transaction().unwrap();
        assert_eq!(m.transaction_allocation_bytes(), Some(0));
        m.record_transaction(TransactionEvent::AllocationBytes(2))
            .unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::AllocationBytes(1)),
            Err(MeterError::BatchAllocationLimitExceeded)
        );
        assert_eq!(
            (m.transaction_allocation_bytes(), m.batch_allocation_bytes()),
            (Some(2), 5)
        );
        assert_eq!((m.transaction_used(), m.batch_used()), (Some(16), 40));
    }

    #[test]
    fn allocation_failed_work_charge_and_count_overflow_are_atomic() {
        let mut s = spec();
        s.limits.transaction = 7;
        let mut m = Meter::new(s);
        m.begin_transaction().unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::AllocationBytes(1)),
            Err(MeterError::TransactionLimitExceeded)
        );
        assert_eq!(
            (m.transaction_allocation_bytes(), m.batch_allocation_bytes()),
            (Some(0), 0)
        );
        assert_eq!((m.transaction_used(), m.batch_used()), (Some(0), 0));

        let mut s = spec();
        s.weights.allocation_byte = 0;
        s.limits.transaction_allocation_bytes = u64::MAX;
        s.limits.batch_allocation_bytes = u64::MAX;
        let mut m = Meter::new(s);
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::AllocationBytes(u64::MAX))
            .unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::AllocationBytes(1)),
            Err(MeterError::ArithmeticOverflow)
        );
        assert_eq!(
            (m.transaction_allocation_bytes(), m.batch_allocation_bytes()),
            (Some(u64::MAX), u64::MAX)
        );
        m.finish_transaction().unwrap();
        m.begin_transaction().unwrap();
        assert_eq!(
            m.record_transaction(TransactionEvent::AllocationBytes(1)),
            Err(MeterError::ArithmeticOverflow)
        );
        assert_eq!(
            (m.transaction_allocation_bytes(), m.batch_allocation_bytes()),
            (Some(0), u64::MAX)
        );
        assert_eq!((m.transaction_used(), m.batch_used()), (Some(0), 0));
    }

    #[test]
    fn batch_and_transaction_allocations_share_batch_cap() {
        let mut s = spec();
        s.limits.batch_allocation_bytes = 6;
        s.limits.transaction_allocation_bytes = 2;
        let mut m = Meter::new(s);
        m.record_batch(BatchEvent::AllocationBytes(1)).unwrap();
        m.begin_transaction().unwrap();
        assert_eq!(m.transaction_allocation_bytes(), Some(0));
        m.record_transaction(TransactionEvent::AllocationBytes(2))
            .unwrap();
        m.finish_transaction().unwrap();
        m.record_batch(BatchEvent::AllocationBytes(1)).unwrap();
        m.begin_transaction().unwrap();
        m.record_transaction(TransactionEvent::AllocationBytes(1))
            .unwrap();
        m.finish_transaction().unwrap();
        m.record_batch(BatchEvent::AllocationBytes(1)).unwrap();
        assert_eq!((m.batch_allocation_bytes(), m.batch_used()), (6, 48));
        assert_eq!(
            m.record_batch(BatchEvent::AllocationBytes(1)),
            Err(MeterError::BatchAllocationLimitExceeded)
        );
        assert_eq!((m.batch_allocation_bytes(), m.batch_used()), (6, 48));
    }

    #[test]
    fn batch_allocation_failures_do_not_mutate_totals() {
        let mut s = spec();
        s.limits.batch = 7;
        let mut m = Meter::new(s);
        assert_eq!(
            m.record_batch(BatchEvent::AllocationBytes(1)),
            Err(MeterError::BatchLimitExceeded)
        );
        assert_eq!((m.batch_allocation_bytes(), m.batch_used()), (0, 0));
        assert_eq!(
            m.record_batch(BatchEvent::AllocationBytes(u64::MAX)),
            Err(MeterError::BatchAllocationLimitExceeded)
        );
        assert_eq!((m.batch_allocation_bytes(), m.batch_used()), (0, 0));
        let mut s = spec();
        s.limits.batch_allocation_bytes = u64::MAX;
        let mut m = Meter::new(s);
        assert_eq!(
            m.record_batch(BatchEvent::AllocationBytes(u64::MAX)),
            Err(MeterError::ArithmeticOverflow)
        );
        assert_eq!((m.batch_allocation_bytes(), m.batch_used()), (0, 0));
        let mut s = spec();
        s.weights.allocation_byte = 0;
        s.limits.batch_allocation_bytes = u64::MAX;
        let mut m = Meter::new(s);
        m.record_batch(BatchEvent::AllocationBytes(u64::MAX))
            .unwrap();
        assert_eq!(
            m.record_batch(BatchEvent::AllocationBytes(1)),
            Err(MeterError::ArithmeticOverflow)
        );
        assert_eq!((m.batch_allocation_bytes(), m.batch_used()), (u64::MAX, 0));
    }
}
