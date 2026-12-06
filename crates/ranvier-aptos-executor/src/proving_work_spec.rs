// SPDX-License-Identifier: AGPL-3.0-or-later
//! Proving-work section for a future externally authenticated execution spec.
//!
//! This type does not authenticate, decode with resource bounds, or enforce
//! the spec. Inventories must come from trusted configuration, never a witness.
//! Runtime conversion remains unavailable until execution hooks, authenticated
//! conversion, calibration and complete coverage are qualified. Arithmetic
//! support alone does not establish readiness. No production coefficients are
//! selected here.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// BCS variant order is part of the proposed section schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Calibrated<T> {
    Placeholder,
    Value(T),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindWeight {
    pub kind: u32,
    pub weight: Calibrated<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeWeight {
    pub kind: u32,
    pub per_call: Calibrated<u64>,
    pub per_input_unit: Calibrated<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrecompileWeight {
    pub kind: u32,
    pub per_call: Calibrated<u64>,
    pub max_calls_per_transaction: Calibrated<u64>,
    pub max_calls_per_batch: Calibrated<u64>,
}

/// Provisional policy choices; their variant order is part of the BCS schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntrinsicLimitPolicy {
    MempoolDiscardSealedBatchInvalid,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DynamicLimitPolicy {
    /// Evaluate the transaction cap first. A dynamic precharge crossing it
    /// yields Keep OOG and clamps transaction work to its limit. Check the
    /// batch as batch-before-transaction plus clamped transaction total;
    /// do not add already counted transaction charges again. Exceeding the
    /// batch cap invalidates the batch; the sequencer must not seal it. Only
    /// body writes revert;
    /// ordinary fee, sequence and epilogue effects remain. Replay uses a
    /// fresh meter scope.
    TransactionFirstClampThenBatchKeepOutOfGasReplayFreshScope,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BatchLimitPolicy {
    InvalidBatch,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModulePublicationPolicy {
    /// Staged or uncommitted code is covered by publish precharge. It does
    /// not acquire a committed-generation first-use key before commit. The
    /// first subsequent use after commit pays the normal first-use charge.
    StagedPublishPrechargeCommittedFirstUseAfterCommit,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForcedOutcomePolicy {
    /// Keep success, abort and out-of-gas use ordinary fee and sequence
    /// semantics and commit their legitimate writes. A discard leaves the L2
    /// root unchanged. Both outcomes consume the forced queue item and advance
    /// its cursor. An invalid batch or host failure consumes nothing. The L1
    /// reservation fee is separate from the L2 fee.
    KeepFeesAndSequenceDiscardRootUnchangedConsumeQueue,
}

/// Field and variant order define the proposed BCS representation. Version 1
/// is a schema version, not approval of a production policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvingWorkSpecV1 {
    pub schema_version: u32,
    pub semantics_version: u32,
    pub batch_fixed: Calibrated<u64>,
    pub witness_byte: Calibrated<u64>,
    pub witness_row: Calibrated<u64>,
    pub witness_node: Calibrated<u64>,
    pub transaction_intrinsic: Calibrated<u64>,
    pub read_base: Calibrated<u64>,
    pub read_byte: Calibrated<u64>,
    pub write_base: Calibrated<u64>,
    pub write_byte: Calibrated<u64>,
    pub module_access: Calibrated<u64>,
    pub module_first_use_base: Calibrated<u64>,
    pub module_first_use_byte: Calibrated<u64>,
    pub publish_verification_fixed: Calibrated<u64>,
    pub publish_verification_module_byte: Calibrated<u64>,
    pub publish_verification_function: Calibrated<u64>,
    pub publish_verification_dependency: Calibrated<u64>,
    pub publish_verification_imported_handle: Calibrated<u64>,
    pub allocation_byte: Calibrated<u64>,
    pub bytecodes: Vec<KindWeight>,
    pub natives: Vec<NativeWeight>,
    pub precompiles: Vec<PrecompileWeight>,
    pub transaction_limit: Calibrated<u64>,
    pub batch_limit: Calibrated<u64>,
    pub transaction_allocation_bytes: Calibrated<u64>,
    pub batch_allocation_bytes: Calibrated<u64>,
    pub transaction_module_access_limit: Calibrated<u64>,
    pub module_name_max_bytes: Calibrated<u64>,
    pub batch_first_use_limit: Calibrated<u64>,
    /// Reserved work units for cleanup. Production configuration must remain
    /// Placeholder until cleanup is proved bounded; structural validity does
    /// not qualify any value, including zero.
    pub cleanup_reserve: Calibrated<u64>,
    pub intrinsic_limit_policy: Calibrated<IntrinsicLimitPolicy>,
    pub dynamic_limit_policy: Calibrated<DynamicLimitPolicy>,
    pub batch_limit_policy: Calibrated<BatchLimitPolicy>,
    pub forced_outcome_policy: Calibrated<ForcedOutcomePolicy>,
    pub module_publication_policy: Calibrated<ModulePublicationPolicy>,
}

/// These sets are independently trusted and describe the complete supported
/// inventory for the selected semantics, including intentionally empty sets.
pub struct RequiredKinds<'a> {
    pub bytecodes: &'a BTreeSet<u32>,
    pub natives: &'a BTreeSet<u32>,
    pub precompiles: &'a BTreeSet<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecError {
    UnsupportedVersion,
    Placeholder,
    KindInventory,
    InvalidLimits,
    CoreSemanticsUnavailable,
}

fn require_calibrated<T>(v: &Calibrated<T>) -> Result<&T, SpecError> {
    match v {
        Calibrated::Placeholder => Err(SpecError::Placeholder),
        Calibrated::Value(v) => Ok(v),
    }
}

fn value(v: &Calibrated<u64>) -> Result<u64, SpecError> {
    match v {
        Calibrated::Placeholder => Err(SpecError::Placeholder),
        Calibrated::Value(v) => Ok(*v),
    }
}

fn inventory(ids: impl Iterator<Item = u32>, required: &BTreeSet<u32>) -> Result<(), SpecError> {
    if ids.eq(required.iter().copied()) {
        Ok(())
    } else {
        Err(SpecError::KindInventory)
    }
}

impl ProvingWorkSpecV1 {
    /// Structural validation only. Success does not authenticate or authorize
    /// this spec, qualify it, establish that zero weights are safe, bound decoding,
    /// or prove the weights conservative. Versions 1 are provisional.
    pub fn validate_structure(&self, required: &RequiredKinds<'_>) -> Result<(), SpecError> {
        if self.schema_version != 1 || self.semantics_version != 1 {
            return Err(SpecError::UnsupportedVersion);
        }
        inventory(self.bytecodes.iter().map(|x| x.kind), required.bytecodes)?;
        inventory(self.natives.iter().map(|x| x.kind), required.natives)?;
        inventory(
            self.precompiles.iter().map(|x| x.kind),
            required.precompiles,
        )?;
        value(&self.batch_fixed)?;
        value(&self.witness_byte)?;
        value(&self.witness_row)?;
        value(&self.witness_node)?;
        value(&self.transaction_intrinsic)?;
        value(&self.read_base)?;
        value(&self.read_byte)?;
        value(&self.write_base)?;
        value(&self.write_byte)?;
        value(&self.module_access)?;
        value(&self.module_first_use_base)?;
        value(&self.module_first_use_byte)?;
        value(&self.publish_verification_fixed)?;
        value(&self.publish_verification_module_byte)?;
        value(&self.publish_verification_function)?;
        value(&self.publish_verification_dependency)?;
        value(&self.publish_verification_imported_handle)?;
        value(&self.allocation_byte)?;
        for entry in &self.bytecodes {
            value(&entry.weight)?;
        }
        for entry in &self.natives {
            value(&entry.per_call)?;
            value(&entry.per_input_unit)?;
        }
        for entry in &self.precompiles {
            value(&entry.per_call)?;
            let transaction = value(&entry.max_calls_per_transaction)?;
            let batch = value(&entry.max_calls_per_batch)?;
            if transaction > batch {
                return Err(SpecError::InvalidLimits);
            }
        }
        let transaction = value(&self.transaction_limit)?;
        let batch = value(&self.batch_limit)?;
        let transaction_bytes = value(&self.transaction_allocation_bytes)?;
        let batch_bytes = value(&self.batch_allocation_bytes)?;
        let module_access_limit = value(&self.transaction_module_access_limit)?;
        let module_name_max_bytes = value(&self.module_name_max_bytes)?;
        let batch_first_use_limit = value(&self.batch_first_use_limit)?;
        let cleanup_reserve = value(&self.cleanup_reserve)?;
        require_calibrated(&self.intrinsic_limit_policy)?;
        require_calibrated(&self.dynamic_limit_policy)?;
        require_calibrated(&self.batch_limit_policy)?;
        require_calibrated(&self.forced_outcome_policy)?;
        require_calibrated(&self.module_publication_policy)?;
        if transaction == 0
            || batch == 0
            || transaction > batch
            || transaction_bytes == 0
            || batch_bytes == 0
            || transaction_bytes > batch_bytes
            || module_access_limit == 0
            || module_name_max_bytes == 0
            || batch_first_use_limit == 0
            || cleanup_reserve > transaction
            || cleanup_reserve > batch
        {
            return Err(SpecError::InvalidLimits);
        }
        Ok(())
    }

    /// Structural success is not readiness: finalization remains unavailable
    /// until hooks, authenticated conversion, calibration and coverage qualify.
    pub fn validate_for_finalization(&self, required: &RequiredKinds<'_>) -> Result<(), SpecError> {
        self.validate_structure(required)?;
        Err(SpecError::CoreSemanticsUnavailable)
    }

    /// Fail closed while the complete semantics cannot be finalized.
    pub fn to_core(
        &self,
        required: &RequiredKinds<'_>,
    ) -> Result<ranvier_core::proving_work::Spec, SpecError> {
        self.validate_for_finalization(required)?;
        Err(SpecError::CoreSemanticsUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Calibrated::{Placeholder, Value};

    fn sample() -> ProvingWorkSpecV1 {
        ProvingWorkSpecV1 {
            schema_version: 1,
            semantics_version: 1,
            batch_fixed: Value(1),
            witness_byte: Value(1),
            witness_row: Value(1),
            witness_node: Value(1),
            transaction_intrinsic: Value(1),
            read_base: Value(1),
            read_byte: Value(1),
            write_base: Value(1),
            write_byte: Value(1),
            module_access: Value(1),
            module_first_use_base: Value(1),
            module_first_use_byte: Value(1),
            publish_verification_fixed: Value(1),
            publish_verification_module_byte: Value(1),
            publish_verification_function: Value(1),
            publish_verification_dependency: Value(1),
            publish_verification_imported_handle: Value(1),
            allocation_byte: Value(1),
            bytecodes: vec![
                KindWeight {
                    kind: 1,
                    weight: Value(2),
                },
                KindWeight {
                    kind: 256,
                    weight: Value(3),
                },
            ],
            natives: vec![NativeWeight {
                kind: 2,
                per_call: Value(4),
                per_input_unit: Value(5),
            }],
            precompiles: vec![PrecompileWeight {
                kind: 3,
                per_call: Value(6),
                max_calls_per_transaction: Value(1),
                max_calls_per_batch: Value(2),
            }],
            transaction_limit: Value(10),
            batch_limit: Value(20),
            transaction_allocation_bytes: Value(30),
            batch_allocation_bytes: Value(40),
            transaction_module_access_limit: Value(50),
            module_name_max_bytes: Value(60),
            batch_first_use_limit: Value(70),
            cleanup_reserve: Value(8),
            intrinsic_limit_policy: Value(IntrinsicLimitPolicy::MempoolDiscardSealedBatchInvalid),
            dynamic_limit_policy: Value(
                DynamicLimitPolicy::TransactionFirstClampThenBatchKeepOutOfGasReplayFreshScope,
            ),
            batch_limit_policy: Value(BatchLimitPolicy::InvalidBatch),
            forced_outcome_policy: Value(
                ForcedOutcomePolicy::KeepFeesAndSequenceDiscardRootUnchangedConsumeQueue,
            ),
            module_publication_policy: Value(
                ModulePublicationPolicy::StagedPublishPrechargeCommittedFirstUseAfterCommit,
            ),
        }
    }

    fn check(spec: &ProvingWorkSpecV1) -> Result<(), SpecError> {
        let b = [1, 256].into_iter().collect();
        let n = [2].into_iter().collect();
        let p = [3].into_iter().collect();
        spec.validate_structure(&RequiredKinds {
            bytecodes: &b,
            natives: &n,
            precompiles: &p,
        })
    }

    #[test]
    fn synthetic_bcs_roundtrip_and_core_fail_closed() {
        let spec = sample();
        let encoded = bcs::to_bytes(&spec).unwrap();
        let decoded: ProvingWorkSpecV1 = bcs::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, spec);
        assert_eq!(check(&decoded), Ok(()));
        assert_eq!(
            bcs::to_bytes(&Calibrated::<u64>::Placeholder).unwrap(),
            vec![0]
        );
        let b = [1, 256].into_iter().collect();
        let n = [2].into_iter().collect();
        let p = [3].into_iter().collect();
        let required = RequiredKinds {
            bytecodes: &b,
            natives: &n,
            precompiles: &p,
        };
        assert_eq!(
            decoded.validate_for_finalization(&required),
            Err(SpecError::CoreSemanticsUnavailable)
        );
        assert_eq!(
            decoded.to_core(&required),
            Err(SpecError::CoreSemanticsUnavailable)
        );
        let mut trailing = encoded;
        trailing.push(0);
        assert!(bcs::from_bytes::<ProvingWorkSpecV1>(&trailing).is_err());
    }

    #[test]
    fn synthetic_bcs_field_order_matches_independent_encoding() {
        let mut spec = sample();
        spec.batch_fixed = Value(1);
        spec.witness_byte = Value(2);
        spec.witness_row = Value(3);
        spec.witness_node = Value(4);
        spec.transaction_intrinsic = Value(5);
        spec.read_base = Value(6);
        spec.read_byte = Value(7);
        spec.write_base = Value(8);
        spec.write_byte = Value(9);
        spec.module_access = Value(10);
        spec.module_first_use_base = Value(11);
        spec.module_first_use_byte = Value(12);
        spec.publish_verification_fixed = Value(13);
        spec.publish_verification_module_byte = Value(14);
        spec.publish_verification_function = Value(15);
        spec.publish_verification_dependency = Value(16);
        spec.publish_verification_imported_handle = Value(17);
        spec.allocation_byte = Value(18);
        // Independently assemble the BCS primitives in documented field order:
        // u32 little endian, enum variant 1, u64 little endian, then vector
        // lengths (single-byte ULEB128 here) and their entries.
        let mut expected = Vec::new();
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&1u32.to_le_bytes());
        fn append_value(out: &mut Vec<u8>, value: u64) {
            out.push(1);
            out.extend_from_slice(&value.to_le_bytes());
        }
        for value in 1..=18 {
            append_value(&mut expected, value);
        }
        expected.push(2);
        expected.extend_from_slice(&1u32.to_le_bytes());
        append_value(&mut expected, 2);
        expected.extend_from_slice(&256u32.to_le_bytes());
        append_value(&mut expected, 3);
        expected.push(1);
        expected.extend_from_slice(&2u32.to_le_bytes());
        append_value(&mut expected, 4);
        append_value(&mut expected, 5);
        expected.push(1);
        expected.extend_from_slice(&3u32.to_le_bytes());
        append_value(&mut expected, 6);
        append_value(&mut expected, 1);
        append_value(&mut expected, 2);
        for value in [10, 20, 30, 40, 50, 60, 70] {
            append_value(&mut expected, value);
        }
        append_value(&mut expected, 8);
        // Five calibrated Value variants, each followed by policy variant 0.
        expected.extend_from_slice(&[1, 0, 1, 0, 1, 0, 1, 0, 1, 0]);
        assert_eq!(bcs::to_bytes(&spec).unwrap(), expected);
    }

    #[test]
    fn policy_placeholders_have_distinct_wire_positions() {
        let base = sample();
        let encoded = bcs::to_bytes(&base).unwrap();
        let prefix_len = encoded.len() - 10;
        assert_eq!(&encoded[prefix_len..], &[1, 0, 1, 0, 1, 0, 1, 0, 1, 0]);
        for missing in 0..5 {
            let mut spec = base.clone();
            match missing {
                0 => spec.intrinsic_limit_policy = Placeholder,
                1 => spec.dynamic_limit_policy = Placeholder,
                2 => spec.batch_limit_policy = Placeholder,
                3 => spec.forced_outcome_policy = Placeholder,
                4 => spec.module_publication_policy = Placeholder,
                _ => unreachable!(),
            }
            let mut expected = encoded[..prefix_len].to_vec();
            for position in 0..5 {
                if position == missing {
                    expected.push(0);
                } else {
                    expected.extend_from_slice(&[1, 0]);
                }
            }
            assert_eq!(bcs::to_bytes(&spec).unwrap(), expected);
            assert_eq!(check(&spec), Err(SpecError::Placeholder));
        }
    }

    #[test]
    fn versions_inventory_and_order_fail_closed() {
        let mut spec = sample();
        spec.semantics_version = 2;
        assert_eq!(check(&spec), Err(SpecError::UnsupportedVersion));
        spec = sample();
        spec.schema_version = 2;
        assert_eq!(check(&spec), Err(SpecError::UnsupportedVersion));
        spec = sample();
        spec.bytecodes.reverse();
        assert_eq!(check(&spec), Err(SpecError::KindInventory));
        spec = sample();
        spec.bytecodes[1].kind = 1;
        assert_eq!(check(&spec), Err(SpecError::KindInventory));
        spec = sample();
        spec.bytecodes.pop();
        assert_eq!(check(&spec), Err(SpecError::KindInventory));
        spec = sample();
        spec.natives[0].kind = 42;
        assert_eq!(check(&spec), Err(SpecError::KindInventory));
        spec = sample();
        spec.precompiles.clear();
        assert_eq!(check(&spec), Err(SpecError::KindInventory));
    }

    #[test]
    fn placeholders_and_limits_rejected() {
        let mut spec = sample();
        spec.publish_verification_fixed = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.module_access = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.module_first_use_base = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.module_first_use_byte = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.natives[0].per_input_unit = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.bytecodes[0].weight = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.precompiles[0].max_calls_per_batch = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.transaction_allocation_bytes = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.transaction_module_access_limit = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.transaction_module_access_limit = Value(0);
        assert_eq!(check(&spec), Err(SpecError::InvalidLimits));
        spec = sample();
        spec.module_name_max_bytes = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.module_name_max_bytes = Value(0);
        assert_eq!(check(&spec), Err(SpecError::InvalidLimits));
        spec = sample();
        spec.batch_first_use_limit = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.batch_first_use_limit = Value(0);
        assert_eq!(check(&spec), Err(SpecError::InvalidLimits));
        spec = sample();
        spec.cleanup_reserve = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.cleanup_reserve = Value(11);
        assert_eq!(check(&spec), Err(SpecError::InvalidLimits));
        spec.cleanup_reserve = Value(10);
        assert_eq!(check(&spec), Ok(()));
        // Zero is accepted only structurally, not as a qualified reserve.
        spec.cleanup_reserve = Value(0);
        assert_eq!(check(&spec), Ok(()));
        spec = sample();
        spec.intrinsic_limit_policy = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.dynamic_limit_policy = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.batch_limit_policy = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.forced_outcome_policy = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.module_publication_policy = Placeholder;
        assert_eq!(check(&spec), Err(SpecError::Placeholder));
        spec = sample();
        spec.transaction_limit = Value(21);
        assert_eq!(check(&spec), Err(SpecError::InvalidLimits));
        spec = sample();
        spec.batch_allocation_bytes = Value(0);
        assert_eq!(check(&spec), Err(SpecError::InvalidLimits));
        spec = sample();
        spec.precompiles[0].max_calls_per_transaction = Value(3);
        assert_eq!(check(&spec), Err(SpecError::InvalidLimits));
    }
}
