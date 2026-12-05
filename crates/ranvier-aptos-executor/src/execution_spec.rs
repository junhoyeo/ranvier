// SPDX-License-Identifier: AGPL-3.0-or-later
//! Draft execution specification. Not yet wired into settlement or finalization.

use crate::proving_work_spec::{Calibrated, ProvingWorkSpecV1};
use aptos_crypto::HashValue;
use serde::{Deserialize, Serialize};

/// Separate from all legacy profile identity domains.
pub const EXECUTION_SPEC_V1_DOMAIN: &[u8] = b"ranvier/canonical-execution-spec/v1\0";

/// Draft wire representation. This type does not authorize finalization.
/// No deployment address is included: those are pinned by the instance domain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionSpecV1 {
    pub version: u32,
    pub chain_id: Calibrated<u8>,
    pub genesis_profile_id: Calibrated<[u8; 32]>,
    pub genesis_state_root: Calibrated<[u8; 32]>,
    /// Identity of the exact VM and verifier implementation artifacts.
    pub vm_implementation_hash: Calibrated<[u8; 32]>,
    pub verifier_implementation_hash: Calibrated<[u8; 32]>,
    pub deserializer_implementation_hash: Calibrated<[u8; 32]>,
    pub native_struct_implementation_hash: Calibrated<[u8; 32]>,
    /// Exact canonical encoding of the effective verifier configuration.
    pub verifier_config_bcs: Calibrated<Vec<u8>>,
    pub gas_schedule_hash: Calibrated<[u8; 32]>,
    pub fee_policy: Calibrated<FeePolicyV1>,
    pub reserved_addresses: Vec<[u8; 32]>,
    pub witness: WitnessLimitsV1,
    pub proving_work: ProvingWorkSpecV1,
    pub data_availability: DataAvailabilitySpecV1,
}

/// Fee semantics must be explicitly selected; unresolved semantics cannot be
/// treated as a deployed fee policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FeePolicyV1 {
    Burn,
    TransferToHolder,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessLimitsV1 {
    pub max_bytes: Calibrated<u64>,
    pub max_rows: Calibrated<u64>,
    pub max_reads: Calibrated<u64>,
    pub max_writes: Calibrated<u64>,
    pub max_proof_nodes: Calibrated<u64>,
}

impl ExecutionSpecV1 {
    /// BCS field order follows the declarations above; the domain is not BCS.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, bcs::Error> {
        bcs::to_bytes(self)
    }

    /// This digest is a draft commitment, not an authorization or a pin.
    pub fn draft_hash(&self) -> Result<[u8; 32], bcs::Error> {
        Ok(hash_canonical_bytes(&self.canonical_bytes()?))
    }
}

fn hash_canonical_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut preimage = EXECUTION_SPEC_V1_DOMAIN.to_vec();
    preimage.extend_from_slice(bytes);
    let mut digest = [0; 32];
    digest.copy_from_slice(HashValue::sha3_256_of(&preimage).as_ref());
    digest
}

/// Data availability, forced inclusion and escape policy. All values are
/// explicitly calibrated; proposals do not qualify as approved values.
/// Fee units are L1 native smallest units per proving-work unit. The encoded
/// transaction length is the exact signed transaction byte length.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataAvailabilitySpecV1 {
    pub envelope_codec: Calibrated<u16>,
    pub commitment_algorithm: Calibrated<u16>,
    pub max_batch_data_bytes: Calibrated<u64>,
    pub forced_window_blocks: Calibrated<u64>,
    pub escape_inactivity_blocks: Calibrated<u64>,
    pub max_forced_tx_bytes: Calibrated<u64>,
    pub max_forced_entries_per_block: Calibrated<u64>,
    pub max_forced_work_per_block: Calibrated<u64>,
    pub max_forced_bytes_per_block: Calibrated<u64>,
    pub max_forced_outstanding_work: Calibrated<u64>,
    pub max_forced_outstanding_bytes: Calibrated<u64>,
    pub forced_work_per_tx: Calibrated<u64>,
    pub forced_work_per_byte: Calibrated<u64>,
    pub forced_fixed_work_overhead: Calibrated<u64>,
    pub forced_fixed_bytes_overhead: Calibrated<u64>,
    pub forced_fee_per_work: Calibrated<u128>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_hash_vector() {
        assert_eq!(
            hash_canonical_bytes(&[1, 2, 3]),
            [
                204, 176, 9, 40, 46, 186, 161, 254, 50, 111, 183, 178, 66, 166, 155, 229, 45, 98,
                140, 251, 130, 171, 53, 176, 194, 247, 191, 88, 193, 67, 128, 219
            ]
        );
    }

    #[test]
    fn every_da_field_changes_the_commitment() {
        let baseline = DataAvailabilitySpecV1 {
            envelope_codec: Calibrated::Placeholder,
            commitment_algorithm: Calibrated::Placeholder,
            max_batch_data_bytes: Calibrated::Placeholder,
            forced_window_blocks: Calibrated::Placeholder,
            escape_inactivity_blocks: Calibrated::Placeholder,
            max_forced_tx_bytes: Calibrated::Placeholder,
            max_forced_entries_per_block: Calibrated::Placeholder,
            max_forced_work_per_block: Calibrated::Placeholder,
            max_forced_bytes_per_block: Calibrated::Placeholder,
            max_forced_outstanding_work: Calibrated::Placeholder,
            max_forced_outstanding_bytes: Calibrated::Placeholder,
            forced_work_per_tx: Calibrated::Placeholder,
            forced_work_per_byte: Calibrated::Placeholder,
            forced_fixed_work_overhead: Calibrated::Placeholder,
            forced_fixed_bytes_overhead: Calibrated::Placeholder,
            forced_fee_per_work: Calibrated::Placeholder,
        };
        let bytes = bcs::to_bytes(&baseline).unwrap();
        assert_eq!(
            bcs::from_bytes::<DataAvailabilitySpecV1>(&bytes).unwrap(),
            baseline
        );
        let hash = hash_canonical_bytes(&bytes);
        macro_rules! check {
            ($field:ident) => {{
                let mut changed = baseline.clone();
                changed.$field = Calibrated::Value(1);
                assert_ne!(
                    hash_canonical_bytes(&bcs::to_bytes(&changed).unwrap()),
                    hash,
                    stringify!($field)
                );
            }};
        }
        check!(envelope_codec);
        check!(commitment_algorithm);
        check!(max_batch_data_bytes);
        check!(forced_window_blocks);
        check!(escape_inactivity_blocks);
        check!(max_forced_tx_bytes);
        check!(max_forced_entries_per_block);
        check!(max_forced_work_per_block);
        check!(max_forced_bytes_per_block);
        check!(max_forced_outstanding_work);
        check!(max_forced_outstanding_bytes);
        check!(forced_work_per_tx);
        check!(forced_work_per_byte);
        check!(forced_fixed_work_overhead);
        check!(forced_fixed_bytes_overhead);
        check!(forced_fee_per_work);
    }
}
