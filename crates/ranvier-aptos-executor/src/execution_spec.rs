// SPDX-License-Identifier: AGPL-3.0-or-later
//! Draft execution specification. Not yet wired into settlement or finalization.

use crate::{proving_cost_policy::ProvingCostPolicy, proving_work_spec::Calibrated};
use aptos_crypto::HashValue;
use serde::{Deserialize, Serialize};

/// Separate from all legacy profile identity domains.
pub const EXECUTION_SPEC_V1_DOMAIN: &[u8] = b"ranvier/canonical-execution-spec/v1\0";

/// V3 public-value component commitment domain, without a trailing NUL.
pub const V3_SPEC_COMMITMENT_V1_DOMAIN: &[u8] = b"ranvier/v3-spec-commitment/v1";

/// Draft wire representation. This type does not authorize finalization.
/// No deployment address is included: those are pinned by the instance domain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionSpecV1 {
    pub version: u32,
    pub execution_mode: Calibrated<ExecutionModeV1>,
    pub chain_id: Calibrated<u8>,
    pub genesis_profile_id: Calibrated<[u8; 32]>,
    pub genesis_state_root: Calibrated<[u8; 32]>,
    pub genesis_version: Calibrated<u64>,
    /// Identity of the exact VM and verifier implementation artifacts.
    pub vm_implementation_hash: Calibrated<[u8; 32]>,
    pub verifier_implementation_hash: Calibrated<[u8; 32]>,
    pub deserializer_implementation_hash: Calibrated<[u8; 32]>,
    pub native_struct_implementation_hash: Calibrated<[u8; 32]>,
    /// Complete canonical verifier configuration, including all effective limits.
    pub verifier_config: Calibrated<crate::verifier_spec::VerifierConfigV1>,
    /// Exact canonical BCS of the full effective upstream Features value.
    pub features_bcs: Calibrated<Vec<u8>>,
    pub delayed_field_optimization: Calibrated<DelayedFieldOptimizationV1>,
    pub builtins: BuiltinOverridesV1,
    pub gas_schedule_hash: Calibrated<[u8; 32]>,
    pub fee_policy: Calibrated<FeePolicyV1>,
    /// User transactions below this price must be rejected before execution.
    pub minimum_user_gas_unit_price: Calibrated<u64>,
    pub system_issuance_gas_policy: Calibrated<SystemIssuanceGasPolicyV1>,
    pub reserved_addresses: Vec<[u8; 32]>,
    pub witness: WitnessLimitsV1,
    pub proving_work: ProvingCostPolicy,
    pub data_availability: DataAvailabilitySpecV1,
    /// Provisional escape witness encoding and resource limits.
    pub exit: Calibrated<ExitSpecV1>,
}

/// Block-STM is not permitted by the draft v3 execution profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionModeV1 {
    SequentialOnly,
}

/// Owner-selected diagnostic policy, not qualified for finalization. The
/// sponsored variant requires an Ed25519 sender and Ed25519 fee payer, with no secondary signers.
/// All other authenticator forms are outside this inventory.
pub fn provisional_proving_cost_policy() -> ProvingCostPolicy {
    use crate::proving_cost_policy::{AuthAllowance, AuthKind, PROVISIONAL_COST_ESTIMATES as e};
    let v = Calibrated::Value;
    ProvingCostPolicy {
        schema_version: 6,
        batch_fixed: v(e.batch_fixed),
        issuance_base: v(e.issuance_base),
        issuance_per_deposit: v(e.issuance_per_deposit),
        max_deposits: v(e.max_deposits),
        witness_byte: v(e.witness_byte),
        authenticators: vec![
            AuthAllowance {
                kind: AuthKind::SingleEd25519,
                max_signers: v(1),
                forced_keep_allowed: Calibrated::Value(true),
                cost: v(e.auth_per_kept_transaction),
            },
            AuthAllowance {
                kind: AuthKind::FeePayerEd25519,
                max_signers: v(2),
                forced_keep_allowed: Calibrated::Value(false),
                cost: v(e.fee_payer_auth_per_kept_transaction),
            },
        ],
        signed_byte: v(e.signed_byte),
        execution_gas: v(e.execution_gas),
        io_gas: v(e.io_gas),
        discard: v(e.forced_discard),
        forced_count: v(e.max_forced_items),
        batch_budget: v(e.batch_budget),
        max_tx_bytes: v(e.max_user_tx_bytes),
        max_forced_tx_bytes: v(e.max_forced_tx_bytes),
        max_user_execution_gas: v(e.max_user_execution_gas),
        max_user_io_gas: v(e.max_user_io_gas),
        max_batch_witness_bytes: v(e.max_witness_bytes),
        max_forced_execution_gas: v(e.max_forced_execution_gas),
        max_forced_io_gas: v(e.max_forced_io_gas),
    }
}

/// Maximum encoded size of an embedded spec in this draft. This is not an
/// allocation bound for decoding untrusted BCS; this API accepts only bytes
/// compiled into the guest and a digest independently fixed in the same build.
pub const MAX_EMBEDDED_EXECUTION_SPEC_BYTES: usize = 65_536;

/// A canonical spec decoded from build-owned static bytes after checking its
/// build-owned digest. Static lifetime alone does not establish provenance:
/// callers must never derive either input from a host or witness.
pub struct CompiledExecutionSpecV1 {
    spec: ExecutionSpecV1,
    digest: [u8; 32],
}

/// A spec that passed all finalization checks. No current draft can construct
/// this type: finalization deliberately remains unimplemented.
pub struct QualifiedExecutionSpecV1(CompiledExecutionSpecV1);

impl CompiledExecutionSpecV1 {
    pub fn from_embedded(
        bytes: &'static [u8],
        expected_digest: &'static [u8; 32],
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            bytes.len() <= MAX_EMBEDDED_EXECUTION_SPEC_BYTES,
            "embedded spec too large"
        );
        anyhow::ensure!(
            &hash_canonical_bytes(bytes) == expected_digest,
            "embedded spec digest mismatch"
        );
        let spec: ExecutionSpecV1 = bcs::from_bytes(bytes)?;
        anyhow::ensure!(spec.version == 1, "unsupported execution spec version");
        anyhow::ensure!(
            spec.proving_work.schema_version == 6,
            "unsupported proving policy schema"
        );
        anyhow::ensure!(
            spec.canonical_bytes()? == bytes,
            "noncanonical execution spec"
        );
        Ok(Self {
            spec,
            digest: *expected_digest,
        })
    }

    /// Diagnostic inspection only; this does not qualify or authorize the spec.
    pub fn spec(&self) -> &ExecutionSpecV1 {
        &self.spec
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub(crate) fn qualify_for_finalization(self) -> anyhow::Result<QualifiedExecutionSpecV1> {
        self.spec.validate_for_finalization(&self.digest)?;
        Ok(QualifiedExecutionSpecV1(self))
    }
}

impl QualifiedExecutionSpecV1 {
    /// VM, transaction admission, and cost code must all use this same value.
    pub fn spec(&self) -> &ExecutionSpecV1 {
        self.0.spec()
    }
    pub fn digest(&self) -> &[u8; 32] {
        self.0.digest()
    }
    pub fn check_runtime_verifier(
        &self,
        environment: &aptos_vm_environment::environment::AptosEnvironment,
    ) -> anyhow::Result<()> {
        self.spec().check_v3_runtime_verifier(environment)
    }
}

/// Declared policy must eventually be checked against the pinned Features and
/// the native and guest implementations. This draft performs no such check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DelayedFieldOptimizationV1 {
    Disabled,
    Enabled,
}

/// Effective builtin overrides and their upstream feature controls. Hashes bind
/// the exact effective bytes, not bytes supplied by a runtime witness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinOverridesV1 {
    pub enum_option: Calibrated<bool>,
    pub framework_for_option: Calibrated<bool>,
    pub option_effective_sha3: Calibrated<[u8; 32]>,
    pub mem_effective_sha3: Calibrated<[u8; 32]>,
}

/// Features observed from one authenticated state opening, not an approved
/// execution profile. The caller must independently authenticate the expected
/// root/version and expected flag 41 before invoking this function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftFeaturesObservation {
    features_bcs: Vec<u8>,
    resource_groups_split: bool,
    enum_option: bool,
    framework_for_option: bool,
}

impl DraftFeaturesObservation {
    pub fn features_bcs(&self) -> &[u8] {
        &self.features_bcs
    }
    pub fn resource_groups_split(&self) -> bool {
        self.resource_groups_split
    }
    pub fn enum_option(&self) -> bool {
        self.enum_option
    }
    pub fn framework_for_option(&self) -> bool {
        self.framework_for_option
    }

    /// Check the additional v3 genesis feature requirements. This does not
    /// authenticate the observation or approve a genesis profile.
    pub fn check_v3_genesis_features(&self) -> anyhow::Result<()> {
        use aptos_types::on_chain_config::{FeatureFlag, Features};
        let features: Features = bcs::from_bytes(&self.features_bcs)?;
        for flag in [
            FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS,
            FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
            FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE,
            FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE,
        ] {
            anyhow::ensure!(
                !features.is_enabled(flag),
                "v3 genesis requires feature {flag:?} disabled"
            );
        }
        anyhow::ensure!(
            features.is_enabled(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE),
            "v3 genesis requires DEFAULT_ACCOUNT_RESOURCE enabled"
        );
        Ok(())
    }

    /// Compare one actual environment, not a caller-provided runtime summary.
    /// Native and guest environments must each be checked by their callers.
    /// Effective builtin module-byte hashes are not checked here.
    pub fn check_runtime(
        &self,
        environment: &aptos_vm_environment::environment::AptosEnvironment,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            bcs::to_bytes(environment.features())? == self.features_bcs,
            "runtime Features mismatch"
        );
        let config = environment.vm_config();
        anyhow::ensure!(
            !config.delayed_field_optimization_enabled,
            "runtime delayed optimization unsupported"
        );
        anyhow::ensure!(
            config.enable_enum_option == self.enum_option,
            "runtime enum option mismatch"
        );
        anyhow::ensure!(
            config.enable_framework_for_option == self.framework_for_option,
            "runtime framework option mismatch"
        );
        Ok(())
    }
}

/// Extract the full canonical Features bytes. This does not establish the
/// root's provenance, effective builtin bytes, runtime parity, or finality.
/// A state root does not prove the state version: the trusted version must
/// come from an independent authenticated source.
pub fn observe_draft_features(
    state: &crate::authenticated_state::WitnessState,
    independently_pinned_root: aptos_crypto::HashValue,
    independently_pinned_version: u64,
    independently_pinned_resource_groups_split: bool,
) -> anyhow::Result<DraftFeaturesObservation> {
    use anyhow::{ensure, Context};
    use aptos_types::{
        on_chain_config::{FeatureFlag, Features},
        state_store::{state_key::StateKey, TStateView},
    };

    ensure!(
        state.root() == independently_pinned_root,
        "Features state root mismatch"
    );
    ensure!(
        state.version() == independently_pinned_version,
        "Features state version mismatch"
    );
    let key = StateKey::on_chain_config::<Features>()?;
    let raw = state.get_state_value(&key)?.context("Features absent")?;
    let bytes = raw.bytes().as_ref();
    let features: Features = bcs::from_bytes(bytes).context("invalid Features BCS")?;
    ensure!(
        bcs::to_bytes(&features)? == bytes,
        "noncanonical Features BCS"
    );
    ensure!(
        !features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "delayed fields unsupported"
    );
    let resource_groups_split =
        features.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET);
    ensure!(
        resource_groups_split == independently_pinned_resource_groups_split,
        "resource group feature differs from trusted profile"
    );
    Ok(DraftFeaturesObservation {
        features_bcs: bytes.to_vec(),
        resource_groups_split,
        enum_option: features.is_enabled(FeatureFlag::ENABLE_ENUM_OPTION),
        framework_for_option: features.is_enabled(FeatureFlag::ENABLE_FRAMEWORK_FOR_OPTION),
    })
}

/// Fee semantics must be explicitly selected; unresolved semantics cannot be
/// treated as a deployed fee policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FeePolicyV1 {
    Burn,
    TransferToHolder,
}

/// Applies only to the fixed system issuance transaction, not user slots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SystemIssuanceGasPolicyV1 {
    ZeroPriceWithoutUserSlotRefunds,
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
    /// Check draft declarations against the owner-selected exit candidate.
    /// This does not parse calldata, verify JMT openings, bind a vault, or
    /// authorize a payout. The expected spec must be independently pinned.
    pub fn check_provisional_exit_policy(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.exit == Calibrated::Value(provisional_exit_spec()),
            "exit policy missing or differs from provisional candidate"
        );
        Ok(())
    }

    /// Build the proposed #270 spec public value from this one spec object.
    /// Both components are derived locally; neither is selected by a witness.
    /// This does not authenticate the spec, qualify the policy, or authorize a
    /// deployment. The outer hash and policy hash are Keccak-256, not SHA3-256.
    pub fn v3_spec_commitment(&self) -> anyhow::Result<[u8; 32]> {
        use sha3::{Digest, Keccak256};
        self.check_provisional_exit_policy()?;
        let Calibrated::Value(policy) = &self.exit else {
            unreachable!()
        };
        let policy_bcs = bcs::to_bytes(policy)?;
        let policy_hash = Keccak256::digest(&policy_bcs);
        let mut preimage = Vec::with_capacity(V3_SPEC_COMMITMENT_V1_DOMAIN.len() + 64);
        preimage.extend_from_slice(V3_SPEC_COMMITMENT_V1_DOMAIN);
        preimage.extend_from_slice(&self.draft_hash()?);
        preimage.extend_from_slice(&policy_hash);
        let digest = Keccak256::digest(&preimage);
        let mut commitment = [0; 32];
        commitment.copy_from_slice(&digest);
        Ok(commitment)
    }

    /// Check the declared mode and requested execution mode. This does not
    /// route execution or authorize a profile.
    pub fn check_v3_execution_mode(&self, requested: ranvier_core::Mode) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.execution_mode == Calibrated::Value(ExecutionModeV1::SequentialOnly),
            "v3 execution mode missing or unsupported"
        );
        anyhow::ensure!(
            requested == ranvier_core::Mode::SequentialOnly,
            "v3 requires sequential execution"
        );
        Ok(())
    }

    /// Check only the declared gas policy and the given user transaction price.
    /// Callers must authenticate the spec and transaction and enforce admission.
    pub fn check_user_gas_price(&self, gas_unit_price: u64) -> anyhow::Result<()> {
        let minimum = match &self.minimum_user_gas_unit_price {
            Calibrated::Value(value) if *value >= 1 => *value,
            _ => anyhow::bail!("invalid or uncalibrated minimum user gas price"),
        };
        anyhow::ensure!(gas_unit_price >= minimum, "user gas price below minimum");
        anyhow::ensure!(
            self.system_issuance_gas_policy
                == Calibrated::Value(SystemIssuanceGasPolicyV1::ZeroPriceWithoutUserSlotRefunds),
            "system issuance gas policy missing"
        );
        Ok(())
    }

    /// Compare the spec pin and declared minimum with an authenticated gas
    /// schedule opening and an actual VM environment's effective gas minimum.
    /// The caller must authenticate the root/version independently and ensure
    /// the execution environment uses the same authenticated state. This is
    /// not a complete runtime gas-schedule parity or admission check.
    pub fn check_authenticated_gas_minimum(
        &self,
        state: &crate::authenticated_state::WitnessState,
        trusted_root: HashValue,
        trusted_version: u64,
        environment: &aptos_vm_environment::environment::AptosEnvironment,
    ) -> anyhow::Result<()> {
        use anyhow::Context;
        use aptos_gas_schedule::{AptosGasParameters, FromOnChainGasSchedule};
        use aptos_types::{
            on_chain_config::GasScheduleV2,
            state_store::{state_key::StateKey, TStateView},
        };
        anyhow::ensure!(
            state.root() == trusted_root && state.version() == trusted_version,
            "gas schedule state mismatch"
        );
        let key = StateKey::on_chain_config::<GasScheduleV2>()?;
        let value = state
            .get_state_value(&key)?
            .context("gas schedule absent")?;
        let bytes = value.bytes().as_ref();
        let schedule: GasScheduleV2 = bcs::from_bytes(bytes)?;
        anyhow::ensure!(
            bcs::to_bytes(&schedule)? == bytes,
            "noncanonical gas schedule"
        );
        let digest: [u8; 32] = *HashValue::sha3_256_of(bytes).as_ref();
        anyhow::ensure!(
            self.gas_schedule_hash == Calibrated::Value(digest),
            "gas schedule digest mismatch or uncalibrated"
        );
        let version = schedule.feature_version;
        let gas =
            AptosGasParameters::from_on_chain_gas_schedule(&schedule.into_btree_map(), version)
                .map_err(|error| anyhow::anyhow!("invalid gas schedule: {error}"))?;
        let observed_minimum: u64 = gas.vm.txn.min_price_per_gas_unit.into();
        self.check_user_gas_price(observed_minimum)?;
        anyhow::ensure!(
            self.minimum_user_gas_unit_price == Calibrated::Value(observed_minimum),
            "gas minimum differs from spec"
        );
        let runtime = environment
            .gas_params()
            .as_ref()
            .map_err(|error| anyhow::anyhow!("runtime gas parameters: {error}"))?;
        let runtime_minimum: u64 = runtime.vm.txn.min_price_per_gas_unit.into();
        anyhow::ensure!(
            runtime_minimum == observed_minimum && environment.gas_feature_version() == version,
            "runtime gas minimum mismatch"
        );
        Ok(())
    }

    /// Compare draft declarations with authenticated observations. This checks
    /// only encoded feature controls; effective builtin bytes and runtime
    /// optimization parity remain unverified and cannot authorize finalization.
    pub fn check_declared_feature_bits(
        &self,
        observed: &DraftFeaturesObservation,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.features_bcs == Calibrated::Value(observed.features_bcs.clone()),
            "Features bytes differ or are uncalibrated"
        );
        anyhow::ensure!(
            self.delayed_field_optimization
                == Calibrated::Value(DelayedFieldOptimizationV1::Disabled),
            "delayed optimization policy unsupported"
        );
        anyhow::ensure!(
            self.builtins.enum_option == Calibrated::Value(observed.enum_option),
            "enum option declaration mismatch"
        );
        anyhow::ensure!(
            self.builtins.framework_for_option == Calibrated::Value(observed.framework_for_option),
            "framework option declaration mismatch"
        );
        Ok(())
    }

    /// Build the full verifier config from this spec, failing on placeholders,
    /// unsupported scope and fields that do not fit the runtime's integer width.
    pub fn v3_verifier_config(
        &self,
    ) -> anyhow::Result<move_bytecode_verifier::verifier::VerifierConfig> {
        match &self.verifier_config {
            Calibrated::Value(config) => config.to_move(),
            Calibrated::Placeholder => anyhow::bail!("verifier configuration uncalibrated"),
        }
    }

    /// Compare an actual environment against the entire spec-derived config.
    /// This does not establish that execution used the environment.
    pub fn check_v3_runtime_verifier(
        &self,
        environment: &aptos_vm_environment::environment::AptosEnvironment,
    ) -> anyhow::Result<()> {
        let expected = self.v3_verifier_config()?;
        let actual = &environment.vm_config().verifier_config;
        anyhow::ensure!(
            actual == &expected,
            "runtime verifier configuration mismatch"
        );
        let bytes = bcs::to_bytes(&expected)?;
        anyhow::ensure!(
            &bytes == environment.verifier_config_bytes(),
            "runtime verifier bytes mismatch"
        );
        Ok(())
    }

    /// BCS field order follows the declarations above; the domain is not BCS.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, bcs::Error> {
        bcs::to_bytes(self)
    }

    /// This digest is a draft commitment, not an authorization or a pin.
    pub fn draft_hash(&self) -> Result<[u8; 32], bcs::Error> {
        Ok(hash_canonical_bytes(&self.canonical_bytes()?))
    }

    /// Check the digest against an independently trusted pin. A match alone
    /// does not qualify the spec or authorize finalization.
    pub fn matches_trusted_pin(&self, trusted_pin: &[u8; 32]) -> Result<bool, bcs::Error> {
        Ok(&self.draft_hash()? == trusted_pin)
    }

    /// This draft cannot authorize finalization. The pin must come from
    /// trusted code/configuration, not a witness.
    pub fn validate_for_finalization(&self, trusted_pin: &[u8; 32]) -> anyhow::Result<()> {
        anyhow::ensure!(self.version == 1, "unsupported execution spec version");
        anyhow::ensure!(
            self.matches_trusted_pin(trusted_pin)?,
            "execution spec pin mismatch"
        );
        self.proving_work
            .validate_for_finalization()
            .map_err(|e| anyhow::anyhow!("proving work is not finalizable: {e:?}"))?;
        anyhow::bail!("execution spec finalization is not implemented")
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

/// The six authenticated openings used by the proposed fixed escape ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitRowKindV1 {
    LegacyCoinStore,
    ConversionMap,
    ConversionTableItem,
    PrimaryObjectGroup,
    MetadataObjectGroup,
    ExitRecipient,
}

/// Exact proposed entrypoint and canonical ABI, including pre-decode bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitCallEncodingV1 {
    ClaimEscapeBytes32BytesCanonicalAbi,
}

/// Owner-selected limits are provisional and cannot authorize an exit.
/// The calldata cap includes the four-byte function selector. The row ceiling
/// is an independent bound; it does not make the fixed six-row ABI variable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitSpecV1 {
    pub encoding: ExitCallEncodingV1,
    /// Five balance Row tuples, followed by separate recipient bytes and proof.
    pub openings: [ExitRowKindV1; 6],
    pub max_rows: u64,
    pub max_calldata_bytes: u64,
    pub max_value_bytes: u64,
    pub max_siblings_per_proof: u64,
}

/// Candidate only. The vault and proof verifier have not been qualified.
pub fn provisional_exit_spec() -> ExitSpecV1 {
    ExitSpecV1 {
        encoding: ExitCallEncodingV1::ClaimEscapeBytes32BytesCanonicalAbi,
        openings: [
            ExitRowKindV1::LegacyCoinStore,
            ExitRowKindV1::ConversionMap,
            ExitRowKindV1::ConversionTableItem,
            ExitRowKindV1::PrimaryObjectGroup,
            ExitRowKindV1::MetadataObjectGroup,
            ExitRowKindV1::ExitRecipient,
        ],
        max_rows: 8,
        max_calldata_bytes: 81_920,
        max_value_bytes: 4_096,
        max_siblings_per_proof: 256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_verifier() -> crate::verifier_spec::VerifierConfigV1 {
        bcs::from_bytes(include_bytes!(
            "../fixtures/v3-diagnostic-spec/verifier.bcs"
        ))
        .unwrap()
    }

    fn draft() -> ExecutionSpecV1 {
        ExecutionSpecV1 {
            version: 1,
            execution_mode: Calibrated::Placeholder,
            chain_id: Calibrated::Placeholder,
            genesis_profile_id: Calibrated::Placeholder,
            genesis_state_root: Calibrated::Placeholder,
            genesis_version: Calibrated::Placeholder,
            vm_implementation_hash: Calibrated::Placeholder,
            verifier_implementation_hash: Calibrated::Placeholder,
            deserializer_implementation_hash: Calibrated::Placeholder,
            native_struct_implementation_hash: Calibrated::Placeholder,
            verifier_config: Calibrated::Placeholder,
            features_bcs: Calibrated::Placeholder,
            delayed_field_optimization: Calibrated::Placeholder,
            builtins: BuiltinOverridesV1 {
                enum_option: Calibrated::Placeholder,
                framework_for_option: Calibrated::Placeholder,
                option_effective_sha3: Calibrated::Placeholder,
                mem_effective_sha3: Calibrated::Placeholder,
            },
            gas_schedule_hash: Calibrated::Placeholder,
            fee_policy: Calibrated::Placeholder,
            minimum_user_gas_unit_price: Calibrated::Placeholder,
            system_issuance_gas_policy: Calibrated::Placeholder,
            reserved_addresses: vec![],
            witness: WitnessLimitsV1 {
                max_bytes: Calibrated::Placeholder,
                max_rows: Calibrated::Placeholder,
                max_reads: Calibrated::Placeholder,
                max_writes: Calibrated::Placeholder,
                max_proof_nodes: Calibrated::Placeholder,
            },
            proving_work: ProvingCostPolicy {
                schema_version: 6,
                batch_fixed: Calibrated::Placeholder,
                issuance_base: Calibrated::Placeholder,
                issuance_per_deposit: Calibrated::Placeholder,
                max_deposits: Calibrated::Placeholder,
                witness_byte: Calibrated::Placeholder,
                authenticators: vec![],
                signed_byte: Calibrated::Placeholder,
                execution_gas: Calibrated::Placeholder,
                io_gas: Calibrated::Placeholder,
                discard: Calibrated::Placeholder,
                forced_count: Calibrated::Placeholder,
                batch_budget: Calibrated::Placeholder,
                max_tx_bytes: Calibrated::Placeholder,
                max_forced_tx_bytes: Calibrated::Placeholder,
                max_user_execution_gas: Calibrated::Placeholder,
                max_user_io_gas: Calibrated::Placeholder,
                max_batch_witness_bytes: Calibrated::Placeholder,
                max_forced_execution_gas: Calibrated::Placeholder,
                max_forced_io_gas: Calibrated::Placeholder,
            },
            data_availability: DataAvailabilitySpecV1 {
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
            },
            exit: Calibrated::Placeholder,
        }
    }

    #[test]
    fn outer_roundtrip_binding_and_finality() {
        let spec = draft();
        let bytes = spec.canonical_bytes().unwrap();
        assert_eq!(bcs::from_bytes::<ExecutionSpecV1>(&bytes).unwrap(), spec);
        let pin = spec.draft_hash().unwrap();
        assert!(spec.matches_trusted_pin(&pin).unwrap());
        assert!(!spec.matches_trusted_pin(&[0; 32]).unwrap());
        assert!(spec.validate_for_finalization(&pin).is_err());
        macro_rules! changes_hash {
            ($expr:expr) => {{
                let mut modified = spec.clone();
                $expr(&mut modified);
                assert_ne!(modified.draft_hash().unwrap(), pin);
            }};
        }
        changes_hash!(|s: &mut ExecutionSpecV1| s.version = 2);
        changes_hash!(|s: &mut ExecutionSpecV1| s.execution_mode =
            Calibrated::Value(ExecutionModeV1::SequentialOnly));
        changes_hash!(|s: &mut ExecutionSpecV1| s.chain_id = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.genesis_profile_id = Calibrated::Value([1; 32]));
        changes_hash!(|s: &mut ExecutionSpecV1| s.genesis_state_root = Calibrated::Value([1; 32]));
        changes_hash!(|s: &mut ExecutionSpecV1| s.genesis_version = Calibrated::Value(1));
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.vm_implementation_hash = Calibrated::Value([1; 32])
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.verifier_implementation_hash = Calibrated::Value([1; 32])
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.deserializer_implementation_hash =
                Calibrated::Value([1; 32])
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.native_struct_implementation_hash =
                Calibrated::Value([1; 32])
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.verifier_config = Calibrated::Value(synthetic_verifier())
        );
        changes_hash!(|s: &mut ExecutionSpecV1| s.features_bcs = Calibrated::Value(vec![1]));
        changes_hash!(|s: &mut ExecutionSpecV1| s.delayed_field_optimization =
            Calibrated::Value(DelayedFieldOptimizationV1::Disabled));
        changes_hash!(|s: &mut ExecutionSpecV1| s.builtins.enum_option = Calibrated::Value(true));
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.builtins.framework_for_option = Calibrated::Value(true)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.builtins.option_effective_sha3 = Calibrated::Value([1; 32])
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.builtins.mem_effective_sha3 = Calibrated::Value([1; 32])
        );
        changes_hash!(|s: &mut ExecutionSpecV1| s.gas_schedule_hash = Calibrated::Value([1; 32]));
        changes_hash!(|s: &mut ExecutionSpecV1| s.fee_policy = Calibrated::Value(FeePolicyV1::Burn));
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.minimum_user_gas_unit_price = Calibrated::Value(1)
        );
        changes_hash!(|s: &mut ExecutionSpecV1| s.system_issuance_gas_policy =
            Calibrated::Value(SystemIssuanceGasPolicyV1::ZeroPriceWithoutUserSlotRefunds));
        changes_hash!(|s: &mut ExecutionSpecV1| s.reserved_addresses = vec![[1; 32]]);
        changes_hash!(|s: &mut ExecutionSpecV1| s.witness.max_bytes = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.witness.max_rows = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.witness.max_reads = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.witness.max_writes = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.witness.max_proof_nodes = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.proving_work.batch_fixed = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.proving_work.issuance_base = Calibrated::Value(1));
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.proving_work.issuance_per_deposit = Calibrated::Value(1)
        );
        changes_hash!(|s: &mut ExecutionSpecV1| s.proving_work.max_deposits = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.proving_work.witness_byte = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.proving_work.signed_byte = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.proving_work.execution_gas = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.proving_work.io_gas = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.proving_work.discard = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.proving_work.forced_count = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.proving_work.batch_budget = Calibrated::Value(1));
        changes_hash!(|s: &mut ExecutionSpecV1| s.proving_work.max_tx_bytes = Calibrated::Value(1));
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.proving_work.max_batch_witness_bytes = Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.proving_work.max_forced_execution_gas =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.proving_work.authenticators.push(
                crate::proving_cost_policy::AuthAllowance {
                    kind: crate::proving_cost_policy::AuthKind::SingleEd25519,
                    max_signers: Calibrated::Value(1),
                    forced_keep_allowed: Calibrated::Value(true),
                    cost: Calibrated::Value(1)
                }
            )
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.envelope_codec = Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.commitment_algorithm =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.max_batch_data_bytes =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.forced_window_blocks =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.escape_inactivity_blocks =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.max_forced_tx_bytes =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.max_forced_entries_per_block =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.max_forced_work_per_block =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.max_forced_bytes_per_block =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.max_forced_outstanding_work =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.max_forced_outstanding_bytes =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.forced_work_per_tx = Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.forced_work_per_byte =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.forced_fixed_work_overhead =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.forced_fixed_bytes_overhead =
                Calibrated::Value(1)
        );
        changes_hash!(
            |s: &mut ExecutionSpecV1| s.data_availability.forced_fee_per_work =
                Calibrated::Value(1)
        );
        changes_hash!(|s: &mut ExecutionSpecV1| s.exit = Calibrated::Value(provisional_exit_spec()));
    }

    #[test]
    fn representative_wire_and_digest_vector() {
        // Synthetic test values only; none qualify a production profile.
        let mut spec = draft();
        spec.execution_mode = Calibrated::Value(ExecutionModeV1::SequentialOnly);
        spec.chain_id = Calibrated::Value(7);
        spec.genesis_profile_id = Calibrated::Value([0x11; 32]);
        spec.genesis_state_root = Calibrated::Value([0x22; 32]);
        spec.genesis_version = Calibrated::Value(0x0102030405060708);
        spec.vm_implementation_hash = Calibrated::Value([0x41; 32]);
        spec.verifier_implementation_hash = Calibrated::Value([0x42; 32]);
        spec.deserializer_implementation_hash = Calibrated::Value([0x43; 32]);
        spec.native_struct_implementation_hash = Calibrated::Value([0x44; 32]);
        spec.verifier_config = Calibrated::Value(synthetic_verifier());
        // Arbitrary bytes for wire testing only, not an upstream Features value.
        spec.features_bcs = Calibrated::Value(vec![0x24, 0x29]);
        spec.delayed_field_optimization = Calibrated::Value(DelayedFieldOptimizationV1::Disabled);
        spec.builtins.enum_option = Calibrated::Value(true);
        spec.builtins.framework_for_option = Calibrated::Value(false);
        spec.builtins.option_effective_sha3 = Calibrated::Value([0x66; 32]);
        spec.builtins.mem_effective_sha3 = Calibrated::Value([0x77; 32]);
        spec.gas_schedule_hash = Calibrated::Value([0x33; 32]);
        spec.fee_policy = Calibrated::Value(FeePolicyV1::TransferToHolder);
        spec.minimum_user_gas_unit_price = Calibrated::Value(1);
        spec.system_issuance_gas_policy =
            Calibrated::Value(SystemIssuanceGasPolicyV1::ZeroPriceWithoutUserSlotRefunds);
        spec.reserved_addresses = vec![[0x55; 32]];
        spec.witness.max_bytes = Calibrated::Value(21);
        spec.witness.max_rows = Calibrated::Value(22);
        spec.witness.max_reads = Calibrated::Value(23);
        spec.witness.max_writes = Calibrated::Value(24);
        spec.witness.max_proof_nodes = Calibrated::Value(25);
        spec.proving_work.batch_fixed = Calibrated::Value(5);
        spec.data_availability.envelope_codec = Calibrated::Value(31);
        spec.data_availability.commitment_algorithm = Calibrated::Value(32);
        spec.data_availability.max_batch_data_bytes = Calibrated::Value(33);
        spec.data_availability.forced_window_blocks = Calibrated::Value(34);
        spec.data_availability.escape_inactivity_blocks = Calibrated::Value(35);
        spec.data_availability.max_forced_tx_bytes = Calibrated::Value(36);
        spec.data_availability.max_forced_entries_per_block = Calibrated::Value(37);
        spec.data_availability.max_forced_work_per_block = Calibrated::Value(38);
        spec.data_availability.max_forced_bytes_per_block = Calibrated::Value(39);
        spec.data_availability.max_forced_outstanding_work = Calibrated::Value(40);
        spec.data_availability.max_forced_outstanding_bytes = Calibrated::Value(41);
        spec.data_availability.forced_work_per_tx = Calibrated::Value(42);
        spec.data_availability.forced_work_per_byte = Calibrated::Value(43);
        spec.data_availability.forced_fixed_work_overhead = Calibrated::Value(44);
        spec.data_availability.forced_fixed_bytes_overhead = Calibrated::Value(45);
        spec.data_availability.forced_fee_per_work = Calibrated::Value(46);
        // Independently assembled from BCS primitives in field order.
        let expected: &[u8] = &[
            1, 0, 0, 0, 1, 0, 1, 7, 1, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
            17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 1, 34, 34, 34, 34,
            34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34,
            34, 34, 34, 34, 34, 34, 1, 8, 7, 6, 5, 4, 3, 2, 1, 1, 65, 65, 65, 65, 65, 65, 65, 65,
            65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65,
            65, 65, 1, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66,
            66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 1, 67, 67, 67, 67, 67, 67, 67, 67,
            67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67, 67,
            67, 67, 1, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68,
            68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 1, 0, 1, 5, 0, 0, 0, 0, 0, 0, 0, 1,
            128, 0, 0, 0, 0, 0, 0, 0, 1, 32, 0, 0, 0, 0, 0, 0, 0, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 4,
            0, 0, 0, 0, 0, 0, 1, 128, 0, 0, 0, 0, 0, 0, 0, 1, 16, 39, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 180, 196, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            1, 0, 180, 196, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 128, 0, 0, 0,
            0, 0, 0, 0, 1, 20, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 36, 41, 1, 0, 1, 1, 1, 0, 1, 102, 102,
            102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102,
            102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 1, 119, 119, 119, 119,
            119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119,
            119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 1, 51, 51, 51, 51, 51, 51, 51,
            51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51,
            51, 51, 51, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 85, 85, 85, 85, 85, 85, 85, 85,
            85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85,
            85, 85, 1, 21, 0, 0, 0, 0, 0, 0, 0, 1, 22, 0, 0, 0, 0, 0, 0, 0, 1, 23, 0, 0, 0, 0, 0,
            0, 0, 1, 24, 0, 0, 0, 0, 0, 0, 0, 1, 25, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 1, 5, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 31, 0, 1, 32,
            0, 1, 33, 0, 0, 0, 0, 0, 0, 0, 1, 34, 0, 0, 0, 0, 0, 0, 0, 1, 35, 0, 0, 0, 0, 0, 0, 0,
            1, 36, 0, 0, 0, 0, 0, 0, 0, 1, 37, 0, 0, 0, 0, 0, 0, 0, 1, 38, 0, 0, 0, 0, 0, 0, 0, 1,
            39, 0, 0, 0, 0, 0, 0, 0, 1, 40, 0, 0, 0, 0, 0, 0, 0, 1, 41, 0, 0, 0, 0, 0, 0, 0, 1, 42,
            0, 0, 0, 0, 0, 0, 0, 1, 43, 0, 0, 0, 0, 0, 0, 0, 1, 44, 0, 0, 0, 0, 0, 0, 0, 1, 45, 0,
            0, 0, 0, 0, 0, 0, 1, 46, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(spec.canonical_bytes().unwrap(), expected);
        assert_eq!(
            spec.draft_hash().unwrap(),
            [
                43, 3, 140, 185, 139, 226, 248, 178, 48, 166, 139, 199, 148, 45, 239, 135, 47, 8,
                249, 51, 164, 10, 140, 16, 45, 178, 4, 170, 86, 86, 19, 150
            ]
        );
        // Synthetic outer fields with the selected v6 policy. This is a test
        // vector, not an approved spec pin.
        spec.proving_work = provisional_proving_cost_policy();
        assert_eq!(
            spec.draft_hash().unwrap(),
            [
                247, 2, 217, 166, 193, 34, 196, 113, 44, 249, 33, 140, 3, 197, 62, 254, 88, 248,
                193, 47, 72, 5, 79, 203, 33, 69, 178, 29, 25, 157, 19, 88
            ]
        );
    }

    struct LabState(
        std::collections::HashMap<
            aptos_types::state_store::state_key::StateKey,
            aptos_types::state_store::state_value::StateValue,
        >,
    );

    impl aptos_types::state_store::TStateView for LabState {
        type Key = aptos_types::state_store::state_key::StateKey;
        fn next_version(&self) -> u64 {
            1
        }
        fn get_usage(
            &self,
        ) -> aptos_types::state_store::StateViewResult<
            aptos_types::state_store::state_storage_usage::StateStorageUsage,
        > {
            Ok(aptos_types::state_store::state_storage_usage::StateStorageUsage::Untracked)
        }
        fn get_state_slot(
            &self,
            key: &Self::Key,
        ) -> aptos_types::state_store::StateViewResult<
            aptos_types::state_store::state_slot::StateSlot,
        > {
            Ok(
                aptos_types::state_store::state_slot::StateSlot::from_db_get(
                    self.0.get(key).cloned().map(|value| (0, value)),
                ),
            )
        }
    }

    #[test]
    fn authenticated_lab_features_are_unapproved_and_checked_against_runtime() -> anyhow::Result<()>
    {
        use crate::authenticated_state::{WitnessRow, WitnessState};
        use aptos_crypto::hash::CryptoHash;
        use aptos_types::{
            on_chain_config::{FeatureFlag, Features},
            proof::{SparseMerkleLeafNode, SparseMerkleProofExt},
            state_store::{state_key::StateKey, state_value::StateValue},
        };
        use aptos_vm_environment::environment::AptosEnvironment;
        use std::collections::HashMap;

        // #235 local lab fixture, not an accepted genesis or production pin.
        let bytes = vec![
            0x0d, 0xbe, 0xff, 0xff, 0xff, 0xef, 0xdf, 0xfe, 0xdf, 0xef, 0xff, 0xff, 0xff, 0xff,
        ];
        let expected = HashValue::from_hex(
            "20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316",
        )?;
        assert_eq!(HashValue::sha3_256_of(&bytes), expected);
        let key = StateKey::on_chain_config::<Features>()?;
        let value = StateValue::new_legacy(bytes.clone().into());
        let leaf = SparseMerkleLeafNode::new(key.hash(), value.hash());
        let root = leaf.hash();
        let row = WitnessRow {
            key: key.clone(),
            value: Some(value.clone()),
            proof: SparseMerkleProofExt::new(Some(leaf), vec![]),
            internal_children: vec![],
        };
        let state = WitnessState::new(root, 7, &bcs::to_bytes(&vec![row])?)?;
        let observed = observe_draft_features(&state, root, 7, true)?;
        assert_eq!(observed.features_bcs, bytes);
        assert!(observed.resource_groups_split);
        assert!(observe_draft_features(&state, HashValue::zero(), 7, true).is_err());
        assert!(observe_draft_features(&state, root, 8, true).is_err());
        assert!(observe_draft_features(&state, root, 7, false).is_err());
        let mock = LabState(HashMap::from([(key.clone(), value)]));
        let runtime = AptosEnvironment::new_with_delayed_field_optimization_enabled(&mock);
        assert!(!runtime.vm_config().delayed_field_optimization_enabled);
        observed.check_runtime(&runtime)?;
        let mut spec = draft();
        spec.verifier_config =
            Calibrated::Value(crate::verifier_spec::VerifierConfigV1::from_move(
                &runtime.vm_config().verifier_config,
            )?);
        // The upstream runtime has no function-definition limit. Matching its
        // bytes is insufficient: v3 must fail closed until its runtime is wired.
        assert_eq!(
            runtime.vm_config().verifier_config.max_function_definitions,
            None
        );
        assert!(spec.check_v3_runtime_verifier(&runtime).is_err());
        assert!(spec.check_declared_feature_bits(&observed).is_err());
        spec.features_bcs = Calibrated::Value(observed.features_bcs.clone());
        spec.delayed_field_optimization = Calibrated::Value(DelayedFieldOptimizationV1::Disabled);
        spec.builtins.enum_option = Calibrated::Value(observed.enum_option);
        spec.builtins.framework_for_option = Calibrated::Value(observed.framework_for_option);
        spec.check_declared_feature_bits(&observed)?;
        spec.builtins.enum_option = Calibrated::Value(!observed.enum_option);
        assert!(spec.check_declared_feature_bits(&observed).is_err());
        let mut changed: Features = bcs::from_bytes(&bytes)?;
        changed.enable(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
        let different = LabState(HashMap::from([(
            key,
            StateValue::new_legacy(bcs::to_bytes(&changed)?.into()),
        )]));
        let runtime = AptosEnvironment::new_with_delayed_field_optimization_enabled(&different);
        assert!(runtime.vm_config().delayed_field_optimization_enabled);
        assert!(observed.check_runtime(&runtime).is_err());
        Ok(())
    }

    #[test]
    fn authenticated_features_reject_invalid_or_unsupported_values() -> anyhow::Result<()> {
        use crate::authenticated_state::{WitnessRow, WitnessState};
        use aptos_crypto::hash::CryptoHash;
        use aptos_types::{
            on_chain_config::{FeatureFlag, Features},
            proof::{SparseMerkleLeafNode, SparseMerkleProofExt},
            state_store::{state_key::StateKey, state_value::StateValue},
        };
        let key = StateKey::on_chain_config::<Features>()?;
        let check = |bytes: Vec<u8>| -> anyhow::Result<()> {
            let value = StateValue::new_legacy(bytes.into());
            let leaf = SparseMerkleLeafNode::new(key.hash(), value.hash());
            let root = leaf.hash();
            let row = WitnessRow {
                key: key.clone(),
                value: Some(value),
                proof: SparseMerkleProofExt::new(Some(leaf), vec![]),
                internal_children: vec![],
            };
            let state = WitnessState::new(root, 0, &bcs::to_bytes(&vec![row])?)?;
            observe_draft_features(&state, root, 0, true)?;
            Ok(())
        };
        let bytes = vec![
            0x0d, 0xbe, 0xff, 0xff, 0xff, 0xef, 0xdf, 0xfe, 0xdf, 0xef, 0xff, 0xff, 0xff, 0xff,
        ];
        let mut features: Features = bcs::from_bytes(&bytes)?;
        features.enable(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
        assert!(check(bcs::to_bytes(&features)?).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(check(trailing).is_err());
        assert!(check(vec![0x80, 0x00]).is_err());
        Ok(())
    }

    #[test]
    fn provisional_cost_policy_binds_selected_values_without_qualification() {
        use crate::proving_cost_policy::{AuthKind, PolicyError};
        let policy = provisional_proving_cost_policy();
        assert_eq!(policy.schema_version, 6);
        assert_eq!(policy.authenticators[0].kind, AuthKind::SingleEd25519);
        assert_eq!(
            policy.authenticators[0].forced_keep_allowed,
            Calibrated::Value(true)
        );
        assert_eq!(policy.authenticators[0].cost, Calibrated::Value(85_535_726));
        assert_eq!(policy.authenticators[1].kind, AuthKind::FeePayerEd25519);
        assert_eq!(
            policy.authenticators[1].forced_keep_allowed,
            Calibrated::Value(false)
        );
        assert_eq!(
            policy.authenticators[1].cost,
            Calibrated::Value(256_607_178)
        );
        assert_eq!(policy.validate_structure(), Ok(()));
        assert_eq!(
            policy.validate_for_finalization(),
            Err(PolicyError::NotQualified)
        );
        let mut spec = draft();
        let original = spec.draft_hash().unwrap();
        spec.proving_work = policy;
        let pin = spec.draft_hash().unwrap();
        assert_ne!(pin, original);
        for index in 0..2 {
            let mut changed = spec.clone();
            changed.proving_work.authenticators[index].forced_keep_allowed =
                Calibrated::Placeholder;
            assert_ne!(changed.draft_hash().unwrap(), pin);
            let mut changed = spec.clone();
            changed.proving_work.authenticators[index].cost = Calibrated::Placeholder;
            assert_ne!(changed.draft_hash().unwrap(), pin);
        }
        assert!(spec.validate_for_finalization(&pin).is_err());
    }

    #[test]
    fn synthetic_verifier_fixture_matches_actual_runtime() -> anyhow::Result<()> {
        use crate::authenticated_state::WitnessState;
        use aptos_types::on_chain_config::{Features, GasScheduleV2, OnChainConfig};
        use aptos_vm_environment::{
            environment::AptosEnvironment, prod_configs::aptos_prod_verifier_config,
        };
        let root = HashValue::from_hex(
            "a0b492e09410f2cd7b00eb8ac33176caa672b6321ddfe9da3f1900dff5fd3841",
        )?;
        let state = WitnessState::new(
            root,
            0,
            include_bytes!("../fixtures/v3-diagnostic-spec/witness.bcs"),
        )?;
        let embedded = CompiledExecutionSpecV1::from_embedded(
            include_bytes!("../fixtures/v3-diagnostic-spec/spec.bcs"),
            include_bytes!("../fixtures/v3-diagnostic-spec/spec-digest.bin"),
        )?;
        let config = embedded.spec().v3_verifier_config()?;
        let raw = include_bytes!("../fixtures/v3-diagnostic-spec/verifier.bcs");
        assert_eq!(bcs::to_bytes(&config)?.as_slice(), raw);
        assert_eq!(config.max_function_definitions, Some(2_048));
        let features = Features::fetch_config(&state)
            .ok_or_else(|| anyhow::anyhow!("fixture Features absent"))?;
        let gas = GasScheduleV2::fetch_config(&state)
            .ok_or_else(|| anyhow::anyhow!("fixture GasScheduleV2 absent"))?;
        let mut production = aptos_prod_verifier_config(gas.feature_version, &features);
        production.max_function_definitions = Some(2_048);
        assert_eq!(config, production);
        let environment = AptosEnvironment::new_with_verifier_config(&state, config);
        embedded.spec().check_v3_runtime_verifier(&environment)?;
        assert!(embedded.qualify_for_finalization().is_err());
        Ok(())
    }

    #[test]
    fn verifier_config_requires_explicit_safe_scope_and_limit() {
        use crate::verifier_spec::VerificationScopeV1;
        let mut spec = draft();
        assert!(spec.v3_verifier_config().is_err());
        let mut verifier = synthetic_verifier();
        assert_eq!(verifier.max_function_definitions, Some(2_048));
        verifier.max_function_definitions = None;
        spec.verifier_config = Calibrated::Value(verifier.clone());
        assert!(spec.v3_verifier_config().is_err());
        verifier.max_function_definitions = Some(2_048);
        verifier.scope = VerificationScopeV1::Nothing;
        spec.verifier_config = Calibrated::Value(verifier);
        assert!(spec.v3_verifier_config().is_err());
    }

    #[test]
    fn v3_spec_commitment_matches_cross_language_vector() {
        let embedded = CompiledExecutionSpecV1::from_embedded(
            include_bytes!("../fixtures/v3-diagnostic-spec/spec.bcs"),
            include_bytes!("../fixtures/v3-diagnostic-spec/spec-digest.bin"),
        )
        .unwrap();
        let mut spec = embedded.spec().clone();
        assert!(spec.v3_spec_commitment().is_err());
        spec.exit = Calibrated::Value(provisional_exit_spec());
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../fixtures/v3-diagnostic-spec/v3-spec-commitment.json"
        ))
        .unwrap();
        assert_eq!(
            vector["spec_sha3_domain_utf8"].as_str().unwrap().as_bytes(),
            EXECUTION_SPEC_V1_DOMAIN
        );
        assert_eq!(
            vector["commitment_domain_utf8"]
                .as_str()
                .unwrap()
                .as_bytes(),
            V3_SPEC_COMMITMENT_V1_DOMAIN
        );
        assert_eq!(vector["commitment_domain_has_nul"].as_bool(), Some(false));
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(&spec.canonical_bytes().unwrap()),
            vector["spec_bcs_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex(&spec.draft_hash().unwrap()),
            vector["spec_sha3_256_hex"].as_str().unwrap()
        );
        let Calibrated::Value(policy) = &spec.exit else {
            unreachable!()
        };
        let policy_bcs = bcs::to_bytes(policy).unwrap();
        assert_eq!(
            hex(&policy_bcs),
            vector["exit_policy_bcs_hex"].as_str().unwrap()
        );
        use sha3::{Digest, Keccak256};
        assert_eq!(
            hex(&Keccak256::digest(&policy_bcs)),
            vector["exit_policy_keccak256_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex(&spec.v3_spec_commitment().unwrap()),
            vector["v3_spec_commitment_keccak256_hex"].as_str().unwrap()
        );
        let original = spec.v3_spec_commitment().unwrap();
        spec.chain_id = Calibrated::Value(5);
        assert_ne!(spec.v3_spec_commitment().unwrap(), original);
        let Calibrated::Value(ref mut policy) = spec.exit else {
            unreachable!()
        };
        policy.max_calldata_bytes += 1;
        assert!(spec.v3_spec_commitment().is_err());
    }

    #[test]
    fn provisional_exit_policy_is_fixed_and_bound_but_unqualified() {
        let mut spec = draft();
        assert!(spec.check_provisional_exit_policy().is_err());
        spec.exit = Calibrated::Value(provisional_exit_spec());
        spec.check_provisional_exit_policy().unwrap();
        let pin = spec.draft_hash().unwrap();
        assert!(spec.validate_for_finalization(&pin).is_err());
        let Calibrated::Value(exit) = &spec.exit else {
            unreachable!()
        };
        assert_eq!(exit.openings.len(), 6);
        assert_eq!(exit.max_rows, 8);
        assert_eq!(exit.max_calldata_bytes, 81_920);
        assert_eq!(exit.max_value_bytes, 4_096);
        assert_eq!(exit.max_siblings_per_proof, 256);
        // Enum discriminants, six fixed openings, then four little-endian u64s.
        let expected: &[u8] = &[
            0, 0, 1, 2, 3, 4, 5, 8, 0, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0,
            0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(bcs::to_bytes(exit).unwrap(), expected);
        assert_eq!(bcs::from_bytes::<ExitSpecV1>(expected).unwrap(), *exit);
        macro_rules! reject_change {
            ($change:expr) => {{
                let mut altered = spec.clone();
                let Calibrated::Value(ref mut candidate) = altered.exit else {
                    unreachable!()
                };
                $change(candidate);
                assert!(altered.check_provisional_exit_policy().is_err());
                assert_ne!(altered.draft_hash().unwrap(), pin);
            }};
        }
        reject_change!(|e: &mut ExitSpecV1| e.openings.swap(0, 1));
        reject_change!(|e: &mut ExitSpecV1| e.max_rows = 6);
        reject_change!(|e: &mut ExitSpecV1| e.max_calldata_bytes += 1);
        reject_change!(|e: &mut ExitSpecV1| e.max_value_bytes += 1);
        reject_change!(|e: &mut ExitSpecV1| e.max_siblings_per_proof += 1);
    }

    #[test]
    fn v3_execution_mode_requires_explicit_sequential_policy() {
        let mut spec = draft();
        assert!(spec
            .check_v3_execution_mode(ranvier_core::Mode::SequentialOnly)
            .is_err());
        spec.execution_mode = Calibrated::Value(ExecutionModeV1::SequentialOnly);
        assert!(spec
            .check_v3_execution_mode(ranvier_core::Mode::SequentialOnly)
            .is_ok());
        assert!(spec
            .check_v3_execution_mode(ranvier_core::Mode::ParallelOnly)
            .is_err());
        assert!(spec
            .check_v3_execution_mode(ranvier_core::Mode::BothComparison)
            .is_err());
    }

    #[test]
    fn authenticated_gas_minimum_matches_runtime_environment() -> anyhow::Result<()> {
        use crate::authenticated_state::{WitnessRow, WitnessState};
        use aptos_crypto::hash::CryptoHash;
        use aptos_gas_schedule::{AptosGasParameters, InitialGasSchedule, ToOnChainGasSchedule};
        use aptos_types::{
            on_chain_config::GasScheduleV2,
            proof::{SparseMerkleLeafNode, SparseMerkleProofExt},
            state_store::{state_key::StateKey, state_value::StateValue},
        };
        use aptos_vm_environment::environment::AptosEnvironment;
        use std::collections::HashMap;

        let schedule = |minimum: u64| {
            let mut gas = AptosGasParameters::initial();
            gas.vm.txn.min_price_per_gas_unit = minimum.into();
            GasScheduleV2 {
                feature_version: 0,
                entries: gas.to_on_chain_gas_schedule(0),
            }
        };
        let key = StateKey::on_chain_config::<GasScheduleV2>()?;
        let bytes = bcs::to_bytes(&schedule(1))?;
        let value = StateValue::new_legacy(bytes.clone().into());
        let leaf = SparseMerkleLeafNode::new(key.hash(), value.hash());
        let root = leaf.hash();
        let row = WitnessRow {
            key: key.clone(),
            value: Some(value.clone()),
            proof: SparseMerkleProofExt::new(Some(leaf), vec![]),
            internal_children: vec![],
        };
        let state = WitnessState::new(root, 7, &bcs::to_bytes(&vec![row])?)?;
        let native = LabState(HashMap::from([(key.clone(), value)]));
        let environment = AptosEnvironment::new(&native);
        let mut spec = draft();
        spec.gas_schedule_hash = Calibrated::Value(*HashValue::sha3_256_of(&bytes).as_ref());
        spec.minimum_user_gas_unit_price = Calibrated::Value(1);
        spec.system_issuance_gas_policy =
            Calibrated::Value(SystemIssuanceGasPolicyV1::ZeroPriceWithoutUserSlotRefunds);
        spec.check_authenticated_gas_minimum(&state, root, 7, &environment)?;
        assert!(spec
            .check_authenticated_gas_minimum(&state, HashValue::zero(), 7, &environment)
            .is_err());
        assert!(spec
            .check_authenticated_gas_minimum(&state, root, 8, &environment)
            .is_err());
        spec.gas_schedule_hash = Calibrated::Value([0; 32]);
        assert!(spec
            .check_authenticated_gas_minimum(&state, root, 7, &environment)
            .is_err());
        spec.gas_schedule_hash = Calibrated::Value(*HashValue::sha3_256_of(&bytes).as_ref());
        let bytes_two = bcs::to_bytes(&schedule(2))?;
        let value_two = StateValue::new_legacy(bytes_two.clone().into());
        let leaf_two = SparseMerkleLeafNode::new(key.hash(), value_two.hash());
        let root_two = leaf_two.hash();
        let row_two = WitnessRow {
            key: key.clone(),
            value: Some(value_two.clone()),
            proof: SparseMerkleProofExt::new(Some(leaf_two), vec![]),
            internal_children: vec![],
        };
        let state_two = WitnessState::new(root_two, 7, &bcs::to_bytes(&vec![row_two])?)?;
        let native_two = LabState(HashMap::from([(key.clone(), value_two)]));
        let environment_two = AptosEnvironment::new(&native_two);
        spec.gas_schedule_hash = Calibrated::Value(*HashValue::sha3_256_of(&bytes_two).as_ref());
        assert!(spec
            .check_authenticated_gas_minimum(&state_two, root_two, 7, &environment_two)
            .is_err());
        spec.minimum_user_gas_unit_price = Calibrated::Value(2);
        spec.check_authenticated_gas_minimum(&state_two, root_two, 7, &environment_two)?;
        spec.gas_schedule_hash = Calibrated::Value(*HashValue::sha3_256_of(&bytes).as_ref());
        spec.minimum_user_gas_unit_price = Calibrated::Value(2);
        assert!(spec
            .check_authenticated_gas_minimum(&state, root, 7, &environment)
            .is_err());
        spec.minimum_user_gas_unit_price = Calibrated::Value(1);
        let different = LabState(HashMap::from([(
            key,
            StateValue::new_legacy(bcs::to_bytes(&schedule(0))?.into()),
        )]));
        let wrong_environment = AptosEnvironment::new(&different);
        assert!(spec
            .check_authenticated_gas_minimum(&state, root, 7, &wrong_environment)
            .is_err());
        spec.gas_schedule_hash = Calibrated::Placeholder;
        assert!(spec
            .check_authenticated_gas_minimum(&state, root, 7, &environment)
            .is_err());
        Ok(())
    }

    #[test]
    fn user_gas_price_policy_is_explicit_and_fail_closed() {
        let mut spec = draft();
        assert!(spec.check_user_gas_price(1).is_err());
        spec.minimum_user_gas_unit_price = Calibrated::Value(0);
        spec.system_issuance_gas_policy =
            Calibrated::Value(SystemIssuanceGasPolicyV1::ZeroPriceWithoutUserSlotRefunds);
        assert!(spec.check_user_gas_price(0).is_err());
        assert!(spec.check_user_gas_price(1).is_err());
        spec.minimum_user_gas_unit_price = Calibrated::Value(1);
        assert!(spec.check_user_gas_price(0).is_err());
        assert!(spec.check_user_gas_price(1).is_ok());
        assert!(spec.check_user_gas_price(u64::MAX).is_ok());
        spec.minimum_user_gas_unit_price = Calibrated::Value(2);
        assert!(spec.check_user_gas_price(1).is_err());
        assert!(spec.check_user_gas_price(2).is_ok());
        spec.system_issuance_gas_policy = Calibrated::Placeholder;
        assert!(spec.check_user_gas_price(2).is_err());
    }

    #[test]
    fn embedded_spec_authentication_and_qualification_fail_closed() {
        let spec = draft();
        let bytes: &'static [u8] = Box::leak(spec.canonical_bytes().unwrap().into_boxed_slice());
        let digest: &'static [u8; 32] = Box::leak(Box::new(spec.draft_hash().unwrap()));
        let compiled = CompiledExecutionSpecV1::from_embedded(bytes, digest).unwrap();
        assert_eq!(compiled.spec(), &spec);
        assert_eq!(compiled.digest(), digest);
        assert!(compiled.qualify_for_finalization().is_err());
        assert!(CompiledExecutionSpecV1::from_embedded(bytes, &[0; 32]).is_err());
        let mut unsupported = spec.clone();
        unsupported.proving_work.schema_version = 4;
        let unsupported_bytes: &'static [u8] =
            Box::leak(unsupported.canonical_bytes().unwrap().into_boxed_slice());
        let unsupported_pin: &'static [u8; 32] =
            Box::leak(Box::new(unsupported.draft_hash().unwrap()));
        assert!(
            CompiledExecutionSpecV1::from_embedded(unsupported_bytes, unsupported_pin).is_err()
        );
        let oversized: &'static [u8] =
            Box::leak(vec![0; MAX_EMBEDDED_EXECUTION_SPEC_BYTES + 1].into_boxed_slice());
        assert!(CompiledExecutionSpecV1::from_embedded(oversized, &[0; 32]).is_err());
    }

    #[test]
    fn v3_manager_observes_effective_runtime_and_rejects_mismatch() -> anyhow::Result<()> {
        use aptos_block_executor::code_cache_global_manager::AptosModuleCacheManager;
        use aptos_types::block_executor::{
            config::BlockExecutorConfig, transaction_slice_metadata::TransactionSliceMetadata,
        };
        use aptos_vm_environment::environment::AptosEnvironment;
        use aptos_types::on_chain_config::{GasScheduleV2, OnChainConfig};
        let root = HashValue::from_hex(
            "a0b492e09410f2cd7b00eb8ac33176caa672b6321ddfe9da3f1900dff5fd3841",
        )?;
        let state = crate::authenticated_state::WitnessState::new(
            root,
            0,
            include_bytes!("../fixtures/v3-diagnostic-spec/witness.bcs"),
        )?;
        let mut config = BlockExecutorConfig::new_maybe_block_limit(1, None)
            .local
            .module_cache_config;
        config.prefetch_framework_code = false;
        let metadata = TransactionSliceMetadata::unknown();
        let mut actual = AptosEnvironment::new(&state)
            .vm_config()
            .verifier_config
            .clone();
        // This intentionally differs from the selected 2,048 profile to show
        // that the per-environment runtime uses the spec value, not a constant.
        actual.max_function_definitions = Some(17);
        let environment = AptosEnvironment::new_with_verifier_config(&state, actual.clone());
        let mut spec = draft();
        spec.verifier_config =
            Calibrated::Value(crate::verifier_spec::VerifierConfigV1::from_move(&actual)?);
        spec.minimum_user_gas_unit_price = Calibrated::Value(100);
        let gas_hash = *HashValue::sha3_256_of(include_bytes!("../fixtures/v3-diagnostic-spec/gas-v2.bcs")).as_ref();
        spec.gas_schedule_hash = Calibrated::Value(gas_hash);
        let pin = spec.draft_hash()?;
        let settings = || crate::ExecutionSettings {
            concurrency_level: 1,
            max_gas_per_block: 1,
        };
        assert!(crate::vm::AptosExecutor::new_v3_draft(settings(), &spec, &[0; 32]).is_err());
        assert!(crate::vm::AptosExecutor::new_v3_draft(settings(), &spec, &pin).is_ok());
        let manager = AptosModuleCacheManager::new_with_spec_verifier(spec.v3_verifier_config()?, 100, gas_hash);
        let guard = manager
            .try_lock(&state, &config, metadata.clone())
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        spec.check_v3_runtime_verifier(guard.environment())?;
        let gas = GasScheduleV2::fetch_config(&state).expect("fixture gas schedule");
        assert_eq!(guard.environment().gas_feature_version(), gas.feature_version);
        let effective_minimum: u64 = guard.environment().gas_params().as_ref().unwrap()
            .vm.txn.min_price_per_gas_unit.into();
        assert_eq!(effective_minimum, 100);
        assert_eq!(guard.environment().vm_config().verifier_config, actual);
        assert_eq!(
            guard.environment().verifier_config_bytes(),
            environment.verifier_config_bytes()
        );
        let mut altered = spec.clone();
        if let Calibrated::Value(ref mut verifier) = altered.verifier_config {
            verifier.max_loop_depth = Some(1);
        }
        assert!(altered
            .check_v3_runtime_verifier(guard.environment())
            .is_err());
        drop(guard);
        let wrong_min = AptosModuleCacheManager::new_with_spec_verifier(spec.v3_verifier_config()?, 101, gas_hash);
        let error = match wrong_min.try_lock(&state, &config, metadata.clone()) {
            Ok(_) => panic!("accepted wrong gas minimum"), Err(error) => error,
        };
        assert!(matches!(error, aptos_types::vm_status::VMStatus::Error {
            message: Some(message), ..
        } if message == "v3 minimum gas price mismatch"));
        let wrong_gas = AptosModuleCacheManager::new_with_spec_verifier(spec.v3_verifier_config()?, 100, [0; 32]);
        let error = match wrong_gas.try_lock(&state, &config, metadata.clone()) {
            Ok(_) => panic!("accepted wrong gas schedule"), Err(error) => error,
        };
        assert!(matches!(error, aptos_types::vm_status::VMStatus::Error {
            message: Some(message), ..
        } if message == "v3 gas schedule hash mismatch"));
        let drift = AptosModuleCacheManager::new_with_spec_verifier(altered.v3_verifier_config()?, 100, gas_hash);
        assert!(drift.try_lock(&state, &config, metadata.clone()).is_err());
        let missing = AptosModuleCacheManager::new_with_spec_verifier(spec.v3_verifier_config()?, 100, gas_hash);
        assert!(missing
            .try_lock(
                &LabState(std::collections::HashMap::new()),
                &config,
                metadata.clone()
            )
            .is_err());
        let legacy = AptosModuleCacheManager::new();
        let legacy_guard = legacy
            .try_lock(&state, &config, metadata)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        assert_eq!(
            legacy_guard
                .environment()
                .vm_config()
                .verifier_config
                .max_function_definitions,
            None
        );
        Ok(())
    }

    #[test]
    fn v3_manager_rejects_missing_invalid_or_unusable_gas_schedule() -> anyhow::Result<()> {
        use aptos_block_executor::code_cache_global_manager::AptosModuleCacheManager;
        use aptos_types::{
            block_executor::{
                config::BlockExecutorConfig, transaction_slice_metadata::TransactionSliceMetadata,
            },
            on_chain_config::{Features, GasScheduleV2},
            state_store::{state_key::StateKey, state_value::StateValue},
        };
        use aptos_vm_environment::prod_configs::aptos_prod_verifier_config;
        use std::collections::HashMap;
        let features_bytes = include_bytes!("../fixtures/v3-diagnostic-spec/features.bcs");
        let features: Features = bcs::from_bytes(features_bytes)?;
        let mut expected = aptos_prod_verifier_config(0, &features);
        expected.max_function_definitions = Some(17);
        let features_key = StateKey::on_chain_config::<Features>()?;
        let gas_key = StateKey::on_chain_config::<GasScheduleV2>()?;
        let mut config = BlockExecutorConfig::new_maybe_block_limit(1, None)
            .local
            .module_cache_config;
        config.prefetch_framework_code = false;
        let metadata = TransactionSliceMetadata::unknown();
        let check = |gas: Option<Vec<u8>>| {
            let mut rows = HashMap::from([(
                features_key.clone(),
                StateValue::new_legacy(features_bytes.to_vec().into()),
            )]);
            if let Some(bytes) = gas {
                rows.insert(gas_key.clone(), StateValue::new_legacy(bytes.into()));
            }
            let state = LabState(rows);
            let manager = AptosModuleCacheManager::new_with_spec_verifier(expected.clone(), 100, *HashValue::sha3_256_of(include_bytes!("../fixtures/v3-diagnostic-spec/gas-v2.bcs")).as_ref());
            let rejected = manager.try_lock(&state, &config, metadata.clone()).is_err();
            rejected
        };
        assert!(check(None));
        assert!(check(Some(vec![0x80])));

        // The empty schedule is canonical and hash-matched, but unusable by
        // the runtime. Verify that this control reaches that distinct check.
        let empty_bytes = bcs::to_bytes(&GasScheduleV2 { feature_version: 0, entries: vec![] })?;
        let empty_state = LabState(HashMap::from([
            (features_key.clone(), StateValue::new_legacy(features_bytes.to_vec().into())),
            (gas_key.clone(), StateValue::new_legacy(empty_bytes.clone().into())),
        ]));
        let empty_env = aptos_vm_environment::environment::AptosEnvironment::new_with_verifier_config(
            &empty_state, expected.clone());
        assert!(empty_env.gas_params().is_err());
        let empty_hash = *HashValue::sha3_256_of(&empty_bytes).as_ref();
        let manager = AptosModuleCacheManager::new_with_spec_verifier(expected.clone(), 100, empty_hash);
        let error = match manager.try_lock(&empty_state, &config, metadata.clone()) {
            Ok(_) => panic!("accepted unusable gas schedule"), Err(error) => error,
        };
        assert!(matches!(error, aptos_types::vm_status::VMStatus::Error {
            message: Some(message), ..
        } if message == "missing or invalid state verifier inputs"));

        // A changed state gas version must not match the original spec hash.
        let fixture_gas = include_bytes!("../fixtures/v3-diagnostic-spec/gas-v2.bcs");
        let mut changed: GasScheduleV2 = bcs::from_bytes(fixture_gas)?;
        changed.feature_version = changed.feature_version.checked_add(1).unwrap();
        let changed_state = LabState(HashMap::from([
            (features_key, StateValue::new_legacy(features_bytes.to_vec().into())),
            (gas_key, StateValue::new_legacy(bcs::to_bytes(&changed)?.into())),
        ]));
        let original_hash = *HashValue::sha3_256_of(fixture_gas).as_ref();
        let manager = AptosModuleCacheManager::new_with_spec_verifier(expected, 100, original_hash);
        let error = match manager.try_lock(&changed_state, &config, metadata) {
            Ok(_) => panic!("accepted changed gas version"), Err(error) => error,
        };
        assert!(matches!(error, aptos_types::vm_status::VMStatus::Error {
            message: Some(message), ..
        } if message == "v3 gas schedule hash mismatch"));
        Ok(())
    }

    #[test]
    #[cfg(not(target_os = "zkvm"))]
    fn v3_manager_rejects_actual_delayed_field_optimization() -> anyhow::Result<()> {
        use aptos_block_executor::code_cache_global_manager::AptosModuleCacheManager;
        use aptos_types::{
            block_executor::{config::BlockExecutorConfig, transaction_slice_metadata::TransactionSliceMetadata},
            on_chain_config::{FeatureFlag, Features, GasScheduleV2},
            state_store::{state_key::StateKey, state_value::StateValue},
        };
        use aptos_vm_environment::{environment::AptosEnvironment, prod_configs::aptos_prod_verifier_config};
        use std::collections::HashMap;
        let mut features: Features = bcs::from_bytes(include_bytes!("../fixtures/v3-diagnostic-spec/features.bcs"))?;
        features.enable(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
        features.enable(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET);
        let gas_bytes = include_bytes!("../fixtures/v3-diagnostic-spec/gas-v2.bcs");
        let gas: GasScheduleV2 = bcs::from_bytes(gas_bytes)?;
        let state = LabState(HashMap::from([
            (StateKey::on_chain_config::<Features>()?, StateValue::new_legacy(bcs::to_bytes(&features)?.into())),
            (StateKey::on_chain_config::<GasScheduleV2>()?, StateValue::new_legacy(gas_bytes.to_vec().into())),
        ]));
        let mut expected = aptos_prod_verifier_config(gas.feature_version, &features);
        expected.max_function_definitions = Some(17);
        let env = AptosEnvironment::new_with_verifier_config(&state, expected.clone());
        assert!(env.vm_config().delayed_field_optimization_enabled);
        assert!(env.gas_params().is_ok(), "fixture gas must be usable");
        assert_eq!(env.features(), &features);
        assert_eq!(env.gas_feature_version(), gas.feature_version);
        let mut config = BlockExecutorConfig::new_maybe_block_limit(1, None).local.module_cache_config;
        config.prefetch_framework_code = false;
        let metadata = TransactionSliceMetadata::unknown();
        let v3 = AptosModuleCacheManager::new_with_spec_verifier(expected, 100, *HashValue::sha3_256_of(gas_bytes).as_ref());
        let error = match v3.try_lock(&state, &config, metadata.clone()) {
            Ok(_) => panic!("v3 manager accepted delayed field optimization"),
            Err(error) => error,
        };
        assert!(matches!(error, aptos_types::vm_status::VMStatus::Error {
            message: Some(message), ..
        } if message == "v3 delayed field optimization enabled"));
        let legacy = AptosModuleCacheManager::new();
        assert!(legacy.try_lock(&state, &config, metadata).is_ok());
        Ok(())
    }

    #[test]
    fn v3_genesis_feature_requirements() -> anyhow::Result<()> {
        use aptos_types::on_chain_config::{FeatureFlag, Features};
        let flags = [
            FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS,
            FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
            FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE,
            FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE,
        ];
        let mut features = Features::default();
        for flag in flags {
            features.disable(flag);
        }
        features.enable(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE);
        let observation = |features: &Features| DraftFeaturesObservation {
            features_bcs: bcs::to_bytes(features).unwrap(),
            resource_groups_split: false,
            enum_option: false,
            framework_for_option: false,
        };
        observation(&features).check_v3_genesis_features()?;
        for flag in flags {
            let mut changed = features.clone();
            changed.enable(flag);
            assert!(observation(&changed).check_v3_genesis_features().is_err());
        }
        features.disable(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE);
        assert!(observation(&features).check_v3_genesis_features().is_err());
        Ok(())
    }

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
