// SPDX-License-Identifier: AGPL-3.0-or-later
//! Inactive experiment; not a proof, production admission, or trust anchor.
//! The caller assumes parent module validity and supplies a separately fixed G.
//! Parent/root authentication and module-inventory provenance are the caller's
//! responsibility. The scoped executor accepts only same-transaction gated
//! publishes; this path is not qualified for production.
//! Features and gas pins do not establish a complete VM environment identity;
//! timed features, other config inputs and implementation identity remain open.
#[cfg(test)]
use crate::vm::AuthenticatedFullRecordingView;
use crate::{
    authenticated_state::WitnessState,
    vm::{AuthenticatedParent, CheckedForExecution},
    AptosExecutor, ExecutionSettings,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{Features, GasSchedule, GasScheduleV2, OnChainConfig},
    state_store::{state_key::StateKey, StateView, TStateView},
    transaction::{SignedTransaction, TransactionOutput},
};
#[cfg(test)]
use move_core_types::language_storage::ModuleId;
pub use move_vm_runtime::StrictOverridePins;
use move_vm_runtime::VerifierIdentity;

/// Construct the expected lab G from independently fixed, canonical config
/// bytes. Supplying bytes from the witness being tested is not a pin.
pub fn verifier_identity_from_fixed_config(
    features_bcs: &[u8],
    gas_schedule_bcs: &[u8],
) -> Result<VerifierIdentity> {
    let features: Features = bcs::from_bytes(features_bcs).context("invalid fixed features")?;
    let gas: GasScheduleV2 =
        bcs::from_bytes(gas_schedule_bcs).context("invalid fixed gas schedule")?;
    ensure!(
        bcs::to_bytes(&features)? == features_bcs && bcs::to_bytes(&gas)? == gas_schedule_bcs,
        "noncanonical fixed configuration"
    );
    Ok(VerifierIdentity::new(
        aptos_vm_environment::prod_configs::aptos_prod_verifier_config(
            gas.feature_version,
            &features,
        ),
        aptos_vm_environment::prod_configs::aptos_prod_deserializer_config(&features),
    ))
}

/// Caller-supplied assumptions and limits, not a pinned execution specification.
pub struct LabBatchContext {
    pub expected_chain_id: u8,
    pub fixed_features_bcs: Vec<u8>,
    pub fixed_gas_v2_bcs: Vec<u8>,
    /// None pins authenticated absence, not a missing opening.
    pub fixed_gas_v1_bcs: Option<Vec<u8>>,
    pub override_pins: StrictOverridePins,
    pub max_transactions: usize,
    pub max_signed_bytes: usize,
    pub max_gas_per_block: u64,
}

fn validate_config(context: &LabBatchContext, state: &(impl StateView + Sync)) -> Result<()> {
    let chain = ChainId::fetch_config(state).context("missing or invalid chain")?;
    ensure!(chain.id() == context.expected_chain_id, "chain mismatch");
    let fixed_g = verifier_identity_from_fixed_config(
        &context.fixed_features_bcs,
        &context.fixed_gas_v2_bcs,
    )?;
    if let Some(bytes) = &context.fixed_gas_v1_bcs {
        let gas_v1: GasSchedule = bcs::from_bytes(bytes).context("invalid fixed gas v1")?;
        ensure!(
            bcs::to_bytes(&gas_v1)? == *bytes,
            "noncanonical fixed gas v1"
        );
    }
    let read_config = |key: StateKey| -> Result<Option<Vec<u8>>> {
        Ok(state
            .get_state_value(&key)?
            .map(|value| value.bytes().to_vec()))
    };
    ensure!(
        read_config(StateKey::on_chain_config::<Features>()?)?.as_deref()
            == Some(context.fixed_features_bcs.as_slice()),
        "features pin mismatch"
    );
    ensure!(
        read_config(StateKey::on_chain_config::<GasScheduleV2>()?)?.as_deref()
            == Some(context.fixed_gas_v2_bcs.as_slice()),
        "gas v2 pin mismatch"
    );
    ensure!(
        read_config(StateKey::on_chain_config::<GasSchedule>()?)? == context.fixed_gas_v1_bcs,
        "gas v1 pin mismatch"
    );
    let features = Features::fetch_config(state).context("missing or invalid features")?;
    let gas = GasScheduleV2::fetch_config(state).context("missing or invalid gas schedule")?;
    let actual = VerifierIdentity::new(
        aptos_vm_environment::prod_configs::aptos_prod_verifier_config(
            gas.feature_version,
            &features,
        ),
        aptos_vm_environment::prod_configs::aptos_prod_deserializer_config(&features),
    );
    ensure!(actual == fixed_g, "verifier identity mismatch");
    Ok(())
}

fn checked_batch(context: &LabBatchContext, signed_bcs: &[u8]) -> Result<Vec<CheckedForExecution>> {
    ensure!(
        context.max_transactions > 0
            && context.max_gas_per_block > 0
            && context.max_signed_bytes > 0
            && signed_bcs.len() <= context.max_signed_bytes,
        "invalid lab limits or signed input length"
    );
    // Check the outer BCS vector length before the decoder can reserve its
    // transaction array. Individual payload allocations remain bounded only
    // by the caller's signed-byte limit and still need qualification.
    let mut count = 0u32;
    let mut ended = false;
    for (i, byte) in signed_bcs.iter().copied().take(5).enumerate() {
        ensure!(i != 4 || byte <= 0x0f, "invalid transaction count");
        count |= u32::from(byte & 0x7f) << (i * 7);
        if byte & 0x80 == 0 {
            ensure!(i == 0 || byte != 0, "noncanonical transaction count");
            ended = true;
            break;
        }
    }
    ensure!(
        ended && count > 0 && usize::try_from(count)? <= context.max_transactions,
        "invalid transaction count"
    );
    let txns: Vec<SignedTransaction> =
        bcs::from_bytes(signed_bcs).context("invalid signed batch")?;
    ensure!(
        !txns.is_empty()
            && txns.len() <= context.max_transactions
            && bcs::to_bytes(&txns)? == signed_bcs,
        "invalid canonical batch or transaction count"
    );
    let mut checked = Vec::with_capacity(txns.len());
    for tx in txns {
        ensure!(
            tx.chain_id().id() == context.expected_chain_id,
            "signed chain mismatch"
        );
        checked.push(CheckedForExecution::check(tx).context("invalid signature")?);
    }
    Ok(checked)
}

pub struct LabWitnessOutput {
    pub outputs: Vec<TransactionOutput>,
    pub roots: Vec<HashValue>,
    pub post_version: u64,
    /// The only witness audit tracker valid for this execution and its postchecks.
    pub witness: WitnessState,
}

/// The root/version are independently supplied lab assumptions. The caller must
/// run all postchecks on the returned witness, then close that same tracker.
pub fn execute_on_assumed_witness(
    context: &LabBatchContext,
    expected_root: HashValue,
    expected_version: u64,
    witness: &WitnessState,
    signed_bcs: &[u8],
) -> Result<LabWitnessOutput> {
    let parent =
        AuthenticatedParent::from_witness(witness, *expected_root.as_ref(), expected_version)?;
    let checked = checked_batch(context, signed_bcs)?;
    let fixed_g = verifier_identity_from_fixed_config(
        &context.fixed_features_bcs,
        &context.fixed_gas_v2_bcs,
    )?;
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: context.max_gas_per_block,
    })?;
    let attempt = executor.execute_checked_assuming_verified_publishes(
        &parent,
        checked,
        fixed_g,
        context.override_pins,
    )?;
    // Preflight is recorded on the fresh tracker, not the caller's old audit.
    validate_config(context, &attempt.witness)?;
    ensure!(
        attempt.witness.missing_keys()?.is_empty(),
        "state witness read was missing"
    );
    Ok(LabWitnessOutput {
        outputs: attempt.execution.outputs,
        roots: attempt.execution.roots,
        post_version: attempt.execution.post_version,
        witness: attempt.witness,
    })
}

/// Native unit-test-only full recording path. The opaque parent is constructed
/// from an owned snapshot, root pin and separately checked absence hints.
#[cfg(test)]
pub(crate) fn execute_on_assumed_full(
    context: &LabBatchContext,
    state: &AuthenticatedFullRecordingView,
    absent_modules: Vec<ModuleId>,
    signed_bcs: &[u8],
) -> Result<crate::vm::LabPublishOutput> {
    let parent = AuthenticatedParent::from_full_recording(state, absent_modules)?;
    validate_config(context, state)?;
    let checked = checked_batch(context, signed_bcs)?;
    let fixed_g = verifier_identity_from_fixed_config(
        &context.fixed_features_bcs,
        &context.fixed_gas_v2_bcs,
    )?;
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: context.max_gas_per_block,
    })?;
    executor.execute_checked_full_assuming_verified_publishes(
        &parent,
        checked,
        fixed_g,
        context.override_pins,
    )
}
