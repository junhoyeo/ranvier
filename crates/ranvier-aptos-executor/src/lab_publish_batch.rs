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
    vm::{AuthenticatedParent, CheckedForExecution, LabPinnedConfig},
    AptosExecutor, ExecutionSettings,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::transaction::{SignedTransaction, TransactionOutput};
#[cfg(test)]
use move_core_types::language_storage::ModuleId;
pub use move_vm_runtime::StrictOverridePins;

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

/// Observe canonical verifier bytes from an environment constructed over this
/// authenticated view. The strict execution separately requires its runtime
/// verifier identity to match the fixed feature/gas-derived identity.
pub fn boundary_verifier_config_bcs(state: &impl aptos_types::state_store::StateView) -> Result<Vec<u8>> {
    let environment = aptos_vm_environment::environment::AptosEnvironment::new(state);
    let verifier = &environment.vm_config().verifier_config;
    ensure!(verifier.max_function_definitions == Some(2048), "boundary verifier configuration not active");
    let bytes = bcs::to_bytes(verifier)?;
    ensure!(&bytes == environment.verifier_config_bytes(), "environment verifier bytes disagree");
    Ok(bytes)
}

fn fixed_config(
    context: &LabBatchContext,
    root: HashValue,
    version: u64,
) -> Result<LabPinnedConfig> {
    LabPinnedConfig::new(
        *root.as_ref(),
        version,
        context.expected_chain_id,
        context.fixed_features_bcs.clone(),
        context.fixed_gas_v1_bcs.clone(),
        context.fixed_gas_v2_bcs.clone(),
        context.override_pins,
    )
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
    let pins = fixed_config(context, expected_root, expected_version)?;
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: context.max_gas_per_block,
    })?;
    // The gate constructs a fresh witness and checks fixed config on it before VM work.
    let attempt = executor.execute_checked_assuming_verified_publishes(&parent, checked, &pins)?;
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
    expected_root: HashValue,
    expected_version: u64,
    state: &AuthenticatedFullRecordingView,
    absent_modules: Vec<ModuleId>,
    signed_bcs: &[u8],
) -> Result<crate::vm::LabPublishOutput> {
    let parent = AuthenticatedParent::from_full_recording(state, absent_modules)?;
    let checked = checked_batch(context, signed_bcs)?;
    let pins = fixed_config(context, expected_root, expected_version)?;
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: context.max_gas_per_block,
    })?;
    executor.execute_checked_full_assuming_verified_publishes(&parent, checked, &pins)
}
