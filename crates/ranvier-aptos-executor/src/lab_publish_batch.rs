// SPDX-License-Identifier: AGPL-3.0-or-later
//! Inactive experiment; not a proof, production admission, or trust anchor.
//! The caller assumes parent module validity and supplies a separately fixed G.
//! Parent/root authentication and module-inventory provenance are the caller's
//! responsibility. The scoped executor currently rejects all module writes.
//! Features and gas pins do not establish a complete VM environment identity;
//! timed features, other config inputs and implementation identity remain open.
use crate::{
    authenticated_state::WitnessState, vm::CheckedForExecution, AptosExecutor, ExecutionSettings,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{Features, GasSchedule, GasScheduleV2, OnChainConfig},
    state_store::{state_key::StateKey, StateView, TStateView},
    transaction::{SignedTransaction, TransactionOutput},
};
use move_core_types::language_storage::ModuleId;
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
    /// These bytes must come from independently fixed fixture pins, not this view.
    pub fixed_features_bcs: Vec<u8>,
    pub fixed_gas_v2_bcs: Vec<u8>,
    /// None pins authenticated absence rather than a missing opening.
    pub fixed_gas_v1_bcs: Option<Vec<u8>>,
    pub max_transactions: usize,
    pub max_gas_per_block: u64,
}

/// Execute on a borrowed view. Full-state recording and sparse guest drivers
/// can use this core; neither driver is implemented here. The inventory must be
/// derived from the same independently
/// authenticated parent underlying the view; it does not prove prior verification.
/// This experimental API is not safe for untrusted inputs or production admission.
pub fn execute_on_assumed_parent(
    context: &LabBatchContext,
    state: &(impl StateView + Sync),
    assumed_parent_modules: Vec<(ModuleId, [u8; 32])>,
    signed_bcs: &[u8],
) -> Result<Vec<TransactionOutput>> {
    ensure!(
        context.max_transactions > 0 && context.max_gas_per_block > 0,
        "invalid lab limits"
    );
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
        ensure!(tx.chain_id() == chain, "signed chain mismatch");
        checked.push(CheckedForExecution::check(tx).context("invalid signature")?);
    }
    let count = checked.len();
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: context.max_gas_per_block,
    })?;
    let outputs = executor.execute_checked_assuming_verified_publishes(
        state,
        checked,
        fixed_g,
        assumed_parent_modules,
    )?;
    ensure!(outputs.len() == count, "VM output count");
    Ok(outputs)
}

pub struct LabWitnessOutput {
    pub outputs: Vec<TransactionOutput>,
    pub roots: Vec<HashValue>,
}

/// Sparse wrapper; expected parent identity is an external assumption, not
/// authenticated by the witness itself. The caller must enforce witness closure
/// only after every subsequent output and observation postcheck has completed.
pub fn execute_on_assumed_witness(
    context: &LabBatchContext,
    expected_root: HashValue,
    expected_version: u64,
    witness: &WitnessState,
    signed_bcs: &[u8],
) -> Result<LabWitnessOutput> {
    ensure!(
        witness.root() == expected_root && witness.version() == expected_version,
        "wrong assumed parent"
    );
    let outputs = execute_on_assumed_parent(
        context,
        witness,
        witness.authenticated_module_rows(),
        signed_bcs,
    )?;
    let roots = witness.roots_after(&outputs)?;
    ensure!(
        witness.missing_keys()?.is_empty(),
        "state witness read was missing"
    );
    Ok(LabWitnessOutput { outputs, roots })
}
