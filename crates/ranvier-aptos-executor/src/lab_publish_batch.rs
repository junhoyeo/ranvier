// SPDX-License-Identifier: AGPL-3.0-or-later
//! Inactive experiment; not a proof, production admission, or trust anchor.
//! The caller assumes parent module validity and supplies a separately fixed G.
//! Parent/root authentication and module-inventory provenance are the caller's
//! responsibility. The scoped executor currently rejects all module writes.
use crate::{
    authenticated_state::WitnessState, vm::CheckedForExecution, AptosExecutor, ExecutionSettings,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{Features, GasScheduleV2, OnChainConfig},
    state_store::StateView,
    transaction::{SignedTransaction, TransactionOutput},
};
use move_core_types::language_storage::ModuleId;
use move_vm_runtime::VerifierIdentity;

/// Caller-supplied assumptions and limits, not a pinned execution specification.
pub struct LabBatchContext {
    pub expected_chain_id: u8,
    pub expected_verifier_identity: VerifierIdentity,
    pub max_transactions: usize,
    pub max_gas_per_block: u64,
}

/// Execute on a borrowed view. Full-state recording and sparse guest execution
/// use this exact core. The inventory must be derived from the same independently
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
    let features = Features::fetch_config(state).context("missing or invalid features")?;
    let gas = GasScheduleV2::fetch_config(state).context("missing or invalid gas schedule")?;
    let actual = VerifierIdentity::new(
        aptos_vm_environment::prod_configs::aptos_prod_verifier_config(
            gas.feature_version,
            &features,
        ),
        aptos_vm_environment::prod_configs::aptos_prod_deserializer_config(&features),
    );
    ensure!(
        actual == context.expected_verifier_identity,
        "verifier identity mismatch"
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
        context.expected_verifier_identity.clone(),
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
