// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared, unqualified signed-batch execution for diagnostic native and guest callers.
//! This is not a production admission policy or an authenticated execution spec.
//! Parent identity, chain and limits are caller-supplied and untrusted here.
//! Callers must independently pin and validate them and all settlement rules.
//! This prototype rejects discard and retry outputs; it does not implement the
//! origin-aware handling required for forced-inclusion transactions.
use crate::{
    authenticated_state::WitnessState,
    vm::{reject_module_and_verifier_config_writes, CheckedForExecution},
    AptosExecutor, ExecutionSettings,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::OnChainConfig,
    transaction::{SignedTransaction, TransactionOutput},
};
use ranvier_core::Mode;

/// Caller-supplied diagnostic limits, not a consensus or production spec.
#[derive(Clone, Copy, Debug)]
pub struct DiagnosticBatchSpecV1 {
    pub parent_root: HashValue,
    pub parent_version: u64,
    pub chain_id: u8,
    pub max_transactions: usize,
    pub max_gas_per_block: u64,
}

pub struct DiagnosticBatchOutput {
    pub outputs: Vec<TransactionOutput>,
    pub roots: Vec<HashValue>,
}

/// Execute canonical signed BCS with one worker and an authenticated borrowed
/// witness. Both native and guest call the same entry. This checks signatures,
/// chain ID, kept outputs and roots, but not application admission, all config
/// writes, supply accounting, a proving-work budget, or publish verification.
pub fn execute_signed_v1(
    spec: &DiagnosticBatchSpecV1,
    state: &WitnessState,
    signed_bcs: &[u8],
) -> Result<DiagnosticBatchOutput> {
    ensure!(
        state.root() == spec.parent_root && state.version() == spec.parent_version,
        "wrong authenticated parent"
    );
    ensure!(
        spec.max_transactions > 0 && spec.max_gas_per_block > 0,
        "invalid diagnostic limits"
    );
    let chain = ChainId::fetch_config(state).context("missing or invalid chain config")?;
    ensure!(chain.id() == spec.chain_id, "chain config mismatch");
    let txns: Vec<SignedTransaction> =
        bcs::from_bytes(signed_bcs).context("invalid signed batch")?;
    ensure!(
        !txns.is_empty()
            && txns.len() <= spec.max_transactions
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
        max_gas_per_block: spec.max_gas_per_block,
    })?;
    let outputs = executor.execute_checked(state, checked, Mode::SequentialOnly)?;
    ensure!(outputs.len() == count, "VM output count");
    reject_module_and_verifier_config_writes(&outputs)?;
    let roots = state.roots_after(&outputs)?;
    // Some upstream configuration readers turn a failed read into a default.
    // Never accept an execution that observed an omitted witness opening.
    ensure!(
        state.missing_keys()?.is_empty(),
        "state witness read was missing"
    );
    Ok(DiagnosticBatchOutput { outputs, roots })
}
