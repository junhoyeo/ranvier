// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared, unqualified signed-batch execution for diagnostic native and guest callers.
//! This is not a production admission policy or an authenticated execution spec.
//! Parent identity, chain and limits are caller-supplied and untrusted here.
//! Callers must independently pin and validate them and all settlement rules.
//! This prototype rejects discard and retry outputs; it does not implement the
//! origin-aware handling required for forced-inclusion transactions. Do not use
//! with untrusted inputs: BCS decoding is not size-bounded before allocation,
//! missing reads may panic upstream, and the VM block-gas setting is a stopping
//! threshold, not a proven hard resource cap. Witness closure is the caller's
//! responsibility after all observation reads.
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
/// witness. This source-only API is not wired into a qualified native node or
/// guest. It checks signatures,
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
        ensure!(tx.chain_id().id() == spec.chain_id, "signed chain mismatch");
        checked.push(CheckedForExecution::check(tx).context("invalid signature")?);
    }
    execute_checked_v1(spec, state, checked, DiagnosticParent::Cold)
}

pub(crate) enum DiagnosticParent {
    Cold,
    #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
    Assumed(move_vm_runtime::VerifierIdentity),
}

/// Shared execution for callers that already performed signature checking and
/// their own admission checks. This is not a separate admission interface.
pub(crate) fn execute_checked_v1(
    spec: &DiagnosticBatchSpecV1,
    state: &WitnessState,
    checked: Vec<CheckedForExecution>,
    parent: DiagnosticParent,
) -> Result<DiagnosticBatchOutput> {
    ensure!(
        state.root() == spec.parent_root && state.version() == spec.parent_version,
        "wrong authenticated parent"
    );
    ensure!(
        spec.max_transactions > 0
            && spec.max_gas_per_block > 0
            && !checked.is_empty()
            && checked.len() <= spec.max_transactions,
        "invalid diagnostic limits or transaction count"
    );
    let chain = ChainId::fetch_config(state).context("missing or invalid chain config")?;
    ensure!(chain.id() == spec.chain_id, "chain config mismatch");
    let count = checked.len();
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: spec.max_gas_per_block,
    })?;
    let outputs = match parent {
        DiagnosticParent::Cold => executor.execute_checked(state, checked, Mode::SequentialOnly)?,
        #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
        DiagnosticParent::Assumed(identity) => executor.execute_checked_assuming_verified_parent(
            state,
            checked,
            Mode::SequentialOnly,
            identity,
        )?,
    };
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

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::transaction::{ExecutionStatus, TransactionStatus};

    #[test]
    fn generic_signed_batch_matches_recorded_full_state_output_and_root() {
        let _guard = crate::VERIFIER_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root =
            HashValue::from_hex("093ca30c7397760039de7f22b83946b4273a4684578219bf7d54eae3ed7ca9cc")
                .unwrap();
        let state = WitnessState::new(
            root,
            7,
            include_bytes!("../fixtures/chain184-batch-warm/witness.bcs"),
        )
        .unwrap();
        let spec = DiagnosticBatchSpecV1 {
            parent_root: root,
            parent_version: 7,
            chain_id: 184,
            max_transactions: 1,
            max_gas_per_block: 2_000_000,
        };
        let actual = execute_signed_v1(
            &spec,
            &state,
            include_bytes!("../fixtures/chain184-batch-warm/transactions.bcs"),
        )
        .unwrap();
        assert_eq!(
            bcs::to_bytes(&actual.outputs).unwrap().as_slice(),
            include_bytes!("../fixtures/chain184-batch-warm/outputs.bcs").as_slice()
        );
        assert!(matches!(
            actual.outputs[0].status(),
            TransactionStatus::Keep(ExecutionStatus::Success)
        ));
        assert_eq!(
            actual.roots,
            vec![HashValue::from_hex(
                "a160f32c073480cf59701d42b19d8fba39ca9f0e9ed02e6fa941cf215fdde480"
            )
            .unwrap()]
        );
    }
}
