// SPDX-License-Identifier: AGPL-3.0-or-later
//! Deterministic private-system deposit dispatch for a separately authenticated prefix.
//!
//! This function does not authenticate records, select a chain, enforce a proof,
//! or expose an endpoint. Callers must verify the immutable prefix and bind the
//! complete materialized output and state root. Move enforces its own cursor.
//! The unmetered, zero-fee output is not a signed user transaction and does not
//! change historical native consensus. V2 delayed fields are not supported.
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    fee_statement::FeeStatement,
    state_store::StateView,
    transaction::{ExecutionStatus, TransactionOutput, TransactionStatus},
};
use aptos_vm::{data_cache::AsMoveResolver, move_vm_ext::SessionId, AptosVM};
use aptos_vm_environment::environment::AptosEnvironment;
use aptos_vm_types::{
    module_and_script_storage::AsAptosCodeStorage, module_write_set::ModuleWriteSet,
    output::VMOutput,
};
use move_core_types::{account_address::AccountAddress, ident_str};
use move_vm_runtime::module_traversal::{TraversalContext, TraversalStorage};
use move_vm_types::gas::UnmeteredGasMeter;

/// One observed record. This struct does not prove eligibility or finality.
#[derive(Clone, Copy)]
pub struct Deposit {
    pub instance: [u8; 32],
    pub receiver: AccountAddress,
    pub refund: AccountAddress,
    pub index: u64,
    pub rao: u64,
}

/// Mirrors the pinned Aptos validator system transaction output path, with a
/// fixed private Move function and no signer. A distinct session id is derived
/// from the domain and the record, never from a user transaction.
/// This does not authenticate `record`; the caller must verify its prefix first.
pub fn dispatch(state: &impl StateView, record: &Deposit) -> Result<TransactionOutput> {
    let env = AptosEnvironment::new(state);
    let vm = AptosVM::new(&env, state);
    let resolver = state.as_move_resolver();
    let modules = state.as_aptos_code_storage(&env);
    let mut preimage = b"ranvier/local-tao-system-dispatch/v1\0".to_vec();
    preimage.extend_from_slice(&record.instance);
    preimage.extend_from_slice(record.receiver.as_ref());
    preimage.extend_from_slice(record.refund.as_ref());
    preimage.extend_from_slice(&record.index.to_be_bytes());
    preimage.extend_from_slice(&record.rao.to_be_bytes());
    let id = SessionId::ValidatorTxn {
        script_hash: HashValue::sha3_256_of(&preimage).to_vec(),
    };
    let mut session = vm.new_session(&resolver, id, None);
    let args = vec![
        bcs::to_bytes(&record.receiver)?,
        bcs::to_bytes(&record.refund)?,
        bcs::to_bytes(&record.index)?,
        bcs::to_bytes(&record.rao)?,
    ];
    let result = session.execute_function_bypass_visibility(
        &"0x1::tao_deposit".parse()?,
        ident_str!("consume"),
        vec![],
        args,
        &mut UnmeteredGasMeter,
        &mut TraversalContext::new(&TraversalStorage::new()),
        &modules,
    )?;
    ensure!(
        result.return_values.is_empty() && result.mutable_reference_outputs.is_empty(),
        "unexpected Move return values"
    );
    let cfg = &env
        .storage_gas_params()
        .as_ref()
        .map_err(|e| anyhow::anyhow!("storage gas parameters: {e}"))?
        .change_set_configs;
    let changes = session.finish(cfg, &modules)?;
    // Aptos VMOutput::try_materialize does not resolve V2 delayed fields.
    // Fail closed until the block executor's delayed-field path is integrated.
    ensure!(
        changes.delayed_field_change_set().is_empty(),
        "delayed fields require block executor materialization: {:?}",
        changes.delayed_field_change_set()
    );
    let output = VMOutput::new(
        changes,
        ModuleWriteSet::empty(),
        FeeStatement::zero(),
        TransactionStatus::Keep(ExecutionStatus::Success),
    );
    output
        .try_materialize_into_transaction_output(state)
        .map_err(|e| anyhow::anyhow!("materialization: {e}"))
}
