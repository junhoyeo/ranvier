//! Native signed-transaction check for an independently built v3 parent.
use anyhow::{ensure, Result};
use aptos_gas_schedule::{AptosGasParameters, FromOnChainGasSchedule};
use aptos_transaction_simulation::Account;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{GasScheduleV2, OnChainConfig},
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{SignedTransaction, TransactionPayload, TransactionStatus},
};
use move_core_types::vm_status::StatusCode;
use ranvier_aptos_executor::{AptosExecutor, ExecutionSettings, StateSnapshot};
use ranvier_core::Mode;
use serde::Deserialize;

#[derive(Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

impl TStateView for Parent {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.values.get(key).cloned().map(|v| (self.version, v)),
        ))
    }
}

#[test]
#[ignore = "requires independently built v3 parent via RANVIER_V3_PARENT"]
fn signed_zero_price_is_discarded_before_move_prologue() -> Result<()> {
    let parent: Parent = bcs::from_bytes(&std::fs::read(std::env::var("RANVIER_V3_PARENT")?)?)?;
    ensure!(parent.tag == *b"RVAPAR01" && parent.version < u64::MAX);
    ensure!(ChainId::fetch_config(&parent).map(|c| c.id()) == Some(184));
    let schedule = GasScheduleV2::fetch_config(&parent)
        .ok_or_else(|| anyhow::anyhow!("missing gas schedule"))?;
    let version = schedule.feature_version;
    let gas = AptosGasParameters::from_on_chain_gas_schedule(&schedule.into_btree_map(), version)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        u64::from(gas.vm.txn.min_price_per_gas_unit) >= 1,
        "v3 minimum gas price is zero"
    );

    let original: SignedTransaction = bcs::from_bytes(include_bytes!(
        "../../../proofs/signed-account-precheck/fixtures/agent_pay.signed.bcs"
    ))?;
    let TransactionPayload::Script(script) = original.payload() else {
        anyhow::bail!("fixture is not script")
    };
    let mut keys = aptos_keygen::KeyGen::from_seed([17; 32]);
    let signer = Account::new_from_seed(&mut keys);
    let transaction = signer
        .transaction()
        .sequence_number(0)
        .chain_id(ChainId::new(184))
        .gas_unit_price(0)
        .max_gas_amount(original.max_gas_amount())
        .script(script.clone())
        .sign();
    transaction.verify_signature()?;
    let output = AptosExecutor::new(ExecutionSettings::default())?.execute(
        &parent,
        vec![transaction],
        Mode::SequentialOnly,
    )?;
    ensure!(output.len() == 1);
    assert!(matches!(
        output[0].status(),
        TransactionStatus::Discard(StatusCode::GAS_UNIT_PRICE_BELOW_MIN_BOUND)
    ));
    assert!(output[0].write_set().write_op_iter().next().is_none());
    assert!(output[0].events().is_empty());
    Ok(())
}
