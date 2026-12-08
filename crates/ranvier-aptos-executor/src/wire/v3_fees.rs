// SPDX-License-Identifier: AGPL-3.0-or-later
//! Fee facts from one actual output and its authenticated immediate prestate.
use anyhow::{ensure, Context, Result};
use aptos_types::{
    contract_event::ContractEvent,
    fee_statement::FeeStatement,
    state_store::{state_key::StateKey, state_value::StateValue, TStateView},
    transaction::{SignedTransaction, TransactionOutput, TransactionStatus},
};
use move_core_types::language_storage::TypeTag;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerivedFee {
    pub gross_rao: u128,
    pub deposited_rao: u128,
    pub refunded_rao: u128,
    pub gas_used: u64,
    pub execution_gas: u64,
    pub io_gas: u64,
}

/// Exactly one canonical module event is required, including kept failures.
pub fn unique_statement(output: &TransactionOutput) -> Result<FeeStatement> {
    let tag: TypeTag = "0x1::transaction_fee::FeeStatement".parse()?;
    let mut found = None;
    for event in output
        .events()
        .iter()
        .filter(|event| event.type_tag() == &tag)
    {
        ensure!(found.is_none(), "duplicate FeeStatement event");
        ensure!(
            matches!(event, ContractEvent::V2(_)),
            "FeeStatement must be a V2 module event"
        );
        let fee: FeeStatement =
            bcs::from_bytes(event.event_data()).context("malformed FeeStatement")?;
        ensure!(
            bcs::to_bytes(&fee)? == event.event_data(),
            "noncanonical FeeStatement"
        );
        ensure!(
            fee.gas_used() == output.gas_used(),
            "FeeStatement total differs from output gas"
        );
        found = Some(fee);
    }
    found.context("missing FeeStatement event")
}

fn principal(value: Option<&StateValue>) -> (u64, u64) {
    value.map_or((0, 0), |value| {
        (
            value.metadata().slot_deposit(),
            value.metadata().bytes_deposit(),
        )
    })
}

/// Per-key, per-field changes cannot cancel a deletion against another key's
/// creation. The root authenticator must also validate each write's old value.
pub fn metadata_principal(
    before: &impl TStateView<Key = StateKey>,
    output: &TransactionOutput,
) -> Result<(u128, u128)> {
    let mut added = 0u128;
    let mut removed = 0u128;
    for (key, write) in output.write_set().write_op_iter() {
        let old_value = before.get_state_value(key)?;
        let old = principal(old_value.as_ref());
        let new = principal(write.as_state_value_opt());
        for (old, new) in [(old.0, new.0), (old.1, new.1)] {
            if new >= old {
                added = added
                    .checked_add(u128::from(new - old))
                    .context("storage deposit overflow")?;
            } else {
                removed = removed
                    .checked_add(u128::from(old - new))
                    .context("storage refund overflow")?;
            }
        }
    }
    Ok((added, removed))
}

pub fn observe(
    before: &impl TStateView<Key = StateKey>,
    transaction: &SignedTransaction,
    output: &TransactionOutput,
) -> Result<DerivedFee> {
    ensure!(
        matches!(output.status(), TransactionStatus::Keep(_)),
        "fee observation requires Keep"
    );
    let fee = unique_statement(output)?;
    let gross = u128::from(
        fee.gas_used()
            .checked_mul(transaction.gas_unit_price())
            .context("gross fee overflow")?,
    );
    let (deposited, refunded) = metadata_principal(before, output)?;
    // Native storage charges also include transaction/event storage, which
    // creates no refundable state principal. Only the authenticated metadata
    // increment belongs in the reserve; the remainder stays earned.
    ensure!(
        deposited <= u128::from(fee.storage_fee_used()),
        "metadata deposits exceed FeeStatement storage charge"
    );
    ensure!(
        refunded == u128::from(fee.storage_fee_refund()),
        "metadata refunds differ from FeeStatement"
    );
    ensure!(deposited <= gross, "storage deposits exceed gross fee");
    // Refunds may exceed this item's gross charge; the old escrow and actual
    // holder flow are checked separately against the authenticated boundary.
    Ok(DerivedFee {
        gross_rao: gross,
        deposited_rao: deposited,
        refunded_rao: refunded,
        gas_used: fee.gas_used(),
        execution_gas: fee.execution_gas_used(),
        io_gas: fee.io_gas_used(),
    })
}
