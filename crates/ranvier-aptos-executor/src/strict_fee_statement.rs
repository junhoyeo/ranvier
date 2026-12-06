// SPDX-License-Identifier: AGPL-3.0-or-later
//! Strict extraction from a kept native output. This does not authenticate the output.

use anyhow::{ensure, Context, Result};
use aptos_types::{
    contract_event::FEE_STATEMENT_EVENT_TYPE,
    fee_statement::FeeStatement,
    transaction::{TransactionOutput, TransactionStatus},
};

/// Require exactly one well-formed V2 fee statement and matching total gas.
/// Execution and IO components are native output facts, not a proving bound.
pub fn extract(output: &TransactionOutput) -> Result<FeeStatement> {
    ensure!(
        matches!(output.status(), TransactionStatus::Keep(_)),
        "output is not kept"
    );
    let mut found = None;
    for event in output.events() {
        if event.type_tag() != &*FEE_STATEMENT_EVENT_TYPE {
            continue;
        }
        ensure!(event.is_v2(), "fee statement is not V2");
        ensure!(found.is_none(), "duplicate fee statement");
        found = Some(
            bcs::from_bytes::<FeeStatement>(event.event_data())
                .context("malformed fee statement")?,
        );
    }
    let fee = found.context("missing fee statement")?;
    ensure!(
        fee.gas_used() == output.gas_used(),
        "fee statement gas mismatch"
    );
    Ok(fee)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::{
        contract_event::ContractEvent,
        event::EventKey,
        transaction::{ExecutionStatus, TransactionAuxiliaryData},
        write_set::WriteSet,
    };
    use move_core_types::account_address::AccountAddress;

    fn fee_event(fee: FeeStatement) -> ContractEvent {
        ContractEvent::new_v2(
            (*FEE_STATEMENT_EVENT_TYPE).clone(),
            bcs::to_bytes(&fee).unwrap(),
        )
        .unwrap()
    }
    fn output(
        events: Vec<ContractEvent>,
        gas: u64,
        status: TransactionStatus,
    ) -> TransactionOutput {
        TransactionOutput::new(
            WriteSet::default(),
            events,
            gas,
            status,
            TransactionAuxiliaryData::None,
        )
    }
    fn kept(events: Vec<ContractEvent>, gas: u64) -> TransactionOutput {
        output(
            events,
            gas,
            TransactionStatus::Keep(ExecutionStatus::Success),
        )
    }
    #[test]
    fn extracts_unique_statement_among_other_events() {
        let fee = FeeStatement::new(100, 60, 30, 10, 5);
        let other = ContractEvent::new_v2("0x1::other::Event".parse().unwrap(), vec![]).unwrap();
        assert_eq!(
            extract(&kept(vec![other.clone(), fee_event(fee), other], 100)).unwrap(),
            fee
        );
    }
    #[test]
    fn rejects_missing_duplicate_malformed_and_mismatched_gas() {
        let fee = FeeStatement::new(100, 60, 30, 10, 5);
        let good = fee_event(fee);
        let malformed =
            ContractEvent::new_v2((*FEE_STATEMENT_EVENT_TYPE).clone(), vec![1]).unwrap();
        assert!(extract(&kept(vec![], 100)).is_err());
        assert!(extract(&kept(vec![malformed.clone()], 100)).is_err());
        assert!(extract(&kept(vec![good.clone(), good.clone()], 100)).is_err());
        assert!(extract(&kept(vec![malformed.clone(), good.clone()], 100)).is_err());
        assert!(extract(&kept(vec![good.clone(), malformed], 100)).is_err());
        assert!(extract(&kept(vec![good], 101)).is_err());
    }
    #[test]
    fn rejects_v1_fee_and_non_keep_output() {
        let fee = FeeStatement::new(100, 60, 30, 10, 5);
        let v1 = ContractEvent::new_v1(
            EventKey::new(0, AccountAddress::ONE),
            0,
            (*FEE_STATEMENT_EVENT_TYPE).clone(),
            bcs::to_bytes(&fee).unwrap(),
        )
        .unwrap();
        assert!(extract(&kept(vec![v1], 100)).is_err());
        assert!(extract(&output(vec![fee_event(fee)], 100, TransactionStatus::Retry)).is_err());
    }
}
