// SPDX-License-Identifier: AGPL-3.0-or-later
//! Event-only withdrawal projection. This does not authenticate execution,
//! establish the trusted withdrawal module, or reconcile the supply burn.
//! Callers must bind the complete ordered outputs to actual VM execution and
//! verify aggregate supply conservation before using the resulting leaves.
use anyhow::{ensure, Context, Result};
use aptos_types::transaction::{TransactionOutput, TransactionStatus};
use move_core_types::{account_address::AccountAddress, language_storage::TypeTag};
use ranvier_core::tao_statement::{
    withdrawal_intent, withdrawal_request_digest, Digest, Kind, Obligation,
};
use std::collections::BTreeSet;

#[derive(serde::Deserialize)]
struct WithdrawalRequested {
    sender: AccountAddress,
    nonce: u64,
    amount: u64,
    beneficiary: Vec<u8>,
}

/// Project all matching module events from every kept output, in native order.
/// No assumptions are made about transaction payloads or success vs. abort.
pub fn withdrawal_leaves(
    instance: Digest,
    epoch: u64,
    height: u64,
    outputs: &[TransactionOutput],
) -> Result<Vec<Obligation>> {
    let event_type: TypeTag = "0x1::tao_withdraw::WithdrawalRequested".parse()?;
    let mut requests = BTreeSet::new();
    let mut leaves = Vec::new();
    for output in outputs {
        ensure!(
            matches!(output.status(), TransactionStatus::Keep(_)),
            "non-kept output"
        );
        for event in output
            .events()
            .iter()
            .filter(|e| e.type_tag() == &event_type)
        {
            ensure!(
                event.event_key().is_none(),
                "withdrawal must be a module event"
            );
            let request: WithdrawalRequested =
                bcs::from_bytes(event.event_data()).context("invalid withdrawal event")?;
            let beneficiary: Digest = request
                .beneficiary
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid withdrawal beneficiary length"))?;
            ensure!(
                request.amount > 0 && beneficiary != [0; 32],
                "undeliverable withdrawal"
            );
            ensure!(
                requests.insert((request.sender, request.nonce)),
                "duplicate withdrawal request"
            );
            let digest = withdrawal_request_digest(
                &request.sender.into_bytes(),
                request.nonce,
                request.amount,
                &beneficiary,
            );
            leaves.push(Obligation {
                instance,
                epoch,
                height,
                index: u64::try_from(leaves.len())?,
                intent: withdrawal_intent(&instance, &digest),
                kind: Kind::Withdrawal,
                amount: request.amount,
                beneficiary,
            });
        }
    }
    Ok(leaves)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::{
        contract_event::ContractEvent,
        transaction::{ExecutionStatus, TransactionAuxiliaryData},
        write_set::WriteSet,
    };
    use move_core_types::vm_status::{AbortLocation, StatusCode};

    #[derive(serde::Serialize)]
    struct Event {
        sender: AccountAddress,
        nonce: u64,
        amount: u64,
        beneficiary: Vec<u8>,
    }
    fn event(nonce: u64, amount: u64, beneficiary: Vec<u8>) -> ContractEvent {
        ContractEvent::new_v2(
            "0x1::tao_withdraw::WithdrawalRequested".parse().unwrap(),
            bcs::to_bytes(&Event {
                sender: AccountAddress::ONE,
                nonce,
                amount,
                beneficiary,
            })
            .unwrap(),
        )
        .unwrap()
    }
    fn output(status: TransactionStatus, events: Vec<ContractEvent>) -> TransactionOutput {
        TransactionOutput::new(
            WriteSet::default(),
            events,
            0,
            status,
            TransactionAuxiliaryData::None,
        )
    }
    #[test]
    fn all_kept_events_are_ordered_including_abort() {
        let outputs = vec![
            output(
                TransactionStatus::Keep(ExecutionStatus::Success),
                vec![event(0, 2, vec![1; 32]), event(1, 3, vec![2; 32])],
            ),
            output(
                TransactionStatus::Keep(ExecutionStatus::MoveAbort {
                    location: AbortLocation::Script,
                    code: 1,
                    info: None,
                }),
                vec![event(2, 4, vec![3; 32])],
            ),
        ];
        let leaves = withdrawal_leaves([7; 32], 4, 5, &outputs).unwrap();
        assert_eq!(
            leaves
                .iter()
                .map(|l| (l.index, l.amount))
                .collect::<Vec<_>>(),
            vec![(0, 2), (1, 3), (2, 4)]
        );
    }
    #[test]
    fn rejects_v1_and_noncanonical_matching_events_but_ignores_other_types() {
        use aptos_types::event::EventKey;
        let tag: TypeTag = "0x1::tao_withdraw::WithdrawalRequested".parse().unwrap();
        let valid = event(0, 1, vec![1; 32]);
        let data = valid.event_data().to_vec();
        let legacy = ContractEvent::new_v1(
            EventKey::new(0, AccountAddress::ONE),
            0,
            tag.clone(),
            data.clone(),
        )
        .unwrap();
        let mut trailing = data.clone();
        trailing.push(0);
        let mut nonminimal = data.clone();
        // 32-byte sender, nonce and amount precede the vector's ULEB length.
        nonminimal.splice(48..49, [0xa0, 0]);
        for bad in [
            legacy,
            ContractEvent::new_v2(tag.clone(), trailing).unwrap(),
            ContractEvent::new_v2(tag, nonminimal).unwrap(),
        ] {
            assert!(withdrawal_leaves(
                [1; 32],
                0,
                0,
                &[output(
                    TransactionStatus::Keep(ExecutionStatus::Success),
                    vec![bad]
                )]
            )
            .is_err());
        }
        let unrelated =
            ContractEvent::new_v2("0x1::other::Event".parse().unwrap(), vec![0xff]).unwrap();
        let leaves = withdrawal_leaves(
            [1; 32],
            0,
            0,
            &[output(
                TransactionStatus::Keep(ExecutionStatus::Success),
                vec![unrelated, valid],
            )],
        )
        .unwrap();
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].amount, 1);
    }
    #[test]
    fn rejects_bad_or_duplicate_requests_and_nonkept() {
        for events in [
            vec![event(0, 0, vec![1; 32])],
            vec![event(0, 1, vec![0; 32])],
            vec![event(0, 1, vec![1; 31])],
            vec![event(0, 1, vec![1; 32]), event(0, 2, vec![2; 32])],
        ] {
            assert!(withdrawal_leaves(
                [0; 32],
                0,
                0,
                &[output(
                    TransactionStatus::Keep(ExecutionStatus::Success),
                    events
                )]
            )
            .is_err());
        }
        assert!(withdrawal_leaves(
            [0; 32],
            0,
            0,
            &[output(
                TransactionStatus::Discard(StatusCode::INVALID_SIGNATURE),
                vec![]
            )]
        )
        .is_err());
    }
}
