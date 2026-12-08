// SPDX-License-Identifier: AGPL-3.0-or-later
//! Derive withdrawal obligations from executed framework events, including
//! nested calls. The caller authenticates the pinned framework and both views.
use anyhow::{ensure, Context, Result};
use aptos_types::{
    contract_event::ContractEvent,
    state_store::{state_key::StateKey, TStateView},
    transaction::{ExecutionStatus, TransactionOutput, TransactionStatus},
};
use move_core_types::{account_address::AccountAddress, language_storage::TypeTag};
use ranvier_core::tao_statement::{
    deposit_refund_intent, withdrawal_intent, withdrawal_request_digest, Kind, Obligation,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Deserialize, Serialize)]
struct WithdrawalRequested {
    sender: AccountAddress,
    nonce: u64,
    amount: u64,
    beneficiary: Vec<u8>,
}

fn nonce(state: &impl TStateView<Key = StateKey>, sender: &AccountAddress) -> Result<u64> {
    let key = StateKey::resource(sender, &"0x1::tao_withdraw::Requests".parse()?)?;
    state.get_state_value(&key)?.map_or(Ok(0), |value| {
        bcs::from_bytes(value.bytes()).context("invalid withdrawal Requests resource")
    })
}

pub struct WithdrawalOutbox {
    instance: [u8; 32],
    epoch: u64,
    height: u64,
    leaves: Vec<Obligation>,
    amount: u128,
}

impl WithdrawalOutbox {
    pub fn new(instance: [u8; 32], epoch: u64, height: u64) -> Self {
        Self {
            instance,
            epoch,
            height,
            leaves: Vec::new(),
            amount: 0,
        }
    }

    pub fn leaves(&self) -> &[Obligation] {
        &self.leaves
    }
    pub fn amount(&self) -> u128 {
        self.amount
    }

    /// Append the native refund owed for a deposit whose Move issuance could
    /// not commit. `amount` intentionally continues to count withdrawals only:
    /// refund liabilities are tracked by the authenticated boundary instead.
    pub fn deposit_refund(
        &mut self,
        deposit_index: u64,
        amount: u64,
        beneficiary: [u8; 32],
    ) -> Result<()> {
        ensure!(
            amount > 0 && beneficiary != [0; 32],
            "undeliverable deposit refund"
        );
        self.leaves.push(Obligation {
            instance: self.instance,
            epoch: self.epoch,
            height: self.height,
            index: u64::try_from(self.leaves.len()).context("outbox index overflow")?,
            intent: deposit_refund_intent(&self.instance, deposit_index),
            kind: Kind::DepositRefund,
            amount,
            beneficiary,
        });
        Ok(())
    }

    /// All state views must correspond to this exact output's immediate
    /// pre/post states. User transactions never mint deposits in this profile.
    pub fn observe(
        &mut self,
        before: &impl TStateView<Key = StateKey>,
        after: &impl TStateView<Key = StateKey>,
        output: &TransactionOutput,
        supply_before: u128,
        supply_after: u128,
    ) -> Result<()> {
        ensure!(
            matches!(output.status(), TransactionStatus::Keep(_)),
            "withdrawal projection requires Keep"
        );
        let tag: TypeTag = "0x1::tao_withdraw::WithdrawalRequested".parse()?;
        let mut next_nonce = BTreeMap::new();
        let mut pending = Vec::new();
        let mut amount = 0u128;
        for event in output
            .events()
            .iter()
            .filter(|event| event.type_tag() == &tag)
        {
            ensure!(
                matches!(
                    output.status(),
                    TransactionStatus::Keep(ExecutionStatus::Success)
                ),
                "failed output issued withdrawal"
            );
            ensure!(
                matches!(event, ContractEvent::V2(_)),
                "withdrawal event must use pinned V2 form"
            );
            let request: WithdrawalRequested = bcs::from_bytes(event.event_data())?;
            ensure!(
                bcs::to_bytes(&request)? == event.event_data(),
                "noncanonical withdrawal event"
            );
            let beneficiary: [u8; 32] = request
                .beneficiary
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid native withdrawal recipient"))?;
            ensure!(
                request.amount > 0 && beneficiary != [0; 32],
                "undeliverable withdrawal"
            );
            let expected = if let Some(value) = next_nonce.get(&request.sender) {
                *value
            } else {
                nonce(before, &request.sender)?
            };
            ensure!(
                request.nonce == expected,
                "withdrawal nonce differs from authenticated state"
            );
            next_nonce.insert(
                request.sender,
                expected
                    .checked_add(1)
                    .context("withdrawal nonce overflow")?,
            );
            let digest = withdrawal_request_digest(
                &request.sender.into_bytes(),
                request.nonce,
                request.amount,
                &beneficiary,
            );
            pending.push(Obligation {
                instance: self.instance,
                epoch: self.epoch,
                height: self.height,
                index: u64::try_from(
                    self.leaves
                        .len()
                        .checked_add(pending.len())
                        .context("outbox index overflow")?,
                )?,
                intent: withdrawal_intent(&self.instance, &digest),
                kind: Kind::Withdrawal,
                amount: request.amount,
                beneficiary,
            });
            amount = amount
                .checked_add(u128::from(request.amount))
                .context("withdrawal total overflow")?;
        }
        for (sender, expected) in next_nonce {
            ensure!(
                nonce(after, &sender)? == expected,
                "post withdrawal nonce mismatch"
            );
        }
        ensure!(
            supply_before.checked_sub(amount) == Some(supply_after),
            "withdrawal events do not match full supply burn"
        );
        let total = self
            .amount
            .checked_add(amount)
            .context("cumulative withdrawal overflow")?;
        // Commit only after validating every event, nonce, and supply change.
        self.leaves.extend(pending);
        self.amount = total;
        Ok(())
    }
}
