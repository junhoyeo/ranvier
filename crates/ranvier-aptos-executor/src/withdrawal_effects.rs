//! Project direct, successful `0x1::tao_withdraw::withdraw` calls to TAO outbox leaves.
//! Not a verifier. The caller must authenticate the execution policy, module code,
//! input order, parent and settlement context, and obtain both full supplies and
//! outputs from that execution. In particular, native versions are not L1 heights.
use anyhow::{ensure, Context, Result};
use aptos_types::transaction::{
    ExecutionStatus, SignedTransaction, TransactionOutput, TransactionPayload, TransactionStatus,
};
use move_core_types::{
    account_address::AccountAddress,
    ident_str,
    language_storage::{ModuleId, TypeTag},
    vm_status::AbortLocation,
};
use ranvier_core::tao_statement::{
    withdrawal_intent, withdrawal_request_digest, Digest, Kind, Obligation,
};

#[derive(serde::Deserialize)]
struct WithdrawalRequested {
    sender: AccountAddress,
    nonce: u64,
    amount: u64,
    beneficiary: Vec<u8>,
}

/// Collect only withdrawal obligations, in execution order, for one settlement window.
/// This does not handle deposit refunds, batched nested calls, or other entry points.
pub struct WithdrawalOutbox {
    instance: Digest,
    epoch: u64,
    height: u64,
    leaves: Vec<Obligation>,
}

impl WithdrawalOutbox {
    pub fn new(instance: Digest, epoch: u64, height: u64) -> Self {
        Self {
            instance,
            epoch,
            height,
            leaves: Vec::new(),
        }
    }

    pub fn leaves(&self) -> &[Obligation] {
        &self.leaves
    }

    pub fn observe(
        &mut self,
        tx: &SignedTransaction,
        output: &TransactionOutput,
        supply_before: u128,
        supply_after: u128,
    ) -> Result<()> {
        let module = ModuleId::new(AccountAddress::ONE, ident_str!("tao_withdraw").to_owned());
        let entry = match tx.payload() {
            TransactionPayload::EntryFunction(entry) => entry,
            _ => anyhow::bail!("expected direct withdrawal entry"),
        };
        ensure!(
            entry.module() == &module
                && entry.function() == ident_str!("withdraw")
                && entry.ty_args().is_empty(),
            "unsupported withdrawal call"
        );
        let [nonce, amount, beneficiary] = entry.args() else {
            anyhow::bail!("invalid withdrawal argument count");
        };
        let nonce = bcs::from_bytes::<u64>(nonce)?;
        let amount = bcs::from_bytes::<u64>(amount)?;
        let beneficiary = bcs::from_bytes::<Vec<u8>>(beneficiary)?;
        let event_type: TypeTag = "0x1::tao_withdraw::WithdrawalRequested".parse()?;
        let mut events = output
            .events()
            .iter()
            .filter(|e| e.type_tag() == &event_type);
        match output.status() {
            TransactionStatus::Keep(ExecutionStatus::Success) => {
                let event: WithdrawalRequested = bcs::from_bytes(
                    events
                        .next()
                        .context("missing withdrawal event")?
                        .event_data(),
                )?;
                ensure!(events.next().is_none(), "unexpected extra withdrawal event");
                ensure!(
                    event.sender == tx.sender()
                        && event.nonce == nonce
                        && event.amount == amount
                        && event.beneficiary == beneficiary,
                    "withdrawal event differs from signed request"
                );
                let native: Digest = beneficiary
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("expected native AccountId32"))?;
                ensure!(amount > 0 && native != [0; 32], "undeliverable withdrawal");
                ensure!(
                    supply_before.checked_sub(supply_after) == Some(u128::from(amount)),
                    "withdrawal supply delta mismatch"
                );
                let request =
                    withdrawal_request_digest(&tx.sender().into_bytes(), nonce, amount, &native);
                self.leaves.push(Obligation {
                    instance: self.instance,
                    epoch: self.epoch,
                    height: self.height,
                    index: u64::try_from(self.leaves.len())?,
                    intent: withdrawal_intent(&self.instance, &request),
                    kind: Kind::Withdrawal,
                    amount,
                    beneficiary: native,
                });
            }
            TransactionStatus::Keep(ExecutionStatus::MoveAbort { location, .. })
                if location == &AbortLocation::Module(module) =>
            {
                ensure!(
                    events.next().is_none() && supply_before == supply_after,
                    "aborted withdrawal issued an effect"
                );
            }
            _ => anyhow::bail!("unsupported withdrawal output status"),
        }
        Ok(())
    }
}
