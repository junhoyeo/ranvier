//! Offline, fail-closed reconciliation of native fees and storage deposits.
//!
//! This is not settlement. A consensus/proof caller must authenticate the old
//! allocation state and the complete native before/output pair in the *same*
//! transition, then actually move and verify the corresponding in-supply coins.
//! Neither transaction signatures nor these checks authenticate a caller's root.
use std::collections::BTreeMap;

use crate::{storage_principal::storage_principal, StateSnapshot};
use anyhow::{ensure, Context, Result};
use aptos_types::{
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{SignedTransaction, TransactionOutput, TransactionStatus},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotPrincipal {
    pub slot_rao: u64,
    pub bytes_rao: u64,
}
impl SlotPrincipal {
    fn from_value(value: Option<&StateValue>) -> Self {
        value.map_or(Self::default(), |v| Self {
            slot_rao: v.metadata().slot_deposit(),
            bytes_rao: v.metadata().bytes_deposit(),
        })
    }
    fn total(self) -> u128 {
        u128::from(self.slot_rao) + u128::from(self.bytes_rao)
    }
}

/// Accounting-only old state. `holding_rao` is not itself a verified coin balance.
/// An accepted pre-root must authenticate every field and tracked slot; starting
/// from zero is valid only at an independently checked zero-principal anchor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllocationState {
    pub holding_rao: u128,
    pub earned_rao: u128,
    pub escrow_rao: u128,
    pub deposited_rao: u128,
    pub refunded_rao: u128,
    pub tracked: BTreeMap<StateKey, SlotPrincipal>,
}

/// Derive the next accounting state from a full native output. This function
/// must not be used to credit a balance or authorize a payout by itself.
pub fn reconcile(
    old: &AllocationState,
    before: &StateSnapshot,
    txn: &SignedTransaction,
    output: &TransactionOutput,
) -> Result<AllocationState> {
    ensure!(
        matches!(output.status(), TransactionStatus::Keep(_)),
        "not a kept output"
    );
    txn.verify_signature()
        .context("invalid signed transaction")?;
    let fee = output
        .try_extract_fee_statement()?
        .context("missing native fee statement")?;
    ensure!(output.gas_used() == fee.gas_used(), "inconsistent gas used");
    let gross = fee
        .gas_used()
        .checked_mul(txn.gas_unit_price())
        .context("gross fee overflow")?;
    let gross = u128::from(gross);
    let principal = storage_principal(before, output);
    let added = principal
        .slot
        .added_rao
        .checked_add(principal.bytes.added_rao)
        .context("added overflow")?;
    let removed = principal
        .slot
        .removed_rao
        .checked_add(principal.bytes.removed_rao)
        .context("removed overflow")?;
    ensure!(
        added == u128::from(fee.storage_fee_used()),
        "storage charge/metadata mismatch"
    );
    ensure!(
        removed == u128::from(fee.storage_fee_refund()),
        "storage refund/metadata mismatch"
    );
    ensure!(added <= gross, "storage charge exceeds gross");
    ensure!(removed <= old.escrow_rao, "refund exceeds prior escrow");
    ensure!(
        old.deposited_rao.checked_sub(old.refunded_rao) == Some(old.escrow_rao),
        "invalid escrow counters"
    );
    ensure!(
        old.earned_rao.checked_add(old.escrow_rao) == Some(old.holding_rao),
        "invalid holding counter"
    );
    let mut sum = 0u128;
    for (key, tracked) in &old.tracked {
        ensure!(
            tracked.total() != 0 && *tracked == SlotPrincipal::from_value(before.get(key)),
            "tracked slot differs from old state"
        );
        sum = sum
            .checked_add(tracked.total())
            .context("tracked principal overflow")?;
    }
    ensure!(sum == old.escrow_rao, "untracked escrow principal");
    let mut next = old.clone();
    for (key, op) in output.write_set().write_op_iter() {
        let previous = SlotPrincipal::from_value(before.get(key));
        ensure!(
            previous == old.tracked.get(key).copied().unwrap_or_default(),
            "untracked existing storage principal"
        );
        let after = SlotPrincipal::from_value(op.as_state_value_opt());
        if after.total() == 0 {
            next.tracked.remove(key);
        } else {
            next.tracked.insert(key.clone(), after);
        }
    }
    next.deposited_rao = old
        .deposited_rao
        .checked_add(added)
        .context("deposit counter overflow")?;
    next.refunded_rao = old
        .refunded_rao
        .checked_add(removed)
        .context("refund counter overflow")?;
    next.escrow_rao = old
        .escrow_rao
        .checked_sub(removed)
        .and_then(|v| v.checked_add(added))
        .context("escrow overflow")?;
    next.earned_rao = old
        .earned_rao
        .checked_add(gross - added)
        .context("earned overflow")?;
    next.holding_rao = old
        .holding_rao
        .checked_add(gross)
        .and_then(|v| v.checked_sub(removed))
        .context("holding underflow or overflow")?;
    ensure!(
        next.earned_rao.checked_add(next.escrow_rao) == Some(next.holding_rao),
        "allocation mismatch"
    );
    Ok(next)
}
