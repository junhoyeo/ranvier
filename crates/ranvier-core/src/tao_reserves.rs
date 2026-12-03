//! Conservation checks for a separate, zero-genesis TAO instance. All amounts are rao.
//! This module verifies amounts, not authority. The settlement verifier must authenticate
//! both deposit prefixes, the complete VM transition (including total TaoCoin supply),
//! the derived claim leaves and their recipients. Claim inclusion and single-use IDs
//! must be checked and consumed atomically with payout on L1.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Claims {
    pub withdrawals: u128,
    pub deposit_refunds: u128,
}

impl Claims {
    fn total(self) -> Option<u128> {
        self.withdrawals.checked_add(self.deposit_refunds)
    }
}

/// Cumulative counters avoid counting a backed coin twice when it changes owners.
/// `Default` is the only genesis: no pre-funded supply, deposits, or claims.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaoReserves {
    deposited: u128,
    consumed: u128,
    supply: u128,
    issued: Claims,
    paid: Claims,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimKind {
    Withdrawal,
    DepositRefund,
}

impl TaoReserves {
    /// Recorded native principal still held. Unsolicited native transfers are surplus;
    /// they do not advance the deposit cursor or create a right to mint.
    pub fn backing(&self) -> u128 {
        self.deposited - self.paid.total().expect("paid cannot exceed deposits")
    }

    pub fn unconsumed(&self) -> u128 {
        self.deposited - self.consumed
    }

    pub fn outstanding(&self) -> Claims {
        Claims {
            withdrawals: self.issued.withdrawals - self.paid.withdrawals,
            deposit_refunds: self.issued.deposit_refunds - self.paid.deposit_refunds,
        }
    }

    pub fn supply(&self) -> u128 {
        self.supply
    }

    /// Call only for a new measured deposit into this instance's authenticated queue.
    pub fn record_deposit(self, rao: u64) -> Option<Self> {
        (rao != 0).then_some(())?;
        Some(Self {
            deposited: self.deposited.checked_add(rao.into())?,
            ..self
        })
    }

    /// `old_prefix` and `new_prefix` are cumulative rao at the authenticated input
    /// cursors, *not* the latest queue tail. Later L1 deposits do not invalidate a proof.
    /// Every consumed rao is minted or assigned to a deposit refund, never both.
    /// Withdrawals must come from a verified destruction of TaoCoin. Gas transfers to
    /// the fee account or storage escrow do not change supply or produce L1 claims.
    pub fn apply_transition(
        self,
        old_prefix: u128,
        new_prefix: u128,
        new_claims: Claims,
        observed_vm_supply: u128,
    ) -> Option<Self> {
        if old_prefix != self.consumed || new_prefix > self.deposited {
            return None;
        }
        let consumed = new_prefix.checked_sub(old_prefix)?;
        let minted = consumed.checked_sub(new_claims.deposit_refunds)?;
        let supply = self
            .supply
            .checked_add(minted)?
            .checked_sub(new_claims.withdrawals)?;
        if supply != observed_vm_supply {
            return None;
        }
        Some(Self {
            consumed: new_prefix,
            supply,
            issued: Claims {
                withdrawals: self
                    .issued
                    .withdrawals
                    .checked_add(new_claims.withdrawals)?,
                deposit_refunds: self
                    .issued
                    .deposit_refunds
                    .checked_add(new_claims.deposit_refunds)?,
            },
            ..self
        })
    }

    /// Check the measured native movements for an already authenticated, unspent claim.
    /// On failure the caller must revert the native transfer and the spent mark.
    pub fn record_payout(
        self,
        kind: ClaimKind,
        rao: u64,
        vault_before: u128,
        vault_after: u128,
        beneficiary_before: u128,
        beneficiary_after: u128,
    ) -> Option<Self> {
        let amount = u128::from(rao);
        if amount == 0
            || vault_before < self.backing()
            || vault_before.checked_sub(vault_after)? != amount
            || beneficiary_after.checked_sub(beneficiary_before)? != amount
        {
            return None;
        }
        let mut next = self;
        match kind {
            ClaimKind::Withdrawal if amount <= self.outstanding().withdrawals => {
                next.paid.withdrawals += amount
            }
            ClaimKind::DepositRefund if amount <= self.outstanding().deposit_refunds => {
                next.paid.deposit_refunds += amount
            }
            _ => return None,
        }
        Some(next)
    }
}
