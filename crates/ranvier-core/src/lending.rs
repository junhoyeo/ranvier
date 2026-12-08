//! Lending coordinator lifecycle, oracle policy, and receipts.
//!
//! The local Aave V3 port (`move-vendor/aave`) carries the pool math but no
//! coordinator: nothing ties an entry call to a signed user intent, a fresh
//! oracle price, a TaoCoin fee, and a receipt an observer can replay. This
//! module is the reference model for the Move package in
//! `move-profiles/defi-lending`, written in the same dependency-free style as
//! the rest of the core so the rules can be checked on any host.
//!
//! It is a model, not the chain. The Move entrypoints enforce the same rules
//! inside the VM; the tests here exercise the ordering, the health factor, the
//! staleness policy, the fee path, and the receipt chain so a change in one
//! side is visible against the other.
//!
//! Nothing here is admitted by a guest, custodies funds, or authorizes a real
//! lending market. Prices are unsigned local fixtures.

use crate::sha256::Sha256;

/// Basis points denominator.
pub const BPS: u128 = 10_000;

/// Fixed point scale for the health factor.
pub const HEALTH_SCALE: u128 = 1_000_000_000_000_000_000;

/// One oracle observation. Mirrors `defi_local::price::Price`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OraclePrice {
    pub value: u128,
    pub decimals: u8,
    pub last_update: u64,
}

/// What a consumer trusts. The Move package pins the same constants inside the
/// lending module rather than reading them from the transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OraclePolicy {
    /// Oldest acceptable observation age in seconds, inclusive.
    pub max_age_secs: u64,
    /// Above this many decimals the price is unusable.
    pub max_decimals: u8,
}

/// Oracle failures that must abort an entry call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OracleError {
    ZeroPrice,
    FutureDated { last_update: u64, now: u64 },
    Stale { last_update: u64, max_age_secs: u64 },
    DecimalsTooLarge { decimals: u8, max_decimals: u8 },
}

/// Reject stale, future-dated, zero, and over-precise prices. The staleness
/// boundary is inclusive: an observation exactly `max_age_secs` old is fresh.
pub fn read_fresh(
    price: &OraclePrice,
    now: u64,
    policy: OraclePolicy,
) -> Result<u128, OracleError> {
    if price.value == 0 {
        return Err(OracleError::ZeroPrice);
    }
    if price.last_update > now {
        return Err(OracleError::FutureDated {
            last_update: price.last_update,
            now,
        });
    }
    if now - price.last_update > policy.max_age_secs {
        return Err(OracleError::Stale {
            last_update: price.last_update,
            max_age_secs: policy.max_age_secs,
        });
    }
    if price.decimals > policy.max_decimals {
        return Err(OracleError::DecimalsTooLarge {
            decimals: price.decimals,
            max_decimals: policy.max_decimals,
        });
    }
    Ok(price.value)
}

/// The five Aave entrypoints plus the lifecycle bookkeeping calls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LendingAction {
    Supply,
    Borrow,
    Repay,
    Withdraw,
    Liquidate,
    Close,
}

impl LendingAction {
    pub fn code(self) -> u8 {
        match self {
            LendingAction::Supply => 1,
            LendingAction::Borrow => 2,
            LendingAction::Repay => 3,
            LendingAction::Withdraw => 4,
            LendingAction::Liquidate => 5,
            LendingAction::Close => 6,
        }
    }
}

/// Coordinator phases. `Supplied` and `Borrowed` may repeat; the rest are
/// terminal for the phase machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Open,
    Supplied,
    Borrowed,
    Closed,
    Liquidated,
}

/// A per-action receipt. The digest chains each receipt to the previous one so
/// an auditor can prove ordering and detect a dropped or reordered entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub sequence: u64,
    pub action: LendingAction,
    pub amount: u128,
    /// TaoCoin base units paid for this entry.
    pub fee: u128,
    /// Oracle price used for the risk check.
    pub price: u128,
    pub price_updated_at: u64,
    pub timestamp: u64,
    pub phase_after: Phase,
    pub collateral: u128,
    pub debt: u128,
    pub digest: [u8; 32],
}

/// Risk parameters, pinned per market instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RiskConfig {
    /// Maximum debt as a fraction of collateral value at borrow time.
    pub max_ltv_bps: u128,
    /// Debt above this fraction of collateral value allows liquidation.
    pub liquidation_threshold_bps: u128,
    /// Liquidation bonus paid to the liquidator, in basis points.
    pub liquidation_bonus_bps: u128,
    /// Flat TaoCoin fee per entry, in base units.
    pub entry_fee: u128,
    pub oracle: OraclePolicy,
}

impl Default for RiskConfig {
    fn default() -> Self {
        Self {
            max_ltv_bps: 7_500,
            liquidation_threshold_bps: 8_000,
            liquidation_bonus_bps: 500,
            entry_fee: 1_000,
            oracle: OraclePolicy { max_age_secs: 60, max_decimals: 18 },
        }
    }
}

/// State-changing failures. Every variant is an abort on chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LendingError {
    AlreadyClosed,
    DeadlinePassed { now: u64, deadline: u64 },
    Oracle(OracleError),
    WrongPhase { expected: Phase, actual: Phase },
    ZeroAmount,
    FeeRequired,
    InsufficientCollateral { health: u128 },
    PositionHealthy { health: u128 },
    OutstandingDebt { debt: u128 },
    ArithmeticOverflow,
}

/// The signed coordinator. `signature_verified` mirrors the Move check that the
/// caller presented a valid signed intent; this model does not re-verify it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Coordinator {
    pub id: [u8; 32],
    pub owner: [u8; 32],
    pub phase: Phase,
    pub deadline: u64,
    pub collateral: u128,
    pub debt: u128,
    pub fees_paid: u128,
    pub sequence: u64,
    pub previous_digest: [u8; 32],
    pub receipts: Vec<Receipt>,
}

impl Coordinator {
    /// Open a coordinator. The caller must already have verified the signature
    /// and the deadline against trusted time.
    pub fn open(id: [u8; 32], owner: [u8; 32], now: u64, deadline: u64) -> Result<Self, LendingError> {
        if deadline <= now {
            return Err(LendingError::DeadlinePassed { now, deadline });
        }
        Ok(Self {
            id,
            owner,
            phase: Phase::Open,
            deadline,
            collateral: 0,
            debt: 0,
            fees_paid: 0,
            sequence: 0,
            previous_digest: [0u8; 32],
            receipts: Vec::new(),
        })
    }

    fn check_live(&self, now: u64) -> Result<(), LendingError> {
        if matches!(self.phase, Phase::Closed | Phase::Liquidated) {
            return Err(LendingError::AlreadyClosed);
        }
        if now >= self.deadline {
            return Err(LendingError::DeadlinePassed {
                now,
                deadline: self.deadline,
            });
        }
        Ok(())
    }

    fn charge(&mut self, fee: u128, config: &RiskConfig) -> Result<(), LendingError> {
        if fee < config.entry_fee {
            return Err(LendingError::FeeRequired);
        }
        self.fees_paid = self.fees_paid.checked_add(fee).ok_or(LendingError::ArithmeticOverflow)?;
        Ok(())
    }

    /// Collateral value in the debt asset's base units. `price` carries
    /// `decimals`, so a 1e6 price with 6 decimals is one debt unit per
    /// collateral unit.
    fn collateral_value(&self, price: u128, decimals: u8) -> u128 {
        let scale = 10u128.saturating_pow(decimals as u32);
        self.collateral.saturating_mul(price) / scale.max(1)
    }

    /// Health factor scaled by [`HEALTH_SCALE`]. `u128::MAX` when there is no debt.
    pub fn health(&self, price: u128, decimals: u8, config: &RiskConfig) -> u128 {
        if self.debt == 0 {
            return u128::MAX;
        }
        self.collateral_value(price, decimals)
            .saturating_mul(config.liquidation_threshold_bps)
            .saturating_mul(HEALTH_SCALE)
            / BPS
            / self.debt
    }

    fn record(
        &mut self,
        action: LendingAction,
        amount: u128,
        fee: u128,
        price: u128,
        price_updated_at: u64,
        now: u64,
    ) -> Receipt {
        let sequence = self.sequence + 1;
        let mut hasher = Sha256::new();
        hasher.update(b"ranvier.lending.receipt.v1");
        hasher.update(&self.previous_digest);
        hasher.update(&sequence.to_be_bytes());
        hasher.update(&[action.code()]);
        hasher.update(&amount.to_be_bytes());
        hasher.update(&fee.to_be_bytes());
        hasher.update(&price.to_be_bytes());
        hasher.update(&price_updated_at.to_be_bytes());
        hasher.update(&now.to_be_bytes());
        hasher.update(&self.collateral.to_be_bytes());
        hasher.update(&self.debt.to_be_bytes());
        let digest = hasher.finish();
        let receipt = Receipt {
            sequence,
            action,
            amount,
            fee,
            price,
            price_updated_at,
            timestamp: now,
            phase_after: self.phase,
            collateral: self.collateral,
            debt: self.debt,
            digest,
        };
        self.sequence = sequence;
        self.previous_digest = digest;
        self.receipts.push(receipt.clone());
        receipt
    }

    fn fresh(&self, price: &OraclePrice, now: u64, config: &RiskConfig) -> Result<u128, LendingError> {
        read_fresh(price, now, config.oracle).map_err(LendingError::Oracle)
    }

    /// `supply(asset, amount)` — collateral in, fee charged, receipt emitted.
    pub fn supply(
        &mut self,
        amount: u128,
        fee: u128,
        price: &OraclePrice,
        now: u64,
        config: &RiskConfig,
    ) -> Result<Receipt, LendingError> {
        self.check_live(now)?;
        if amount == 0 {
            return Err(LendingError::ZeroAmount);
        }
        let value = self.fresh(price, now, config)?;
        self.charge(fee, config)?;
        self.collateral = self.collateral.checked_add(amount).ok_or(LendingError::ArithmeticOverflow)?;
        self.phase = Phase::Supplied;
        Ok(self.record(LendingAction::Supply, amount, fee, value, price.last_update, now))
    }

    /// `borrow(asset, amount)` — rejected above the max LTV at the fresh price.
    pub fn borrow(
        &mut self,
        amount: u128,
        fee: u128,
        price: &OraclePrice,
        now: u64,
        config: &RiskConfig,
    ) -> Result<Receipt, LendingError> {
        self.check_live(now)?;
        if amount == 0 {
            return Err(LendingError::ZeroAmount);
        }
        if self.phase == Phase::Open {
            return Err(LendingError::WrongPhase { expected: Phase::Supplied, actual: self.phase });
        }
        let value = self.fresh(price, now, config)?;
        let new_debt = self.debt.checked_add(amount).ok_or(LendingError::ArithmeticOverflow)?;
        let max_debt = self
            .collateral_value(value, price.decimals)
            .saturating_mul(config.max_ltv_bps)
            / BPS;
        if new_debt > max_debt {
            let health = self.health(value, price.decimals, config);
            return Err(LendingError::InsufficientCollateral { health });
        }
        self.charge(fee, config)?;
        self.debt = new_debt;
        self.phase = Phase::Borrowed;
        Ok(self.record(LendingAction::Borrow, amount, fee, value, price.last_update, now))
    }

    /// `repay(asset, amount)`. Repaying more than the debt is clamped so the
    /// receipt records what was actually applied.
    pub fn repay(
        &mut self,
        amount: u128,
        fee: u128,
        price: &OraclePrice,
        now: u64,
        config: &RiskConfig,
    ) -> Result<Receipt, LendingError> {
        self.check_live(now)?;
        if amount == 0 {
            return Err(LendingError::ZeroAmount);
        }
        let value = self.fresh(price, now, config)?;
        let applied = amount.min(self.debt);
        self.charge(fee, config)?;
        self.debt -= applied;
        Ok(self.record(LendingAction::Repay, applied, fee, value, price.last_update, now))
    }

    /// `withdraw(asset, amount)`. Blocked while the remaining collateral would
    /// not cover the outstanding debt at the liquidation threshold.
    pub fn withdraw(
        &mut self,
        amount: u128,
        fee: u128,
        price: &OraclePrice,
        now: u64,
        config: &RiskConfig,
    ) -> Result<Receipt, LendingError> {
        self.check_live(now)?;
        if amount == 0 {
            return Err(LendingError::ZeroAmount);
        }
        if amount > self.collateral {
            return Err(LendingError::InsufficientCollateral {
                health: self.health(price.value, price.decimals, config),
            });
        }
        let value = self.fresh(price, now, config)?;
        let remaining = self.collateral - amount;
        if self.debt > 0 {
            let scale = 10u128.saturating_pow(price.decimals as u32).max(1);
            let covered = remaining
                .saturating_mul(value)
                / scale
                * config.liquidation_threshold_bps
                / BPS;
            if covered < self.debt {
                return Err(LendingError::InsufficientCollateral {
                    health: self.health(value, price.decimals, config),
                });
            }
        }
        self.charge(fee, config)?;
        self.collateral = remaining;
        Ok(self.record(LendingAction::Withdraw, amount, fee, value, price.last_update, now))
    }

    /// `liquidation_call(collateral, debt_asset, user, amount)`. Only a position
    /// below the liquidation threshold can be liquidated, and the seized
    /// collateral includes the bonus.
    pub fn liquidate(
        &mut self,
        amount: u128,
        fee: u128,
        price: &OraclePrice,
        now: u64,
        config: &RiskConfig,
    ) -> Result<Receipt, LendingError> {
        self.check_live(now)?;
        if amount == 0 {
            return Err(LendingError::ZeroAmount);
        }
        let value = self.fresh(price, now, config)?;
        let health = self.health(value, price.decimals, config);
        if health >= HEALTH_SCALE {
            return Err(LendingError::PositionHealthy { health });
        }
        self.charge(fee, config)?;
        let applied = amount.min(self.debt);
        let seized = applied
            .saturating_mul(BPS + config.liquidation_bonus_bps)
            / BPS;
        self.debt -= applied;
        self.collateral = self.collateral.saturating_sub(seized);
        if self.debt == 0 && self.collateral == 0 {
            self.phase = Phase::Liquidated;
        }
        Ok(self.record(LendingAction::Liquidate, applied, fee, value, price.last_update, now))
    }

    /// Close only when nothing is owed.
    pub fn close(
        &mut self,
        fee: u128,
        now: u64,
        config: &RiskConfig,
    ) -> Result<Receipt, LendingError> {
        self.check_live(now)?;
        if self.debt != 0 {
            return Err(LendingError::OutstandingDebt { debt: self.debt });
        }
        self.charge(fee, config)?;
        self.phase = Phase::Closed;
        Ok(self.record(LendingAction::Close, 0, fee, 0, 0, now))
    }

    /// Recompute the receipt chain and confirm it matches the stored digests.
    pub fn verify_chain(&self) -> bool {
        let mut previous = [0u8; 32];
        for (index, receipt) in self.receipts.iter().enumerate() {
            if receipt.sequence != index as u64 + 1 {
                return false;
            }
            let mut hasher = Sha256::new();
            hasher.update(b"ranvier.lending.receipt.v1");
            hasher.update(&previous);
            hasher.update(&receipt.sequence.to_be_bytes());
            hasher.update(&[receipt.action.code()]);
            hasher.update(&receipt.amount.to_be_bytes());
            hasher.update(&receipt.fee.to_be_bytes());
            hasher.update(&receipt.price.to_be_bytes());
            hasher.update(&receipt.price_updated_at.to_be_bytes());
            hasher.update(&receipt.timestamp.to_be_bytes());
            hasher.update(&receipt.collateral.to_be_bytes());
            hasher.update(&receipt.debt.to_be_bytes());
            let digest = hasher.finish();
            if digest != receipt.digest {
                return false;
            }
            previous = digest;
        }
        previous == self.previous_digest
    }
}
