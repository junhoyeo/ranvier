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

use crate::sha256::sha256;

/// Basis points denominator.
pub const BPS: u128 = 10_000;

/// Fixed point scale for the health factor.
pub const HEALTH_SCALE: u128 = 1_000_000_000_000_000_000;

/// `10^decimals` as a `u128`, or `None` past the range a `u128` can hold.
/// Mirrors `pow10` in `defi_lending::coordinator`, which aborts with
/// `E_OVERFLOW` at the same point.
pub fn pow10(decimals: u8) -> Option<u128> {
    let mut value: u128 = 1;
    let mut index: u8 = 0;
    while index < decimals {
        value = value.checked_mul(10)?;
        index += 1;
    }
    Some(value)
}

/// `floor(a * b / c)` with the product computed in 256 bits.
///
/// A 10^18 collateral at a 10^18 price is 10^36, and multiplying that by the
/// liquidation threshold and [`HEALTH_SCALE`] exceeds `u128` outright, so the
/// naive form saturates and reports a healthy position as liquidatable. This
/// keeps the full 256-bit intermediate. `None` when `c` is zero or the
/// quotient does not fit in a `u128`; callers turn that into
/// [`LendingError::ArithmeticOverflow`]. `defi_lending::coordinator::mul_div`
/// computes the same value with a native `u256` and aborts where this returns
/// `None`, so the two sides agree on every input the model admits.
pub fn mul_div(a: u128, b: u128, c: u128) -> Option<u128> {
    if c == 0 {
        return None;
    }
    let (high, low) = mul_wide(a, b);
    div_wide(high, low, c)
}

/// `a * b` as a 256-bit little-endian pair `(high, low)`.
fn mul_wide(a: u128, b: u128) -> (u128, u128) {
    const MASK: u128 = u64::MAX as u128;
    let a_low = a & MASK;
    let a_high = a >> 64;
    let b_low = b & MASK;
    let b_high = b >> 64;
    let low_low = a_low * b_low;
    let low_high = a_low * b_high;
    let high_low = a_high * b_low;
    let high_high = a_high * b_high;
    let middle = (low_low >> 64) + (low_high & MASK) + (high_low & MASK);
    let low = (middle << 64) | (low_low & MASK);
    let high = high_high + (low_high >> 64) + (high_low >> 64) + (middle >> 64);
    (high, low)
}

/// `floor((high * 2^128 + low) / divisor)`, or `None` when the quotient does
/// not fit in a `u128`. Restoring division, one bit at a time.
fn div_wide(high: u128, low: u128, divisor: u128) -> Option<u128> {
    if high >= divisor {
        return None;
    }
    let mut remainder = high;
    let mut quotient: u128 = 0;
    for bit in (0..128).rev() {
        let carry = remainder >> 127;
        remainder = (remainder << 1) | ((low >> bit) & 1);
        if carry == 1 || remainder >= divisor {
            remainder = remainder.wrapping_sub(divisor);
            quotient |= 1u128 << bit;
        }
    }
    Some(quotient)
}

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

impl Phase {
    pub fn code(self) -> u8 {
        match self {
            Phase::Open => 0,
            Phase::Supplied => 1,
            Phase::Borrowed => 2,
            Phase::Closed => 3,
            Phase::Liquidated => 4,
        }
    }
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
            oracle: OraclePolicy {
                max_age_secs: 60,
                max_decimals: 6,
            },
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
    pub fn open(
        id: [u8; 32],
        owner: [u8; 32],
        now: u64,
        deadline: u64,
    ) -> Result<Self, LendingError> {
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

    /// Validate every fallible shared entry mutation before changing state.
    /// The returned values are committed by the callers only after all
    /// action-specific validation has also succeeded.
    fn preflight_entry(&self, fee: u128, config: &RiskConfig) -> Result<(u128, u64), LendingError> {
        if fee < config.entry_fee {
            return Err(LendingError::FeeRequired);
        }
        Ok((
            self.fees_paid
                .checked_add(fee)
                .ok_or(LendingError::ArithmeticOverflow)?,
            self.sequence
                .checked_add(1)
                .ok_or(LendingError::ArithmeticOverflow)?,
        ))
    }

    /// Collateral value in the debt asset's base units. `price` carries
    /// `decimals`, so a 1e6 price with 6 decimals is one debt unit per
    /// collateral unit.
    fn collateral_value(&self, price: u128, decimals: u8) -> Result<u128, LendingError> {
        let scale = pow10(decimals).ok_or(LendingError::ArithmeticOverflow)?;
        mul_div(self.collateral, price, scale).ok_or(LendingError::ArithmeticOverflow)
    }

    /// Health factor scaled by [`HEALTH_SCALE`], i.e.
    /// `floor(collateral_value * threshold_bps * HEALTH_SCALE / (BPS * debt))`,
    /// with the product in 256 bits.
    fn health_checked(
        &self,
        price: u128,
        decimals: u8,
        config: &RiskConfig,
    ) -> Result<u128, LendingError> {
        if self.debt == 0 {
            return Ok(u128::MAX);
        }
        let value = self.collateral_value(price, decimals)?;
        let threshold = config
            .liquidation_threshold_bps
            .checked_mul(HEALTH_SCALE)
            .ok_or(LendingError::ArithmeticOverflow)?;
        let denominator = BPS
            .checked_mul(self.debt)
            .ok_or(LendingError::ArithmeticOverflow)?;
        mul_div(value, threshold, denominator).ok_or(LendingError::ArithmeticOverflow)
    }

    /// Health factor scaled by [`HEALTH_SCALE`]. `u128::MAX` when there is no
    /// debt, and also when the ratio itself does not fit in a `u128` (a
    /// collateral-to-debt ratio above 10^33); entries that must not guess use
    /// [`Self::health_checked`] instead.
    pub fn health(&self, price: u128, decimals: u8, config: &RiskConfig) -> u128 {
        self.health_checked(price, decimals, config)
            .unwrap_or(u128::MAX)
    }

    #[allow(clippy::too_many_arguments)] // receipt preimage is fixed-width by spec
    fn receipt_digest(
        previous_digest: &[u8; 32],
        sequence: u64,
        action: LendingAction,
        amount: u128,
        fee: u128,
        price: u128,
        price_updated_at: u64,
        now: u64,
        phase_after: Phase,
        collateral: u128,
        debt: u128,
    ) -> [u8; 32] {
        let mut bytes = Vec::with_capacity(158);
        bytes.extend_from_slice(b"ranvier.lending.receipt.v1");
        bytes.extend_from_slice(previous_digest);
        bytes.extend_from_slice(&sequence.to_le_bytes());
        bytes.push(action.code());
        bytes.extend_from_slice(&amount.to_le_bytes());
        bytes.extend_from_slice(&fee.to_le_bytes());
        bytes.extend_from_slice(&price.to_le_bytes());
        bytes.extend_from_slice(&price_updated_at.to_le_bytes());
        bytes.extend_from_slice(&now.to_le_bytes());
        bytes.push(phase_after.code());
        bytes.extend_from_slice(&collateral.to_le_bytes());
        bytes.extend_from_slice(&debt.to_le_bytes());
        sha256(&bytes)
    }

    #[allow(clippy::too_many_arguments)] // one argument per applied lending effect
    fn record(
        &mut self,
        sequence: u64,
        action: LendingAction,
        amount: u128,
        fee: u128,
        price: u128,
        price_updated_at: u64,
        now: u64,
    ) -> Receipt {
        let digest = Self::receipt_digest(
            &self.previous_digest,
            sequence,
            action,
            amount,
            fee,
            price,
            price_updated_at,
            now,
            self.phase,
            self.collateral,
            self.debt,
        );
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

    fn fresh(
        &self,
        price: &OraclePrice,
        now: u64,
        config: &RiskConfig,
    ) -> Result<u128, LendingError> {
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
        let collateral = self
            .collateral
            .checked_add(amount)
            .ok_or(LendingError::ArithmeticOverflow)?;
        let (fees_paid, sequence) = self.preflight_entry(fee, config)?;
        self.fees_paid = fees_paid;
        self.collateral = collateral;
        self.phase = Phase::Supplied;
        Ok(self.record(
            sequence,
            LendingAction::Supply,
            amount,
            fee,
            value,
            price.last_update,
            now,
        ))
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
            return Err(LendingError::WrongPhase {
                expected: Phase::Supplied,
                actual: self.phase,
            });
        }
        let value = self.fresh(price, now, config)?;
        let new_debt = self
            .debt
            .checked_add(amount)
            .ok_or(LendingError::ArithmeticOverflow)?;
        let value_now = self.collateral_value(value, price.decimals)?;
        let max_debt =
            mul_div(value_now, config.max_ltv_bps, BPS).ok_or(LendingError::ArithmeticOverflow)?;
        if new_debt > max_debt {
            let health = self.health(value, price.decimals, config);
            return Err(LendingError::InsufficientCollateral { health });
        }
        let (fees_paid, sequence) = self.preflight_entry(fee, config)?;
        self.fees_paid = fees_paid;
        self.debt = new_debt;
        self.phase = Phase::Borrowed;
        Ok(self.record(
            sequence,
            LendingAction::Borrow,
            amount,
            fee,
            value,
            price.last_update,
            now,
        ))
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
        let debt = self.debt - applied;
        let (fees_paid, sequence) = self.preflight_entry(fee, config)?;
        self.fees_paid = fees_paid;
        self.debt = debt;
        Ok(self.record(
            sequence,
            LendingAction::Repay,
            applied,
            fee,
            value,
            price.last_update,
            now,
        ))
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
            let scale = pow10(price.decimals).ok_or(LendingError::ArithmeticOverflow)?;
            let remaining_value =
                mul_div(remaining, value, scale).ok_or(LendingError::ArithmeticOverflow)?;
            let covered = mul_div(remaining_value, config.liquidation_threshold_bps, BPS)
                .ok_or(LendingError::ArithmeticOverflow)?;
            if covered < self.debt {
                return Err(LendingError::InsufficientCollateral {
                    health: self.health(value, price.decimals, config),
                });
            }
        }
        let (fees_paid, sequence) = self.preflight_entry(fee, config)?;
        self.fees_paid = fees_paid;
        self.collateral = remaining;
        Ok(self.record(
            sequence,
            LendingAction::Withdraw,
            amount,
            fee,
            value,
            price.last_update,
            now,
        ))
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
        let health = self.health_checked(value, price.decimals, config)?;
        if health >= HEALTH_SCALE {
            return Err(LendingError::PositionHealthy { health });
        }
        let bonus_numerator = BPS
            .checked_add(config.liquidation_bonus_bps)
            .ok_or(LendingError::ArithmeticOverflow)?;
        let scale = pow10(price.decimals).ok_or(LendingError::ArithmeticOverflow)?;
        let collateral_value_now = self.collateral_value(value, price.decimals)?;
        // `amount` is in debt units; the collateral it can seize is capped by
        // what the position still holds at the bonus rate.
        let repayable = mul_div(collateral_value_now, BPS, bonus_numerator)
            .ok_or(LendingError::ArithmeticOverflow)?;
        let applied = amount.min(self.debt).min(repayable);
        if applied == 0 {
            return Err(LendingError::InsufficientCollateral { health });
        }
        // Debt units to collateral units: the bonus-adjusted repayment is
        // converted at the observation price, `seized = applied * (BPS + bonus)
        // * 10^decimals / (price * BPS)`, in two wide steps so no intermediate
        // can overflow.
        let debt_with_bonus =
            mul_div(applied, bonus_numerator, BPS).ok_or(LendingError::ArithmeticOverflow)?;
        let seized =
            mul_div(debt_with_bonus, scale, value).ok_or(LendingError::ArithmeticOverflow)?;
        let collateral = self
            .collateral
            .checked_sub(seized)
            .ok_or(LendingError::InsufficientCollateral { health })?;
        let debt = self.debt - applied;
        let phase = if debt == 0 && collateral == 0 {
            Phase::Liquidated
        } else {
            self.phase
        };
        let (fees_paid, sequence) = self.preflight_entry(fee, config)?;
        self.fees_paid = fees_paid;
        self.debt = debt;
        self.collateral = collateral;
        self.phase = phase;
        Ok(self.record(
            sequence,
            LendingAction::Liquidate,
            applied,
            fee,
            value,
            price.last_update,
            now,
        ))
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
        let (fees_paid, sequence) = self.preflight_entry(fee, config)?;
        self.fees_paid = fees_paid;
        self.phase = Phase::Closed;
        Ok(self.record(sequence, LendingAction::Close, 0, fee, 0, 0, now))
    }

    /// Recompute the receipt chain and confirm it matches the stored digests.
    pub fn verify_chain(&self) -> bool {
        let mut previous = [0u8; 32];
        for (index, receipt) in self.receipts.iter().enumerate() {
            if receipt.sequence != index as u64 + 1 {
                return false;
            }
            let digest = Self::receipt_digest(
                &previous,
                receipt.sequence,
                receipt.action,
                receipt.amount,
                receipt.fee,
                receipt.price,
                receipt.price_updated_at,
                receipt.timestamp,
                receipt.phase_after,
                receipt.collateral,
                receipt.debt,
            );
            if digest != receipt.digest {
                return false;
            }
            previous = digest;
        }
        previous == self.previous_digest
    }
}
