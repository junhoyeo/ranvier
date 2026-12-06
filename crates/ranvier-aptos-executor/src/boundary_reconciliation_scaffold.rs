// SPDX-License-Identifier: AGPL-3.0-or-later
//! Arithmetic experiment only. Every input below is caller-supplied and untrusted.
//! It is not wired to execution, admission, a proof, or public values. These
//! equations do not authenticate a holder, a fee, committed metadata, supply,
//! deposits, withdrawal events, the profile, or the prior boundary.
use anyhow::{ensure, Context, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Totals {
    pub gross: u128,
    pub deposited: u128,
    pub refunded: u128,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Observation {
    pub gross: u128,
    pub deposited: u128,
    pub refunded: u128,
    pub holding_before: u128,
    pub holding_after: u128,
    pub reserved_before: u128,
    pub reserved_after: u128,
    pub earned_before: u128,
    pub earned_after: u128,
}

/// Algebraic necessary conditions only: no inference here establishes that
/// the observations came from the VM, or that no offsetting movements occurred.
/// Apply this per transaction, since its refund cannot exceed the reserve at
/// the start of that transaction; a batch aggregate would lose this ordering.
pub(crate) fn check_fee(old: Totals, o: Observation) -> Result<Totals> {
    ensure!(o.deposited <= o.gross, "storage deposit exceeds gross fee");
    ensure!(o.refunded <= o.reserved_before, "refund exceeds reserve");
    ensure!(
        old.deposited.checked_sub(old.refunded) == Some(o.reserved_before),
        "prior reserve mismatch"
    );
    ensure!(
        old.gross.checked_sub(old.refunded) == Some(o.holding_before),
        "prior holding mismatch"
    );
    ensure!(
        o.earned_before.checked_add(o.reserved_before) == Some(o.holding_before),
        "prior allocation mismatch"
    );
    let next = Totals {
        gross: old.gross.checked_add(o.gross).context("gross overflow")?,
        deposited: old
            .deposited
            .checked_add(o.deposited)
            .context("deposit overflow")?,
        refunded: old
            .refunded
            .checked_add(o.refunded)
            .context("refund overflow")?,
    };
    let reserve = o
        .reserved_before
        .checked_sub(o.refunded)
        .and_then(|v| v.checked_add(o.deposited))
        .context("reserve overflow")?;
    let earned = o
        .earned_before
        .checked_add(o.gross - o.deposited)
        .context("earned overflow")?;
    ensure!(
        o.reserved_after == reserve && o.earned_after == earned,
        "allocation delta mismatch"
    );
    ensure!(
        next.gross.checked_sub(next.refunded) == Some(o.holding_after),
        "holding delta mismatch"
    );
    ensure!(
        next.deposited.checked_sub(next.refunded) == Some(o.reserved_after),
        "reserve counter mismatch"
    );
    ensure!(
        o.earned_after.checked_add(o.reserved_after) == Some(o.holding_after),
        "allocation mismatch"
    );
    Ok(next)
}

/// Arithmetic only; issued and burned amounts have not been authenticated.
/// Computing issuance before burn can reject a representable final supply if
/// the actual execution interleaves the two; it must not be used for admission.
pub(crate) fn check_supply(pre: u128, post: u128, issued: u128, burned: u128) -> Result<()> {
    let expected = pre
        .checked_add(issued)
        .context("supply issuance overflow")?
        .checked_sub(burned)
        .context("withdrawal exceeds supply")?;
    ensure!(expected == post, "supply conservation mismatch");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn old() -> Totals {
        Totals {
            gross: 100,
            deposited: 60,
            refunded: 20,
        }
    }
    fn observation(g: u128, d: u128, r: u128) -> Observation {
        Observation {
            gross: g,
            deposited: d,
            refunded: r,
            holding_before: 80,
            holding_after: 80 + g - r,
            reserved_before: 40,
            reserved_after: 40 + d - r,
            earned_before: 40,
            earned_after: 40 + g - d,
        }
    }
    #[test]
    fn fee_deltas_cover_greater_equal_and_less_than_refund() {
        for (g, d, r) in [(10, 3, 2), (5, 2, 5), (3, 1, 8)] {
            let next = check_fee(old(), observation(g, d, r)).unwrap();
            assert_eq!(
                next,
                Totals {
                    gross: 100 + g,
                    deposited: 60 + d,
                    refunded: 20 + r
                }
            );
        }
    }
    #[test]
    fn rejects_unbacked_or_inconsistent_observations() {
        let mut bad = observation(10, 3, 2);
        bad.holding_after += 1;
        assert!(check_fee(old(), bad).is_err());
        let mut bad = observation(10, 3, 2);
        bad.reserved_after += 1;
        assert!(check_fee(old(), bad).is_err());
        let mut bad = observation(10, 3, 2);
        bad.earned_after += 1;
        assert!(check_fee(old(), bad).is_err());
        let mut bad = observation(10, 3, 2);
        bad.deposited = 11;
        assert!(check_fee(old(), bad).is_err());
        let mut bad = observation(10, 3, 2);
        bad.refunded = 41;
        assert!(check_fee(old(), bad).is_err());
        let max = Totals {
            gross: u128::MAX,
            deposited: 0,
            refunded: 0,
        };
        let overflow = Observation {
            gross: 1,
            deposited: 0,
            refunded: 0,
            holding_before: u128::MAX,
            holding_after: 0,
            reserved_before: 0,
            reserved_after: 0,
            earned_before: u128::MAX,
            earned_after: 0,
        };
        assert!(check_fee(max, overflow)
            .unwrap_err()
            .to_string()
            .contains("gross overflow"));
    }
    #[test]
    fn supply_equation_rejects_bad_burns_and_overflow() {
        assert!(check_supply(100, 110, 20, 10).is_ok());
        assert!(check_supply(100, 111, 20, 10).is_err());
        assert!(check_supply(0, 0, 0, 1).is_err());
        assert!(check_supply(u128::MAX, 0, 1, 0).is_err());
    }
}
