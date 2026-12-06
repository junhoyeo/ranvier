// SPDX-License-Identifier: AGPL-3.0-or-later
//! Proposed policy data and arithmetic only; not an authenticated or enforced spec.
//! Values must be qualified before use. Validation does not establish a proving
//! bound, queue progress, or the feasibility of witness and structural caps.

use crate::proving_work_spec::Calibrated;
use serde::{Deserialize, Serialize};

/// Owner-selected diagnostic scenarios, not a configured policy or a bound.
///
/// These whole-wrapper and mixed-fixture estimates overlap. They do not select
/// an authenticator kind or an effective verifier configuration. The discard
/// allowance is unmeasured, and the selected caps are unqualified scenarios.
/// No conversion to a deployable policy exists.
/// C_io is a residual from one matched read/write pair; it is not a bound on
/// other IO or failure paths. See `docs/evidence/proving-work-calibration-draft.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProvisionalCostEstimates {
    pub batch_fixed: u64,
    pub auth_per_kept_transaction: u64,
    pub signed_byte: u64,
    pub witness_byte: u64,
    pub execution_gas: u64,
    pub io_gas: u64,
    pub issuance_item: u64,
    pub batch_budget: u64,
    pub forced_discard: u64,
    pub max_witness_bytes: u64,
    pub max_issuance_items: u64,
    pub max_forced_items: u64,
    pub max_user_tx_bytes: u64,
    pub max_user_execution_gas: u64,
    pub max_user_io_gas: u64,
    pub max_forced_tx_bytes: u64,
    pub max_forced_execution_gas: u64,
    pub max_forced_io_gas: u64,
    /// Proposed verifier setting, not enforced by the cost evaluator.
    pub max_function_definitions_per_module: usize,
}

/// Diagnostic scenarios only. They must not be installed into an execution spec
/// or used to authorize finalization without separate calibration and review.
pub const PROVISIONAL_COST_ESTIMATES: ProvisionalCostEstimates = ProvisionalCostEstimates {
    batch_fixed: 85_535_726,
    auth_per_kept_transaction: 85_535_726,
    signed_byte: 4_518,
    witness_byte: 119,
    execution_gas: 1_237_514,
    io_gas: 202_106,
    issuance_item: 229_320_068,
    batch_budget: 1_500_000_000,
    forced_discard: 85_535_726,
    max_witness_bytes: 4_194_304,
    max_issuance_items: 1,
    max_forced_items: 2,
    max_user_tx_bytes: 65_536,
    max_user_execution_gas: 500,
    max_user_io_gas: 2_000,
    max_forced_tx_bytes: 4_096,
    max_forced_execution_gas: 100,
    max_forced_io_gas: 200,
    max_function_definitions_per_module: 2_048,
};

/// Each kind denotes one allowed authenticator configuration, with a maximum
/// signer count covered by its fixed allowance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthAllowance {
    pub kind: u32,
    pub max_signers: Calibrated<u64>,
    pub cost: Calibrated<u64>,
}

/// All coefficients and limits are placeholders until independently qualified.
/// No values here are defaults or production recommendations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvingCostPolicy {
    /// Version 3 uses split gas components and a fixed issuance item.
    pub schema_version: u32,
    pub batch_fixed: Calibrated<u64>,
    /// Cost of one fixed two-deposit issuance item; current profile allows at most one.
    pub issuance_batch_cost: Calibrated<u64>,
    pub max_issuance_items: Calibrated<u64>,
    pub witness_byte: Calibrated<u64>,
    pub authenticators: Vec<AuthAllowance>,
    pub signed_byte: Calibrated<u64>,
    pub execution_gas: Calibrated<u64>,
    pub io_gas: Calibrated<u64>,
    pub discard: Calibrated<u64>,
    pub forced_count: Calibrated<u64>,
    pub batch_budget: Calibrated<u64>,
    pub max_tx_bytes: Calibrated<u64>,
    pub max_batch_witness_bytes: Calibrated<u64>,
    /// Independently justified bounds on reported external gas components.
    pub max_forced_execution_gas: Calibrated<u64>,
    pub max_forced_io_gas: Calibrated<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    Placeholder,
    UnsupportedVersion,
    InvalidAuthenticators,
    InvalidLimits,
    Overflow,
    BudgetExceeded,
    NotQualified,
}

fn value(v: &Calibrated<u64>) -> Result<u64, PolicyError> {
    match v {
        Calibrated::Placeholder => Err(PolicyError::Placeholder),
        Calibrated::Value(n) => Ok(*n),
    }
}

impl ProvingCostPolicy {
    /// Checks only the proposed fixed-width reservation inequality and basic
    /// structure. Authenticator IDs must be strictly increasing and nonempty.
    /// Callers must separately verify the complete allowed inventory, the total
    /// item cap, queue semantics, coefficient coverage, and all other caps.
    pub fn validate_structure(&self) -> Result<(), PolicyError> {
        if self.schema_version != 3 {
            return Err(PolicyError::UnsupportedVersion);
        }
        if self.authenticators.is_empty()
            || self
                .authenticators
                .windows(2)
                .any(|w| w[0].kind >= w[1].kind)
        {
            return Err(PolicyError::InvalidAuthenticators);
        }
        let mut a_max = 0;
        for auth in &self.authenticators {
            if value(&auth.max_signers)? == 0 {
                return Err(PolicyError::InvalidAuthenticators);
            }
            a_max = a_max.max(value(&auth.cost)?);
        }
        let f = value(&self.batch_fixed)?;
        let issuance_cost = value(&self.issuance_batch_cost)?;
        let max_issuance_items = value(&self.max_issuance_items)?;
        let w = value(&self.witness_byte)?;
        let b = value(&self.signed_byte)?;
        let c_exec = value(&self.execution_gas)?;
        let c_io = value(&self.io_gas)?;
        let d = value(&self.discard)?;
        let k = value(&self.forced_count)?;
        let budget = value(&self.batch_budget)?;
        let tx_bytes = value(&self.max_tx_bytes)?;
        let witness_bytes = value(&self.max_batch_witness_bytes)?;
        let forced_exec = value(&self.max_forced_execution_gas)?;
        let forced_io = value(&self.max_forced_io_gas)?;
        if k == 0
            || tx_bytes == 0
            || witness_bytes == 0
            || forced_exec == 0
            || forced_io == 0
            || max_issuance_items > 1
        {
            return Err(PolicyError::InvalidLimits);
        }
        let witness = w.checked_mul(witness_bytes).ok_or(PolicyError::Overflow)?;
        let bytes = b.checked_mul(tx_bytes).ok_or(PolicyError::Overflow)?;
        let execution = c_exec
            .checked_mul(forced_exec)
            .ok_or(PolicyError::Overflow)?;
        let io = c_io.checked_mul(forced_io).ok_or(PolicyError::Overflow)?;
        let keep = execution
            .checked_add(io)
            .and_then(|x| x.checked_add(a_max))
            .ok_or(PolicyError::Overflow)?;
        let item = bytes
            .checked_add(d.max(keep))
            .ok_or(PolicyError::Overflow)?;
        let forced = k.checked_mul(item).ok_or(PolicyError::Overflow)?;
        let issuance = issuance_cost
            .checked_mul(max_issuance_items)
            .ok_or(PolicyError::Overflow)?;
        let total = f
            .checked_add(issuance)
            .and_then(|x| x.checked_add(witness))
            .and_then(|x| x.checked_add(forced))
            .ok_or(PolicyError::Overflow)?;
        if total > budget {
            return Err(PolicyError::BudgetExceeded);
        }
        Ok(())
    }

    /// No policy is finalized by arithmetic or by filling in synthetic values.
    pub fn validate_for_finalization(&self) -> Result<(), PolicyError> {
        self.validate_structure()?;
        Err(PolicyError::NotQualified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Calibrated::{Placeholder, Value};

    fn sample() -> ProvingCostPolicy {
        ProvingCostPolicy {
            schema_version: 3,
            batch_fixed: Value(1),
            issuance_batch_cost: Value(0),
            max_issuance_items: Value(0),
            witness_byte: Value(2),
            authenticators: vec![AuthAllowance {
                kind: 1,
                max_signers: Value(1),
                cost: Value(3),
            }],
            signed_byte: Value(4),
            execution_gas: Value(5),
            io_gas: Value(7),
            discard: Value(6),
            forced_count: Value(2),
            batch_budget: Value(215),
            max_tx_bytes: Value(10),
            max_batch_witness_bytes: Value(7),
            max_forced_execution_gas: Value(9),
            max_forced_io_gas: Value(2),
        }
    }

    #[test]
    fn provisional_reservation_is_a_scenario_not_a_policy() {
        let s = PROVISIONAL_COST_ESTIMATES;
        let keep = s.auth_per_kept_transaction
            + s.execution_gas * s.max_forced_execution_gas
            + s.io_gas * s.max_forced_io_gas;
        let reserve = s.batch_fixed
            + s.witness_byte * s.max_witness_bytes
            + s.issuance_item * s.max_issuance_items
            + s.max_forced_items
                * (s.signed_byte * s.max_forced_tx_bytes + s.forced_discard.max(keep));
        assert_eq!(reserve, 1_350_406_078);
        assert_eq!(s.batch_budget - reserve, 149_593_922);
    }

    #[test]
    fn estimates_do_not_fill_missing_policy_fields() {
        let mutations: [fn(&mut ProvingCostPolicy); 6] = [
            |policy| policy.discard = Placeholder,
            |policy| policy.forced_count = Placeholder,
            |policy| policy.max_tx_bytes = Placeholder,
            |policy| policy.max_batch_witness_bytes = Placeholder,
            |policy| policy.max_forced_execution_gas = Placeholder,
            |policy| policy.max_forced_io_gas = Placeholder,
        ];
        for leave_unspecified in mutations {
            let mut policy = sample();
            leave_unspecified(&mut policy);
            assert_eq!(policy.validate_structure(), Err(PolicyError::Placeholder));
            assert_eq!(
                policy.validate_for_finalization(),
                Err(PolicyError::Placeholder)
            );
        }
    }

    #[test]
    fn versioned_policy_round_trips() {
        let policy = sample();
        let bytes = bcs::to_bytes(&policy).unwrap();
        let decoded: ProvingCostPolicy = bcs::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, policy);
        assert_eq!(decoded.schema_version, 3);
    }

    #[test]
    fn exact_keep_boundary_and_finalization_fails_closed() {
        let mut p = sample(); // 1 + 2*7 + 2*(4*10 + max(6, 3+5*9+7*2)) = 219
        p.batch_budget = Value(219);
        assert_eq!(p.validate_structure(), Ok(()));
        assert_eq!(
            p.validate_for_finalization(),
            Err(PolicyError::NotQualified)
        );
        p.batch_budget = Value(218);
        assert_eq!(p.validate_structure(), Err(PolicyError::BudgetExceeded));
    }

    #[test]
    fn issuance_reserves_one_fixed_item_when_allowed() {
        let mut p = sample();
        p.issuance_batch_cost = Value(11);
        p.max_issuance_items = Value(1);
        p.batch_budget = Value(230); // 219 + 11
        assert_eq!(p.validate_structure(), Ok(()));
        p.batch_budget = Value(229);
        assert_eq!(p.validate_structure(), Err(PolicyError::BudgetExceeded));
        p.max_issuance_items = Value(0);
        p.batch_budget = Value(219);
        assert_eq!(p.validate_structure(), Ok(()));
        p.max_issuance_items = Value(2);
        assert_eq!(p.validate_structure(), Err(PolicyError::InvalidLimits));
    }

    #[test]
    fn discard_still_reserves_signed_bytes() {
        let mut p = sample();
        p.discard = Value(100);
        p.batch_budget = Value(295); // 1 + 14 + 2*(40+100)
        assert_eq!(p.validate_structure(), Ok(()));
        p.batch_budget = Value(294);
        assert_eq!(p.validate_structure(), Err(PolicyError::BudgetExceeded));
    }

    #[test]
    fn placeholders_and_invalid_auth_table_fail() {
        let mut p = sample();
        p.issuance_batch_cost = Placeholder;
        assert_eq!(p.validate_structure(), Err(PolicyError::Placeholder));
        let mut p = sample();
        p.max_issuance_items = Placeholder;
        assert_eq!(p.validate_structure(), Err(PolicyError::Placeholder));
        let mut p = sample();
        p.execution_gas = Placeholder;
        assert_eq!(p.validate_structure(), Err(PolicyError::Placeholder));
        let mut p = sample();
        p.io_gas = Placeholder;
        assert_eq!(p.validate_structure(), Err(PolicyError::Placeholder));
        let mut p = sample();
        p.max_forced_execution_gas = Placeholder;
        assert_eq!(p.validate_structure(), Err(PolicyError::Placeholder));
        let mut p = sample();
        p.max_forced_io_gas = Placeholder;
        assert_eq!(p.validate_structure(), Err(PolicyError::Placeholder));
        let mut p = sample();
        p.schema_version = 2;
        assert_eq!(p.validate_structure(), Err(PolicyError::UnsupportedVersion));
        let mut p = sample();
        p.authenticators[0].max_signers = Placeholder;
        assert_eq!(p.validate_structure(), Err(PolicyError::Placeholder));
        let mut p = sample();
        p.authenticators.push(p.authenticators[0].clone());
        assert_eq!(
            p.validate_structure(),
            Err(PolicyError::InvalidAuthenticators)
        );
        let mut p = sample();
        p.forced_count = Value(0);
        assert_eq!(p.validate_structure(), Err(PolicyError::InvalidLimits));
    }

    #[test]
    fn arithmetic_overflow_fails_closed() {
        let mut p = sample();
        p.issuance_batch_cost = Value(u64::MAX);
        p.max_issuance_items = Value(1);
        assert_eq!(p.validate_structure(), Err(PolicyError::Overflow));
        let mut p = sample();
        p.witness_byte = Value(u64::MAX);
        assert_eq!(p.validate_structure(), Err(PolicyError::Overflow));
        let mut p = sample();
        p.signed_byte = Value(u64::MAX);
        assert_eq!(p.validate_structure(), Err(PolicyError::Overflow));
        let mut p = sample();
        p.execution_gas = Value(u64::MAX);
        assert_eq!(p.validate_structure(), Err(PolicyError::Overflow));
        let mut p = sample();
        p.io_gas = Value(u64::MAX);
        assert_eq!(p.validate_structure(), Err(PolicyError::Overflow));
        let mut p = sample();
        p.execution_gas = Value(u64::MAX / 9);
        p.io_gas = Value(7);
        assert_eq!(p.validate_structure(), Err(PolicyError::Overflow));
        let mut p = sample();
        p.forced_count = Value(u64::MAX);
        assert_eq!(p.validate_structure(), Err(PolicyError::Overflow));
        let mut p = sample();
        p.batch_fixed = Value(u64::MAX);
        assert_eq!(p.validate_structure(), Err(PolicyError::Overflow));
    }
}
