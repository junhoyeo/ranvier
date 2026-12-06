// SPDX-License-Identifier: AGPL-3.0-or-later
//! Proposed policy data and arithmetic only; not an authenticated or enforced spec.
//! Values must be qualified before use. Validation does not establish a proving
//! bound, queue progress, or the feasibility of witness and structural caps.

use crate::proving_work_spec::Calibrated;
use serde::{Deserialize, Serialize};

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
    /// Version 2 introduces separate execution and IO coefficients and limits.
    pub schema_version: u32,
    pub batch_fixed: Calibrated<u64>,
    pub issuance_batch_fixed: Calibrated<u64>,
    pub issuance_item: Calibrated<u64>,
    pub max_deposits_per_batch: Calibrated<u64>,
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
        if self.schema_version != 2 {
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
        let issuance_base = value(&self.issuance_batch_fixed)?;
        let issuance_item = value(&self.issuance_item)?;
        let deposits = value(&self.max_deposits_per_batch)?;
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
        if k == 0 || tx_bytes == 0 || witness_bytes == 0 || forced_exec == 0 || forced_io == 0 {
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
        let issuance = issuance_item
            .checked_mul(deposits)
            .ok_or(PolicyError::Overflow)?;
        let total = f
            .checked_add(issuance_base)
            .and_then(|x| x.checked_add(issuance))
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
            schema_version: 2,
            batch_fixed: Value(1),
            issuance_batch_fixed: Value(0),
            issuance_item: Value(0),
            max_deposits_per_batch: Value(0),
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
    fn versioned_policy_round_trips() {
        let policy = sample();
        let bytes = bcs::to_bytes(&policy).unwrap();
        let decoded: ProvingCostPolicy = bcs::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, policy);
        assert_eq!(decoded.schema_version, 2);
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
    fn issuance_reserves_base_and_maximum_deposits() {
        let mut p = sample();
        p.issuance_batch_fixed = Value(11);
        p.issuance_item = Value(7);
        p.max_deposits_per_batch = Value(3);
        p.batch_budget = Value(251); // 219 + 11 + 3*7
        assert_eq!(p.validate_structure(), Ok(()));
        p.batch_budget = Value(250);
        assert_eq!(p.validate_structure(), Err(PolicyError::BudgetExceeded));
        p.max_deposits_per_batch = Value(0);
        p.batch_budget = Value(229); // fixed issuance base remains reserved
        assert_eq!(p.validate_structure(), Err(PolicyError::BudgetExceeded));
        p.batch_budget = Value(230);
        assert_eq!(p.validate_structure(), Ok(()));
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
        p.issuance_batch_fixed = Placeholder;
        assert_eq!(p.validate_structure(), Err(PolicyError::Placeholder));
        let mut p = sample();
        p.issuance_item = Placeholder;
        assert_eq!(p.validate_structure(), Err(PolicyError::Placeholder));
        let mut p = sample();
        p.max_deposits_per_batch = Placeholder;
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
        p.schema_version = 1;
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
        p.issuance_item = Value(u64::MAX);
        p.max_deposits_per_batch = Value(2);
        assert_eq!(p.validate_structure(), Err(PolicyError::Overflow));
        let mut p = sample();
        p.issuance_batch_fixed = Value(u64::MAX);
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
