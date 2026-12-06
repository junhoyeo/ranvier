// SPDX-License-Identifier: AGPL-3.0-or-later
//! Proposed policy data and arithmetic only; not an authenticated or enforced spec.
//! Values must be qualified before use. Validation does not establish a proving
//! bound, queue progress, or the feasibility of witness and structural caps.

use crate::proving_work_spec::Calibrated;
use serde::{Deserialize, Serialize};

/// Owner-selected diagnostic scenarios, not a configured policy or a bound.
///
/// These whole-wrapper and mixed-fixture estimates overlap. They do not install
/// a policy or an effective verifier configuration. The discard
/// allowance is unmeasured, and the selected caps are unqualified scenarios.
/// No conversion to a deployable policy exists.
/// C_io is a residual from one matched read/write pair; it is not a bound on
/// other IO or failure paths. See `docs/evidence/proving-work-calibration-draft.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProvisionalCostEstimates {
    pub batch_fixed: u64,
    pub auth_per_kept_transaction: u64,
    pub fee_payer_auth_per_kept_transaction: u64,
    pub signed_byte: u64,
    pub witness_byte: u64,
    pub execution_gas: u64,
    pub io_gas: u64,
    pub issuance_base: u64,
    pub issuance_per_deposit: u64,
    pub batch_budget: u64,
    pub forced_discard: u64,
    pub max_witness_bytes: u64,
    pub max_deposits: u64,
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
    fee_payer_auth_per_kept_transaction: 256_607_178,
    signed_byte: 4_518,
    witness_byte: 119,
    execution_gas: 1_237_514,
    io_gas: 202_106,
    issuance_base: 85_535_726,
    issuance_per_deposit: 115_000_000,
    batch_budget: 1_500_000_000,
    forced_discard: 85_535_726,
    max_witness_bytes: 2_097_152,
    max_deposits: 4,
    max_forced_items: 2,
    max_user_tx_bytes: 65_536,
    max_user_execution_gas: 500,
    max_user_io_gas: 2_000,
    max_forced_tx_bytes: 4_096,
    max_forced_execution_gas: 100,
    max_forced_io_gas: 200,
    max_function_definitions_per_module: 2_048,
};

/// Ranvier policy IDs, not Aptos authenticator discriminants. BCS variant order
/// is part of this draft schema. Runtime and guest use remains unqualified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AuthKind {
    SingleEd25519,
    FeePayerEd25519,
}

/// Classifies only the pinned authenticator shape; it does not verify any
/// signature, account, transaction, fee payer, or queue provenance.
/// Callers must apply the appropriate independent admission checks.
pub fn classify_authenticator_shape(
    authenticator: &aptos_types::transaction::authenticator::TransactionAuthenticator,
) -> Option<AuthKind> {
    use aptos_types::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};
    match authenticator {
        TransactionAuthenticator::Ed25519 { .. }
        | TransactionAuthenticator::SingleSender {
            sender: AccountAuthenticator::Ed25519 { .. },
        } => Some(AuthKind::SingleEd25519),
        TransactionAuthenticator::FeePayer {
            sender: AccountAuthenticator::Ed25519 { .. },
            secondary_signer_addresses,
            secondary_signers,
            fee_payer_signer: AccountAuthenticator::Ed25519 { .. },
            ..
        } if secondary_signer_addresses.is_empty() && secondary_signers.is_empty() => {
            Some(AuthKind::FeePayerEd25519)
        }
        _ => None,
    }
}

/// Shape classification is not queue authentication or a signature check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForcedAuthShape {
    EligibleForKeep,
    DiscardUnsupportedShape,
}

/// `None` represents a transaction that could not be decoded. Unsupported
/// shapes become a policy Discard only after the caller authenticates the queue
/// item and proves the reason. Eligible shapes can still fail VM admission.
pub fn classify_forced_auth_shape(
    authenticator: Option<&aptos_types::transaction::authenticator::TransactionAuthenticator>,
) -> ForcedAuthShape {
    match authenticator.and_then(classify_authenticator_shape) {
        Some(AuthKind::SingleEd25519) => ForcedAuthShape::EligibleForKeep,
        _ => ForcedAuthShape::DiscardUnsupportedShape,
    }
}

/// The fixed allowance applies once to a Keep, not once per signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthAllowance {
    pub kind: AuthKind,
    pub max_signers: Calibrated<u64>,
    pub forced_keep_allowed: Calibrated<bool>,
    pub cost: Calibrated<u64>,
}

/// All coefficients and limits are placeholders until independently qualified.
/// No values here are defaults or production recommendations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvingCostPolicy {
    /// Version 6 uses a bounded variable-count issuance allowance.
    pub schema_version: u32,
    pub batch_fixed: Calibrated<u64>,
    pub issuance_base: Calibrated<u64>,
    pub issuance_per_deposit: Calibrated<u64>,
    pub max_deposits: Calibrated<u64>,
    pub witness_byte: Calibrated<u64>,
    pub authenticators: Vec<AuthAllowance>,
    pub signed_byte: Calibrated<u64>,
    pub execution_gas: Calibrated<u64>,
    pub io_gas: Calibrated<u64>,
    pub discard: Calibrated<u64>,
    pub forced_count: Calibrated<u64>,
    pub batch_budget: Calibrated<u64>,
    pub max_tx_bytes: Calibrated<u64>,
    pub max_forced_tx_bytes: Calibrated<u64>,
    /// Limits on reported external FeeStatement components, not signed max gas.
    pub max_user_execution_gas: Calibrated<u64>,
    pub max_user_io_gas: Calibrated<u64>,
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
    UnsupportedAuthenticator,
    InvalidOrder,
    LimitExceeded,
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
        if self.schema_version != 6 {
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
        let mut forced_a_max = None;
        for auth in &self.authenticators {
            let expected_signers = match auth.kind {
                AuthKind::SingleEd25519 => 1,
                AuthKind::FeePayerEd25519 => 2,
            };
            let forced_allowed = match &auth.forced_keep_allowed {
                Calibrated::Placeholder => return Err(PolicyError::Placeholder),
                Calibrated::Value(value) => *value,
            };
            if value(&auth.max_signers)? != expected_signers
                || forced_allowed != (auth.kind == AuthKind::SingleEd25519)
            {
                return Err(PolicyError::InvalidAuthenticators);
            }
            let cost = value(&auth.cost)?;
            if forced_allowed {
                forced_a_max = Some(cost);
            }
        }
        let a_max = forced_a_max.ok_or(PolicyError::InvalidAuthenticators)?;
        let f = value(&self.batch_fixed)?;
        let issuance_base = value(&self.issuance_base)?;
        let issuance_per_deposit = value(&self.issuance_per_deposit)?;
        let max_deposits = value(&self.max_deposits)?;
        let w = value(&self.witness_byte)?;
        let b = value(&self.signed_byte)?;
        let c_exec = value(&self.execution_gas)?;
        let c_io = value(&self.io_gas)?;
        let d = value(&self.discard)?;
        let k = value(&self.forced_count)?;
        let budget = value(&self.batch_budget)?;
        let tx_bytes = value(&self.max_tx_bytes)?;
        let forced_bytes = value(&self.max_forced_tx_bytes)?;
        let user_exec = value(&self.max_user_execution_gas)?;
        let user_io = value(&self.max_user_io_gas)?;
        let witness_bytes = value(&self.max_batch_witness_bytes)?;
        let forced_exec = value(&self.max_forced_execution_gas)?;
        let forced_io = value(&self.max_forced_io_gas)?;
        if k == 0
            || tx_bytes == 0
            || forced_bytes == 0
            || forced_bytes > tx_bytes
            || user_exec == 0
            || user_io == 0
            || forced_exec > user_exec
            || forced_io > user_io
            || witness_bytes == 0
            || forced_exec == 0
            || forced_io == 0
            || max_deposits > 4
        {
            return Err(PolicyError::InvalidLimits);
        }
        let witness = w.checked_mul(witness_bytes).ok_or(PolicyError::Overflow)?;
        let bytes = b.checked_mul(forced_bytes).ok_or(PolicyError::Overflow)?;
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
        let issuance = if max_deposits == 0 {
            0
        } else {
            issuance_per_deposit
                .checked_mul(max_deposits)
                .and_then(|cost| cost.checked_add(issuance_base))
                .ok_or(PolicyError::Overflow)?
        };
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

/// Facts derived by the guest from authenticated inputs and its own VM outputs.
/// This type does not authenticate a queue item, transaction, fee statement,
/// issuance item, or witness. A caller must do so before invoking the evaluator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CostItem {
    Keep {
        signed_bytes: u64,
        authenticator_kind: AuthKind,
        signer_count: u64,
        execution_gas: u64,
        io_gas: u64,
        forced: bool,
    },
    ForcedDiscard {
        signed_bytes: u64,
    },
}

/// Recompute the diagnostic sum with checked u64 arithmetic. This does not
/// authenticate the policy or establish coverage, queue order, issuance shape,
/// publication verification, output/event uniqueness, or finalization authority.
/// Ok(total) does not authorize a public value or bypass NotQualified. The
/// caller must enforce its independently pinned total item cap.
/// The caller must authenticate the spec digest, exact signed and witness bytes,
/// authenticators, FIFO queue membership and due prefix, derive Keep gas
/// components from exactly one valid VM FeeStatement, and enforce the
/// ordered issuance records and all limits not represented here. Ordinary
/// Discards and Retry must be rejected by that caller, not converted to an item.
/// The checked result can be zero-extended to the v3 public-value u128 field.
pub fn evaluate_cost(
    policy: &ProvingCostPolicy,
    witness_bytes: u64,
    deposit_count: u64,
    items: &[CostItem],
) -> Result<u64, PolicyError> {
    policy.validate_structure()?;
    if witness_bytes > value(&policy.max_batch_witness_bytes)?
        || deposit_count > value(&policy.max_deposits)?
    {
        return Err(PolicyError::LimitExceeded);
    }
    let mut total = value(&policy.batch_fixed)?;
    let witness = value(&policy.witness_byte)?
        .checked_mul(witness_bytes)
        .ok_or(PolicyError::Overflow)?;
    let issuance = if deposit_count == 0 {
        0
    } else {
        let base = value(&policy.issuance_base)?;
        value(&policy.issuance_per_deposit)?
            .checked_mul(deposit_count)
            .and_then(|cost| cost.checked_add(base))
            .ok_or(PolicyError::Overflow)?
    };
    total = total
        .checked_add(witness)
        .and_then(|x| x.checked_add(issuance))
        .ok_or(PolicyError::Overflow)?;
    let mut forced_count = 0u64;
    let mut ordinary_seen = false;
    for item in items {
        let (signed_bytes, item_cost, forced) = match *item {
            CostItem::Keep {
                signed_bytes,
                authenticator_kind,
                signer_count,
                execution_gas,
                io_gas,
                forced,
            } => {
                if execution_gas > value(&policy.max_user_execution_gas)?
                    || io_gas > value(&policy.max_user_io_gas)?
                {
                    return Err(PolicyError::LimitExceeded);
                }
                if forced
                    && (execution_gas > value(&policy.max_forced_execution_gas)?
                        || io_gas > value(&policy.max_forced_io_gas)?)
                {
                    return Err(PolicyError::LimitExceeded);
                }
                let auth = policy
                    .authenticators
                    .iter()
                    .find(|entry| entry.kind == authenticator_kind)
                    .ok_or(PolicyError::UnsupportedAuthenticator)?;
                if signer_count != value(&auth.max_signers)? {
                    return Err(PolicyError::UnsupportedAuthenticator);
                }
                if forced && auth.forced_keep_allowed != Calibrated::Value(true) {
                    return Err(PolicyError::UnsupportedAuthenticator);
                }
                let execution = value(&policy.execution_gas)?
                    .checked_mul(execution_gas)
                    .ok_or(PolicyError::Overflow)?;
                let io = value(&policy.io_gas)?
                    .checked_mul(io_gas)
                    .ok_or(PolicyError::Overflow)?;
                let cost = value(&auth.cost)?
                    .checked_add(execution)
                    .and_then(|x| x.checked_add(io))
                    .ok_or(PolicyError::Overflow)?;
                (signed_bytes, cost, forced)
            }
            CostItem::ForcedDiscard { signed_bytes } => {
                (signed_bytes, value(&policy.discard)?, true)
            }
        };
        if signed_bytes == 0
            || signed_bytes > value(&policy.max_tx_bytes)?
            || (forced && signed_bytes > value(&policy.max_forced_tx_bytes)?)
        {
            return Err(PolicyError::LimitExceeded);
        }
        if forced {
            if ordinary_seen {
                return Err(PolicyError::InvalidOrder);
            }
            forced_count = forced_count.checked_add(1).ok_or(PolicyError::Overflow)?;
            if forced_count > value(&policy.forced_count)? {
                return Err(PolicyError::LimitExceeded);
            }
        } else {
            ordinary_seen = true;
        }
        let bytes = value(&policy.signed_byte)?
            .checked_mul(signed_bytes)
            .ok_or(PolicyError::Overflow)?;
        total = total
            .checked_add(bytes)
            .and_then(|x| x.checked_add(item_cost))
            .ok_or(PolicyError::Overflow)?;
    }
    if total > value(&policy.batch_budget)? {
        return Err(PolicyError::BudgetExceeded);
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Calibrated::{Placeholder, Value};

    fn sample() -> ProvingCostPolicy {
        ProvingCostPolicy {
            schema_version: 6,
            batch_fixed: Value(1),
            issuance_base: Value(0),
            issuance_per_deposit: Value(0),
            max_deposits: Value(0),
            witness_byte: Value(2),
            authenticators: vec![AuthAllowance {
                kind: AuthKind::SingleEd25519,
                max_signers: Value(1),
                forced_keep_allowed: Value(true),
                cost: Value(3),
            }],
            signed_byte: Value(4),
            execution_gas: Value(5),
            io_gas: Value(7),
            discard: Value(6),
            forced_count: Value(2),
            batch_budget: Value(215),
            max_tx_bytes: Value(10),
            max_forced_tx_bytes: Value(10),
            max_user_execution_gas: Value(9),
            max_user_io_gas: Value(2),
            max_batch_witness_bytes: Value(7),
            max_forced_execution_gas: Value(9),
            max_forced_io_gas: Value(2),
        }
    }

    fn keep(forced: bool) -> CostItem {
        CostItem::Keep {
            signed_bytes: 10,
            authenticator_kind: AuthKind::SingleEd25519,
            signer_count: 1,
            execution_gas: 9,
            io_gas: 2,
            forced,
        }
    }

    #[test]
    fn evaluator_budget_under_exact_and_over() {
        let mut policy = sample();
        policy.batch_budget = Value(219);
        assert_eq!(evaluate_cost(&policy, 7, 0, &[keep(false)]), Ok(117));
        assert_eq!(
            evaluate_cost(&policy, 7, 0, &[keep(false), keep(false)]),
            Ok(219)
        );
        assert_eq!(
            evaluate_cost(&policy, 7, 0, &[keep(false), keep(false), keep(false)]),
            Err(PolicyError::BudgetExceeded)
        );
    }

    #[test]
    fn evaluator_forced_discard_and_issuance_limits() {
        let mut policy = sample();
        policy.batch_budget = Value(400);
        policy.issuance_base = Value(11);
        policy.issuance_per_deposit = Value(0);
        policy.max_deposits = Value(1);
        let discard = CostItem::ForcedDiscard { signed_bytes: 10 };
        assert_eq!(
            evaluate_cost(&policy, 7, 1, &[keep(true), discard]),
            Ok(174)
        );
        assert_eq!(
            evaluate_cost(&policy, 7, 2, &[]),
            Err(PolicyError::LimitExceeded)
        );
        assert_eq!(
            evaluate_cost(&policy, 7, 0, &[discard, discard, discard]),
            Err(PolicyError::LimitExceeded)
        );
        assert_eq!(
            evaluate_cost(&policy, 8, 0, &[]),
            Err(PolicyError::LimitExceeded)
        );
        assert_eq!(
            evaluate_cost(
                &policy,
                7,
                0,
                &[CostItem::ForcedDiscard { signed_bytes: 11 }]
            ),
            Err(PolicyError::LimitExceeded)
        );
        let mut over_gas = keep(true);
        if let CostItem::Keep { ref mut io_gas, .. } = over_gas {
            *io_gas = 3;
        }
        assert_eq!(
            evaluate_cost(&policy, 7, 0, &[over_gas]),
            Err(PolicyError::LimitExceeded)
        );
    }

    #[test]
    fn evaluator_enforces_distinct_byte_caps_and_forced_prefix() {
        let mut policy = sample();
        policy.batch_budget = Value(1_000_000);
        policy.max_tx_bytes = Value(65_536);
        policy.max_forced_tx_bytes = Value(4_096);
        let mut forced = keep(true);
        if let CostItem::Keep {
            ref mut signed_bytes,
            ..
        } = forced
        {
            *signed_bytes = 4_096;
        }
        assert!(evaluate_cost(&policy, 0, 0, &[forced, keep(false)]).is_ok());
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[keep(false), forced]),
            Err(PolicyError::InvalidOrder)
        );
        if let CostItem::Keep {
            ref mut signed_bytes,
            ..
        } = forced
        {
            *signed_bytes = 4_097;
        }
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[forced]),
            Err(PolicyError::LimitExceeded)
        );
        assert_eq!(
            evaluate_cost(
                &policy,
                0,
                0,
                &[CostItem::ForcedDiscard { signed_bytes: 0 }]
            ),
            Err(PolicyError::LimitExceeded)
        );
        assert_eq!(
            evaluate_cost(
                &policy,
                0,
                0,
                &[CostItem::ForcedDiscard {
                    signed_bytes: 4_096
                }]
            ),
            Ok(16_391)
        );
        assert_eq!(
            evaluate_cost(
                &policy,
                0,
                0,
                &[CostItem::ForcedDiscard {
                    signed_bytes: 4_097
                }]
            ),
            Err(PolicyError::LimitExceeded)
        );
        let mut ordinary = keep(false);
        if let CostItem::Keep {
            ref mut signed_bytes,
            ..
        } = ordinary
        {
            *signed_bytes = 65_536;
        }
        assert!(evaluate_cost(&policy, 0, 0, &[ordinary]).is_ok());
        if let CostItem::Keep {
            ref mut signed_bytes,
            ..
        } = ordinary
        {
            *signed_bytes = 65_537;
        }
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[ordinary]),
            Err(PolicyError::LimitExceeded)
        );
        if let CostItem::Keep {
            ref mut signed_bytes,
            ref mut execution_gas,
            ..
        } = ordinary
        {
            *signed_bytes = 10;
            *execution_gas = 10;
        }
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[ordinary]),
            Err(PolicyError::LimitExceeded)
        );
    }

    #[test]
    fn auth_kind_wire_ids_are_stable() {
        assert_eq!(bcs::to_bytes(&AuthKind::SingleEd25519).unwrap(), vec![0]);
        assert_eq!(bcs::to_bytes(&AuthKind::FeePayerEd25519).unwrap(), vec![1]);
        let mut policy = sample();
        policy.schema_version = 5;
        assert_eq!(
            policy.validate_structure(),
            Err(PolicyError::UnsupportedVersion)
        );
    }

    #[test]
    fn authenticator_shape_mapping_is_explicit() {
        use aptos_crypto::ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature};
        use aptos_types::transaction::authenticator::{
            AccountAuthenticator, TransactionAuthenticator,
        };
        use move_core_types::account_address::AccountAddress;

        let private = Ed25519PrivateKey::try_from(&[7u8; 32][..]).unwrap();
        let public = Ed25519PublicKey::from(&private);
        let signature = Ed25519Signature::try_from(&[0u8; 64][..]).unwrap();
        let account = AccountAuthenticator::Ed25519 {
            public_key: public.clone(),
            signature: signature.clone(),
        };
        let legacy = TransactionAuthenticator::Ed25519 {
            public_key: public,
            signature,
        };
        let single_sender = TransactionAuthenticator::SingleSender {
            sender: account.clone(),
        };
        assert_eq!(
            classify_authenticator_shape(&legacy),
            Some(AuthKind::SingleEd25519)
        );
        assert_eq!(
            classify_authenticator_shape(&single_sender),
            Some(AuthKind::SingleEd25519)
        );
        let payer = TransactionAuthenticator::FeePayer {
            sender: account.clone(),
            secondary_signer_addresses: vec![],
            secondary_signers: vec![],
            fee_payer_address: AccountAddress::ONE,
            fee_payer_signer: account.clone(),
        };
        assert_eq!(
            classify_authenticator_shape(&payer),
            Some(AuthKind::FeePayerEd25519)
        );
        assert_eq!(
            classify_forced_auth_shape(Some(&legacy)),
            ForcedAuthShape::EligibleForKeep
        );
        assert_eq!(
            classify_forced_auth_shape(Some(&single_sender)),
            ForcedAuthShape::EligibleForKeep
        );
        assert_eq!(
            classify_forced_auth_shape(Some(&payer)),
            ForcedAuthShape::DiscardUnsupportedShape
        );
        assert_eq!(
            classify_forced_auth_shape(None),
            ForcedAuthShape::DiscardUnsupportedShape
        );
        let secondary = TransactionAuthenticator::FeePayer {
            sender: account.clone(),
            secondary_signer_addresses: vec![AccountAddress::ONE],
            secondary_signers: vec![account.clone()],
            fee_payer_address: AccountAddress::ONE,
            fee_payer_signer: account.clone(),
        };
        assert_eq!(classify_authenticator_shape(&secondary), None);
        let addresses_only = TransactionAuthenticator::FeePayer {
            sender: account.clone(),
            secondary_signer_addresses: vec![AccountAddress::ONE],
            secondary_signers: vec![],
            fee_payer_address: AccountAddress::ONE,
            fee_payer_signer: account.clone(),
        };
        let signers_only = TransactionAuthenticator::FeePayer {
            sender: account.clone(),
            secondary_signer_addresses: vec![],
            secondary_signers: vec![account.clone()],
            fee_payer_address: AccountAddress::ONE,
            fee_payer_signer: account.clone(),
        };
        assert_eq!(classify_authenticator_shape(&addresses_only), None);
        assert_eq!(classify_authenticator_shape(&signers_only), None);
        let other_payer = TransactionAuthenticator::FeePayer {
            sender: account.clone(),
            secondary_signer_addresses: vec![],
            secondary_signers: vec![],
            fee_payer_address: AccountAddress::ONE,
            fee_payer_signer: AccountAuthenticator::NoAccountAuthenticator,
        };
        assert_eq!(classify_authenticator_shape(&other_payer), None);
        assert_eq!(
            classify_authenticator_shape(&TransactionAuthenticator::SingleSender {
                sender: AccountAuthenticator::NoAccountAuthenticator
            }),
            None
        );
        assert_eq!(
            classify_authenticator_shape(&TransactionAuthenticator::MultiAgent {
                sender: account,
                secondary_signer_addresses: vec![],
                secondary_signers: vec![]
            }),
            None
        );
    }

    #[test]
    fn sponsor_is_ordinary_only_and_forced_discard_has_separate_charge() {
        let mut policy = sample();
        policy.batch_budget = Value(219);
        policy.authenticators.push(AuthAllowance {
            kind: AuthKind::FeePayerEd25519,
            max_signers: Value(2),
            forced_keep_allowed: Value(false),
            cost: Value(9), // 3 * sample single allowance
        });
        let sponsor = CostItem::Keep {
            signed_bytes: 10,
            authenticator_kind: AuthKind::FeePayerEd25519,
            signer_count: 2,
            execution_gas: 9,
            io_gas: 2,
            forced: false,
        };
        assert_eq!(evaluate_cost(&policy, 7, 0, &[sponsor]), Ok(123));
        let CostItem::Keep {
            signed_bytes,
            authenticator_kind,
            signer_count,
            execution_gas,
            io_gas,
            ..
        } = sponsor
        else {
            unreachable!()
        };
        let forced_keep = CostItem::Keep {
            signed_bytes,
            authenticator_kind,
            signer_count,
            execution_gas,
            io_gas,
            forced: true,
        };
        assert_eq!(
            evaluate_cost(&policy, 7, 0, &[forced_keep]),
            Err(PolicyError::UnsupportedAuthenticator)
        );
        // A guest may use this outcome only after independently verifying the
        // forced queue membership and policy-discard reason.
        assert_eq!(
            evaluate_cost(
                &policy,
                7,
                0,
                &[CostItem::ForcedDiscard { signed_bytes: 10 }]
            ),
            Ok(61)
        );
        policy.authenticators[1].forced_keep_allowed = Value(true);
        assert_eq!(
            policy.validate_structure(),
            Err(PolicyError::InvalidAuthenticators)
        );
        policy.authenticators[1].forced_keep_allowed = Value(false);
        policy.authenticators[0].forced_keep_allowed = Value(false);
        assert_eq!(
            policy.validate_structure(),
            Err(PolicyError::InvalidAuthenticators)
        );
    }

    #[test]
    fn selected_reservation_uses_forced_subset_not_sponsor() {
        let s = PROVISIONAL_COST_ESTIMATES;
        let mut policy = sample();
        policy.batch_fixed = Value(s.batch_fixed);
        policy.issuance_base = Value(s.issuance_base);
        policy.issuance_per_deposit = Value(s.issuance_per_deposit);
        policy.max_deposits = Value(s.max_deposits);
        policy.witness_byte = Value(s.witness_byte);
        policy.authenticators[0].cost = Value(s.auth_per_kept_transaction);
        policy.authenticators.push(AuthAllowance {
            kind: AuthKind::FeePayerEd25519,
            max_signers: Value(2),
            forced_keep_allowed: Value(false),
            cost: Value(s.fee_payer_auth_per_kept_transaction),
        });
        policy.signed_byte = Value(s.signed_byte);
        policy.execution_gas = Value(s.execution_gas);
        policy.io_gas = Value(s.io_gas);
        policy.discard = Value(s.forced_discard);
        policy.forced_count = Value(s.max_forced_items);
        policy.batch_budget = Value(1_417_060_648);
        policy.max_tx_bytes = Value(s.max_user_tx_bytes);
        policy.max_forced_tx_bytes = Value(s.max_forced_tx_bytes);
        policy.max_user_execution_gas = Value(s.max_user_execution_gas);
        policy.max_user_io_gas = Value(s.max_user_io_gas);
        policy.max_batch_witness_bytes = Value(s.max_witness_bytes);
        policy.max_forced_execution_gas = Value(s.max_forced_execution_gas);
        policy.max_forced_io_gas = Value(s.max_forced_io_gas);
        assert_eq!(policy.validate_structure(), Ok(()));
        assert_eq!(
            policy.validate_for_finalization(),
            Err(PolicyError::NotQualified)
        );
        policy.batch_budget = Value(1_417_060_647);
        assert_eq!(
            policy.validate_structure(),
            Err(PolicyError::BudgetExceeded)
        );
    }

    #[test]
    fn evaluator_checks_distinct_external_component_boundaries() {
        let mut policy = sample();
        policy.batch_budget = Value(100_000);
        policy.max_user_execution_gas = Value(500);
        policy.max_user_io_gas = Value(2_000);
        policy.max_forced_execution_gas = Value(100);
        policy.max_forced_io_gas = Value(200);
        let make = |forced, execution_gas, io_gas| CostItem::Keep {
            signed_bytes: 1,
            authenticator_kind: AuthKind::SingleEd25519,
            signer_count: 1,
            execution_gas,
            io_gas,
            forced,
        };
        assert!(evaluate_cost(&policy, 0, 0, &[make(true, 100, 200)]).is_ok());
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[make(true, 101, 200)]),
            Err(PolicyError::LimitExceeded)
        );
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[make(true, 100, 201)]),
            Err(PolicyError::LimitExceeded)
        );
        assert!(evaluate_cost(&policy, 0, 0, &[make(false, 500, 2_000)]).is_ok());
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[make(false, 501, 2_000)]),
            Err(PolicyError::LimitExceeded)
        );
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[make(false, 500, 2_001)]),
            Err(PolicyError::LimitExceeded)
        );
        let mut empty = make(false, 1, 1);
        if let CostItem::Keep {
            ref mut signed_bytes,
            ..
        } = empty
        {
            *signed_bytes = 0;
        }
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[empty]),
            Err(PolicyError::LimitExceeded)
        );
    }

    #[test]
    fn evaluator_reserves_actual_issuance() {
        let mut policy = sample();
        policy.batch_budget = Value(300);
        policy.issuance_base = Value(11);
        policy.issuance_per_deposit = Value(0);
        policy.max_deposits = Value(1);
        assert_eq!(evaluate_cost(&policy, 7, 1, &[]), Ok(26));
        assert_eq!(evaluate_cost(&policy, 7, 0, &[]), Ok(15));
    }

    #[test]
    fn variable_issuance_charges_base_only_for_nonzero_counts() {
        let mut policy = sample();
        policy.batch_budget = Value(300);
        policy.issuance_base = Value(11);
        policy.issuance_per_deposit = Value(7);
        policy.max_deposits = Value(4);
        assert_eq!(evaluate_cost(&policy, 7, 0, &[]), Ok(15));
        assert_eq!(evaluate_cost(&policy, 7, 1, &[]), Ok(33));
        assert_eq!(evaluate_cost(&policy, 7, 2, &[]), Ok(40));
        assert_eq!(evaluate_cost(&policy, 7, 4, &[]), Ok(54));
        assert_eq!(
            evaluate_cost(&policy, 7, 5, &[]),
            Err(PolicyError::LimitExceeded)
        );
        policy.issuance_per_deposit = Value(u64::MAX / 4 + 1);
        assert_eq!(policy.validate_structure(), Err(PolicyError::Overflow));
    }

    #[test]
    fn evaluator_rejects_unknown_authenticator_and_overflow() {
        let mut policy = sample();
        policy.batch_budget = Value(219);
        let mut item = keep(false);
        if let CostItem::Keep {
            ref mut authenticator_kind,
            ..
        } = item
        {
            *authenticator_kind = AuthKind::FeePayerEd25519;
        }
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[item]),
            Err(PolicyError::UnsupportedAuthenticator)
        );
        if let CostItem::Keep {
            ref mut authenticator_kind,
            ref mut signer_count,
            ..
        } = item
        {
            *authenticator_kind = AuthKind::SingleEd25519;
            *signer_count = 0;
        }
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[item]),
            Err(PolicyError::UnsupportedAuthenticator)
        );
        let mut policy = sample();
        policy.batch_fixed = Value(0);
        policy.witness_byte = Value(0);
        policy.signed_byte = Value(0);
        policy.authenticators[0].cost = Value(0);
        policy.execution_gas = Value(u64::MAX / 2);
        policy.io_gas = Value(0);
        policy.max_forced_execution_gas = Value(1);
        policy.forced_count = Value(1);
        policy.batch_budget = Value(u64::MAX);
        let item = CostItem::Keep {
            signed_bytes: 1,
            authenticator_kind: AuthKind::SingleEd25519,
            signer_count: 1,
            execution_gas: 1,
            io_gas: 0,
            forced: false,
        };
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[item, item, item]),
            Err(PolicyError::Overflow)
        );
        policy.io_gas = Placeholder;
        assert_eq!(
            evaluate_cost(&policy, 0, 0, &[]),
            Err(PolicyError::Placeholder)
        );
    }

    #[test]
    fn provisional_reservation_is_a_scenario_not_a_policy() {
        let s = PROVISIONAL_COST_ESTIMATES;
        let keep = s.auth_per_kept_transaction
            + s.execution_gas * s.max_forced_execution_gas
            + s.io_gas * s.max_forced_io_gas;
        let reserve = s.batch_fixed
            + s.witness_byte * s.max_witness_bytes
            + s.issuance_base
            + s.issuance_per_deposit * s.max_deposits
            + s.max_forced_items
                * (s.signed_byte * s.max_forced_tx_bytes + s.forced_discard.max(keep));
        assert_eq!(reserve, 1_417_060_648);
        assert_eq!(s.batch_budget - reserve, 82_939_352);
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
        assert_eq!(decoded.schema_version, 6);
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
    fn issuance_reserves_base_when_deposits_allowed() {
        let mut p = sample();
        p.issuance_base = Value(11);
        p.issuance_per_deposit = Value(0);
        p.max_deposits = Value(1);
        p.batch_budget = Value(230); // 219 + 11
        assert_eq!(p.validate_structure(), Ok(()));
        p.batch_budget = Value(229);
        assert_eq!(p.validate_structure(), Err(PolicyError::BudgetExceeded));
        p.max_deposits = Value(0);
        p.batch_budget = Value(219);
        assert_eq!(p.validate_structure(), Ok(()));
        p.max_deposits = Value(5);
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
        p.issuance_base = Placeholder;
        assert_eq!(p.validate_structure(), Err(PolicyError::Placeholder));
        let mut p = sample();
        p.issuance_per_deposit = Placeholder;
        assert_eq!(p.validate_structure(), Err(PolicyError::Placeholder));
        let mut p = sample();
        p.max_deposits = Placeholder;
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
        p.schema_version = 5;
        assert_eq!(p.validate_structure(), Err(PolicyError::UnsupportedVersion));
        let mut p = sample();
        p.authenticators[0].max_signers = Placeholder;
        assert_eq!(p.validate_structure(), Err(PolicyError::Placeholder));
        let mut p = sample();
        p.authenticators[0].forced_keep_allowed = Placeholder;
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
        p.issuance_base = Value(u64::MAX);
        p.max_deposits = Value(1);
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
