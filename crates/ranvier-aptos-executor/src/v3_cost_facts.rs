// SPDX-License-Identifier: AGPL-3.0-or-later
//! Diagnostic extraction of evaluator inputs from a signed transaction and a VM output.
//!
//! This does not prove that the output came from the transaction, authenticate a
//! forced queue record, enforce a spec, or authorize a transition. The caller
//! must establish those facts from the same execution before using these values.
use anyhow::{ensure, Context, Result};
use aptos_types::transaction::{SignedTransaction, TransactionOutput};
use crate::{proving_cost_policy::{classify_authenticator_shape, AuthKind, CostItem}, strict_fee_statement};

/// Derive the cost item for an actual kept user output. `forced` is a caller
/// classification, not evidence of queue membership. Unsupported forced inputs
/// require a separately verified Discard path and must not be passed here.
pub fn kept_item(signed_bytes: &[u8], output: &TransactionOutput, forced: bool) -> Result<CostItem> {
    let transaction: SignedTransaction = bcs::from_bytes(signed_bytes).context("invalid signed transaction")?;
    ensure!(bcs::to_bytes(&transaction)? == signed_bytes, "noncanonical signed transaction");
    let kind = classify_authenticator_shape(&transaction.authenticator()).context("unsupported authenticator")?;
    ensure!(!(forced && kind == AuthKind::FeePayerEd25519), "fee payer not allowed for forced Keep");
    transaction.verify_signature().context("invalid transaction signature")?;
    let fee = strict_fee_statement::extract(output)?;
    Ok(CostItem::Keep {
        signed_bytes: u64::try_from(signed_bytes.len())?,
        authenticator_kind: kind,
        signer_count: match kind { AuthKind::SingleEd25519 => 1, AuthKind::FeePayerEd25519 => 2 },
        execution_gas: fee.execution_gas_used(),
        io_gas: fee.io_gas_used(),
        forced,
    })
}

/// Diagnostic result only. It is not a qualified proving bound or a public value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrdinaryBatchCost {
    pub gas_used_total: u128,
    pub proving_cost_total: u128,
}

/// Evaluate a user-only ordinary batch using the cost policy from the compiled
/// spec and the exact witness and signed bytes. No forced or issuance item is
/// represented here. The caller must establish that every output is from this
/// same batch execution and enforce all external admission and qualification
/// checks. In particular, an `Ok` result does not bypass `NotQualified`.
pub fn evaluate_ordinary_kept_batch(
    compiled: &crate::execution_spec::CompiledExecutionSpecV1,
    witness_bytes: &[u8],
    signed: &[Vec<u8>],
    outputs: &[TransactionOutput],
) -> Result<OrdinaryBatchCost> {
    ensure!(signed.len() == outputs.len(), "input/output count mismatch");
    let mut items = Vec::with_capacity(signed.len());
    let mut gas_used_total = 0u128;
    for (bytes, output) in signed.iter().zip(outputs) {
        items.push(kept_item(bytes, output, false)?);
        gas_used_total = gas_used_total.checked_add(u128::from(output.gas_used()))
            .context("batch gas overflow")?;
    }
    let work = crate::proving_cost_policy::evaluate_cost(
        &compiled.spec().proving_work, u64::try_from(witness_bytes.len())?, 0, &items,
    ).map_err(|error| anyhow::anyhow!("proving cost rejected: {error:?}"))?;
    Ok(OrdinaryBatchCost { gas_used_total, proving_cost_total: u128::from(work) })
}

/// Evaluate a restricted decoded replay containing ordered system-deposit
/// outputs followed by ordinary user outputs. Forced records are not supported.
/// Deposit count and signed bytes come from the same decoded replay, and gas
/// components come from the supplied outputs. Callers must prove that the
/// system outputs came from the exact record dispatches and user outputs came
/// from the same execution; this function is not such proof or qualification.
pub fn evaluate_replay_without_forced(
    compiled: &crate::execution_spec::CompiledExecutionSpecV1,
    replay: &crate::v3_replay_envelope::DecodedReplay<'_>,
    witness_bytes: &[u8],
    outputs: &[TransactionOutput],
) -> Result<OrdinaryBatchCost> {
    use aptos_types::transaction::{ExecutionStatus, TransactionStatus};
    use crate::v3_replay_envelope::ReplayEnvelope;
    let ReplayEnvelope::V1(body) = replay.envelope();
    ensure!(body.forced.is_empty(), "forced items unsupported by this diagnostic");
    let deposits = body.issuance.len();
    ensure!(outputs.len() == deposits.checked_add(body.ordinary.len()).context("input count overflow")?,
        "input/output count mismatch");
    let (system, user) = outputs.split_at(deposits);
    for output in system {
        ensure!(matches!(output.status(), TransactionStatus::Keep(ExecutionStatus::Success))
            && output.gas_used() == 0, "invalid system issuance output");
    }
    let mut items = Vec::with_capacity(user.len());
    let mut gas_used_total = 0u128;
    for (bytes, output) in body.ordinary.iter().zip(user) {
        items.push(kept_item(bytes, output, false)?);
        gas_used_total = gas_used_total.checked_add(u128::from(output.gas_used()))
            .context("batch gas overflow")?;
    }
    let work = crate::proving_cost_policy::evaluate_cost(
        &compiled.spec().proving_work, u64::try_from(witness_bytes.len())?,
        u64::try_from(deposits)?, &items,
    ).map_err(|error| anyhow::anyhow!("proving cost rejected: {error:?}"))?;
    Ok(OrdinaryBatchCost { gas_used_total, proving_cost_total: u128::from(work) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_crypto::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
    use aptos_transaction_simulation::Account;
    use aptos_types::{
        contract_event::{ContractEvent, FEE_STATEMENT_EVENT_TYPE},
        fee_statement::FeeStatement,
        transaction::{EntryFunction, ExecutionStatus, TransactionAuxiliaryData, TransactionStatus},
        write_set::WriteSet,
    };

    fn account(byte: u8) -> Account {
        let private = Ed25519PrivateKey::try_from([byte; 32].as_slice()).unwrap();
        let public = Ed25519PublicKey::from(&private);
        Account::with_keypair(private, public)
    }
    fn signed(sponsored: bool) -> Vec<u8> {
        let sender = account(9);
        let payer = account(10);
        let payload = EntryFunction::new("0x1::aptos_account".parse().unwrap(),
            "transfer".parse().unwrap(), vec![], vec![]);
        let builder = sender.transaction().sequence_number(0).entry_function(payload);
        let tx = if sponsored { builder.fee_payer(payer).sign_fee_payer() } else { builder.sign() };
        bcs::to_bytes(&tx).unwrap()
    }
    fn output(gas: u64, fees: Vec<FeeStatement>) -> TransactionOutput {
        let events = fees.into_iter().map(|fee| ContractEvent::new_v2(
            (*FEE_STATEMENT_EVENT_TYPE).clone(), bcs::to_bytes(&fee).unwrap()).unwrap()).collect();
        TransactionOutput::new(WriteSet::default(), events, gas,
            TransactionStatus::Keep(ExecutionStatus::Success), TransactionAuxiliaryData::None)
    }
    #[test]
    fn derives_real_authenticator_and_fee_components() {
        let bytes = signed(false);
        let fee = FeeStatement::new(100, 60, 30, 4, 2);
        assert_eq!(kept_item(&bytes, &output(100, vec![fee]), true).unwrap(), CostItem::Keep {
            signed_bytes: bytes.len() as u64, authenticator_kind: AuthKind::SingleEd25519,
            signer_count: 1, execution_gas: 60, io_gas: 30, forced: true,
        });
        let sponsored = signed(true);
        assert!(matches!(kept_item(&sponsored, &output(100, vec![fee]), false).unwrap(),
            CostItem::Keep { authenticator_kind: AuthKind::FeePayerEd25519, signer_count: 2, .. }));
        assert!(kept_item(&sponsored, &output(100, vec![fee]), true).is_err());
    }
    #[test]
    fn evaluates_only_facts_derived_from_transaction_and_output() {
        let fixture = crate::execution_spec::CompiledExecutionSpecV1::from_embedded(
            include_bytes!("../fixtures/v3-diagnostic-spec/spec.bcs"),
            include_bytes!("../fixtures/v3-diagnostic-spec/spec-digest.bin"),
        ).unwrap();
        let bytes = signed(false);
        let fee = FeeStatement::new(100, 60, 30, 4, 2);
        assert!(evaluate_ordinary_kept_batch(&fixture, b"witness", &[bytes.clone()], &[output(100, vec![fee])]).is_err());
        let mut spec = fixture.spec().clone();
        spec.proving_work = crate::execution_spec::provisional_proving_cost_policy();
        let encoded = Box::leak(spec.canonical_bytes().unwrap().into_boxed_slice());
        let digest = Box::leak(Box::new(spec.draft_hash().unwrap()));
        let compiled = crate::execution_spec::CompiledExecutionSpecV1::from_embedded(encoded, digest).unwrap();
        let derived = kept_item(&bytes, &output(100, vec![fee]), false).unwrap();
        let expected = crate::proving_cost_policy::evaluate_cost(&compiled.spec().proving_work, 7, 0, &[derived]).unwrap();
        let cost = evaluate_ordinary_kept_batch(&compiled, b"witness", &[bytes.clone()], &[output(100, vec![fee])]).unwrap();
        assert_eq!(cost.gas_used_total, 100);
        assert_eq!(cost.proving_cost_total, u128::from(expected));
        assert!(evaluate_ordinary_kept_batch(&compiled, b"witness", &[bytes], &[]).is_err());
        assert!(compiled.spec().validate_for_finalization(compiled.digest()).is_err());
    }

    #[test]
    fn replay_cost_counts_actual_deposit_records_and_zero_gas_system_outputs() {
        use crate::v3_replay_envelope::{DecodedReplay, DepositV1, Limits, ReplayEnvelope, ReplayEnvelopeV1, ENVELOPE_DOMAIN};
        let fixture = crate::execution_spec::CompiledExecutionSpecV1::from_embedded(
            include_bytes!("../fixtures/v3-diagnostic-spec/spec.bcs"),
            include_bytes!("../fixtures/v3-diagnostic-spec/spec-digest.bin"),
        ).unwrap();
        let mut spec = fixture.spec().clone();
        spec.proving_work = crate::execution_spec::provisional_proving_cost_policy();
        let encoded_spec = Box::leak(spec.canonical_bytes().unwrap().into_boxed_slice());
        let digest = Box::leak(Box::new(spec.draft_hash().unwrap()));
        let compiled = crate::execution_spec::CompiledExecutionSpecV1::from_embedded(encoded_spec, digest).unwrap();
        let signed = signed(false);
        let fee = FeeStatement::new(100, 60, 30, 4, 2);
        let body = ReplayEnvelopeV1 { domain: ENVELOPE_DOMAIN, chain_id: [0;32], vault: [0;20], queue: [0;20],
            instance: [1;32], spec_commitment: [2;32], predecessor: [0;32], height: 1, epoch: 0, mode: 0,
            parent_root: [0;32], parent_version: 0, forced_from: [0;32], forced_acc_from: [0;32], anchor_block: [0;32],
            issuance: vec![DepositV1 { receiver: [1;32], refund: [2;32], amount_rao: 1 }; 2],
            forced: vec![], ordinary: vec![signed.clone()] };
        let bytes = bcs::to_bytes(&ReplayEnvelope::V1(body)).unwrap();
        let limits = Limits { max_envelope_bytes: 65536, max_deposit_items: 4,
            max_forced_items: 0, max_ordinary_items: 1, max_forced_signed_bytes: 0,
            max_ordinary_signed_bytes: 65536 };
        let replay = DecodedReplay::decode(&bytes, &limits).unwrap();
        let outputs = vec![TransactionOutput::new_empty_success(), TransactionOutput::new_empty_success(), output(100, vec![fee])];
        let with_deposits = evaluate_replay_without_forced(&compiled, &replay, b"witness", &outputs).unwrap();
        let ordinary = evaluate_ordinary_kept_batch(&compiled, b"witness", &[signed], &outputs[2..]).unwrap();
        assert_eq!(with_deposits.gas_used_total, ordinary.gas_used_total);
        assert_eq!(with_deposits.proving_cost_total - ordinary.proving_cost_total, 85_535_726 + 2 * 115_000_000);
        let mut wrong = outputs; wrong[0] = output(1, vec![]);
        assert!(evaluate_replay_without_forced(&compiled, &replay, b"witness", &wrong).is_err());
        assert!(compiled.spec().validate_for_finalization(compiled.digest()).is_err());
    }

    #[test]
    fn rejects_noncanonical_signed_and_invalid_fee_evidence() {
        let bytes = signed(false);
        let fee = FeeStatement::new(100, 60, 30, 4, 2);
        let mut trailing = bytes.clone(); trailing.push(0);
        assert!(kept_item(&trailing, &output(100, vec![fee]), false).is_err());
        let mut forged = bytes.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert!(bcs::from_bytes::<SignedTransaction>(&forged).is_ok());
        assert!(kept_item(&forged, &output(100, vec![fee]), false).is_err());
        assert!(kept_item(&bytes, &output(100, vec![]), false).is_err());
        assert!(kept_item(&bytes, &output(100, vec![fee, fee]), false).is_err());
        assert!(kept_item(&bytes, &output(101, vec![fee]), false).is_err());
    }
}
