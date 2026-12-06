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
