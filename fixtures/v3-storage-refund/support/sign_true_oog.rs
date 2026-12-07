//! Source-only fixed post-payload OOG *candidate*. No VM execution or pin.
use anyhow::{ensure, Result};
use aptos_transaction_simulation::Account;
use aptos_types::{
    chain_id::ChainId,
    transaction::{EntryFunction, SignedTransaction},
};
use move_core_types::{identifier::Identifier, language_storage::ModuleId};

/// Public synthetic keys only. This candidate is valid solely for the audited
/// post-abort diagnostic parent; the VM runner must enforce that parent.
pub fn signed_true_oog_candidate() -> Result<SignedTransaction> {
    let mut keys = aptos_keygen::KeyGen::from_seed([71; 32]);
    let publisher = Account::new_from_seed(&mut keys);
    let creator = Account::new_from_seed(&mut keys);
    let sponsor = Account::new_from_seed(&mut keys);
    ensure!(
        publisher.address().to_hex_literal()
            == "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042"
            && creator.address().to_hex_literal()
                == "0xbc32ee337dfdad33665506717850c880865de9d97261bfbe0aea08c2b75c2718"
            && sponsor.address().to_hex_literal()
                == "0xdb7884e2a0062826ce0fa2c3ecfdbaaa040498cd29b1e1477cd0df08d80dc685",
        "diagnostic actor mismatch"
    );
    let module = ModuleId::new(*publisher.address(), Identifier::new("refund_slot")?);
    let entry = EntryFunction::new(
        module,
        Identifier::new("exhaust_gas_after_write")?,
        vec![],
        vec![bcs::to_bytes(&0u64)?],
    );
    let signed = creator
        .transaction()
        .sequence_number(4)
        .chain_id(ChainId::new(184))
        .ttl(4_000_000_000)
        .gas_unit_price(100)
        .max_gas_amount(5)
        .entry_function(entry)
        .fee_payer(sponsor)
        .sign_fee_payer();
    signed.verify_signature()?;
    Ok(signed)
}
