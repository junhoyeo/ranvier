//! Source-only signing preparation for fixed, nonredeemable local diagnostics.
//! Not linked into #276; produces no VM output, state root, authority or proof.
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::Account;
use aptos_types::{
    chain_id::ChainId,
    transaction::{EntryFunction, SignedTransaction},
};
use move_core_types::{identifier::Identifier, language_storage::ModuleId};
use std::{env, fs, path::PathBuf};

const PUBLISHER: &str = "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042";
const CREATOR: &str = "0xbc32ee337dfdad33665506717850c880865de9d97261bfbe0aea08c2b75c2718";
const CREATE_SPONSOR: &str = "0xdb7884e2a0062826ce0fa2c3ecfdbaaa040498cd29b1e1477cd0df08d80dc685";
const DELETE_SPONSOR: &str = "0x30e143b606fc6845a1f518c2f8b06d20fe58ed63aa547968fe2771aca683ef60";

pub fn signed_cases() -> Result<Vec<(&'static str, SignedTransaction)>> {
    let mut keys = aptos_keygen::KeyGen::from_seed([71; 32]);
    let publisher = Account::new_from_seed(&mut keys);
    let creator = Account::new_from_seed(&mut keys);
    let create_sponsor = Account::new_from_seed(&mut keys);
    let delete_sponsor = Account::new_from_seed(&mut keys);
    for (actor, expected) in [
        (&publisher, PUBLISHER),
        (&creator, CREATOR),
        (&create_sponsor, CREATE_SPONSOR),
        (&delete_sponsor, DELETE_SPONSOR),
    ] {
        ensure!(
            actor.address().to_hex_literal() == expected,
            "diagnostic actor derivation mismatch"
        );
    }
    let module = ModuleId::new(*publisher.address(), Identifier::new("refund_slot")?);
    let sign = |seq: u64,
                function: &str,
                args: Vec<Vec<u8>>,
                payer: &Account,
                limit: u64|
     -> Result<SignedTransaction> {
        let entry = EntryFunction::new(module.clone(), Identifier::new(function)?, vec![], args);
        let tx = creator
            .transaction()
            .sequence_number(seq)
            .chain_id(ChainId::new(184))
            .ttl(4_000_000_000)
            .gas_unit_price(100)
            .max_gas_amount(limit)
            .entry_function(entry)
            .fee_payer(payer.clone())
            .sign_fee_payer();
        tx.verify_signature()?;
        Ok(tx)
    };
    let bytes = bcs::to_bytes(&vec![0x5au8; 4096])?;
    let cases = [
        (
            "create.bcs",
            sign(0, "create", vec![bytes.clone()], &create_sponsor, 500_000)?,
        ),
        (
            "delete.bcs",
            sign(1, "remove", vec![], &delete_sponsor, 500_000)?,
        ),
        (
            "recreate.bcs",
            sign(2, "create", vec![bytes], &create_sponsor, 500_000)?,
        ),
        (
            "abort.bcs",
            sign(3, "abort_after_write", vec![], &create_sponsor, 500_000)?,
        ),
        (
            "oog.bcs",
            sign(
                4,
                "exhaust_gas_after_write",
                vec![bcs::to_bytes(&u64::MAX)?],
                &create_sponsor,
                100_000,
            )?,
        ),
        (
            "oog_control.bcs",
            sign(
                4,
                "exhaust_gas_after_write",
                vec![bcs::to_bytes(&0u64)?],
                &create_sponsor,
                100_000,
            )?,
        ),
    ];
    Ok(cases.into_iter().collect())
}

fn main() -> Result<()> {
    let args = env::args().skip(1).map(PathBuf::from).collect::<Vec<_>>();
    let [output] = args.as_slice() else {
        anyhow::bail!("usage: sign_fixed_cases NEW_OUTPUT_DIR");
    };
    fs::create_dir(output)?;
    for (name, tx) in signed_cases()? {
        let bytes = bcs::to_bytes(&tx)?;
        fs::write(output.join(name), &bytes)?;
        println!("{name} sha3={:x}", HashValue::sha3_256_of(&bytes));
    }
    println!("synthetic candidate signatures only; no executed transition or pin");
    Ok(())
}
