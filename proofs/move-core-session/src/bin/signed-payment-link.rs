//! Load agent_pay from the authenticated sender's signed transaction, without executing it.
#![cfg_attr(target_os = "zkvm", no_main)]
use move_core_types::{account_address::AccountAddress, transaction_argument::TransactionArgument};
use ranvier_signed_account_precheck::{precheck_signed_script, Script};
use ranvier_sp1_move_core_session::{
    authenticated_link::verify,
    module_link::{LoadReport, LoadStatus},
};
use serde::Serialize;
use sha3::{Digest, Sha3_256};

const AGENT_PAY: &[u8] = include_bytes!("../../fixture/payment-loader/agent_pay.mv");

#[derive(Serialize)]
struct Payment<'a> {
    vault_owner: AccountAddress,
    capability_id: u64,
    nonce: u64,
    recipient: AccountAddress,
    amount: u64,
    statement_digest: &'a [u8],
}

fn payment(script: &Script) -> Result<Payment<'_>, &'static str> {
    use TransactionArgument::{Address, U8Vector, U64};
    if script.code != AGENT_PAY || !script.ty_args.is_empty() {
        return Err("expected the pinned, nongeneric agent_pay script");
    }
    let [Address(vault_owner), U64(capability_id), U64(nonce), Address(recipient), U64(amount), U8Vector(statement_digest)] =
        script.args.as_slice()
    else {
        return Err("incorrect agent_pay arguments");
    };
    Ok(Payment {
        vault_owner: *vault_owner,
        capability_id: *capability_id,
        nonce: *nonce,
        recipient: *recipient,
        amount: *amount,
        statement_digest,
    })
}

#[derive(Serialize)]
struct Report<'a> {
    domain: [u8; 8],
    parent_root: [u8; 32],
    signed_bcs_sha3: [u8; 32],
    sender: AccountAddress,
    sequence_number: u64,
    max_gas_amount: u64,
    gas_unit_price: u64,
    expiration_timestamp_secs: u64,
    chain_id: u8,
    payment: Payment<'a>,
    loader: LoadReport,
}

fn report(root: &[u8], signed: &[u8], account: &[u8], modules: &[u8]) -> Vec<u8> {
    let parent_root = root.try_into().expect("expected a 32-byte root");
    let tx = precheck_signed_script(&parent_root, signed, account)
        .expect("signed account precheck failed");
    let payment = payment(&tx.script).expect("expected agent_pay payload");
    let loader = verify(parent_root, &tx.script.code, modules);
    assert!(
        matches!(loader.status, LoadStatus::Linked { .. }),
        "core loader rejected script"
    );
    bcs::to_bytes(&Report {
        domain: *b"RVMSPL01",
        parent_root,
        signed_bcs_sha3: Sha3_256::digest(signed).into(),
        sender: tx.sender,
        sequence_number: tx.sequence_number,
        max_gas_amount: tx.max_gas_amount,
        gas_unit_price: tx.gas_unit_price,
        expiration_timestamp_secs: tx.expiration_timestamp_secs,
        chain_id: tx.chain_id,
        payment,
        loader,
    })
    .unwrap()
}

#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);
#[cfg(target_os = "zkvm")]
pub fn main() {
    let root = sp1_zkvm::io::read_vec();
    let signed = sp1_zkvm::io::read_vec();
    let account = sp1_zkvm::io::read_vec();
    let modules = sp1_zkvm::io::read_vec();
    sp1_zkvm::io::commit_slice(&report(&root, &signed, &account, &modules));
}

#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs, io::Write};
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [root, signed, account, modules, out] = args.as_slice() else {
        return Err("usage: signed-payment-link ROOT SIGNED_BCS ACCOUNT_WITNESS MODULE_WITNESSES NEW_REPORT".into());
    };
    let bytes = report(
        &fs::read(root)?,
        &fs::read(signed)?,
        &fs::read(account)?,
        &fs::read(modules)?,
    );
    fs::File::create_new(out)?.write_all(&bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use move_core_types::language_storage::TypeTag;
    const ROOT: &[u8; 32] = include_bytes!("../../fixture/payment-loader/parent-root.bin");
    const SIGNED: &[u8] =
        include_bytes!("../../../signed-account-precheck/fixtures/agent_pay.signed.bcs");
    const ACCOUNT: &[u8] =
        include_bytes!("../../../authenticated-module-read/fixture/account-read.bcs");

    #[test]
    fn names_only_arguments_of_the_pinned_payment_script() {
        let mut script = precheck_signed_script(ROOT, SIGNED, ACCOUNT)
            .unwrap()
            .script;
        let fields = payment(&script).unwrap();
        assert_eq!(
            fields.vault_owner,
            AccountAddress::from_hex_literal("0xa11ce").unwrap()
        );
        assert_eq!(
            fields.recipient,
            AccountAddress::from_hex_literal(
                "0x6644cd63499432378414b2ab97d75a596eee0bc17d7507c63a745590ce376464"
            )
            .unwrap()
        );
        assert_eq!(
            (fields.capability_id, fields.nonce, fields.amount),
            (1, 1, 17)
        );
        assert_eq!(fields.statement_digest, [42]);

        script.ty_args.push(TypeTag::U64);
        assert!(payment(&script).is_err());
        script.ty_args.clear();
        script.code[0] ^= 1;
        assert!(payment(&script).is_err());
        script.code[0] ^= 1;
        script.args.swap(0, 1);
        assert!(payment(&script).is_err());
    }
}
