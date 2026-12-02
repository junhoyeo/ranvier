//! Generate local controls for the in-memory vault_smoke after-A state.
//! Only the public Aptos simulation genesis key and the fixed test fixture are used.
use anyhow::{bail, ensure, Result};
use aptos_transaction_simulation::Account;
use aptos_types::{
    chain_id::ChainId,
    transaction::{SignedTransaction, TransactionPayload},
};
use move_core_types::account_address::AccountAddress;
use std::{env, fs, path::PathBuf};

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).map(PathBuf::from).collect();
    let [out] = args.as_slice() else {
        bail!("usage: signed_account_controls NEW_DIRECTORY")
    };
    let original: SignedTransaction = bcs::from_bytes(include_bytes!(
        "../../../proofs/signed-account-precheck/fixtures/agent_pay.signed.bcs"
    ))?;
    original.verify_signature()?;
    ensure!(
        original.chain_id().id() == 4 && original.sequence_number() == 1,
        "expected local fixture"
    );
    let TransactionPayload::Script(script) = original.payload() else {
        bail!("expected script")
    };
    fs::create_dir(out)?;
    // The owner was explicitly assigned address 0xa11ce in vault_smoke. The second
    // signer has the same public simulation key, which is NOT stored at the agent.
    let owner = AccountAddress::from_hex_literal("0xa11ce")?;
    let chain = original.chain_id();
    let expiry = original.expiration_timestamp_secs();
    for (name, address, sequence, id, ttl) in [
        ("owner", owner, 4, chain, expiry),
        (
            "wrong-key",
            original.sender(),
            original.sequence_number(),
            chain,
            expiry,
        ),
        ("wrong-chain", owner, 4, ChainId::new(5), expiry),
        ("expired", owner, 4, chain, 0),
        ("sequence-limit", owner, 1u64 << 63, chain, expiry),
    ] {
        let tx = Account::new_genesis_account(address)
            .transaction()
            .sequence_number(sequence)
            .chain_id(id)
            .ttl(ttl)
            .gas_unit_price(original.gas_unit_price())
            .max_gas_amount(original.max_gas_amount())
            .script(script.clone())
            .sign();
        tx.verify_signature()?;
        fs::write(out.join(format!("{name}.signed.bcs")), bcs::to_bytes(&tx)?)?;
    }
    Ok(())
}
