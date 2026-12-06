// SPDX-License-Identifier: AGPL-3.0-or-later
//! Deterministic, publicly known laboratory signer. Never fund or broadcast.
use anyhow::{ensure, Context, Result};
use aptos_keygen::KeyGen;
use aptos_transaction_simulation::Account;
use aptos_types::{chain_id::ChainId, transaction::EntryFunction};
use move_binary_format::CompiledModule;
use move_core_types::identifier::Identifier;
use std::{env, fs, io::Write};

fn main() -> Result<()> {
    // Deliberately public, test-only seed, distinct from the minimal lab seed.
    let mut keygen = KeyGen::from_seed([72; 32]);
    let account = Account::new_from_seed(&mut keygen);
    let args: Vec<_> = env::args().skip(1).collect();
    if args.as_slice() == ["address"] {
        println!("{}", account.address());
        return Ok(());
    }
    let [module_path, metadata_path, chain, sequence, max_gas, gas_price, expiry, output, vector_output] =
        args.as_slice()
    else {
        anyhow::bail!("usage: publish_calibration_sign address | MODULE.mv METADATA.bcs CHAIN_U8 SEQUENCE MAX_GAS GAS_PRICE EXPIRY_SECS NEW_SIGNED.bcs NEW_VECTOR.bcs");
    };
    let module = fs::read(module_path)?;
    let compiled = CompiledModule::deserialize(&module)?;
    ensure!(
        compiled.self_addr() == account.address(),
        "compiled publisher differs from laboratory signer"
    );
    let metadata = fs::read(metadata_path)?;
    ensure!(!metadata.is_empty(), "empty metadata");
    let entry = EntryFunction::new(
        "0x1::code".parse()?,
        Identifier::new("publish_package_txn")?,
        vec![],
        vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&vec![module])?],
    );
    let chain: u8 = chain.parse()?;
    ensure!(chain != 0, "chain id must not be zero");
    let transaction = account
        .transaction()
        .chain_id(ChainId::new(chain))
        .sequence_number(sequence.parse()?)
        .max_gas_amount(max_gas.parse()?)
        .gas_unit_price(gas_price.parse()?)
        .ttl(expiry.parse()?)
        .entry_function(entry)
        .sign();
    let bytes = bcs::to_bytes(&transaction)?;
    let vector_bytes = bcs::to_bytes(&vec![transaction.clone()])?;
    let mut file = fs::File::create_new(output).with_context(|| format!("create {output}"))?;
    file.write_all(&bytes)?;
    let mut vector =
        fs::File::create_new(vector_output).with_context(|| format!("create {vector_output}"))?;
    vector.write_all(&vector_bytes)?;
    println!(
        "publisher={} raw_tx_bytes={} signed_tx_bytes={}",
        account.address(),
        transaction.raw_txn_bytes_len(),
        bytes.len()
    );
    Ok(())
}
