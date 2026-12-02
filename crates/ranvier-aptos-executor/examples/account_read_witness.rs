//! Export the actual Account resource and check its payload with native Aptos types.
mod read_witness;
use anyhow::{ensure, Result};
use aptos_types::{account_config::AccountResource, state_store::state_key::StateKey};
use move_core_types::account_address::AccountAddress;
use std::{env, fs, io::Write};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent, root, address, output] = args.as_slice() else {
        anyhow::bail!("usage: account_read_witness PARENT.bcs ROOT_HEX ADDRESS NEW_WITNESS.bcs");
    };
    let address: AccountAddress = address.parse()?;
    let (value, witness) = read_witness::make(
        parent,
        root,
        StateKey::resource_typed::<AccountResource>(&address)?,
    )?;
    let account: AccountResource = bcs::from_bytes(value.bytes())?;
    ensure!(
        bcs::to_bytes(&account)?.as_slice() == value.bytes().as_ref(),
        "noncanonical Account resource"
    );
    let key = aptos_crypto::HashValue::from_slice(account.authentication_key())?;
    println!(
        "sequence={} authentication_key={key:x}",
        account.sequence_number()
    );
    fs::File::create_new(output)?.write_all(&witness)?;
    Ok(())
}
