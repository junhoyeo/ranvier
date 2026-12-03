//! Decode the fee-store inputs with the pinned Aptos types; create a local signed
//! fee-deficit control with the public simulation key used by vault_smoke.
#[path = "read_witness/lookup.rs"]
mod read_witness;
use anyhow::{bail, ensure, Context, Result};
use aptos_transaction_simulation::Account;
use aptos_types::{
    account_config::{
        primary_apt_store, ConcurrentFungibleBalanceResource, FungibleStoreResource,
        ObjectGroupResource,
    },
    on_chain_config::{FeatureFlag, Features},
    state_store::state_key::StateKey,
    transaction::{SignedTransaction, TransactionPayload},
};
use move_core_types::{account_address::AccountAddress, move_resource::MoveStructType};
use std::{env, fs, io::Write};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent, root, signed, high_fee_output] = args.as_slice() else {
        bail!("usage: apt_fee_oracle PARENT ROOT SIGNED_SCRIPT NEW_HIGH_FEE_CONTROL")
    };
    let tx: SignedTransaction = bcs::from_bytes(&fs::read(signed)?)?;
    tx.verify_signature()?;
    let features_key =
        StateKey::resource(&AccountAddress::ONE, &"0x1::features::Features".parse()?)?;
    let (value, _) = read_witness::lookup(parent, root, features_key)?;
    let features: Features = bcs::from_bytes(value.context("missing features")?.bytes())?;
    ensure!(
        features.is_enabled(FeatureFlag::OPERATIONS_DEFAULT_TO_FA_APT_STORE),
        "not APT FA store path"
    );
    let address = primary_apt_store(tx.sender());
    let (value, proof) = read_witness::lookup(
        parent,
        root,
        StateKey::resource_group(&address, &ObjectGroupResource::struct_tag()),
    )?;
    let group: ObjectGroupResource =
        bcs::from_bytes(value.context("missing fixture group")?.bytes())?;
    let store: FungibleStoreResource = bcs::from_bytes(
        group
            .group
            .get(&FungibleStoreResource::struct_tag())
            .context("missing fixture store")?,
    )?;
    let concurrent = group
        .group
        .contains_key(&ConcurrentFungibleBalanceResource::struct_tag());
    ensure!(!concurrent, "expected plain balance fixture");
    println!(
        "primary_store={address} balance={} max_fee={} concurrent={concurrent} group_depth={}",
        store.balance(),
        tx.gas_unit_price()
            .checked_mul(tx.max_gas_amount())
            .context("overflow")?,
        read_witness::hashes(&proof).len()
    );
    let TransactionPayload::Script(script) = tx.payload() else {
        bail!("expected script")
    };
    let high_fee = Account::new_genesis_account(AccountAddress::from_hex_literal("0xa11ce")?)
        .transaction()
        .sequence_number(4)
        .chain_id(tx.chain_id())
        .gas_unit_price(2_000)
        .max_gas_amount(tx.max_gas_amount())
        .script(script.clone())
        .sign();
    high_fee.verify_signature()?;
    fs::File::create_new(high_fee_output)?.write_all(&bcs::to_bytes(&high_fee)?)?;
    Ok(())
}
