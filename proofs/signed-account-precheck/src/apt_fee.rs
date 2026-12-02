//! Fee coverage for the legacy, single-payer, plain APT store path only.
use crate::{precheck_signed_script, PrecheckedScript};
use move_core_types::{account_address::AccountAddress, language_storage::StructTag};
use ranvier_authenticated_module_read::{
    verify_state_read, ReadKey, StateReadWitness, VerifiedObjectGroup,
};
use sha3::{Digest, Sha3_256};

pub fn primary_apt_store(sender: &AccountAddress) -> AccountAddress {
    let bytes: [u8; 32] = Sha3_256::new()
        .chain(sender.as_ref())
        .chain(AccountAddress::TEN.as_ref())
        .chain([0xfc])
        .finalize()
        .into();
    AccountAddress::new(bytes)
}

pub struct CoveredAptFee {
    pub store: VerifiedObjectGroup,
    pub balance: u64,
    pub maximum_fee: u64,
}

// The legacy prologue selects aptos_account::is_fungible_balance_at_least only
// when 0x1::features has OPERATIONS_DEFAULT_TO_FA_APT_STORE (65) enabled.
fn fa_enabled(bytes: &[u8]) -> Result<bool, &'static str> {
    let bits: &[u8] = bcs::from_bytes(bytes).map_err(|_| "invalid Features BCS")?;
    const FLAG: usize = 65;
    Ok(bits
        .get(FLAG / 8)
        .is_some_and(|byte| byte & (1 << (FLAG % 8)) != 0))
}

fn plain_balance(store: Option<&[u8]>, concurrent: Option<&[u8]>) -> Result<u64, &'static str> {
    let Some(bytes) = store else { return Ok(0) };
    let (_metadata, balance, _frozen): (AccountAddress, u64, bool) =
        bcs::from_bytes(bytes).map_err(|_| "invalid FungibleStore BCS")?;
    if balance == 0 && concurrent.is_some() {
        return Err("concurrent aggregator balance is unsupported");
    }
    Ok(balance)
}

/// Check the signed sender, maximum fee, feature and primary store against one
/// root. No public constructor or caller-supplied address is used as authority.
pub fn check_signed_apt_fee(
    root: &[u8; 32],
    signed_bcs: &[u8],
    account_bcs: &[u8],
    features: &StateReadWitness,
    group: &StateReadWitness,
) -> Result<CoveredAptFee, &'static str> {
    let txn = precheck_signed_script(root, signed_bcs, account_bcs)?;
    check_apt_fee(&txn, features, group)
}

/// Reuse an opaque signed/account precheck; the parent and sender cannot be supplied separately.
pub fn check_apt_fee(
    txn: &PrecheckedScript,
    features: &StateReadWitness,
    group: &StateReadWitness,
) -> Result<CoveredAptFee, &'static str> {
    let root = &txn.parent_root;
    let feature_tag = "0x1::features::Features"
        .parse()
        .expect("fixed Features tag");
    let bits = verify_state_read(
        root,
        ReadKey::Resource(&AccountAddress::ONE, &feature_tag),
        Some(features),
    )?
    .ok_or("Features absent; legacy balance path unsupported")?;
    if !fa_enabled(bits)? {
        return Err("legacy coin balance path unsupported");
    }
    let maximum_fee = txn
        .gas_unit_price
        .checked_mul(txn.max_gas_amount)
        .ok_or("maximum fee overflow")?;
    let address = primary_apt_store(&txn.sender);
    let store = VerifiedObjectGroup::read(root, address, group)?;
    let tag: StructTag = "0x1::fungible_asset::FungibleStore"
        .parse()
        .expect("fixed store tag");
    let concurrent = "0x1::fungible_asset::ConcurrentFungibleBalance"
        .parse()
        .expect("fixed concurrent balance tag");
    let balance = plain_balance(
        store.member(&address, &tag)?,
        store.member(&address, &concurrent)?,
    )?;
    if balance < maximum_fee {
        return Err("insufficient APT for maximum fee");
    }
    Ok(CoveredAptFee {
        store,
        balance,
        maximum_fee,
    })
}

#[cfg(test)]
mod tests;
