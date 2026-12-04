//! Existing-account sequence transactions: enforce the clock and chain conditions
//! from transaction_validation::prologue_common at the same authenticated root.
use super::{precheck_signed_script, PrecheckedScript};
use move_core_types::{account_address::AccountAddress, language_storage::StructTag};
use ranvier_authenticated_module_read::{verify_state_read, ReadKey, StateReadWitness};
use serde::de::DeserializeOwned;

pub(super) fn config<T: DeserializeOwned>(
    root: &[u8; 32],
    tag: &StructTag,
    bytes: &[u8],
) -> Result<T, &'static str> {
    let proof: StateReadWitness =
        bcs::from_bytes(bytes).map_err(|_| "invalid config witness BCS")?;
    let value = verify_state_read(
        root,
        ReadKey::Resource(&AccountAddress::ONE, tag),
        Some(&proof),
    )?
    .ok_or("required framework resource absent")?;
    bcs::from_bytes(value).map_err(|_| "invalid config resource value")
}

fn check_clock(micros: u64, expiration_secs: u64) -> Result<(), &'static str> {
    // Move compares floor(microseconds / 1_000_000) < expiration seconds.
    if micros / 1_000_000 >= expiration_secs {
        Err("transaction expired")
    } else {
        Ok(())
    }
}

/// Checks selected prologue conditions; does not validate gas, create a signer, or run Move.
pub fn precheck_script_context(
    root: &[u8; 32],
    signed: &[u8],
    account: &[u8],
    chain: &[u8],
    clock: &[u8],
) -> Result<PrecheckedScript, &'static str> {
    let tx = precheck_signed_script(root, signed, account)?;
    let chain_tag = "0x1::chain_id::ChainId".parse().expect("static chain tag");
    let clock_tag = "0x1::timestamp::CurrentTimeMicroseconds"
        .parse()
        .expect("static clock tag");
    let micros: u64 = config(root, &clock_tag, clock)?;
    check_clock(micros, tx.expiration_timestamp_secs)?;
    let id: u8 = config(root, &chain_tag, chain)?;
    if tx.chain_id != id {
        return Err("transaction chain ID mismatch");
    }
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expiration_is_exclusive_at_the_second_boundary() {
        assert!(check_clock(999_999, 1).is_ok());
        assert!(check_clock(1_000_000, 1).is_err());
        assert!(check_clock(1_000_001, 1).is_err());
        assert!(check_clock(u64::MAX, u64::MAX).is_ok());
    }
}
