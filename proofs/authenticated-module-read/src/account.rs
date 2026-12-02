use crate::{access_path_key, verify_value, Hash};
use move_core_types::{account_address::AccountAddress, ident_str, language_storage::StructTag};
use serde::Deserialize;

#[derive(Debug, PartialEq, Eq)]
pub struct AccountAuthorization {
    pub authentication_key: [u8; 32],
    pub sequence_number: u64,
}

// Full BCS layout of the pinned aptos_types::account_config::AccountResource.
// EventHandle is (count, EventKey { creation_number, account_address }).
#[derive(Deserialize)]
struct AccountResource<'a> {
    authentication_key: &'a [u8],
    sequence_number: u64,
    _guid_creation_num: u64,
    _coin_register_events: (u64, u64, AccountAddress),
    _key_rotation_events: (u64, u64, AccountAddress),
    _rotation_capability_offer: Option<AccountAddress>,
    _signer_capability_offer: Option<AccountAddress>,
}

/// Open only `0x1::account::Account` at the requested sender address. The
/// caller checks the returned key and sequence against the authenticated transaction.
/// No stateless-account fallback and no assumption that address == authentication key.
pub fn verify_account_read(
    parent_root: &Hash,
    sender: &AccountAddress,
    persisted_value: &[u8],
    siblings: &[Hash],
) -> Result<AccountAuthorization, &'static str> {
    let tag = StructTag {
        address: AccountAddress::ONE,
        module: ident_str!("account").to_owned(),
        name: ident_str!("Account").to_owned(),
        type_args: vec![],
    };
    // AccessPath.path = BCS(Path::Resource(tag)), discriminant 1.
    let path = bcs::to_bytes(&(1u8, tag)).map_err(|_| "invalid resource tag")?;
    let value = verify_value(
        parent_root,
        access_path_key(sender, path)?,
        persisted_value,
        siblings,
    )?;
    let account: AccountResource =
        bcs::from_bytes(value).map_err(|_| "invalid Account resource BCS")?;
    Ok(AccountAuthorization {
        authentication_key: account
            .authentication_key
            .try_into()
            .map_err(|_| "not a 32-byte authentication key")?,
        sequence_number: account.sequence_number,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::ROOT;

    const WITNESS: &[u8] = include_bytes!("../fixture/account-read.bcs");
    const SENDER: &str = "0x8fe00e46afcea09f642e0f71c73b7b8a853c49283494ec1401a463dffd463cdb";

    #[test]
    fn native_account_fields() {
        let (value, siblings): (&[u8], Vec<Hash>) = bcs::from_bytes(WITNESS).unwrap();
        let account =
            verify_account_read(&ROOT, &SENDER.parse().unwrap(), value, &siblings).unwrap();
        // Independently read with native Aptos AccountResource, not derived by this verifier.
        assert_eq!(
            account.authentication_key,
            [
                0x8f, 0xe0, 0x0e, 0x46, 0xaf, 0xce, 0xa0, 0x9f, 0x64, 0x2e, 0x0f, 0x71, 0xc7, 0x3b,
                0x7b, 0x8a, 0x85, 0x3c, 0x49, 0x28, 0x34, 0x94, 0xec, 0x14, 0x01, 0xa4, 0x63, 0xdf,
                0xfd, 0x46, 0x3c, 0xdb
            ]
        );
        assert_eq!(account.sequence_number, 1);
    }

    #[test]
    fn account_belongs_to_the_requested_root_address_and_path() {
        let sender = SENDER.parse().unwrap();
        let (value, siblings): (&[u8], Vec<Hash>) = bcs::from_bytes(WITNESS).unwrap();
        assert!(verify_account_read(&ROOT, &AccountAddress::ONE, value, &siblings).is_err());
        assert!(verify_account_read(&[0; 32], &sender, value, &siblings).is_err());
        let mut changed = value.to_vec();
        changed[4] ^= 1; // authentication key inside the native payload
        assert!(verify_account_read(&ROOT, &sender, &changed, &siblings).is_err());
        // A valid module inclusion witness is not a resource read.
        let (module, path): (&[u8], Vec<Hash>) =
            bcs::from_bytes(include_bytes!("../fixture/payment-vault-read.bcs")).unwrap();
        assert!(verify_account_read(&ROOT, &"0xa11ce".parse().unwrap(), module, &path).is_err());
    }
}
