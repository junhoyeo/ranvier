// Keep the original native's path without pulling the full node dependency graph into SP1.
extern crate self as aptos_types;

mod transaction {
    pub(crate) mod authenticator {
        include!("upstream/address.rs");
    }
}

#[rustfmt::skip]
#[path = "upstream/object.rs"]
pub mod object;

#[cfg(test)]
mod tests {
    use super::transaction::authenticator::AuthenticationKey;
    use move_core_types::account_address::AccountAddress;

    #[test]
    fn matches_full_aptos_object_address_for_signed_fixture() {
        let parse = |s| AccountAddress::from_hex_literal(s).unwrap();
        let sender = parse("0x8fe00e46afcea09f642e0f71c73b7b8a853c49283494ec1401a463dffd463cdb");
        let metadata = parse("0xa");
        for (source, derive_from, expected) in [
            (
                sender,
                metadata,
                "0x346f4b07e2f7c3697c61e2a44443b33dd6e8863c1e7b6d6b6c93bac442b6f3a0",
            ),
            (
                metadata,
                sender,
                "0x50d4f828b9112c20aec146c641096b239c6e872a5855296340c33a7303b4e278",
            ),
        ] {
            assert_eq!(
                AuthenticationKey::object_address_from_object(&source, &derive_from)
                    .account_address(),
                parse(expected)
            );
        }
    }
}
