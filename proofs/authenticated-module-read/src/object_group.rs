use crate::{verify_state_read, ReadKey, StateReadWitness};
use move_core_types::{account_address::AccountAddress, language_storage::StructTag};
use std::collections::BTreeMap;

/// A read-only view of an authenticated 0x1::object::ObjectGroup at one address.
/// The VM caller must route only resources whose defining module places them in this group.
pub struct VerifiedObjectGroup {
    address: AccountAddress,
    members: BTreeMap<StructTag, Vec<u8>>,
}

impl VerifiedObjectGroup {
    pub fn read(
        root: &[u8; 32],
        address: AccountAddress,
        witness: &StateReadWitness,
    ) -> Result<Self, &'static str> {
        let tag = "0x1::object::ObjectGroup"
            .parse()
            .expect("fixed ObjectGroup tag");
        let members =
            match verify_state_read(root, ReadKey::ResourceGroup(&address, &tag), Some(witness))? {
                Some(b) => bcs::from_bytes(b).map_err(|_| "invalid ObjectGroup BCS")?,
                None => BTreeMap::new(),
            };
        Ok(Self { address, members })
    }

    pub fn address(&self) -> AccountAddress {
        self.address
    }

    pub fn member(
        &self,
        address: &AccountAddress,
        member: &StructTag,
    ) -> Result<Option<&[u8]>, &'static str> {
        if *address != self.address {
            return Err("unproved ObjectGroup address");
        }
        Ok(self.members.get(member).map(Vec::as_slice))
    }
}
