use crate::{verify_state_read, ReadKey, StateReadWitness};
use move_core_types::{account_address::AccountAddress, language_storage::StructTag};
use std::collections::BTreeMap;

/// Complete, canonical BCS group map opened at the caller's independently derived StateKey.
pub struct VerifiedResourceGroup {
    members: BTreeMap<StructTag, Vec<u8>>,
    blob_len: usize,
}
impl VerifiedResourceGroup {
    pub fn read(
        root: &[u8; 32],
        owner: &AccountAddress,
        group_tag: &StructTag,
        witness: Option<&StateReadWitness>,
    ) -> Result<Self, &'static str> {
        match verify_state_read(root, ReadKey::ResourceGroup(owner, group_tag), witness)? {
            None => Ok(Self {
                members: BTreeMap::new(),
                blob_len: 0,
            }),
            Some(bytes) => {
                let members = bcs::from_bytes(bytes).map_err(|_| "invalid resource group BCS")?;
                if bcs::to_bytes(&members).map_err(|_| "invalid group map")? != bytes {
                    return Err("noncanonical group map");
                }
                Ok(Self {
                    members,
                    blob_len: bytes.len(),
                })
            }
        }
    }
    pub fn member(&self, tag: &StructTag) -> Option<&[u8]> {
        self.members.get(tag).map(Vec::as_slice)
    }
    pub fn blob_len(&self) -> usize {
        self.blob_len
    }
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

/// A read-only view of an authenticated 0x1::object::ObjectGroup at one address.
/// The VM caller must route only resources whose defining module places them in this group.
pub struct VerifiedObjectGroup {
    address: AccountAddress,
    group: VerifiedResourceGroup,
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
        let group = VerifiedResourceGroup::read(root, &address, &tag, Some(witness))?;
        Ok(Self { address, group })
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
        Ok(self.group.member(member))
    }
}
