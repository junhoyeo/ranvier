use crate::StateReadWitness;
use crate::{access_path_key, hash, verify_root, verify_value, Hash};
use move_core_types::{account_address::AccountAddress, language_storage::StructTag};

/// The caller selects a *logical* resource or table row, never a host-supplied key hash.
pub enum ReadKey<'a> {
    Resource(&'a AccountAddress, &'a StructTag),
    ResourceGroup(&'a AccountAddress, &'a StructTag),
    TableItem(&'a AccountAddress, &'a [u8]),
}

pub(crate) fn resource_key(owner: &AccountAddress, tag: &StructTag) -> Result<Hash, &'static str> {
    let path = bcs::to_bytes(&(1u8, tag)).map_err(|_| "invalid resource tag")?;
    access_path_key(owner, path)
}

/// Ok(None) requires an authenticated negative lookup; missing or invalid witnesses are errors.
pub fn verify_state_read<'a>(
    root: &Hash,
    requested: ReadKey<'_>,
    witness: Option<&'a StateReadWitness>,
) -> Result<Option<&'a [u8]>, &'static str> {
    let witness = witness.ok_or("missing state read witness")?;
    let key = match requested {
        ReadKey::Resource(owner, tag) => resource_key(owner, tag)?,
        ReadKey::ResourceGroup(owner, tag) => {
            let path = bcs::to_bytes(&(2u8, tag)).map_err(|_| "invalid group tag")?;
            access_path_key(owner, path)?
        }
        // Aptos physical table keys have no length prefix on the already-encoded row key.
        ReadKey::TableItem(handle, row) => hash(b"APTOS::StateKey", &[&[1], handle.as_ref(), row]),
    };
    match witness {
        StateReadWitness::Present(value, siblings) => {
            verify_value(root, key, value, siblings).map(Some)
        }
        StateReadWitness::Absent(leaf, siblings) => {
            let node = match leaf {
                None => *b"SPARSE_MERKLE_PLACEHOLDER_HASH\0\0",
                Some((neighbor, value_hash)) => {
                    if neighbor == &key {
                        return Err("requested key is present");
                    }
                    // Both keys must fall in the same compressed subtree at proof depth.
                    let same_bytes = key
                        .iter()
                        .zip(neighbor)
                        .map(|(a, b)| a ^ b)
                        .take_while(|x| *x == 0)
                        .count();
                    let shared_bits = same_bytes * 8
                        + (key[same_bytes] ^ neighbor[same_bytes]).leading_zeros() as usize;
                    if shared_bits < siblings.len() {
                        return Err("neighbor outside requested subtree");
                    }
                    hash(b"APTOS::SparseMerkleLeafNode", &[neighbor, value_hash])
                }
            };
            verify_root(root, key, node, siblings)?;
            Ok(None)
        }
    }
}
