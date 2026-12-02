//! Inclusion-only reads of Aptos modules and account resources at a caller-selected root.
mod account;
pub use account::{verify_account_read, AccountAuthorization};
use move_core_types::{account_address::AccountAddress, language_storage::ModuleId};
use serde::Deserialize;
use sha3::{Digest, Sha3_256};

/// PersistedStateValue and PersistedStateValueMetadata layouts at the Aptos pin.
#[derive(Deserialize)]
enum StateValue<'a> {
    V0(&'a [u8]),
    WithMetadata(&'a [u8], Metadata),
}
#[derive(Deserialize)]
enum Metadata {
    V0 {
        _deposit: u64,
        _creation_time_usecs: u64,
    },
    V1 {
        _slot_deposit: u64,
        bytes_deposit: u64,
        _creation_time_usecs: u64,
    },
}

type Hash = [u8; 32];
fn hash(domain: &[u8], parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha3_256::new();
    hasher.update(Sha3_256::digest(domain));
    for bytes in parts {
        hasher.update(bytes);
    }
    hasher.finalize().into()
}

fn access_path_key(address: &AccountAddress, path: Vec<u8>) -> Result<Hash, &'static str> {
    let encoded = bcs::to_bytes(&(0u8, address, path)).map_err(|_| "invalid access path")?;
    Ok(hash(b"APTOS::StateKey", &[&encoded]))
}

/// Return module bytes only if the entire persisted value, including its metadata,
/// is in the given parent's compressed sparse Merkle tree. Siblings run root to leaf.
/// No key or value hash supplied by the witness is trusted.
pub fn verify_module_read<'a>(
    parent_root: &Hash,
    id: &ModuleId,
    persisted_value: &'a [u8],
    siblings: &[Hash],
) -> Result<&'a [u8], &'static str> {
    let path = bcs::to_bytes(&(0u8, id)).map_err(|_| "invalid module id")?;
    let key = access_path_key(id.address(), path)?;
    verify_value(parent_root, key, persisted_value, siblings)
}

/// Open an inclusion proof for a direct resource (not a resource-group member).
/// Both the storage address and the resource type must come from the caller, not the proof.
pub fn verify_resource_inclusion<'a>(
    parent_root: &Hash,
    address: &AccountAddress,
    tag: &move_core_types::language_storage::StructTag,
    persisted_value: &'a [u8],
    siblings: &[Hash],
) -> Result<&'a [u8], &'static str> {
    let path = bcs::to_bytes(&(1u8, tag)).map_err(|_| "invalid resource tag")?;
    verify_value(
        parent_root,
        access_path_key(address, path)?,
        persisted_value,
        siblings,
    )
}

fn verify_value<'a>(
    parent_root: &Hash,
    key: Hash,
    persisted_value: &'a [u8],
    siblings: &[Hash],
) -> Result<&'a [u8], &'static str> {
    if siblings.len() > 256 {
        return Err("too many siblings");
    }
    let value = hash(b"APTOS::StateValue", &[persisted_value]);
    let mut node = hash(b"APTOS::SparseMerkleLeafNode", &[&key, &value]);
    for (depth, sibling) in siblings.iter().enumerate().rev() {
        let bit = key[depth / 8] & (0x80 >> (depth % 8));
        let (left, right) = if bit == 0 {
            (&node, sibling)
        } else {
            (sibling, &node)
        };
        node = hash(b"APTOS::SparseMerkleInternal", &[left, right]);
    }
    if node != *parent_root {
        return Err("state inclusion root mismatch");
    }
    match bcs::from_bytes(persisted_value).map_err(|_| "invalid persisted StateValue BCS")? {
        // Aptos normalizes V1 with zero byte deposit to V0 before hashing.
        StateValue::WithMetadata(
            _,
            Metadata::V1 {
                bytes_deposit: 0, ..
            },
        ) => Err("noncanonical StateValue metadata"),
        StateValue::V0(data) | StateValue::WithMetadata(data, _) => Ok(data),
    }
}

#[cfg(test)]
#[path = "../fixture/mod.rs"]
mod fixture;
#[cfg(test)]
mod tests {
    use super::*;
    type Witness<'a> = (&'a [u8], Vec<Hash>);
    const WITNESS: &[u8] = include_bytes!("../fixture/payment-vault-read.bcs");

    #[test]
    fn native_payment_module() {
        let (v, siblings): Witness = bcs::from_bytes(WITNESS).unwrap();
        let bytes =
            verify_module_read(&fixture::ROOT, &fixture::module_id(), v, &siblings).unwrap();
        assert_eq!(
            format!("{:x}", Sha3_256::digest(bytes)),
            "a86fa4ce207070ba114100ec552ecfa5d0676e82dd53dc16d6d6aba2e04d20ea"
        );
    }

    #[test]
    fn claimed_context_and_entire_value_must_match() {
        let id = fixture::module_id();
        let (v, mut siblings): Witness = bcs::from_bytes(WITNESS).unwrap();
        assert!(verify_module_read(&[0; 32], &id, v, &siblings).is_err());
        for wrong in ["0x1::payment_vault", "0xa11ce::coin"] {
            assert!(
                verify_module_read(&fixture::ROOT, &wrong.parse().unwrap(), v, &siblings).is_err()
            );
        }
        // The first byte of module data and the final metadata byte are both covered.
        for index in [3, v.len() - 1] {
            let mut changed = v.to_vec();
            changed[index] ^= 1;
            assert!(verify_module_read(&fixture::ROOT, &id, &changed, &siblings).is_err());
        }
        siblings.reverse();
        assert!(verify_module_read(&fixture::ROOT, &id, v, &siblings).is_err());
        assert!(verify_module_read(&fixture::ROOT, &id, v, &[[0; 32]; 257]).is_err());
    }
}
