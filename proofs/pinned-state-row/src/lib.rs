// SPDX-License-Identifier: AGPL-3.0-only
//! Root-bound native-persistence reads. This does not produce or apply a delta.
extern crate self as aptos_crypto;
pub use move_core_types::account_address;
pub use once_cell as _once_cell;
pub use serde_name as _serde_name;
#[path = "upstream/hash.rs"]
pub mod hash;
pub use hash::HashValue;
#[path = "upstream/access_path.rs"]
pub mod access_path;
#[path = "upstream/timestamp.rs"]
pub mod on_chain_config;
#[path = "upstream/proof.rs"]
pub mod proof;
pub mod state_store;
pub mod tao_balance;
use anyhow::{ensure, Result};
use hash::CryptoHash;
use proof::SparseMerkleProof;
pub use state_store::{
    state_key::StateKey,
    state_value::{StateValue, StateValueMetadata},
    table::TableHandle,
};

/// Authenticate an expected state key against a root, including non-inclusion.
/// The caller must derive both `root` and `expected` from trusted context.
/// This primitive does not interpret values or authorize exits.
pub fn read_state_value(
    root: &[u8; 32],
    expected: &StateKey,
    witness: &[u8],
) -> Result<Option<StateValue>> {
    let (persisted, proof): (Option<&[u8]>, SparseMerkleProof) = bcs::from_bytes(witness)?;
    let value = persisted.map(bcs::from_bytes::<StateValue>).transpose()?;
    if let (Some(bytes), Some(value)) = (persisted, value.as_ref()) {
        ensure!(bcs::to_bytes(value)? == bytes, "noncanonical state value metadata");
    }
    proof.verify(HashValue::new(*root), expected.hash(), value.as_ref())?;
    Ok(value)
}

/// `expected` comes from the operation being resolved, never from the proof.
/// This inclusion-only API cannot treat a missing witness as an absent row.
pub fn read_table_value(
    root: &[u8; 32],
    expected: &StateKey,
    witness: &[u8],
) -> Result<StateValue> {
    ensure!(
        matches!(
            expected.inner(),
            state_store::state_key::inner::StateKeyInner::TableItem { .. }
        ),
        "expected a table item"
    );
    let (persisted, proof): (&[u8], SparseMerkleProof) = bcs::from_bytes(witness)?;
    let value: StateValue = bcs::from_bytes(persisted)?;
    ensure!(
        bcs::to_bytes(&value)? == persisted,
        "noncanonical state value metadata"
    );
    proof.verify(HashValue::new(*root), expected.hash(), Some(&value))?;
    Ok(value)
}

pub fn record(
    root: &[u8; 32],
    handle: &TableHandle,
    key_bytes: &[u8],
    witness: &[u8],
) -> Result<Vec<u8>> {
    let key = StateKey::table_item(handle, key_bytes);
    let value = read_table_value(root, &key, witness)?;
    Ok(bcs::to_bytes(&(
        b"RVSTBL01",
        root,
        key.encoded(),
        key.hash(),
        value.hash(),
        &value,
    ))?)
}
