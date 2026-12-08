// SPDX-License-Identifier: AGPL-3.0-only
//! Native cross-check of a neighbor absence derived from a real exported proof.
use ranvier_pinned_state_row::{
    hash::CryptoHash, proof::SparseMerkleProof, HashValue, StateKey, StateValue, TableHandle,
};

#[test]
fn real_snapshot_neighbor_absence() {
    let root = HashValue::from_slice(include_bytes!("../fixture/before.root")).unwrap();
    let (value, proof): (&[u8], SparseMerkleProof) =
        bcs::from_bytes(include_bytes!("../fixture/before.witness")).unwrap();
    let handle: TableHandle = bcs::from_bytes(include_bytes!("../fixture/handle.bcs")).unwrap();
    let mut key = include_bytes!("../fixture/key.bin").to_vec();
    let present = StateKey::table_item(&handle, &key);
    let value: StateValue = bcs::from_bytes(value).unwrap();
    proof.verify(root, present.hash(), Some(&value)).unwrap();
    key.extend_from_slice(&0x7eadu32.to_le_bytes());
    let absent = StateKey::table_item(&handle, &key);
    assert_ne!(present.hash(), absent.hash());
    proof
        .verify::<StateValue>(root, absent.hash(), None)
        .unwrap();
    assert!(proof
        .verify::<StateValue>(root, present.hash(), None)
        .is_err());
}
