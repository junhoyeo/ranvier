use anyhow::Result;
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_types::{
    proof::{
        definition::NodeInProof, SparseMerkleInternalNode, SparseMerkleLeafNode,
        SparseMerkleProofExt,
    },
    state_store::{state_key::StateKey, state_value::StateValue, TStateView},
};
use move_core_types::{account_address::AccountAddress, ident_str};
use ranvier_aptos_executor::authenticated_state::{WitnessRow, WitnessState};

#[test]
fn verified_rows_fail_closed_on_missing_and_tampering() -> Result<()> {
    let key = StateKey::module(&AccountAddress::ONE, ident_str!("coin"));
    let missing = StateKey::module(&AccountAddress::ONE, ident_str!("account"));
    let value = StateValue::new_legacy(vec![1, 2, 3].into());
    let leaf = SparseMerkleLeafNode::new(key.hash(), value.hash());
    let root = leaf.hash();
    let row = WitnessRow {
        key: key.clone(),
        value: Some(value.clone()),
        proof: SparseMerkleProofExt::new(Some(leaf), vec![]),
        internal_children: vec![],
    };
    let bytes = bcs::to_bytes(&vec![row.clone()])?;
    let state = WitnessState::new(root, 0, &bytes)?;
    assert_eq!(state.get_state_value(&key)?, Some(value));
    state.ensure_no_extra()?;
    assert!(state.get_state_value(&missing).is_err());
    assert!(state.ensure_no_extra().is_err());
    assert!(WitnessState::new(HashValue::zero(), 0, &bytes).is_err());
    assert!(WitnessState::new(root, 0, &bcs::to_bytes(&vec![row.clone(), row])?).is_err());
    Ok(())
}

#[test]
fn opaque_leaf_cannot_masquerade_as_internal() -> Result<()> {
    let key = StateKey::module(&AccountAddress::ONE, ident_str!("coin"));
    let value = StateValue::new_legacy(vec![1].into());
    let leaf = SparseMerkleLeafNode::new(key.hash(), value.hash());
    let sibling_key = (0u64..)
        .map(|n| HashValue::sha3_256_of(&n.to_be_bytes()))
        .find(|other| other.bit(0) != key.hash().bit(0))
        .unwrap();
    let sibling = SparseMerkleLeafNode::new(sibling_key, HashValue::sha3_256_of(b"value"));
    let root = if key.hash().bit(0) {
        SparseMerkleInternalNode::new(sibling.hash(), leaf.hash()).hash()
    } else {
        SparseMerkleInternalNode::new(leaf.hash(), sibling.hash()).hash()
    };
    let row = WitnessRow {
        key: key.clone(),
        value: Some(value),
        proof: SparseMerkleProofExt::new(Some(leaf), vec![NodeInProof::Leaf(sibling)]),
        internal_children: vec![None],
    };
    let state = WitnessState::new(root, 0, &bcs::to_bytes(&vec![row.clone()])?)?;
    let writes = aptos_types::write_set::WriteSetMut::new(vec![(
        key,
        aptos_types::write_set::WriteOp::legacy_deletion(),
    )])
    .freeze()?;
    let output = aptos_types::transaction::TransactionOutput::new_success_with_write_set(writes);
    assert_eq!(state.root_after(&output)?, sibling.hash());
    state.ensure_no_extra()?;
    let mut altered = row;
    altered.proof = SparseMerkleProofExt::new(Some(leaf), vec![NodeInProof::Other(sibling.hash())]);
    // Same sibling hash and proof root, but no authenticated internal preimage.
    altered
        .proof
        .verify(root, altered.key.hash(), altered.value.as_ref())?;
    assert!(WitnessState::new(root, 0, &bcs::to_bytes(&vec![altered])?).is_err());
    Ok(())
}
