// SPDX-License-Identifier: AGPL-3.0-or-later
use anyhow::Result;
use aptos_crypto::hash::SPARSE_MERKLE_PLACEHOLDER_HASH;
use aptos_types::{on_chain_config::CurrentTimeMicroseconds,
    proof::SparseMerkleProofExt,
    state_store::{state_key::StateKey, state_value::{StateValue, StateValueMetadata}, TStateView},
    transaction::TransactionOutput, write_set::{WriteOp, WriteSetMut}};
use move_core_types::{account_address::AccountAddress, ident_str};
use ranvier_aptos_executor::authenticated_state::{VersionedOverlay, WitnessRow, WitnessState};

fn out(writes: Vec<(StateKey, WriteOp)>) -> Result<TransactionOutput> {
    Ok(TransactionOutput::new_success_with_write_set(WriteSetMut::new(writes).freeze()?))
}
fn key(name: &str) -> StateKey {
    StateKey::module(&AccountAddress::ONE, move_core_types::identifier::Identifier::new(name).unwrap().as_ident_str())
}
fn absent_witness(key: StateKey, version: u64) -> Result<WitnessState> {
    let row = WitnessRow { key, value: None, proof: SparseMerkleProofExt::new(None, vec![]), internal_children: vec![] };
    WitnessState::new(*SPARSE_MERKLE_PLACEHOLDER_HASH, version, &bcs::to_bytes(&vec![row])?)
}
#[test]
fn proven_absence_is_not_a_missing_opening_and_apply_is_atomic() -> Result<()> {
    let known = key("a");
    let unknown = key("b");
    let state = absent_witness(known.clone(), 0)?;
    assert!(VersionedOverlay::new(&state, 1).is_err());
    let mut overlay = VersionedOverlay::new(&state, 0)?;
    let changes = out(vec![(known.clone(), WriteOp::legacy_creation(vec![1].into())),
        (unknown, WriteOp::legacy_creation(vec![2].into()))])?;
    assert!(overlay.apply(&changes).is_err());
    assert_eq!(overlay.version(), 0);
    assert_eq!(overlay.get_state_value(&known)?, None);
    Ok(())
}
#[test]
fn sequential_operations_preserve_metadata_and_version() -> Result<()> {
    let known = key("a");
    let state = absent_witness(known.clone(), 0)?;
    let mut overlay = VersionedOverlay::new(&state, 0)?;
    let metadata = StateValueMetadata::new(11, 22, &CurrentTimeMicroseconds { microseconds: 33 });
    let value = StateValue::new_with_metadata(vec![7].into(), metadata.clone());
    overlay.apply(&out(vec![(known.clone(), WriteOp::creation(vec![7].into(), metadata))])?)?;
    assert_eq!(overlay.version(), 1);
    assert_eq!(overlay.next_version(), 2);
    assert_eq!(overlay.get_state_value(&known)?, Some(value));
    assert!(overlay.apply(&out(vec![(known.clone(), WriteOp::legacy_creation(vec![9].into()))])?).is_err());
    assert_eq!(overlay.version(), 1);
    overlay.apply(&out(vec![(known.clone(), WriteOp::legacy_modification(vec![8].into()))])?)?;
    overlay.apply(&out(vec![(known.clone(), WriteOp::legacy_deletion())])?)?;
    assert_eq!(overlay.version(), 3);
    assert_eq!(overlay.get_state_value(&known)?, None);
    state.ensure_no_extra()?;
    Ok(())
}
#[test]
fn unchanged_values_are_retagged_with_diagnostic_current_version() -> Result<()> {
    use aptos_crypto::hash::CryptoHash;
    use aptos_types::proof::SparseMerkleLeafNode;
    let known = key("a");
    let value = StateValue::new_legacy(vec![7].into());
    let leaf = SparseMerkleLeafNode::new(known.hash(), value.hash());
    let row = WitnessRow { key: known.clone(), value: Some(value.clone()),
        proof: SparseMerkleProofExt::new(Some(leaf), vec![]), internal_children: vec![] };
    let state = WitnessState::new(leaf.hash(), 0, &bcs::to_bytes(&vec![row])?)?;
    let mut overlay = VersionedOverlay::new(&state, 0)?;
    overlay.apply(&out(vec![])?)?;
    let (version, observed) = overlay.get_state_slot(&known)?.into_state_value_and_version_opt().unwrap();
    assert_eq!(version, 1);
    assert_eq!(observed, value);
    Ok(())
}
#[test]
fn version_overflow_is_rejected_without_mutation() -> Result<()> {
    let known = StateKey::module(&AccountAddress::ONE, ident_str!("a"));
    let state = absent_witness(known.clone(), u64::MAX - 1)?;
    let mut overlay = VersionedOverlay::new(&state, u64::MAX - 1)?;
    assert!(overlay.apply(&out(vec![(known.clone(), WriteOp::legacy_creation(vec![1].into()))])?).is_err());
    assert_eq!(overlay.version(), u64::MAX - 1);
    assert_eq!(overlay.get_state_value(&known)?, None);
    Ok(())
}
