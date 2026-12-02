use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_scratchpad::SparseMerkleTree;
use aptos_types::{
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::TransactionOutput,
    write_set::TransactionWrite,
};
use std::collections::BTreeMap;

/// All live state values, including Aptos storage metadata. This is a complete
/// in-memory snapshot, not a sparse witness or a production database.
pub type StateSnapshot = BTreeMap<StateKey, StateValue>;

/// Materialize outputs in transaction order against their parent snapshot.
/// Kept aborts include VM fee and sequence writes; do not skip them.
pub fn apply_outputs(state: &mut StateSnapshot, outputs: &[TransactionOutput]) {
    for output in outputs {
        for (key, op) in output.write_set().write_op_iter() {
            match op.as_state_value() {
                Some(value) => {
                    state.insert(key.clone(), value);
                }
                None => {
                    state.remove(key);
                }
            }
        }
    }
}

/// Aptos sparse Merkle root over a complete snapshot. Upstream `CryptoHash`
/// includes each value's persisted metadata. A partial snapshot is not valid.
pub fn state_commitment(snapshot: &StateSnapshot) -> anyhow::Result<HashValue> {
    let leaves = snapshot
        .iter()
        .map(|(key, value)| (key.hash(), Some(value.hash())))
        .collect::<Vec<_>>();
    let empty = SparseMerkleTree::new_empty();
    // No persistent proofs are needed: populate every leaf from the empty tree.
    Ok(empty
        .freeze(&empty)
        .batch_update(leaves.iter(), &())?
        .root_hash())
}
