// SPDX-License-Identifier: AGPL-3.0-or-later
//! Native sparse Merkle opening exporter for complete snapshots.
use anyhow::{ensure, Result};
use aptos_crypto::{
    hash::{CryptoHash, SPARSE_MERKLE_PLACEHOLDER_HASH},
    HashValue,
};
use aptos_types::{
    proof::{
        definition::NodeInProof, SparseMerkleInternalNode, SparseMerkleLeafNode,
        SparseMerkleProofExt,
    },
    state_store::state_key::StateKey,
};
use crate::{authenticated_state::WitnessRow, StateSnapshot};
pub(crate) type Leaf = (HashValue, HashValue);
fn children(leaves: &[Leaf], depth: usize) -> (&[Leaf], &[Leaf]) {
    leaves.split_at(leaves.partition_point(|(k, _)| !k.bit(depth)))
}
fn subtree_hash(leaves: &[Leaf], depth: usize) -> HashValue {
    match leaves {
        [] => *SPARSE_MERKLE_PLACEHOLDER_HASH,
        [(k, v)] => SparseMerkleLeafNode::new(*k, *v).hash(),
        _ => {
            let (left, right) = children(leaves, depth);
            SparseMerkleInternalNode::new(
                subtree_hash(left, depth + 1),
                subtree_hash(right, depth + 1),
            )
            .hash()
        }
    }
}
pub(crate) fn leaves(snapshot: &StateSnapshot) -> Result<Vec<Leaf>> {
    let mut result: Vec<_> = snapshot.iter().map(|(k, v)| (k.hash(), v.hash())).collect();
    result.sort_unstable_by_key(|(k, _)| *k);
    ensure!(
        result.windows(2).all(|p| p[0].0 != p[1].0),
        "duplicate state key hash"
    );
    Ok(result)
}
pub(crate) fn opening(
    snapshot: &StateSnapshot,
    leaves: &[Leaf],
    root: HashValue,
    key: StateKey,
) -> Result<WitnessRow> {
    let key_hash = key.hash();
    let mut path = leaves;
    let mut siblings = Vec::new();
    let mut internal_children = Vec::new();
    while path.len() > 1 {
        let depth = siblings.len();
        ensure!(depth < 256, "invalid duplicate key hashes");
        let (left, right) = children(path, depth);
        let (next, sibling) = if key_hash.bit(depth) {
            (right, left)
        } else {
            (left, right)
        };
        let (node, sidecar) = match sibling {
            [] => (NodeInProof::Other(*SPARSE_MERKLE_PLACEHOLDER_HASH), None),
            [(k, v)] => (NodeInProof::Leaf(SparseMerkleLeafNode::new(*k, *v)), None),
            _ => {
                let (l, r) = children(sibling, depth + 1);
                let (lh, rh) = (subtree_hash(l, depth + 2), subtree_hash(r, depth + 2));
                (
                    NodeInProof::Other(SparseMerkleInternalNode::new(lh, rh).hash()),
                    Some((lh, rh)),
                )
            }
        };
        siblings.push(node);
        internal_children.push(sidecar);
        path = next;
    }
    let leaf = path.first().map(|(k, v)| SparseMerkleLeafNode::new(*k, *v));
    let proof = SparseMerkleProofExt::new(leaf, siblings);
    let value = snapshot.get(&key).cloned();
    proof.verify(root, key_hash, value.as_ref())?;
    Ok(WitnessRow {
        key,
        value,
        proof,
        internal_children,
    })
}
