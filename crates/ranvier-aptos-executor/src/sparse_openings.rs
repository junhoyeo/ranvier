// SPDX-License-Identifier: AGPL-3.0-or-later
//! Native sparse Merkle opening exporter for complete snapshots.
use crate::{authenticated_state::WitnessRow, StateSnapshot};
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

use aptos_types::{
    state_store::{
        errors::StateViewError, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::TransactionOutput,
};
use std::{collections::BTreeSet, sync::Mutex};

/// Records accesses to the exact base view used by execution, including misses.
pub struct RecordingView<'a, V> {
    inner: &'a V,
    reads: Mutex<BTreeSet<StateKey>>,
}

impl<'a, V> RecordingView<'a, V> {
    pub fn new(inner: &'a V) -> Self {
        Self {
            inner,
            reads: Mutex::new(BTreeSet::new()),
        }
    }

    pub fn accessed_keys(&self) -> Result<BTreeSet<StateKey>> {
        Ok(self
            .reads
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned read set"))?
            .clone())
    }
}

impl<V: TStateView<Key = StateKey>> TStateView for RecordingView<'_, V> {
    type Key = StateKey;

    fn next_version(&self) -> u64 {
        self.inner.next_version()
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        self.inner.get_usage()
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        self.reads
            .lock()
            .map_err(|_| StateViewError::Other("poisoned read set".into()))?
            .insert(key.clone());
        self.inner.get_state_slot(key)
    }
}

/// Limits supplied by the execution policy, bounded by the current decoder.
#[derive(Clone, Copy)]
pub struct CaptureLimits {
    pub max_rows: usize,
    pub max_bytes: usize,
}

/// Export canonical openings for all traced reads and old values of all writes.
/// The caller must ensure `reads` came from executing against this exact snapshot.
pub fn export(
    snapshot: &StateSnapshot,
    root: HashValue,
    mut reads: BTreeSet<StateKey>,
    outputs: &[TransactionOutput],
    limits: CaptureLimits,
) -> Result<Vec<u8>> {
    ensure!(
        limits.max_rows > 0
            && limits.max_rows <= crate::authenticated_state::MAX_WITNESS_ROWS
            && limits.max_bytes > 0
            && limits.max_bytes <= crate::authenticated_state::MAX_WITNESS_BYTES,
        "invalid capture limits"
    );
    ensure!(
        crate::state_commitment(snapshot)? == root,
        "snapshot root mismatch"
    );
    for output in outputs {
        reads.extend(
            output
                .write_set()
                .write_op_iter()
                .map(|(key, _)| key.clone()),
        );
    }
    ensure!(
        !reads.is_empty() && reads.len() <= limits.max_rows,
        "invalid capture row count"
    );
    let sorted = leaves(snapshot)?;
    let rows = reads
        .into_iter()
        .map(|key| opening(snapshot, &sorted, root, key))
        .collect::<Result<Vec<_>>>()?;
    let bytes = bcs::to_bytes(&rows)?;
    ensure!(bytes.len() <= limits.max_bytes, "oversized capture");
    Ok(bytes)
}
