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

pub(crate) fn leaves(snapshot: &StateSnapshot) -> Result<Vec<Leaf>> {
    let mut result: Vec<_> = snapshot.iter().map(|(k, v)| (k.hash(), v.hash())).collect();
    result.sort_unstable_by_key(|(k, _)| *k);
    ensure!(
        result.windows(2).all(|p| p[0].0 != p[1].0),
        "duplicate state key hash"
    );
    Ok(result)
}

// A range and depth identify a subtree in this immutable sorted snapshot.
// Hash each subtree at most once across all requested openings.
struct ProofTree {
    leaves: Vec<Leaf>,
    hashes: std::collections::HashMap<(usize, usize, usize), HashValue>,
}
impl ProofTree {
    fn split(&self, start: usize, end: usize, depth: usize) -> usize {
        start + children(&self.leaves[start..end], depth).0.len()
    }
    fn hash(&mut self, start: usize, end: usize, depth: usize) -> HashValue {
        if let Some(hash) = self.hashes.get(&(start, end, depth)) {
            return *hash;
        }
        let hash = match end - start {
            0 => *SPARSE_MERKLE_PLACEHOLDER_HASH,
            1 => {
                let (k, v) = self.leaves[start];
                SparseMerkleLeafNode::new(k, v).hash()
            }
            _ => {
                let mid = self.split(start, end, depth);
                let left = self.hash(start, mid, depth + 1);
                let right = self.hash(mid, end, depth + 1);
                SparseMerkleInternalNode::new(left, right).hash()
            }
        };
        self.hashes.insert((start, end, depth), hash);
        hash
    }
    fn opening(
        &mut self,
        snapshot: &StateSnapshot,
        root: HashValue,
        key: StateKey,
    ) -> Result<WitnessRow> {
        let key_hash = key.hash();
        let (mut start, mut end) = (0, self.leaves.len());
        let mut siblings = Vec::new();
        let mut internal_children = Vec::new();
        while end - start > 1 {
            let depth = siblings.len();
            ensure!(depth < 256, "invalid duplicate key hashes");
            let mid = self.split(start, end, depth);
            let (next, sibling) = if key_hash.bit(depth) {
                ((mid, end), (start, mid))
            } else {
                ((start, mid), (mid, end))
            };
            let (node, sidecar) = match sibling.1 - sibling.0 {
                0 => (NodeInProof::Other(*SPARSE_MERKLE_PLACEHOLDER_HASH), None),
                1 => {
                    let (k, v) = self.leaves[sibling.0];
                    (NodeInProof::Leaf(SparseMerkleLeafNode::new(k, v)), None)
                }
                _ => {
                    let mid = self.split(sibling.0, sibling.1, depth + 1);
                    let left = self.hash(sibling.0, mid, depth + 2);
                    let right = self.hash(mid, sibling.1, depth + 2);
                    (
                        NodeInProof::Other(SparseMerkleInternalNode::new(left, right).hash()),
                        Some((left, right)),
                    )
                }
            };
            siblings.push(node);
            internal_children.push(sidecar);
            (start, end) = next;
        }
        let leaf = (start < end).then(|| {
            let (k, v) = self.leaves[start];
            SparseMerkleLeafNode::new(k, v)
        });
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
}

struct BoundedWriter {
    bytes: Vec<u8>,
    limit: usize,
}
impl std::io::Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "oversized capture",
            ));
        }
        let needed = self.bytes.len() + bytes.len();
        if needed > self.bytes.capacity() {
            let target = needed.next_power_of_two().min(self.limit);
            self.bytes
                .try_reserve_exact(target - self.bytes.len())
                .map_err(|err| std::io::Error::new(std::io::ErrorKind::Other, err))?;
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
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
    use std::io::Write;
    let mut tree = ProofTree {
        leaves: leaves(snapshot)?,
        hashes: Default::default(),
    };
    let mut out = BoundedWriter {
        bytes: Vec::new(),
        limit: limits.max_bytes,
    };
    // BCS sequence length is canonical unsigned LEB128. Rows are then serialized
    // one at a time, so neither a vector of rows nor an oversized output is built.
    let mut count = reads.len();
    loop {
        let low = (count & 0x7f) as u8;
        count >>= 7;
        out.write_all(&[low | if count == 0 { 0 } else { 0x80 }])?;
        if count == 0 {
            break;
        }
    }
    for key in reads {
        let row = tree.opening(snapshot, root, key)?;
        bcs::serialize_into(&mut out, &row)?;
    }
    Ok(out.bytes)
}
