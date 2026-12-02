//! Export an inclusion witness from a canonical native parent, checked by Aptos.
use anyhow::{ensure, Context, Result};
use aptos_crypto::{
    hash::{CryptoHash, SPARSE_MERKLE_PLACEHOLDER_HASH},
    HashValue,
};
use aptos_types::{
    proof::{SparseMerkleInternalNode, SparseMerkleLeafNode, SparseMerkleProof},
    state_store::{state_key::StateKey, state_value::StateValue},
};
use ranvier_aptos_executor::wire::decode_snapshot;
use std::fs;

type Leaf = (HashValue, HashValue);

fn children(leaves: &[Leaf], depth: usize) -> (&[Leaf], &[Leaf]) {
    leaves.split_at(leaves.partition_point(|(k, _)| !k.bit(depth)))
}

fn subtree_hash(leaves: &[Leaf], depth: usize) -> HashValue {
    match leaves {
        [] => *SPARSE_MERKLE_PLACEHOLDER_HASH,
        [(k, v)] => SparseMerkleLeafNode::new(*k, *v).hash(),
        _ => {
            let (l, r) = children(leaves, depth);
            SparseMerkleInternalNode::new(subtree_hash(l, depth + 1), subtree_hash(r, depth + 1))
                .hash()
        }
    }
}

pub fn make(parent: &str, expected_root: &str, wanted: StateKey) -> Result<(StateValue, Vec<u8>)> {
    let rows = decode_snapshot(&fs::read(parent)?)?;
    ensure!(
        rows.root == *expected_root,
        "native parent root differs from supplied root"
    );
    let root = HashValue::from_hex(expected_root)?;
    let key = wanted.hash();
    let mut value = None;
    let mut leaves = Vec::with_capacity(rows.entries.len());
    for (k, v) in rows.entries {
        let k: StateKey = bcs::from_bytes(&k)?;
        let v: StateValue = bcs::from_bytes(&v)?;
        leaves.push((k.hash(), v.hash()));
        if k == wanted {
            value = Some(v);
        }
    }
    let value = value.context("state value is absent")?;
    leaves.sort_unstable_by_key(|(k, _)| *k);
    ensure!(
        leaves.windows(2).all(|pair| pair[0].0 != pair[1].0),
        "duplicate leaf hash"
    );
    let mut path = leaves.as_slice();
    let mut siblings = Vec::new();
    while path.len() > 1 {
        let depth = siblings.len();
        let (l, r) = children(path, depth);
        let (child, sibling) = if key.bit(depth) { (r, l) } else { (l, r) };
        siblings.push(subtree_hash(sibling, depth + 1));
        path = child;
    }
    let proof =
        SparseMerkleProof::new(Some(SparseMerkleLeafNode::new(key, value.hash())), siblings);
    proof.verify(root, key, Some(&value))?;
    let hashes: Vec<[u8; 32]> = proof.siblings().iter().map(|h| *h.as_ref()).collect();
    let witness = bcs::to_bytes(&(bcs::to_bytes(&value)?, hashes))?;
    println!("version={} root={root:x} key={key:x} value={:x} leaves={} siblings={} data_bytes={} witness_bytes={}", rows.version, value.hash(), leaves.len(), proof.siblings().len(), value.bytes().len(), witness.len());
    Ok((value, witness))
}
