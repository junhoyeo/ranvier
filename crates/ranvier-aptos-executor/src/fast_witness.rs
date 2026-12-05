// SPDX-License-Identifier: AGPL-3.0-or-later
//! BCS-equivalent witness decoder for SP1's fixed-size hash-heavy proof rows.
use aptos_crypto::HashValue;
use aptos_types::{
    proof::{definition::NodeInProof, SparseMerkleLeafNode, SparseMerkleProofExt},
    state_store::{state_key::StateKey, state_value::StateValue},
};
use serde::Deserialize;

use crate::authenticated_state::WitnessRow;

struct FastHash((u128, u128));
impl<'de> Deserialize<'de> for FastHash {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename = "HashValue")]
        struct Value {
            hash: (u128, u128),
        }
        Value::deserialize(deserializer)
            .map(|value| Self(value.hash))
            .map_err(serde::de::Error::custom)
    }
}
impl From<FastHash> for HashValue {
    fn from(value: FastHash) -> Self {
        let mut bytes = [0u8; 32];
        bytes[..16].copy_from_slice(&value.0 .0.to_le_bytes());
        bytes[16..].copy_from_slice(&value.0 .1.to_le_bytes());
        Self::new(bytes)
    }
}

#[derive(Deserialize)]
#[serde(rename = "SparseMerkleLeafNode")]
struct FastLeaf {
    key: FastHash,
    value_hash: FastHash,
}
impl From<FastLeaf> for SparseMerkleLeafNode {
    fn from(value: FastLeaf) -> Self {
        Self::new(value.key.into(), value.value_hash.into())
    }
}
#[derive(Deserialize)]
#[serde(rename = "NodeInProof")]
enum FastNode {
    Leaf(FastLeaf),
    Other(FastHash),
}
impl From<FastNode> for NodeInProof {
    fn from(value: FastNode) -> Self {
        match value {
            FastNode::Leaf(leaf) => Self::Leaf(leaf.into()),
            FastNode::Other(hash) => Self::Other(hash.into()),
        }
    }
}
#[derive(Deserialize)]
#[serde(rename = "SparseMerkleProofExt")]
struct FastProof {
    leaf: Option<FastLeaf>,
    siblings: Vec<FastNode>,
    root_depth: usize,
}
#[derive(Deserialize)]
#[serde(rename = "WitnessRow")]
struct FastRow {
    key: StateKey,
    value: Option<StateValue>,
    proof: FastProof,
    internal_children: Vec<Option<(FastHash, FastHash)>>,
}
impl From<FastRow> for WitnessRow {
    fn from(value: FastRow) -> Self {
        Self {
            key: value.key,
            value: value.value,
            proof: SparseMerkleProofExt::new_partial(
                value.proof.leaf.map(Into::into),
                value.proof.siblings.into_iter().map(Into::into).collect(),
                value.proof.root_depth,
            ),
            internal_children: value
                .internal_children
                .into_iter()
                .map(|row| row.map(|(left, right)| (left.into(), right.into())))
                .collect(),
        }
    }
}

pub(crate) fn decode(bytes: &[u8]) -> bcs::Result<Vec<WitnessRow>> {
    let rows: Vec<FastRow> = bcs::from_bytes(bytes)?;
    Ok(rows.into_iter().map(Into::into).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_crypto::HashValue;

    fn assert_same(input: &[u8]) {
        let reference = bcs::from_bytes::<Vec<WitnessRow>>(input);
        let candidate = decode(input);
        match (reference, candidate) {
            (Ok(reference), Ok(candidate)) => {
                assert_eq!(reference.len(), candidate.len());
                for (left, right) in reference.iter().zip(&candidate) {
                    assert_eq!(left.key, right.key);
                    assert_eq!(left.value, right.value);
                    assert_eq!(left.proof, right.proof);
                    assert_eq!(left.internal_children, right.internal_children);
                }
                assert_eq!(
                    bcs::to_bytes(&reference).unwrap(),
                    bcs::to_bytes(&candidate).unwrap()
                );
            }
            (Err(left), Err(right)) => assert_eq!(left, right),
            _ => panic!("witness decode acceptance differs"),
        }
    }

    #[test]
    fn fixed_hash_matches_values_and_errors() {
        for seed in 0..1024u32 {
            let mut bytes = [0u8; 32];
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = (seed as usize * 67 + index * 73) as u8;
            }
            for len in 0..=34 {
                let mut input = bytes.to_vec();
                input.resize(len, 0x42);
                let reference = bcs::from_bytes::<HashValue>(&input);
                let candidate = bcs::from_bytes::<FastHash>(&input).map(HashValue::from);
                assert_eq!(reference, candidate, "seed={seed} len={len}");
            }
        }
    }

    #[test]
    fn witness_mirror_matches_truncation_mutations_and_trailing_data() {
        let hash = |byte| HashValue::new([byte; 32]);
        let witness = vec![
            WitnessRow {
                key: StateKey::raw(b"first"),
                value: Some(StateValue::new_legacy(vec![0, 1, 2, 255].into())),
                proof: SparseMerkleProofExt::new_partial(
                    Some(SparseMerkleLeafNode::new(hash(1), hash(2))),
                    vec![
                        NodeInProof::Other(hash(3)),
                        NodeInProof::Leaf(SparseMerkleLeafNode::new(hash(4), hash(5))),
                    ],
                    2,
                ),
                internal_children: vec![Some((hash(6), hash(7))), None],
            },
            WitnessRow {
                key: StateKey::raw(b"second"),
                value: None,
                proof: SparseMerkleProofExt::new_empty(),
                internal_children: vec![],
            },
        ];
        let encoded = bcs::to_bytes(&witness).unwrap();
        assert_same(&encoded);
        for cut in 0..encoded.len() {
            assert_same(&encoded[..cut]);
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_same(&trailing);
        for index in 0..encoded.len() {
            let mut altered = encoded.clone();
            altered[index] ^= 0x80;
            assert_same(&altered);
        }
    }
}
