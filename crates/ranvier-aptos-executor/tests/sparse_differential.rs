use anyhow::Result;
use aptos_crypto::{
    hash::{CryptoHash, SPARSE_MERKLE_PLACEHOLDER_HASH},
    HashValue,
};
use aptos_types::{
    proof::{
        definition::NodeInProof, SparseMerkleInternalNode, SparseMerkleLeafNode,
        SparseMerkleProofExt,
    },
    state_store::{state_key::StateKey, state_value::StateValue, TStateView},
    transaction::TransactionOutput,
    write_set::{WriteOp, WriteSetMut},
};
use move_core_types::{account_address::AccountAddress, ident_str};
use ranvier_aptos_executor::{
    apply_outputs,
    authenticated_state::{CumulativeOverlay, WitnessRow, WitnessState},
    state_commitment, StateSnapshot,
};

type Leaf = (HashValue, HashValue);
fn split(leaves: &[Leaf], depth: usize) -> (&[Leaf], &[Leaf]) {
    leaves.split_at(leaves.partition_point(|(k, _)| !k.bit(depth)))
}
fn hash(leaves: &[Leaf], depth: usize) -> HashValue {
    match leaves {
        [] => *SPARSE_MERKLE_PLACEHOLDER_HASH,
        [(k, v)] => SparseMerkleLeafNode::new(*k, *v).hash(),
        _ => {
            let (l, r) = split(leaves, depth);
            SparseMerkleInternalNode::new(hash(l, depth + 1), hash(r, depth + 1)).hash()
        }
    }
}
fn opening(snapshot: &StateSnapshot, key: StateKey) -> WitnessRow {
    let mut leaves: Vec<_> = snapshot.iter().map(|(k, v)| (k.hash(), v.hash())).collect();
    leaves.sort_unstable_by_key(|(k, _)| *k);
    let mut path = leaves.as_slice();
    let mut siblings = Vec::new();
    let mut sidecars = Vec::new();
    while path.len() > 1 {
        let depth = siblings.len();
        assert!(depth < 256);
        let (l, r) = split(path, depth);
        let (next, sibling) = if key.hash().bit(depth) {
            (r, l)
        } else {
            (l, r)
        };
        let (node, sidecar) = match sibling {
            [] => (NodeInProof::Other(*SPARSE_MERKLE_PLACEHOLDER_HASH), None),
            [(k, v)] => (NodeInProof::Leaf(SparseMerkleLeafNode::new(*k, *v)), None),
            _ => {
                let (l, r) = split(sibling, depth + 1);
                let pair = (hash(l, depth + 2), hash(r, depth + 2));
                (
                    NodeInProof::Other(SparseMerkleInternalNode::new(pair.0, pair.1).hash()),
                    Some(pair),
                )
            }
        };
        siblings.push(node);
        sidecars.push(sidecar);
        path = next;
    }
    WitnessRow {
        value: snapshot.get(&key).cloned(),
        key,
        proof: SparseMerkleProofExt::new(
            path.first().map(|(k, v)| SparseMerkleLeafNode::new(*k, *v)),
            siblings,
        ),
        internal_children: sidecars,
    }
}
fn key(n: u8) -> StateKey {
    let mut address = [0; 32];
    address[31] = n;
    StateKey::module(&AccountAddress::new(address), ident_str!("differential"))
}
fn value(n: u8) -> StateValue {
    StateValue::new_legacy(vec![n, n.wrapping_mul(7)].into())
}
fn bytes(n: u8) -> Vec<u8> {
    vec![n, n.wrapping_mul(7)]
}

#[test]
fn mixed_updates_match_full_snapshot() -> Result<()> {
    // Different deterministic tree shapes and overlapping proof paths.
    for offset in 0u8..8 {
        let mut snapshot = StateSnapshot::new();
        for n in 0..12 {
            snapshot.insert(key(n + offset), value(n + offset));
        }
        let root = state_commitment(&snapshot)?;
        let writes = vec![
            (key(offset), WriteOp::legacy_deletion()),
            (
                key(offset + 1),
                WriteOp::legacy_modification(bytes(200 + offset).into()),
            ),
            (
                key(offset + 12),
                WriteOp::legacy_creation(bytes(220 + offset).into()),
            ),
            (
                key(offset + 13),
                WriteOp::legacy_creation(bytes(230 + offset).into()),
            ),
        ];
        let rows: Vec<_> = writes
            .iter()
            .map(|(k, _)| opening(&snapshot, k.clone()))
            .collect();
        assert!(rows
            .iter()
            .any(|r| r.internal_children.iter().any(Option::is_some)));
        for row in &rows {
            row.proof.verify(root, row.key.hash(), row.value.as_ref())?;
        }
        let state = WitnessState::new(root, 0, &bcs::to_bytes(&rows)?)?;
        let output =
            TransactionOutput::new_success_with_write_set(WriteSetMut::new(writes).freeze()?);
        let actual = state.root_after(&output)?;
        state.ensure_no_extra()?;
        apply_outputs(&mut snapshot, &[output]);
        assert_eq!(actual, state_commitment(&snapshot)?, "offset {offset}");
    }
    Ok(())
}

#[test]
fn unauthenticated_sibling_types_and_bad_preimages_reject() -> Result<()> {
    let snapshot: StateSnapshot = (0..12).map(|n| (key(n), value(n))).collect();
    let root = state_commitment(&snapshot)?;
    let rows: Vec<_> = (0..12).map(|n| opening(&snapshot, key(n))).collect();
    let mut bad_child = rows
        .iter()
        .find(|r| r.internal_children.iter().any(Option::is_some))
        .unwrap()
        .clone();
    let pair = bad_child
        .internal_children
        .iter_mut()
        .find_map(Option::as_mut)
        .unwrap();
    pair.0 = if pair.0 == HashValue::zero() {
        HashValue::sha3_256_of(b"wrong")
    } else {
        HashValue::zero()
    };
    assert!(WitnessState::new(root, 0, &bcs::to_bytes(&vec![bad_child])?).is_err());

    let mut row = rows
        .into_iter()
        .find(|r| {
            (1..=r.proof.bottom_depth())
                .any(|d| matches!(r.proof.sibling_at_depth(d).unwrap(), NodeInProof::Leaf(_)))
        })
        .unwrap();
    let mut siblings: Vec<_> = (1..=row.proof.bottom_depth())
        .map(|d| row.proof.sibling_at_depth(d).unwrap().clone())
        .collect();
    let i = siblings
        .iter()
        .position(|n| matches!(n, NodeInProof::Leaf(_)))
        .unwrap();
    if let NodeInProof::Leaf(leaf) = &siblings[i] {
        siblings[i] = NodeInProof::Other(leaf.hash());
    }
    row.proof = SparseMerkleProofExt::new(row.proof.leaf(), siblings);
    // The ordinary proof is unchanged by hash, but the sibling type is not authenticated.
    row.proof.verify(root, row.key.hash(), row.value.as_ref())?;
    assert!(WitnessState::new(root, 0, &bcs::to_bytes(&vec![row])?).is_err());
    Ok(())
}

#[test]
fn sequential_outputs_use_one_authenticated_parent_without_forks() -> Result<()> {
    let mut full: StateSnapshot = (0..12).map(|n| (key(n), value(n))).collect();
    let root = state_commitment(&full)?;
    let rows: Vec<_> = [key(0), key(1), key(12)]
        .into_iter()
        .map(|k| opening(&full, k))
        .collect();
    let state = WitnessState::new(root, 7, &bcs::to_bytes(&rows)?)?;
    let first = TransactionOutput::new_success_with_write_set(
        WriteSetMut::new(vec![
            (key(0), WriteOp::legacy_modification(bytes(200).into())),
            (key(12), WriteOp::legacy_creation(bytes(201).into())),
        ])
        .freeze()?,
    );
    let second = TransactionOutput::new_success_with_write_set(
        WriteSetMut::new(vec![
            (key(0), WriteOp::legacy_modification(bytes(202).into())),
            (key(1), WriteOp::legacy_deletion()),
            (key(12), WriteOp::legacy_modification(bytes(203).into())),
        ])
        .freeze()?,
    );
    let roots = state.roots_after(&[first.clone(), second.clone()])?;
    apply_outputs(&mut full, &[first]);
    assert_eq!(roots[0], state_commitment(&full)?);
    apply_outputs(&mut full, &[second]);
    assert_eq!(roots[1], state_commitment(&full)?);
    state.ensure_no_extra()?;
    Ok(())
}

#[test]
fn deletion_then_recreation_preserves_sequential_root() -> Result<()> {
    let mut full: StateSnapshot = (0..12).map(|n| (key(n), value(n))).collect();
    let root = state_commitment(&full)?;
    let row = opening(&full, key(0));
    let state = WitnessState::new(root, 7, &bcs::to_bytes(&vec![row])?)?;
    let first = TransactionOutput::new_success_with_write_set(
        WriteSetMut::new(vec![(key(0), WriteOp::legacy_deletion())]).freeze()?,
    );
    let second = TransactionOutput::new_success_with_write_set(
        WriteSetMut::new(vec![(key(0), WriteOp::legacy_creation(bytes(177).into()))]).freeze()?,
    );
    let roots = state.roots_after(&[first.clone(), second.clone()])?;
    apply_outputs(&mut full, &[first]);
    assert_eq!(roots[0], state_commitment(&full)?);
    apply_outputs(&mut full, &[second]);
    assert_eq!(roots[1], state_commitment(&full)?);
    state.ensure_no_extra()?;
    Ok(())
}

#[test]
fn cumulative_overlay_reads_previous_outputs_and_rejects_unopened_keys() -> Result<()> {
    let full: StateSnapshot = (0..4).map(|n| (key(n), value(n))).collect();
    let root = state_commitment(&full)?;
    let rows: Vec<_> = [key(0), key(1), key(4)]
        .into_iter()
        .map(|k| opening(&full, k))
        .collect();
    let witness = WitnessState::new(root, 7, &bcs::to_bytes(&rows)?)?;
    let first = TransactionOutput::new_success_with_write_set(
        WriteSetMut::new(vec![
            (key(0), WriteOp::legacy_modification(bytes(100).into())),
            (key(4), WriteOp::legacy_creation(bytes(101).into())),
        ])
        .freeze()?,
    );
    let second = TransactionOutput::new_success_with_write_set(
        WriteSetMut::new(vec![
            (key(0), WriteOp::legacy_modification(bytes(102).into())),
            (key(1), WriteOp::legacy_deletion()),
        ])
        .freeze()?,
    );
    let mut overlay = CumulativeOverlay::new(&witness);
    assert_eq!(overlay.next_version(), 8);
    overlay.apply(&first)?;
    assert_eq!(
        overlay.get_state_value(&key(0))?.unwrap().bytes().as_ref(),
        bytes(100)
    );
    assert_eq!(
        overlay.get_state_value(&key(4))?.unwrap().bytes().as_ref(),
        bytes(101)
    );
    overlay.apply(&second)?;
    assert_eq!(
        overlay.get_state_value(&key(0))?.unwrap().bytes().as_ref(),
        bytes(102)
    );
    assert!(overlay.get_state_value(&key(1))?.is_none());
    assert!(overlay.get_state_value(&key(2)).is_err());
    assert!(witness.missing_keys()?.contains(&key(2)));
    assert!(witness.ensure_no_extra().is_err());
    Ok(())
}
