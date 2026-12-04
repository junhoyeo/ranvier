#![no_main]
sp1_zkvm::entrypoint!(main);
use aptos_crypto::HashValue;
use aptos_experimental_layered_map::MapLayer;
use aptos_scratchpad::SparseMerkleTree;

fn run(mode: u8) -> HashValue {
    let base: MapLayer<u64, u64> = MapLayer::new_family("rv64-family-test");
    let other: MapLayer<u64, u64> = MapLayer::new_family("rv64-family-test");
    let layer = base.view_layers_after(&base).new_layer(&[(1, 7)]);
    assert!(layer.is_descendant_of(&base));
    assert!(!layer.is_descendant_of(&other));
    if mode == 1 {
        let _ = layer.view_layers_after(&other);
    }
    assert_eq!(layer.view_layers_after(&base).get(&1), Some(7));

    let root = SparseMerkleTree::new_empty();
    let other = SparseMerkleTree::new_empty();
    assert!(root.has_same_root_hash(&other) && !root.is_family(&other));
    let updates = [(HashValue::new([1; 32]), Some(HashValue::new([9; 32])))];
    let child = root
        .freeze(&root)
        .batch_update(updates.iter(), &())
        .unwrap()
        .unfreeze();
    assert!(child.is_family(&root) && child.is_descendant_of(&root));
    if mode == 2 {
        let _ = child.freeze(&other);
    }
    child.root_hash()
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: std::collections::BTreeMap<
        aptos_types::state_store::state_key::StateKey,
        aptos_types::state_store::state_value::StateValue,
    >,
}
fn snapshot(bytes: &[u8], expected: &[u8]) -> HashValue {
    use aptos_crypto::hash::CryptoHash;
    let parent: Parent = bcs::from_bytes(bytes).expect("canonical parent snapshot");
    assert_eq!(&parent.tag, b"RVAPAR01");
    assert!(
        bcs::to_bytes(&parent).unwrap() == bytes,
        "parent did not round-trip"
    );
    let leaves: Vec<_> = parent
        .values
        .iter()
        .map(|(k, v)| (k.hash(), Some(v.hash())))
        .collect();
    let empty = SparseMerkleTree::new_empty();
    let root = empty
        .freeze(&empty)
        .batch_update(leaves.iter(), &())
        .expect("complete snapshot")
        .root_hash();
    assert!(
        root.as_ref() == expected,
        "unexpected native parent state root"
    );
    root
}
pub fn main() {
    let control = sp1_zkvm::io::read_vec();
    assert!(control.len() == 1 && control[0] < 4);
    let root = if control[0] == 3 {
        snapshot(&sp1_zkvm::io::read_vec(), &sp1_zkvm::io::read_vec())
    } else {
        run(control[0])
    };
    sp1_zkvm::io::commit_slice(root.as_ref());
}
