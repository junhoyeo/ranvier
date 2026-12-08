use ranvier_pinned_state_row::{
    hash::CryptoHash,
    on_chain_config::CurrentTimeMicroseconds,
    proof::{SparseMerkleLeafNode, SparseMerkleProof},
    read_state_value, read_table_value, record, HashValue, StateKey, StateValue,
    StateValueMetadata, TableHandle,
};

#[test]
fn authenticated_resource_inclusion_and_absence() {
    use move_core_types::language_storage::StructTag;
    use ranvier_pinned_state_row::{
        account_address::AccountAddress, hash::SPARSE_MERKLE_PLACEHOLDER_HASH,
    };

    let tag: StructTag = "0x1::coin::CoinStore<0x1::tao_coin::TaoCoin>"
        .parse()
        .unwrap();
    let owner = AccountAddress::ONE;
    let other = AccountAddress::TWO;
    let key = StateKey::resource(&owner, &tag).unwrap();
    let missing = StateKey::resource(&other, &tag).unwrap();
    let value = StateValue::new_legacy(vec![1, 2, 3].into());
    let encoded = bcs::to_bytes(&value).unwrap();
    let leaf = SparseMerkleLeafNode::new(key.hash(), value.hash());
    let root = leaf.hash();
    let inclusion = SparseMerkleProof::new(Some(leaf), vec![]);
    let opening = bcs::to_bytes(&(Some(encoded.as_slice()), &inclusion)).unwrap();
    assert_eq!(
        read_state_value(root.as_ref(), &key, &opening).unwrap(),
        Some(value)
    );
    assert!(read_state_value(root.as_ref(), &missing, &opening).is_err());
    let neighbor = bcs::to_bytes(&(Option::<&[u8]>::None, &inclusion)).unwrap();
    assert!(read_state_value(root.as_ref(), &missing, &neighbor)
        .unwrap()
        .is_none());
    assert!(read_state_value(root.as_ref(), &key, &neighbor).is_err());
    let empty = SparseMerkleProof::new(None, vec![]);
    let empty_opening = bcs::to_bytes(&(Option::<&[u8]>::None, &empty)).unwrap();
    assert!(read_state_value(
        SPARSE_MERKLE_PLACEHOLDER_HASH.as_ref(),
        &key,
        &empty_opening
    )
    .unwrap()
    .is_none());
    assert!(read_state_value(root.as_ref(), &key, &empty_opening).is_err());
}

#[test]
fn native_supply_inclusions() {
    let handle: TableHandle = bcs::from_bytes(include_bytes!("../fixture/handle.bcs")).unwrap();
    let key = include_bytes!("../fixture/key.bin");
    for (root, witness, expected) in [
        (
            include_bytes!("../fixture/before.root"),
            &include_bytes!("../fixture/before.witness")[..],
            &include_bytes!("../fixture/before.public")[..],
        ),
        (
            include_bytes!("../fixture/after.root"),
            &include_bytes!("../fixture/after.witness")[..],
            &include_bytes!("../fixture/after.public")[..],
        ),
    ] {
        assert_eq!(record(root, &handle, key, witness).unwrap(), expected);
    }
}

#[test]
fn preserves_deposits_and_creation_time_and_rejects_noncanonical_encoding() {
    // Single-leaf unit vector, separate from the real supply row, which has no metadata.
    let handle: TableHandle = bcs::from_bytes(include_bytes!("../fixture/handle.bcs")).unwrap();
    let key = StateKey::table_item(&handle, b"ordinary variable-length table key");
    let clock = CurrentTimeMicroseconds { microseconds: 42 };
    for metadata in [
        StateValueMetadata::legacy(3, &clock),
        StateValueMetadata::new(3, 7, &clock),
    ] {
        let v = StateValue::new_with_metadata(vec![9; 81].into(), metadata.clone());
        let leaf = SparseMerkleLeafNode::new(key.hash(), v.hash());
        let root = leaf.hash();
        let proof = SparseMerkleProof::new(Some(leaf), vec![]);
        let canonical = bcs::to_bytes(&v).unwrap();
        let make = |bytes: &[u8]| bcs::to_bytes(&(bytes, &proof)).unwrap();
        let result = read_table_value(root.as_ref(), &key, &make(&canonical)).unwrap();
        assert_eq!(result.metadata(), &metadata);
        assert_eq!(result, v);
        if metadata.bytes_deposit() == 0 {
            let mut noncanonical = canonical[..canonical.len() - 17].to_vec();
            noncanonical.push(1); // metadata V1 with zero byte deposit is normalized to V0
            noncanonical.extend_from_slice(&3u64.to_le_bytes());
            noncanonical.extend_from_slice(&0u64.to_le_bytes());
            noncanonical.extend_from_slice(&42u64.to_le_bytes());
            assert_eq!(bcs::from_bytes::<StateValue>(&noncanonical).unwrap(), v);
            assert!(read_table_value(root.as_ref(), &key, &make(&noncanonical)).is_err());
        }
        assert!(read_table_value(HashValue::zero().as_ref(), &key, &make(&canonical)).is_err());
    }
}
