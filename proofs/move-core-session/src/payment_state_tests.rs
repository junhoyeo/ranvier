use super::*;
const ROOT: [u8; 32] = *include_bytes!("../fixture/payment-loader/parent-root.bin");
fn insert<'a>(code: &mut VerifiedCatalog<'a>, id: &str, bytes: &'a [u8]) {
    let (value, siblings): (&[u8], Vec<[u8; 32]>) = bcs::from_bytes(bytes).unwrap();
    code.insert(id.parse().unwrap(), value, &siblings).unwrap();
}

#[test]
fn valid_plain_key_absence_cannot_hide_object_group_member() {
    let mut catalog = VerifiedCatalog::new(ROOT);
    insert(
        &mut catalog,
        "0x1::object",
        include_bytes!("../fixture/payment-loader/object-module-read.bcs"),
    );
    let mut witnesses = Witnesses::default();
    let request: StructTag = "0x1::object::ObjectCore".parse().unwrap();
    let owner = "0xa".parse().unwrap();
    let ungrouped = bcs::from_bytes(include_bytes!(
        "../fixture/payment-loader/object-core-ordinary-key.bcs"
    ))
    .unwrap();
    assert!(
        verify_state_read(&ROOT, ReadKey::Resource(&owner, &request), Some(&ungrouped))
            .unwrap()
            .is_none()
    );
    witnesses
        .resources
        .insert((owner, request.clone()), ungrouped);
    let view = PaymentResolver::new(&catalog, witnesses).unwrap();
    let md = &view.modules[&request.module_id()].metadata;
    assert!(view
        .get_resource_bytes_with_metadata_and_layout(&owner, &request, md, None)
        .is_err());
}

#[test]
fn real_trait_reads_fail_closed_without_witness_metadata_or_supported_layout() {
    let mut catalog = VerifiedCatalog::new(ROOT);
    insert(
        &mut catalog,
        "0xa11ce::payment_vault",
        include_bytes!("../../authenticated-module-read/fixture/payment-vault-read.bcs"),
    );
    let witnesses = bcs::from_bytes(include_bytes!(
        "../fixture/payment-loader/after-a-state-reads.bcs"
    ))
    .unwrap();
    let view = PaymentResolver::new(&catalog, witnesses).unwrap();
    let tag: StructTag = "0xa11ce::payment_vault::Vault<0x1::aptos_coin::AptosCoin>"
        .parse()
        .unwrap();
    let owner = "0xa11ce".parse().unwrap();
    let md = &view.modules[&tag.module_id()].metadata;
    let (blob, size) = view
        .get_resource_bytes_with_metadata_and_layout(&owner, &tag, md, None)
        .unwrap();
    let data = blob.unwrap();
    assert_eq!((data.len(), size), (88, 88));
    assert!(view
        .get_resource_bytes_with_metadata_and_layout(&AccountAddress::ONE, &tag, md, None)
        .is_err());
    assert!(view
        .get_resource_bytes_with_metadata_and_layout(&owner, &tag, &[], None)
        .is_err());
    assert!(view
        .get_resource_bytes_with_metadata_and_layout(&owner, &tag, md, Some(&MoveTypeLayout::U64))
        .is_err());
    let table = TableHandle(
        "0xd0ae54285245fff49c3a8c07b148baf3387b2605e6a2ee78b7a4961def3dfe8a"
            .parse()
            .unwrap(),
    );
    let key = 1u64.to_le_bytes();
    assert!(view
        .resolve_table_entry_bytes_with_layout(&table, &key, None)
        .unwrap()
        .is_none());
    assert!(view
        .resolve_table_entry_bytes_with_layout(&table, &key, Some(&MoveTypeLayout::U64))
        .is_err());
    assert!(view
        .resolve_table_entry_bytes_with_layout(&table, &0u64.to_le_bytes(), None)
        .is_err());
}
