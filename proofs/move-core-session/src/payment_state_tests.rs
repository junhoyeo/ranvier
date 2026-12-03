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
    add_gas_schedule(&mut witnesses);
    // Even when filed under the right group name, a Resource proof is not a ResourceGroup proof.
    witnesses.resources.insert(
        (owner, "0x1::object::ObjectGroup".parse().unwrap()),
        ungrouped,
    );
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

fn add_gas_schedule(w: &mut Witnesses) {
    w.resources.insert(
        (
            AccountAddress::ONE,
            "0x1::gas_schedule::GasScheduleV2".parse().unwrap(),
        ),
        bcs::from_bytes(include_bytes!(
            "../fixture/group-loader/gas-schedule-v2.bcs"
        ))
        .unwrap(),
    );
}
fn group_records(primary: AccountAddress) -> Witnesses {
    let mut w = Witnesses::default();
    add_gas_schedule(&mut w);
    let group: StructTag = "0x1::object::ObjectGroup".parse().unwrap();
    w.resources.insert(
        (AccountAddress::TEN, group.clone()),
        bcs::from_bytes(include_bytes!(
            "../fixture/group-loader/apt-metadata-group.bcs"
        ))
        .unwrap(),
    );
    w.resources.insert(
        (primary, group),
        bcs::from_bytes(include_bytes!(
            "../../signed-account-precheck/fixtures/fee/agent-group.bcs"
        ))
        .unwrap(),
    );
    w
}

#[test]
fn group_members_and_first_access_sizes_match_pinned_storage_adapter() {
    let mut code = VerifiedCatalog::new(ROOT);
    insert(
        &mut code,
        "0x1::object",
        include_bytes!("../fixture/payment-loader/object-module-read.bcs"),
    );
    insert(
        &mut code,
        "0x1::fungible_asset",
        include_bytes!("../fixture/group-loader/fungible-asset-module.bcs"),
    );
    let primary = ranvier_signed_account_precheck::apt_fee::primary_apt_store(
        &"0x8fe00e46afcea09f642e0f71c73b7b8a853c49283494ec1401a463dffd463cdb"
            .parse()
            .unwrap(),
    );
    let a = PaymentResolver::new(&code, group_records(primary)).unwrap();
    let fresh = PaymentResolver::new(&code, group_records(primary)).unwrap();
    let obj: StructTag = "0x1::object::ObjectCore".parse().unwrap();
    let fa: StructTag = "0x1::fungible_asset::FungibleStore".parse().unwrap();
    let missing: StructTag = "0x1::fungible_asset::Metadata".parse().unwrap();
    let md = &a.modules[&obj.module_id()].metadata;
    assert!(a
        .get_resource_bytes_with_metadata_and_layout(
            &AccountAddress::TEN,
            &obj,
            md,
            Some(&MoveTypeLayout::U64)
        )
        .is_err());
    let mut actual = Vec::new();
    for (view, owner, member) in [
        (&a, AccountAddress::TEN, &obj),
        (&a, AccountAddress::TEN, &obj),
        (&a, primary, &missing),
        (&a, primary, &fa),
        (&fresh, primary, &fa),
        (&fresh, primary, &missing),
    ] {
        let md = &view.modules[&member.module_id()].metadata;
        let (data, size) = view
            .get_resource_bytes_with_metadata_and_layout(&owner, member, md, None)
            .unwrap();
        actual.push((data.map(|b| b.to_vec()), size as u64));
    }
    assert_eq!(
        bcs::to_bytes(&actual).unwrap(),
        include_bytes!("../fixture/group-loader/native-members.bcs").as_slice()
    );
    let mut w = group_records(primary);
    w.resources.remove(&(
        AccountAddress::ONE,
        "0x1::gas_schedule::GasScheduleV2".parse().unwrap(),
    ));
    let no_gas = PaymentResolver::new(&code, w).unwrap();
    assert!(no_gas
        .get_resource_bytes_with_metadata_and_layout(&AccountAddress::TEN, &obj, md, None)
        .is_err());
}
