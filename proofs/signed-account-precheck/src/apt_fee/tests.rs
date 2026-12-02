use super::*;
#[path = "../../../authenticated-module-read/fixture/root.rs"]
mod fixture;
const AGENT: &[u8] = include_bytes!("../../fixtures/agent_pay.signed.bcs");
const ACCOUNT: &[u8] =
    include_bytes!("../../../authenticated-module-read/fixture/account-read.bcs");
const GROUP: &[u8] = include_bytes!("../../fixtures/fee/agent-group.bcs");
const OWNER_GROUP: &[u8] = include_bytes!("../../fixtures/fee/owner-group.bcs");
const FEATURE: &[u8] = include_bytes!("../../fixtures/fee/features.bcs");
fn witness(bytes: &[u8]) -> StateReadWitness {
    bcs::from_bytes(bytes).unwrap()
}

#[test]
fn native_agent_and_underfunded_owner() {
    let check = check_signed_apt_fee(
        &fixture::ROOT,
        AGENT,
        ACCOUNT,
        &witness(FEATURE),
        &witness(GROUP),
    )
    .unwrap();
    assert_eq!(
        (check.balance, check.maximum_fee),
        (999_956_600, 50_000_000)
    );
    assert_eq!(
        check.store.address().to_hex_literal(),
        "0x346f4b07e2f7c3697c61e2a44443b33dd6e8863c1e7b6d6b6c93bac442b6f3a0"
    );
    let high = include_bytes!("../../fixtures/fee/owner-high-fee.signed.bcs");
    let owner_account = include_bytes!("../../fixtures/owner.witness.bcs");
    assert_eq!(
        check_signed_apt_fee(
            &fixture::ROOT,
            high,
            owner_account,
            &witness(FEATURE),
            &witness(OWNER_GROUP)
        )
        .err(),
        Some("insufficient APT for maximum fee")
    );
}

#[test]
fn group_is_authenticated_at_derived_address_and_cannot_replace_an_ordinary_resource() {
    let tag = "0x1::object::ObjectGroup".parse().unwrap();
    let address = primary_apt_store(&AccountAddress::new(AGENT[..32].try_into().unwrap()));
    assert!(verify_state_read(
        &fixture::ROOT,
        ReadKey::Resource(&address, &tag),
        Some(&witness(GROUP))
    )
    .is_err());
    let owner = witness(OWNER_GROUP);
    assert!(
        check_signed_apt_fee(&fixture::ROOT, AGENT, ACCOUNT, &witness(FEATURE), &owner).is_err()
    );
    assert!(check_signed_apt_fee(&fixture::ROOT, AGENT, ACCOUNT, &owner, &witness(GROUP)).is_err());
    let group = VerifiedObjectGroup::read(&fixture::ROOT, address, &witness(GROUP)).unwrap();
    assert!(group.member(&AccountAddress::ZERO, &tag).is_err());
    assert!(group
        .member(
            &address,
            &"0x1::fungible_asset::ConcurrentFungibleBalance"
                .parse()
                .unwrap()
        )
        .unwrap()
        .is_none());
    let mut tampered = witness(GROUP);
    if let StateReadWitness::Present(value, _) = &mut tampered {
        value[10] ^= 1;
    } else {
        panic!()
    }
    assert!(VerifiedObjectGroup::read(&fixture::ROOT, address, &tampered).is_err());
    let absent = witness(include_bytes!("../../fixtures/fee/missing-group.bcs"));
    let absent_address = primary_apt_store(&AccountAddress::ZERO);
    let group = VerifiedObjectGroup::read(&fixture::ROOT, absent_address, &absent).unwrap();
    assert!(group
        .member(
            &absent_address,
            &"0x1::fungible_asset::FungibleStore".parse().unwrap()
        )
        .unwrap()
        .is_none());
    assert!(VerifiedObjectGroup::read(&fixture::ROOT, address, &absent).is_err());
}

#[test]
fn move_branch_order_and_unsupported_concurrent_path() {
    let encode = |balance: u64| bcs::to_bytes(&(AccountAddress::TEN, balance, true)).unwrap();
    assert_eq!(plain_balance(None, Some(&[])), Ok(0));
    assert_eq!(plain_balance(Some(&encode(0)), None), Ok(0));
    assert!(plain_balance(Some(&encode(0)), Some(&[])).is_err());
    assert_eq!(plain_balance(Some(&encode(5)), Some(&[])), Ok(5));
    assert!(plain_balance(Some(&[]), None).is_err());
    assert!(!fa_enabled(&bcs::to_bytes(&[0xffu8; 8].to_vec()).unwrap()).unwrap());
    assert!(!fa_enabled(&bcs::to_bytes(&[0xfdu8; 9].to_vec()).unwrap()).unwrap());
}
