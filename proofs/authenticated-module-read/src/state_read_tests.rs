use crate::{fixture::ROOT, hash, verify_state_read, ReadKey, StateReadWitness};
use move_core_types::{account_address::AccountAddress, language_storage::StructTag};
use serde::Deserialize;

fn read(bytes: &[u8]) -> StateReadWitness {
    bcs::from_bytes(bytes).unwrap()
}

const CONSUMED: &[u8] = include_bytes!("../fixture/state-reads/nonce-0.bcs");
const UNUSED: &[u8] = include_bytes!("../fixture/state-reads/nonce-1.bcs");
const EMPTY: &[u8] = include_bytes!("../fixture/state-reads/account-0.bcs");

// Mirror the two Move structs only in this fixture test. The VM must deserialize
// its own values; production code here neither evaluates nor substitutes payment policy.
#[derive(Deserialize)]
struct Vault {
    _owner: AccountAddress,
    _custody: u64,
    capabilities: AccountAddress,
    _next_id: u64,
    _receipts: u64,
}
#[derive(Deserialize)]
struct Capability {
    _id: u64,
    _owner: AccountAddress,
    _agent: AccountAddress,
    _total: u64,
    _spent: u64,
    _expiry: u64,
    _min: u64,
    _max: u64,
    _recipients: Vec<AccountAddress>,
    _revoked: bool,
    used_nonces: AccountAddress,
}

#[test]
fn actual_after_a_payment_read_chain() {
    let owner = "0xa11ce".parse().unwrap();
    let sender: AccountAddress =
        "0x8fe00e46afcea09f642e0f71c73b7b8a853c49283494ec1401a463dffd463cdb"
            .parse()
            .unwrap();
    let vault_type = "0xa11ce::payment_vault::Vault<0x1::aptos_coin::AptosCoin>"
        .parse()
        .unwrap();
    // The signed sender is not the vault owner; the same resource is provably absent there.
    let no_vault = read(include_bytes!("../fixture/state-reads/vault-missing.bcs"));
    assert_eq!(
        verify_state_read(
            &ROOT,
            ReadKey::Resource(&sender, &vault_type),
            Some(&no_vault)
        )
        .unwrap(),
        None
    );
    let vw = read(include_bytes!("../fixture/state-reads/vault.bcs"));
    let vault: Vault = bcs::from_bytes(
        verify_state_read(&ROOT, ReadKey::Resource(&owner, &vault_type), Some(&vw))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let cw = read(include_bytes!("../fixture/state-reads/capability.bcs"));
    let cap: Capability = bcs::from_bytes(
        verify_state_read(
            &ROOT,
            ReadKey::TableItem(&vault.capabilities, sender.as_ref()),
            Some(&cw),
        )
        .unwrap()
        .unwrap(),
    )
    .unwrap();
    let consumed = read(CONSUMED);
    assert_eq!(
        verify_state_read(
            &ROOT,
            ReadKey::TableItem(&cap.used_nonces, &0u64.to_le_bytes()),
            Some(&consumed)
        )
        .unwrap(),
        Some(1u64.to_le_bytes().as_slice())
    );
    let unused = read(UNUSED);
    assert!(matches!(unused, StateReadWitness::Absent(Some(_), _)));
    assert_eq!(
        verify_state_read(
            &ROOT,
            ReadKey::TableItem(&cap.used_nonces, &1u64.to_le_bytes()),
            Some(&unused)
        )
        .unwrap(),
        None
    );
}

#[test]
fn only_a_valid_empty_or_neighbor_proof_can_return_none() {
    let tag: StructTag = "0x1::account::Account".parse().unwrap();
    let account = || ReadKey::Resource(&AccountAddress::ZERO, &tag);
    let empty = read(EMPTY);
    assert!(matches!(empty, StateReadWitness::Absent(None, _)));
    assert_eq!(
        verify_state_read(&ROOT, account(), Some(&empty)).unwrap(),
        None
    );
    assert!(verify_state_read(&[0; 32], account(), Some(&empty)).is_err());
    assert!(verify_state_read(&ROOT, account(), None).is_err());
    let handle: AccountAddress =
        "0xd0ae54285245fff49c3a8c07b148baf3387b2605e6a2ee78b7a4961def3dfe8a"
            .parse()
            .unwrap();
    let row = 1u64.to_le_bytes();
    let next = || ReadKey::TableItem(&handle, &row);
    let mut witness = read(UNUSED);
    assert!(verify_state_read(&[0; 32], next(), Some(&witness)).is_err());
    let StateReadWitness::Absent(Some((_, value)), _) = &mut witness else {
        unreachable!()
    };
    value[0] ^= 1;
    assert!(verify_state_read(&ROOT, next(), Some(&witness)).is_err());

    // Authentic leaf, siblings and root, but this exact key *exists*.
    let row = 0u64.to_le_bytes();
    let key = hash(b"APTOS::StateKey", &[&[1], handle.as_ref(), &row]);
    let StateReadWitness::Present(value, siblings) = read(CONSUMED) else {
        unreachable!()
    };
    let same_leaf =
        StateReadWitness::Absent(Some((key, hash(b"APTOS::StateValue", &[&value]))), siblings);
    assert!(verify_state_read(&ROOT, ReadKey::TableItem(&handle, &row), Some(&same_leaf)).is_err());
}
