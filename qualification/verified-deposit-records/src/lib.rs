//! Qualification of one manually sealed, private Subtensor 498 fixture.
use sp_core::{
    hashing::{blake2_128, twox_128},
    Blake2Hasher, H256,
};
use sp_trie::{read_trie_value, LayoutV1, StorageProof};

pub const INBOX: &str = "c01ee7f10ea4af4673cfff62710e1d7792aba8f3";
pub const VAULT_NATIVE: &str = "c3cd98c7467d94c53da160a238254b6bbd547758013d1f72fcb809edfa93c44a";
pub const ROOT: &str = "028ba9ab4ba46618f1b6aba58a1f491b319760ef63317fb7cddca70acd14bc83";
pub const BLOCK: &str = "719b0b7b1e694ef95471d44cd646487ab302c43ad67e52fc1afee4d056dcbc90";

pub fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}
fn concat(key: &[u8]) -> Vec<u8> {
    [blake2_128(key).as_slice(), key].concat()
}
fn storage_prefix(pallet: &str, entry: &str) -> Vec<u8> {
    [
        twox_128(pallet.as_bytes()).as_slice(),
        twox_128(entry.as_bytes()).as_slice(),
    ]
    .concat()
}
pub fn inbox_key(address: &[u8], slot: &[u8; 32]) -> Vec<u8> {
    [
        storage_prefix("EVM", "AccountStorages"),
        concat(address),
        concat(slot),
    ]
    .concat()
}
pub fn account_key(account: &[u8]) -> Vec<u8> {
    [storage_prefix("System", "Account"), concat(account)].concat()
}
pub fn slot_add(base: [u8; 32], n: u8) -> [u8; 32] {
    let mut value = base;
    let mut carry = n as u16;
    for byte in value.iter_mut().rev() {
        let sum = *byte as u16 + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    value
}
pub fn proof(name: &str) -> Vec<Vec<u8>> {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/proofs.json")).unwrap();
    fixture[name]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| unhex(x.as_str().unwrap().strip_prefix("0x").unwrap()))
        .collect()
}
pub fn read(nodes: Vec<Vec<u8>>, root: H256, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let db = StorageProof::new(nodes).into_memory_db::<Blake2Hasher>();
    read_trie_value::<LayoutV1<Blake2Hasher>, _>(&db, &root, key, None, None)
        .map_err(|e| format!("{e:?}"))
}
pub fn word(n: u64) -> Vec<u8> {
    let mut v = vec![0; 32];
    v[24..].copy_from_slice(&n.to_be_bytes());
    v
}

#[test]
fn captured_inbox_and_native_balance() {
    use sp_core::hashing::{blake2_256, keccak_256};
    // This separately supplied root comes from the captured manual-seal header. It is not finality.
    let root = H256::from_slice(&unhex(ROOT));
    let header = include_bytes!("../fixtures/header.scale");
    assert_eq!(hex::encode(blake2_256(header)), BLOCK);
    assert_eq!(&header[33..65], root.as_bytes()); // block 3 uses one-byte SCALE compact number
    assert_eq!(header[32], 12);
    let address = unhex(INBOX);
    let nodes = proof("inbox_proof");
    let base = keccak_256(&[0u8; 32]);
    let slots = [
        [0; 32],
        base,
        slot_add(base, 1),
        slot_add(base, 2),
        slot_add(base, 3),
        slot_add(base, 4),
        slot_add(base, 5),
    ];
    let expected = [
        Some(word(3)),
        None,
        None,
        Some(unhex(
            "dfdaa2993f069a7a0809f63dafad07fd560d6b92f18f60898570eb916c1940a0",
        )),
        Some(word(100000)),
        Some(unhex(
            "c2e312bac85759202426d13beabfdaac042bec83fc9619b53c59c2a64c65e8ec",
        )),
        Some(word(1000100000)),
    ];
    for (slot, value) in slots.iter().zip(expected.iter()) {
        assert_eq!(
            &read(nodes.clone(), root, &inbox_key(&address, slot)).unwrap(),
            value
        );
    }
    let balance = read(
        proof("vault_proof"),
        root,
        &account_key(&unhex(VAULT_NATIVE)),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        u64::from_le_bytes(balance[16..24].try_into().unwrap()),
        1000100000
    );
    let mut badroot = root;
    badroot.0[0] ^= 1;
    assert!(read(nodes.clone(), badroot, &inbox_key(&address, &slots[0])).is_err());
    let mut corrupt = nodes.clone();
    for node in &mut corrupt {
        node[0] ^= 1;
    }
    assert!(read(corrupt, root, &inbox_key(&address, &slots[0])).is_err());
    let mut other = address.clone();
    other[0] ^= 1;
    assert_ne!(
        read(nodes.clone(), root, &inbox_key(&other, &slots[0])).ok(),
        Some(expected[0].clone())
    );
    let wrong = slot_add(base, 6);
    assert_ne!(
        read(nodes, root, &inbox_key(&address, &wrong)).ok(),
        Some(expected[5].clone())
    );
}
