//! Bounded root-relative witness qualification for the captured #178 fixture.
use sp_core::{
    hashing::{blake2_256, keccak_256},
    H256,
};
use std::io::Write;
use subtensor_local_trie_qualification::{
    account_key, inbox_key, proof, read, slot_add, unhex, word, BLOCK, INBOX, ROOT, VAULT_NATIVE,
};

#[path = "../../../crates/ranvier-core/src/sha256.rs"]
#[allow(dead_code)]
mod sha256;

// This is a bounded, fixture-specific qualifier, not a finality verifier.
fn main() {
    let out = std::env::args_os().nth(1).expect("output path required");
    assert!(std::env::args_os().nth(2).is_none());
    let root = H256::from_slice(&unhex(ROOT));
    let header = include_bytes!("../fixtures/header.scale");
    assert_eq!(hex::encode(blake2_256(header)), BLOCK);
    assert_eq!(header[32], 12);
    assert_eq!(&header[33..65], root.as_bytes());
    let nodes = proof("inbox_proof");
    let address = unhex(INBOX);
    let base = keccak_256(&[0u8; 32]);
    let lookup = |slot: [u8; 32]| read(nodes.clone(), root, &inbox_key(&address, &slot)).unwrap();
    assert_eq!(lookup([0; 32]), Some(word(3)));
    assert_eq!(lookup(base), None);
    assert_eq!(lookup(slot_add(base, 1)), None);
    let balance = read(
        proof("vault_proof"),
        root,
        &account_key(&unhex(VAULT_NATIVE)),
    )
    .unwrap()
    .unwrap();
    assert_eq!(balance.len(), 56);
    let vault_free = u64::from_le_bytes(balance[16..24].try_into().unwrap());
    let capture: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/receipt-rpc-capture.json")).unwrap();
    let instance = unhex("888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb");
    // Witness: bound by each proved prefix, not by the RPC receipt itself.
    let refund = unhex("a02a00e549cb104f710d3fe6f2f83e91524d2a40c4ed831658a120883077f9a9");
    let mut digest = [0u8; 32];
    let mut cumulative = 0u64;
    let mut records = Vec::new();
    for index in 0..2u64 {
        let tx = &capture["responses"][4 + index as usize]["result"];
        let input = unhex(tx["input"].as_str().unwrap().strip_prefix("0x").unwrap());
        assert_eq!(input.len(), 36);
        assert_eq!(&input[..4], &unhex("b214faa5"));
        let receiver = &input[4..];
        let wei = u128::from_str_radix(
            tx["value"].as_str().unwrap().strip_prefix("0x").unwrap(),
            16,
        )
        .unwrap();
        assert_eq!(wei % 1_000_000_000, 0);
        let rao = u64::try_from(wei / 1_000_000_000).unwrap();
        assert!(rao > 0);
        cumulative = cumulative.checked_add(rao).unwrap();
        let mut h = sha256::Sha256::new();
        h.update(b"ranvier/tao-deposit/v1\0");
        h.update(&instance);
        h.update(&digest);
        h.update(&index.to_be_bytes());
        h.update(receiver);
        h.update(&refund);
        h.update(&rao.to_be_bytes());
        digest = h.finish();
        let proved_digest = lookup(slot_add(base, 2 + (index as u8) * 2)).unwrap();
        let proved_cumulative = lookup(slot_add(base, 3 + (index as u8) * 2)).unwrap();
        assert_eq!(digest.as_slice(), proved_digest);
        assert_eq!(word(cumulative), proved_cumulative);
        records.push(serde_json::json!({"index":index,"receiver":hex::encode(receiver),"refund":hex::encode(&refund),"rao":rao,"prefix_digest":hex::encode(digest),"cumulative_rao":cumulative}));
    }
    assert_eq!(vault_free, cumulative);
    let output = serde_json::json!({"format":"ranvier-root-relative-deposits-v1","block":BLOCK,"state_root":ROOT,"instance":hex::encode(instance),"vault_free_rao":vault_free,"records":records});
    let bytes = serde_json::to_vec(&output).unwrap();
    assert!(bytes.len() < 4096);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .expect("output must not already exist");
    file.write_all(&bytes).unwrap();
}
