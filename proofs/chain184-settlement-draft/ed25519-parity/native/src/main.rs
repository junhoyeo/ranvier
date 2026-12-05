// SPDX-License-Identifier: AGPL-3.0-or-later
use aptos_crypto::{
    ed25519::{Ed25519PublicKey, Ed25519Signature},
    traits::Signature,
};
use ranvier_ed25519_core::verify;

fn compare(data: &[u8]) -> Vec<u8> {
    let mut offset = 0;
    let mut results = Vec::new();
    while offset < data.len() {
        let mut fields = Vec::new();
        for _ in 0..3 {
            let length = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            fields.push(&data[offset..offset + length]);
            offset += length;
        }
        let expected = Ed25519PublicKey::try_from(fields[0])
            .ok()
            .zip(Ed25519Signature::try_from(fields[1]).ok())
            .is_some_and(|(key, signature)| signature.verify_arbitrary_msg(fields[2], &key).is_ok());
        let actual = verify(fields[0], fields[1], fields[2]);
        assert_eq!(actual, expected, "case {}", results.len());
        results.push(u8::from(expected));
    }
    results
}

fn main() {
    let basic = compare(include_bytes!("../../fixtures/cases.bin"));
    assert_eq!(basic, include_bytes!("../../fixtures/aptos-acceptance.bin"));
    let extra = compare(include_bytes!("../../fixtures/extra-cases.bin"));
    if std::env::args().any(|arg| arg == "--emit-extra") {
        std::fs::write("../fixtures/extra-acceptance.bin", &extra).unwrap();
    } else {
        assert_eq!(extra, include_bytes!("../../fixtures/extra-acceptance.bin"));
    }
    println!("Aptos wrapper parity: {} base and {} boundary cases", basic.len(), extra.len());
}
