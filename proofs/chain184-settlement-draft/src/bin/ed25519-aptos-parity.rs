// SPDX-License-Identifier: AGPL-3.0-or-later
#![no_main]
sp1_zkvm::entrypoint!(main);

use aptos_crypto::{
    ed25519::{Ed25519PublicKey, Ed25519Signature},
    traits::Signature,
};

pub fn main() {
    let data = sp1_zkvm::io::read_vec();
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
        let accepted = Ed25519PublicKey::try_from(fields[0])
            .ok()
            .zip(Ed25519Signature::try_from(fields[1]).ok())
            .is_some_and(|(key, signature)| signature.verify_arbitrary_msg(fields[2], &key).is_ok());
        results.push(u8::from(accepted));
    }
    sp1_zkvm::io::commit_slice(&results);
}
