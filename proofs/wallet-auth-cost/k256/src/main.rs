// SPDX-License-Identifier: AGPL-3.0-or-later
//! Comparison guest: one secp256k1 public-key recovery through Succinct's
//! patched `k256`, then the Ethereum address. Input record is the one
//! `wallet-auth-cost` takes; only bit 1 of the mode byte (recover) is used.
#![no_main]
sp1_zkvm::entrypoint!(main);

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use tiny_keccak::{Hasher, Keccak};

pub fn main() {
    let record = sp1_zkvm::io::read_vec();
    let mode = record[0];
    let signature = &record[1..66];
    let digest = &record[66..98];
    let mut address = [0u8; 20];
    if mode & 2 != 0 {
        let recovery = RecoveryId::from_byte(signature[64] - 27).expect("recovery id");
        let signature = Signature::from_slice(&signature[..64]).expect("signature");
        let key = VerifyingKey::recover_from_prehash(digest, &signature, recovery).expect("recover");
        let point = key.to_encoded_point(false);
        let mut hasher = Keccak::v256();
        hasher.update(&point.as_bytes()[1..]);
        let mut hash = [0u8; 32];
        hasher.finalize(&mut hash);
        address.copy_from_slice(&hash[12..]);
    }
    sp1_zkvm::io::commit_slice(digest);
    sp1_zkvm::io::commit_slice(&address);
}
