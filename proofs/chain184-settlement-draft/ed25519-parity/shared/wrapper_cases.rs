// SPDX-License-Identifier: AGPL-3.0-or-later
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature},
    hash::{CryptoHash, CryptoHasher, HashValue, TestOnlyHasher},
    multi_ed25519::{MultiEd25519PublicKey, MultiEd25519Signature},
    traits::{Signature, SigningKey, VerifyingKey},
};

#[derive(serde::Serialize)]
struct Message(Vec<u8>);
impl CryptoHash for Message {
    type Hasher = TestOnlyHasher;
    fn hash(&self) -> HashValue { TestOnlyHasher::hash_all(&self.0) }
}

pub fn results() -> Vec<u8> {
    let private1 = Ed25519PrivateKey::try_from(&[7u8; 32][..]).unwrap();
    let private2 = Ed25519PrivateKey::try_from(&[9u8; 32][..]).unwrap();
    let public1 = Ed25519PublicKey::from(&private1);
    let public2 = Ed25519PublicKey::from(&private2);
    let message = Message(b"batch parity".to_vec());
    let good1 = private1.sign(&message).unwrap();
    let good2 = private2.sign(&message).unwrap();
    let mut bad_bytes = good2.to_bytes();
    bad_bytes[0] ^= 1;
    let bad = Ed25519Signature::try_from(&bad_bytes[..]).unwrap();
    let pair = |a: Ed25519Signature, b: Ed25519Signature| {
        vec![(public1.clone(), a), (public2.clone(), b)]
    };
    let signatures = |a: Ed25519Signature, b: Ed25519Signature| {
        MultiEd25519Signature::new(vec![(a, 0), (b, 1)]).unwrap()
    };
    let multi_key = MultiEd25519PublicKey::new(vec![public1.clone(), public2.clone()], 2).unwrap();
    let batch_good = Ed25519Signature::batch_verify(&message, pair(good1.clone(), good2.clone())).is_ok();
    let batch_bad = Ed25519Signature::batch_verify(&message, pair(good1.clone(), bad.clone())).is_ok();
    let batch_swapped = Ed25519Signature::batch_verify(&message, pair(good2.clone(), good1.clone())).is_ok();
    let key_batch_good = Ed25519PublicKey::batch_verify(&message, pair(good1.clone(), good2.clone())).is_ok();
    let key_batch_bad = Ed25519PublicKey::batch_verify(&message, pair(good1.clone(), bad.clone())).is_ok();
    let key_batch_swapped = Ed25519PublicKey::batch_verify(&message, pair(good2.clone(), good1.clone())).is_ok();
    let multi_good = signatures(good1.clone(), good2.clone()).verify(&message, &multi_key).is_ok();
    let multi_bad = signatures(good1.clone(), bad).verify(&message, &multi_key).is_ok();
    let multi_swapped = signatures(good2, good1).verify(&message, &multi_key).is_ok();
    [batch_good, batch_bad, batch_swapped, key_batch_good, key_batch_bad, key_batch_swapped,
        multi_good, multi_bad, multi_swapped].into_iter().map(u8::from).collect()
}
