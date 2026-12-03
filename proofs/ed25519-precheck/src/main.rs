#![no_main]

use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{PublicKey, Signature};
use sha3::{Digest, Sha3_256};

sp1_zkvm::entrypoint!(main);

pub fn main() {
    // This is a signature over opaque bytes, not a RawTransaction or state validation.
    let raw = sp1_zkvm::io::read_vec();
    let key = sp1_zkvm::io::read_vec();
    let sig = sp1_zkvm::io::read_vec();
    let key = PublicKey::from_bytes(&key).expect("Ed25519 public key");
    let signature = Signature::from_bytes(&sig).expect("Ed25519 signature");
    // Aptos checks S < L before its pinned Dalek strict point and equation checks.
    let scalar = sig[32..].try_into().expect("Ed25519 scalar");
    assert!(
        Scalar::from_canonical_bytes(scalar).is_some(),
        "noncanonical Ed25519 scalar"
    );
    let mut message = Sha3_256::digest(b"APTOS::RawTransaction").to_vec();
    message.extend_from_slice(&raw);
    key.verify_strict(&message, &signature)
        .expect("invalid Ed25519 signature");

    // Bind all three inputs; the key and signature have fixed lengths. Not a ledger hash.
    let digest = Sha3_256::new()
        .chain(b"ranvier/ed25519-precheck/v1")
        .chain(key.as_bytes())
        .chain(sig)
        .chain(raw)
        .finalize();
    sp1_zkvm::io::commit_slice(&digest);
}
