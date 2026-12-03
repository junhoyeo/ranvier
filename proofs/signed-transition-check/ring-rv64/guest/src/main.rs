#![no_main]
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
    signature,
};
sp1_zkvm::entrypoint!(main);
pub fn main() {
    // A proof guest cannot silently replace OS entropy. This port fails these requests.
    let mut untouched = [0xa5; 32];
    assert!(SystemRandom::new().fill(&mut untouched).is_err());
    assert_eq!(untouched, [0xa5; 32]);
    let key = sp1_zkvm::io::read_vec();
    let msg = sp1_zkvm::io::read_vec();
    let sig = sp1_zkvm::io::read_vec();
    signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, key)
        .verify(&msg, &sig)
        .expect("invalid RSA PKCS#1 v1.5 / SHA-256 signature");
    sp1_zkvm::io::commit_slice(digest::digest(&digest::SHA256, &msg).as_ref());
}
