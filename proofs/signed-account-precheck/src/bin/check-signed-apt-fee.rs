#![no_main]
use ranvier_signed_account_precheck::apt_fee::check_signed_apt_fee;
use sha3::{Digest, Sha3_256};

sp1_zkvm::entrypoint!(main);
pub fn main() {
    let root = sp1_zkvm::io::read_vec().try_into().expect("parent root");
    let signed = sp1_zkvm::io::read_vec();
    let account = sp1_zkvm::io::read_vec();
    let features = bcs::from_bytes(&sp1_zkvm::io::read_vec()).expect("Features witness");
    let group = bcs::from_bytes(&sp1_zkvm::io::read_vec()).expect("ObjectGroup witness");
    let fee = check_signed_apt_fee(&root, &signed, &account, &features, &group)
        .expect("signed APT fee check");
    sp1_zkvm::io::commit_slice(&root);
    sp1_zkvm::io::commit_slice(&Sha3_256::digest(&signed));
    sp1_zkvm::io::commit_slice(fee.store.address().as_ref());
    sp1_zkvm::io::commit_slice(&fee.balance.to_le_bytes());
    sp1_zkvm::io::commit_slice(&fee.maximum_fee.to_le_bytes());
}
