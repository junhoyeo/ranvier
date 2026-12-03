#![no_main]
use ranvier_signed_account_precheck::precheck_script_context;
use sha3::{Digest, Sha3_256};
sp1_zkvm::entrypoint!(main);
pub fn main() {
    let root = sp1_zkvm::io::read_vec()
        .try_into()
        .expect("parent root must be 32 bytes");
    let signed = sp1_zkvm::io::read_vec();
    let account = sp1_zkvm::io::read_vec();
    let chain = sp1_zkvm::io::read_vec();
    let clock = sp1_zkvm::io::read_vec();
    precheck_script_context(&root, &signed, &account, &chain, &clock)
        .expect("signed script context precheck failed");
    sp1_zkvm::io::commit_slice(&root);
    sp1_zkvm::io::commit_slice(&Sha3_256::digest(&signed));
}
