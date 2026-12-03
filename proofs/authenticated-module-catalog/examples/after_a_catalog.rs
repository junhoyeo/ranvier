//! Open a catalog at the fixed local after-A oracle root. No transaction executes.
#![cfg_attr(target_os = "zkvm", no_main)]

use ranvier_authenticated_module_catalog::verify_module_catalog;
include!("../../authenticated-module-read/fixture/root.rs");

fn open(catalog: &[u8]) -> Vec<u8> {
    let modules = verify_module_catalog(&ROOT, catalog).expect("unauthenticated module catalog");
    bcs::to_bytes(&modules).expect("encode verified modules")
}

#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);

#[cfg(target_os = "zkvm")]
pub fn main() {
    sp1_zkvm::io::commit_slice(&open(&sp1_zkvm::io::read_vec()));
}

#[cfg(not(target_os = "zkvm"))]
fn main() -> std::io::Result<()> {
    use std::io::{Read, Write};
    let mut catalog = Vec::new();
    std::io::stdin().read_to_end(&mut catalog)?;
    std::io::stdout().write_all(&open(&catalog))
}
