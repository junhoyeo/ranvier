// SPDX-License-Identifier: AGPL-3.0-or-later
#![no_main]
sp1_zkvm::entrypoint!(main);
#[path = "../../ed25519-parity/shared/wrapper_cases.rs"]
mod wrapper_cases;
pub fn main() {
    sp1_zkvm::io::commit_slice(&wrapper_cases::results());
}
