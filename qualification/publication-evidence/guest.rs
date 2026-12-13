// SPDX-License-Identifier: AGPL-3.0-or-later
//! Execute-only diagnostic. Not a settlement guest or an admission proof.
#![no_main]

#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("../../chain184-settlement-draft/src/memcmp.s"));

sp1_zkvm::entrypoint!(main);

pub fn main() {
    let (root, version) = bcs::from_bytes(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../qualification/publication-evidence/fixture-pin.bcs"
    )))
    .expect("invalid fixture anchor");
    let input = sp1_zkvm::io::read_vec();
    let values = ranvier_aptos_executor::publication_evidence::replay(&input, root, version)
        .expect("publication diagnostic rejected input");
    sp1_zkvm::io::commit_slice(&values);
}
