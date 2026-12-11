// SPDX-License-Identifier: AGPL-3.0-or-later
//! The general serial Move transition program. Application code is input data.
#![no_main]

#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("../../chain184-settlement-draft/src/memcmp.s"));

sp1_zkvm::entrypoint!(main);

pub fn main() {
    let profile = ranvier_aptos_executor::wire::v3_general::TrustedProfile::from_bytes_owned(
        include_bytes!("../profile/profile.bcs"),
        include_bytes!("../profile/profile-sha3.bin"),
    )
    .expect("invalid build-owned general Move v3 profile");
    let request = sp1_zkvm::io::read_vec();
    let values = ranvier_aptos_executor::wire::v3_general::execute_bytes_with_profile(&request, &profile)
        .expect("invalid general Move v3 transition");
    assert_eq!(values.len(), ranvier_core::v3_transition::ENCODED_LEN);
    sp1_zkvm::io::commit_slice(&values);
}
