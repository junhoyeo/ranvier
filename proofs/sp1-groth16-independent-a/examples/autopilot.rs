// SPDX-License-Identifier: AGPL-3.0-or-later
//! Single-call browser verifier. Each instance owns its bounded input buffer.
use sp1_verifier::{Groth16Verifier, GROTH16_VK_BYTES};

const POLICY: &str = "0x00d4ec2fc1f2f6ced747e63944892dbc782cd62a8dea6e9e0f3c4062c27cf31d";
const EXECUTION: &str = "0x00f8d064e9ea00246f46cb053e8a662eb640c71d23a083f734edd7a74d234ee8";
const PROOF: usize = 356;
static mut INPUT: [u8; PROOF + 282] = [0; PROOF + 282];

#[no_mangle]
pub extern "C" fn input() -> *mut u8 {
    core::ptr::addr_of_mut!(INPUT).cast()
}

#[no_mangle]
pub extern "C" fn verify(size: usize) -> bool {
    let vkey = match size {
        152 => POLICY,
        282 => EXECUTION,
        _ => return false,
    };
    // SAFETY: this single-threaded module has no imports or callbacks. Copy
    // the fixed buffer before using slices; size has only the two values above.
    let bytes = unsafe { INPUT };
    Groth16Verifier::verify(
        &bytes[..PROOF],
        &bytes[PROOF..PROOF + size],
        vkey,
        &GROTH16_VK_BYTES,
    )
    .is_ok()
}
