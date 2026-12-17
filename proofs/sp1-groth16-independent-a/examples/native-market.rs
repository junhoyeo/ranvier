// SPDX-License-Identifier: AGPL-3.0-or-later
//! Isolated RVNM verifier. No caller-supplied VK or cross-profile fallback.
use sp1_verifier::{Groth16Verifier, GROTH16_VK_BYTES};

const PROGRAM: &str = "0x00851406273fdc93ca000efec792d59fbc20cd1c6dadde825dfed0df00004b5b";
const HEADER: usize = 112;
const RECORD: usize = 117;
const MAX_RECORDS: usize = 16;
const PROOF: usize = 356;
const BUFFER: usize = PROOF + HEADER + RECORD * MAX_RECORDS;
static mut INPUT: [u8; BUFFER] = [0; BUFFER];

#[no_mangle]
pub extern "C" fn input() -> *mut u8 {
    core::ptr::addr_of_mut!(INPUT).cast()
}

#[no_mangle]
pub extern "C" fn verify(size: usize) -> bool {
    if !(HEADER + RECORD..=BUFFER - PROOF).contains(&size) {
        return false;
    }
    // SAFETY: single-threaded Wasm without imports or callbacks. No shared memory.
    let bytes = unsafe { INPUT };
    let public = &bytes[PROOF..PROOF + size];
    let count = u16::from_be_bytes([public[6], public[7]]) as usize;
    if &public[..6] != b"RVNM\x01\x04" || size != HEADER + count * RECORD {
        return false;
    }
    Groth16Verifier::verify(&bytes[..PROOF], public, PROGRAM, &GROTH16_VK_BYTES).is_ok()
}
