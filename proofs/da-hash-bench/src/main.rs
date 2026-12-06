// SPDX-License-Identifier: AGPL-3.0-or-later
#![no_main]

use tiny_keccak::{Hasher, Keccak};

sp1_zkvm::entrypoint!(main);

// Diagnostic limit, not a DA or protocol limit. The host must enforce it
// before supplying input: read_vec allocates before this check runs.
const MAX_INPUT: usize = 1024 * 1024;

pub fn main() {
    // Separate records keep the raw message at the allocator-provided address.
    let mode_record = sp1_zkvm::io::read_vec();
    assert_eq!(mode_record.len(), 1, "mode record must contain one byte");
    let mode = mode_record[0];
    assert!(mode <= 1, "unknown mode");
    let input = sp1_zkvm::io::read_vec();
    assert!(input.len() <= MAX_INPUT, "input exceeds diagnostic limit");
    let alignment = (input.as_ptr() as usize % 8) as u8;
    let digest = match mode {
        0 => ranvier_core::sha256::sha256(&input),
        1 => {
            let mut digest = [0u8; 32];
            let mut hash = Keccak::v256();
            hash.update(&input);
            hash.finalize(&mut digest);
            digest
        }
        _ => panic!("unknown mode"),
    };
    // Fixed-size receipt: magic, mode, input length, alignment, digest.
    let mut receipt = [0u8; 46];
    receipt[..8].copy_from_slice(b"RVDAH001");
    receipt[8] = mode;
    receipt[9..13].copy_from_slice(&(input.len() as u32).to_le_bytes());
    receipt[13] = alignment;
    receipt[14..].copy_from_slice(&digest);
    sp1_zkvm::io::commit_slice(&receipt);
}
