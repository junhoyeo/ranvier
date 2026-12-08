// SPDX-License-Identifier: AGPL-3.0-or-later
#![no_main]

use sha2::{Digest, Sha256};

sp1_zkvm::entrypoint!(main);

// Diagnostic safeguard only. The host must enforce it before read_vec.
const MAX_INPUT: usize = 1024 * 1024;

pub fn main() {
    let mode_record = sp1_zkvm::io::read_vec();
    assert_eq!(mode_record.as_slice(), &[2], "expected candidate mode 2");
    let input = sp1_zkvm::io::read_vec();
    assert!(input.len() <= MAX_INPUT, "input exceeds diagnostic limit");
    let alignment = (input.as_ptr() as usize % 8) as u8;
    let digest = Sha256::digest(&input);
    let mut receipt = [0u8; 46];
    receipt[..8].copy_from_slice(b"RVDAH001");
    receipt[8] = 2;
    receipt[9..13].copy_from_slice(&(input.len() as u32).to_le_bytes());
    receipt[13] = alignment;
    receipt[14..].copy_from_slice(&digest);
    sp1_zkvm::io::commit_slice(&receipt);
}
