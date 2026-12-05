// SPDX-License-Identifier: AGPL-3.0-or-later
#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
    let data = sp1_zkvm::io::read_vec();
    assert_eq!(data.len() % 32, 0);
    let r = [0x42u8; 32];
    let msg = b"ranvier-ed25519-raw-hash-test";
    let mut output = Vec::new();
    for chunk in data.chunks_exact(32) {
        let a: [u8; 32] = chunk.try_into().unwrap();
        let point = ranvier_ed25519_core::diagnostic_decompress(&a);
        output.push(u8::from(point.is_some()));
        output.extend_from_slice(&point.unwrap_or([0; 32]));
        output.extend_from_slice(&ranvier_ed25519_core::diagnostic_challenge(&a, &r, msg));
    }
    sp1_zkvm::io::commit_slice(&output);
}
