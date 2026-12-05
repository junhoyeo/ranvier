// SPDX-License-Identifier: AGPL-3.0-or-later
#![no_main]
sp1_zkvm::entrypoint!(main);
use tiny_keccak::{Hasher, Keccak, Sha3, Shake, Xof};

#[repr(align(8))]
struct Buffer([u8; 1040]);

fn feed<H: Hasher>(hasher: &mut H, input: &[u8], step: usize) {
    hasher.update(&[]);
    for chunk in input.chunks(step) {
        hasher.update(chunk);
        hasher.update(&[]);
    }
}

pub fn main() {
    let mut data = Buffer([0; 1040]);
    for i in 0..data.0.len() { data.0[i] = ((i * 73 + 19) % 256) as u8; }
    let lengths = [0,1,7,8,9,31,32,63,64,71,72,73,103,104,105,127,135,136,137,
        143,144,145,167,168,169,255,256,257,271,272,273,287,288,289,335,336,337,
        511,512,1024];
    let steps = [1,7,8,31,135,2048];
    let mut results = Vec::new();
    for offset in 0..8 { for len in lengths { for step in steps {
        let input = &data.0[offset..offset + len];
        for mode in 0..4 {
            let mut hasher = match mode {
                0 => Sha3::v224(), 1 => Sha3::v256(), 2 => Sha3::v384(), _ => Sha3::v512(),
            };
            feed(&mut hasher, input, step);
            let mut out = [0u8; 64];
            let n = match mode { 0 => 28, 1 => 32, 2 => 48, _ => 64 };
            hasher.finalize(&mut out[..n]); results.extend_from_slice(&out[..n]);
            let mut streaming = match mode {
                0 => Keccak::v224(), 1 => Keccak::v256(), 2 => Keccak::v384(), _ => Keccak::v512(),
            };
            let mut single = streaming.clone();
            feed(&mut streaming, input, step); single.update(input);
            let mut chunks_out = [0u8; 64]; let mut single_out = [0u8; 64];
            streaming.finalize(&mut chunks_out[..n]); single.finalize(&mut single_out[..n]);
            assert_eq!(chunks_out[..n], single_out[..n]);
        }
        let mut shake = Shake::v128(); shake.update(&[]);
        for chunk in input.chunks(step) { shake.update(chunk); shake.update(&[]); }
        let mut out = [0u8; 32]; shake.squeeze(&mut out); results.extend_from_slice(&out);
    }}}
    let mut keccak = Keccak::v256(); keccak.update(b"");
    let mut out = [0u8; 32]; keccak.finalize(&mut out);
    assert_eq!(out, [0xc5,0xd2,0x46,0x01,0x86,0xf7,0x23,0x3c,0x92,0x7e,0x7d,0xb2,0xdc,0xc7,0x03,0xc0,
        0xe5,0x00,0xb6,0x53,0xca,0x82,0x27,0x3b,0x7b,0xfa,0xd8,0x04,0x5d,0x85,0xa4,0x70]);
    sp1_zkvm::io::commit_slice(&results);
}
