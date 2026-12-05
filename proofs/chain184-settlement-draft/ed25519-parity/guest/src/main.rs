// SPDX-License-Identifier: AGPL-3.0-or-later
#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
 let data=sp1_zkvm::io::read_vec(); let mut p=0; let mut bits=Vec::new();
 while p<data.len() { let mut v=Vec::new(); for _ in 0..3 { let len=u32::from_le_bytes(data[p..p+4].try_into().unwrap()) as usize; p+=4; v.push(&data[p..p+len]); p+=len; }
 bits.push(u8::from(ranvier_ed25519_core::verify(v[0],v[1],v[2]))); }
 sp1_zkvm::io::commit_slice(&bits);
}
