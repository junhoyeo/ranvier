#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
    let a = sp1_zkvm::io::read_vec();
    let b = sp1_zkvm::io::read_vec();
    let a = u32::from_le_bytes(a.try_into().expect("four-byte a"));
    let b = u32::from_le_bytes(b.try_into().expect("four-byte b"));
    let sum = a.checked_add(b).expect("overflow");
    sp1_zkvm::io::commit_slice(&sum.to_le_bytes());
}
