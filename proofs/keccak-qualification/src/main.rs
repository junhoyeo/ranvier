#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
    use tiny_keccak::{Hasher, Keccak, Sha3};
    let input = sp1_zkvm::io::read_vec();
    let (&algorithm, message) = input.split_first().expect("algorithm byte");
    let mut digest = [0u8; 32];
    match algorithm {
        0 => {
            let mut h = Sha3::v256();
            h.update(message);
            h.finalize(&mut digest);
        }
        1 => {
            let mut h = Keccak::v256();
            h.update(message);
            h.finalize(&mut digest);
        }
        _ => panic!("unknown algorithm"),
    }
    sp1_zkvm::io::commit_slice(&digest);
}
