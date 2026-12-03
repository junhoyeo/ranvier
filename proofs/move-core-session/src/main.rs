#![no_main]

sp1_zkvm::entrypoint!(main);

pub fn main() {
    let bytes = sp1_zkvm::io::read_vec();
    let value = u64::from_le_bytes(bytes.try_into().expect("one little-endian u64"));
    ranvier_sp1_move_core_session::execute(value, 1_000).expect("core Move execution failed");
}
