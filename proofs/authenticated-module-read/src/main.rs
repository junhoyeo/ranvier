#![no_main]
#[path = "../fixture/mod.rs"]
mod fixture;
use ranvier_authenticated_module_read::verify_module_read;

sp1_zkvm::entrypoint!(main);

pub fn main() {
    let witness = sp1_zkvm::io::read_vec();
    let (value, siblings): (&[u8], Vec<[u8; 32]>) =
        bcs::from_bytes(&witness).expect("invalid witness BCS");
    let module = verify_module_read(&fixture::ROOT, &fixture::module_id(), value, &siblings)
        .expect("unauthenticated module");
    sp1_zkvm::io::commit_slice(module);
}
