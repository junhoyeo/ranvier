#![no_main]
#[path = "../../fixture/root.rs"]
mod fixture;
use move_core_types::account_address::AccountAddress;
use ranvier_authenticated_module_read::verify_account_read;

sp1_zkvm::entrypoint!(main);

pub fn main() {
    let requested =
        AccountAddress::from_bytes(sp1_zkvm::io::read_vec()).expect("expected sender address");
    let witness = sp1_zkvm::io::read_vec();
    let (value, siblings): (&[u8], Vec<[u8; 32]>) =
        bcs::from_bytes(&witness).expect("invalid witness BCS");
    let account = verify_account_read(&fixture::ROOT, &requested, value, &siblings)
        .expect("unauthenticated Account");
    sp1_zkvm::io::commit_slice(&account.authentication_key);
    sp1_zkvm::io::commit_slice(&account.sequence_number.to_le_bytes());
}
