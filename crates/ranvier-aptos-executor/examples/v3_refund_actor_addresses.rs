//! Public deterministic diagnostic addresses only. These keys are never secret.
use aptos_transaction_simulation::Account;

fn main() {
    let mut keys = aptos_keygen::KeyGen::from_seed([71; 32]);
    for role in [
        "publisher",
        "creator",
        "creation_sponsor",
        "deletion_sponsor",
    ] {
        let account = Account::new_from_seed(&mut keys);
        println!("{role}={}", account.address().to_hex_literal());
    }
}
