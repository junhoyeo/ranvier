// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local setup signature and sender-key diagnostic, not genesis ancestry proof.
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use aptos_types::transaction::{
    authenticator::{AccountAuthenticator, AuthenticationKey, TransactionAuthenticator},
    SignedTransaction,
};
use std::fs;
fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("expected setup transaction vector"))?;
    let bytes = fs::read(path)?;
    let hash = HashValue::sha3_256_of(&bytes);
    ensure!(
        format!("{hash:x}") == "3f69e183403e3f83dac57fe4f6236226a6ba49bc146b75e98c974cb06d4255e3",
        "wrong setup vector"
    );
    println!("setup_vector_sha3={hash:x}");
    let transactions: Vec<SignedTransaction> = bcs::from_bytes(&bytes)?;
    ensure!(
        bcs::to_bytes(&transactions)? == bytes,
        "noncanonical vector"
    );
    let mut checked = 0;
    for tx in transactions {
        tx.verify_signature()?;
        let TransactionAuthenticator::FeePayer {
            sender: AccountAuthenticator::Ed25519 { public_key, .. },
            ..
        } = tx.authenticator()
        else {
            anyhow::bail!("unexpected authenticator");
        };
        let auth = AuthenticationKey::ed25519(&public_key).account_address();
        ensure!(auth == tx.sender(), "sender and derived key differ");
        println!(
            "sender={} derived_auth={} seq={}",
            tx.sender(),
            auth,
            tx.sequence_number()
        );
        checked += 1;
    }
    ensure!(checked > 0, "empty vector");
    println!("verified_transactions={checked}");
    Ok(())
}
