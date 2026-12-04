//! Local CPU reference/control, not an accepted statement or proof.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use ranvier_aptos_executor::{
    state_commitment,
    wire::{chain184_qualification, chain83_local},
    StateSnapshot,
};
use serde::Deserialize;
use std::{env, fs, path::PathBuf};
#[derive(Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
fn main() -> Result<()> {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(Into::into).collect();
    let [parent_path, signed_path, expected_path] = args.as_slice() else {
        anyhow::bail!("usage: chain184_payment_qualification PARENT SIGNED EXPECTED_PUBLIC")
    };
    let parent_bytes = fs::read(parent_path)?;
    let signed = fs::read(signed_path)?;
    let expected = fs::read(expected_path)?;
    let parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 7,
        "bad parent"
    );
    ensure!(
        format!("{:x}", state_commitment(&parent.values)?)
            == "9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917",
        "wrong parent"
    );
    let modules = chain83_local::module_bytecode_digest(&parent.values)?;
    eprintln!("independently measured full module digest: {modules}");
    let public = chain184_qualification::execute(&parent_bytes, &signed)?;
    ensure!(
        public == expected,
        "native public commitment differs from independent reference"
    );
    let mut wrong = signed.clone();
    let end = wrong.len().checked_sub(1).context("empty signed input")?;
    wrong[end] ^= 1;
    ensure!(
        chain184_qualification::execute(&parent_bytes, &wrong).is_err(),
        "modified signed input accepted"
    );
    let mut wrong_parent = parent_bytes.clone();
    wrong_parent[0] ^= 1;
    ensure!(
        chain184_qualification::execute(&wrong_parent, &signed).is_err(),
        "modified parent accepted"
    );
    let mut wrong_public = public.clone();
    let end = wrong_public.len() - 1;
    wrong_public[end] ^= 1;
    ensure!(wrong_public != expected, "different commitment matched");
    println!(
        "{}",
        serde_json::json!({"diagnostic_only":true,"pre_root":format!("{:x}",state_commitment(&parent.values)?),"module_digest":modules,"signed_vector_sha3":format!("{:x}",HashValue::sha3_256_of(&signed)),"public_hex":ranvier_core::sha256::hex(&public)})
    );
    Ok(())
}
