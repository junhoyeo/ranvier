//! Project an offline, canonical legacy SignedTransaction into signature-precheck inputs.
use anyhow::{bail, ensure, Result};
use aptos_crypto::signing_message;
use aptos_types::transaction::{authenticator::TransactionAuthenticator, SignedTransaction};
use std::{env, fs, path::PathBuf};

fn main() -> Result<()> {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    let [input, output] = args.as_slice() else {
        bail!("usage: ed25519_projection <signed.bcs> <new output directory>");
    };
    let encoded = fs::read(input)?;
    let tx: SignedTransaction = bcs::from_bytes(&encoded)?;
    ensure!(
        bcs::to_bytes(&tx)? == encoded,
        "noncanonical signed transaction"
    );
    let TransactionAuthenticator::Ed25519 {
        public_key,
        signature,
    } = tx.authenticator()
    else {
        bail!("only legacy single-sender Ed25519 is supported");
    };
    tx.verify_signature()?;
    let raw_txn = tx.into_raw_transaction();
    let raw = bcs::to_bytes(&raw_txn)?;
    let message = signing_message(&raw_txn)?;
    fs::create_dir(output)?;
    fs::write(output.join("raw.bcs"), raw)?;
    fs::write(output.join("public-key.bin"), public_key.to_bytes())?;
    fs::write(output.join("signature.bin"), signature.to_bytes())?;
    fs::write(output.join("signing-message.bin"), message)?;
    Ok(())
}
