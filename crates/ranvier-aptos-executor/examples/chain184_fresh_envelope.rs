// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local codec for the fresh payment fixture. Not an acceptance assertion.
use anyhow::{ensure, Result};
use ranvier_aptos_executor::wire::chain184_envelope;
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
};
fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [input, output] = args.as_slice() else {
        anyhow::bail!("usage: chain184_fresh_envelope SIGNED NEW_ENVELOPE")
    };
    let signed = fs::read(input)?;
    let envelope = chain184_envelope::encode_payment_sparse(&signed)?;
    ensure!(envelope.len() == 989, "unexpected envelope length");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?
        .write_all(&envelope)?;
    Ok(())
}
