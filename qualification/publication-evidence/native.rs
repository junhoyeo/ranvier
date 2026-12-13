// SPDX-License-Identifier: AGPL-3.0-or-later
//! Host replay / decoder for the isolated diagnostic, not a proof verifier.
use anyhow::{ensure, Result};
use ranvier_aptos_executor::publication_evidence::{replay, Transcript};
use std::{env, fs, io::Write};

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    ensure!(
        args.len() == 2,
        "usage: publication-replay INPUT NEW_PUBLIC | --decode PUBLIC"
    );
    if args[0] == "--decode" {
        let bytes = fs::read(&args[1])?;
        let transcript: Transcript = bcs::from_bytes(&bytes)?;
        ensure!(
            bcs::to_bytes(&transcript)? == bytes,
            "noncanonical transcript"
        );
        println!("{}", serde_json::to_string_pretty(&transcript)?);
    } else {
        let (root, version) = bcs::from_bytes(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qualification/publication-evidence/fixture-pin.bcs"
        )))?;
        let public = replay(&fs::read(&args[0])?, root, version)?;
        fs::File::create_new(&args[1])?.write_all(&public)?;
    }
    Ok(())
}
