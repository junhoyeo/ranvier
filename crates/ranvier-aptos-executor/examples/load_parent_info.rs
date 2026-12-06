// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local fixture parent diagnostic; not a chain trust anchor.
use anyhow::{Context, Result};
use ranvier_aptos_executor::wire::decode_snapshot;
use std::{env, fs};

fn main() -> Result<()> {
    let path = env::args_os().nth(1).context("expected parent path")?;
    let parent = decode_snapshot(&fs::read(path)?)?;
    println!(
        "root={} version={} chain_id={}",
        parent.root, parent.version, parent.chain_id
    );
    Ok(())
}
