// SPDX-License-Identifier: AGPL-3.0-or-later
//! Export the vendor Aptos HEAD framework bundle linked through the existing
//! `aptos-cached-packages` dependency, as canonical BCS, to a new file.
//! Nothing from any Ranvier candidate is read. The digest is checked before
//! anything is written, so an unexpected dependency graph fails closed.
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use std::{fs::OpenOptions, io::Write, path::PathBuf};

/// Observed for upstream rev e33e3c1b in repeated local builds. A different
/// compiler, toolchain or source tree is not guaranteed to reproduce it.
const SHA3_256: &str = include_str!("../../genesis-module-audit/vendor-head.sha3");
const LEN: usize = 1_149_303;

fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    ensure!(
        args.len() == 1,
        "usage: export_vendor_framework NEW_VENDOR_HEAD_BCS"
    );
    let bundle = aptos_cached_packages::head_release_bundle();
    let bytes = bcs::to_bytes(bundle)?;
    ensure!(
        bytes.len() == LEN,
        "unexpected vendor bundle length {}",
        bytes.len()
    );
    let digest = format!("{:x}", HashValue::sha3_256_of(&bytes));
    ensure!(
        digest == SHA3_256.trim_end(),
        "unexpected vendor bundle SHA3-256 {digest}"
    );
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[0])?
        .write_all(&bytes)?;
    println!("vendor_head_bcs bytes={} sha3_256={digest}", bytes.len());
    Ok(())
}
