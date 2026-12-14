// SPDX-License-Identifier: AGPL-3.0-or-later
//! Decode a release bundle and compare named module bytes with retained build output.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_framework::ReleaseBundle;
use move_core_types::language_storage::ModuleId;
use std::{fs, path::PathBuf};

fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    ensure!(
        args.len() == 3,
        "usage: v3_bundle_inspect BUNDLE EXPECTED_MODULE_DIR NEW_OUTPUT_DIR"
    );
    let bundle = fs::read(&args[0])?;
    let release: ReleaseBundle = bcs::from_bytes(&bundle).context("decode release bundle")?;
    let mut found = Vec::new();
    for name in ["transaction_fee", "transaction_validation"] {
        let id: ModuleId = format!("0x1::{name}").parse()?;
        let modules: Vec<_> = release
            .code_and_compiled_modules()
            .into_iter()
            .filter(|(_, module)| module.self_id() == id)
            .collect();
        ensure!(modules.len() == 1, "expected exactly one {id}");
        let bytes = modules[0].0;
        ensure!(
            bytes == fs::read(args[1].join(format!("{name}.mv")))?,
            "{id} differs from retained compiler output"
        );
        found.push((name, bytes.to_vec()));
    }
    fs::create_dir(&args[2])?;
    println!("bundle_sha3={:x}", HashValue::sha3_256_of(&bundle));
    for (name, bytes) in found {
        fs::write(args[2].join(format!("{name}.mv")), &bytes)?;
        println!(
            "{name} bytes={} sha3={:x}",
            bytes.len(),
            HashValue::sha3_256_of(&bytes)
        );
    }
    Ok(())
}
