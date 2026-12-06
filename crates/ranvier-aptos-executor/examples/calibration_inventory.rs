// SPDX-License-Identifier: AGPL-3.0-or-later
//! Build a module inventory from a separately pinned exact catalog.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use move_binary_format::CompiledModule;
use move_core_types::{account_address::AccountAddress, language_storage::ModuleId};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    ensure!(args.len() == 5, "usage: calibration_inventory MODULE_DIR CATALOG_JSON CATALOG_SHA3 PUBLISHER NEW_INVENTORY_BCS");
    let dir = Path::new(&args[0]);
    let bytes = fs::read(&args[1])?;
    ensure!(
        HashValue::sha3_256_of(&bytes) == HashValue::from_hex(&args[2])?,
        "catalog pin mismatch"
    );
    let catalog: BTreeMap<String, String> = serde_json::from_slice(&bytes)?;
    ensure!(
        !catalog.is_empty() && catalog.len() <= 512,
        "invalid catalog size"
    );
    let publisher: AccountAddress = args[3].parse()?;
    let actual: BTreeSet<String> = fs::read_dir(dir)?
        .map(|entry| -> Result<Option<String>> {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF8 filename"))?;
            if !name.ends_with(".mv") {
                return Ok(None);
            }
            ensure!(entry.file_type()?.is_file(), "module is not a regular file");
            Ok(Some(name))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
    ensure!(
        actual == catalog.keys().cloned().collect(),
        "catalog/module set mismatch"
    );
    let mut modules = BTreeMap::<ModuleId, [u8; 32]>::new();
    for (name, digest) in catalog {
        ensure!(
            PathBuf::from(&name).file_name().and_then(|v| v.to_str()) == Some(name.as_str()),
            "invalid module name"
        );
        let module = fs::read(dir.join(&name)).with_context(|| format!("read {name}"))?;
        let hash = HashValue::sha3_256_of(&module);
        ensure!(
            hash == HashValue::from_hex(&digest)?,
            "module pin mismatch: {name}"
        );
        let compiled = CompiledModule::deserialize(&module)?;
        let id = compiled.self_id();
        ensure!(*id.address() == publisher, "module publisher mismatch");
        ensure!(
            modules.insert(id, *hash.as_ref()).is_none(),
            "duplicate module ID"
        );
    }
    let result = bcs::to_bytes(&modules.into_iter().collect::<Vec<_>>())?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[4])?;
    file.write_all(&result)?;
    file.sync_all()?;
    println!("inventory_sha3={:x}", HashValue::sha3_256_of(&result));
    Ok(())
}
