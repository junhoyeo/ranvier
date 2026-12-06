// SPDX-License-Identifier: AGPL-3.0-or-later
use std::{env, fs, process};
use subtensor_grandpa_finality_qualification::verify_export_with_ancestor;

fn parse_hash(hash: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hash.strip_prefix("0x").unwrap_or(hash)).map_err(|_| "invalid hash")?;
    bytes.try_into().map_err(|_| "hash must be 32 bytes".into())
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let mut export = None;
    let mut finalized = None;
    let mut ancestor = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--export" if export.is_none() => export = Some(args.next().ok_or("missing export path")?),
            "--finalized-hash" if finalized.is_none() => finalized = Some(args.next().ok_or("missing finalized hash")?),
            "--ancestor-hash" if ancestor.is_none() => ancestor = Some(args.next().ok_or("missing ancestor hash")?),
            _ => return Err("usage: subtensor-grandpa-finality-qualification --export <export.bin> --finalized-hash <0x-hash> [--ancestor-hash <0x-hash>]".into()),
        }
    }
    let path = export.ok_or("missing --export")?;
    let hash = parse_hash(&finalized.ok_or("missing --finalized-hash")?)?;
    let ancestor = ancestor.as_deref().map(parse_hash).transpose()?;
    let data = fs::read(&path).map_err(|e| format!("cannot read export {path}: {e}"))?;
    let verified = verify_export_with_ancestor(&data, hash, ancestor)?;
    let mut output = serde_json::json!({
        "block_number": verified.block_number,
        "block_hash": format!("0x{}", hex::encode(verified.block_hash)),
        "state_root": format!("0x{}", hex::encode(verified.state_root)),
    });
    if let Some(header) = verified.ancestor {
        output["ancestor"] = serde_json::json!({
            "block_number": header.block_number,
            "block_hash": format!("0x{}", hex::encode(header.block_hash)),
            "state_root": format!("0x{}", hex::encode(header.state_root)),
        });
    }
    println!("{output}");
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("verification failed: {error}");
        process::exit(1);
    }
}
