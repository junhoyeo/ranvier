// SPDX-License-Identifier: AGPL-3.0-or-later
use std::{env, fs, process};
use subtensor_grandpa_finality_qualification::{
    verify_export_with_ancestor, verify_extrinsic_inclusion,
};

fn parse_hash(hash: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hash.strip_prefix("0x").unwrap_or(hash)).map_err(|_| "invalid hash")?;
    bytes.try_into().map_err(|_| "hash must be 32 bytes".into())
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let mut export = None;
    let mut finalized = None;
    let mut ancestor = None;
    let mut extrinsic_index = None;
    let mut extrinsic = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--export" if export.is_none() => export = Some(args.next().ok_or("missing export path")?),
            "--finalized-hash" if finalized.is_none() => finalized = Some(args.next().ok_or("missing finalized hash")?),
            "--ancestor-hash" if ancestor.is_none() => ancestor = Some(args.next().ok_or("missing ancestor hash")?),
            "--extrinsic-index" if extrinsic_index.is_none() => extrinsic_index = Some(args.next().ok_or("missing extrinsic index")?),
            "--extrinsic-hex" if extrinsic.is_none() => extrinsic = Some(args.next().ok_or("missing extrinsic hex")?),
            _ => return Err("usage: subtensor-grandpa-finality-qualification --export <export.bin> --finalized-hash <0x-hash> [--ancestor-hash <0x-hash>] [--extrinsic-index <index> --extrinsic-hex <0x-scale-bytes>]".into()),
        }
    }
    let path = export.ok_or("missing --export")?;
    let hash = parse_hash(&finalized.ok_or("missing --finalized-hash")?)?;
    let ancestor = ancestor.as_deref().map(parse_hash).transpose()?;
    let data = fs::read(&path).map_err(|e| format!("cannot read export {path}: {e}"))?;
    let verified = verify_export_with_ancestor(&data, hash, ancestor)?;
    let inclusion = match (extrinsic_index, extrinsic) {
        (Some(index), Some(bytes)) => {
            let index: usize = index.parse().map_err(|_| "invalid extrinsic index")?;
            let bytes = hex::decode(bytes.strip_prefix("0x").unwrap_or(&bytes))
                .map_err(|_| "invalid extrinsic hex")?;
            let block_hash = ancestor.unwrap_or(hash);
            verify_extrinsic_inclusion(&data, hash, block_hash, index, &bytes)?;
            Some((block_hash, index, sp_core::hashing::blake2_256(&bytes)))
        }
        (None, None) => None,
        _ => return Err("--extrinsic-index and --extrinsic-hex must be supplied together".into()),
    };
    let mut output = serde_json::json!({
        "block_number": verified.block_number,
        "block_hash": format!("0x{}", hex::encode(verified.block_hash)),
        "state_root": format!("0x{}", hex::encode(verified.state_root)),
        "extrinsics_root": format!("0x{}", hex::encode(verified.extrinsics_root)),
    });
    if let Some(header) = verified.ancestor {
        output["ancestor"] = serde_json::json!({
            "block_number": header.block_number,
            "block_hash": format!("0x{}", hex::encode(header.block_hash)),
            "state_root": format!("0x{}", hex::encode(header.state_root)),
            "extrinsics_root": format!("0x{}", hex::encode(header.extrinsics_root)),
        });
    }
    if let Some((block_hash, index, extrinsic_blake2_256)) = inclusion {
        output["extrinsic_inclusion"] = serde_json::json!({
            "block_hash": format!("0x{}", hex::encode(block_hash)),
            "index": index,
            "scale_bytes_blake2_256": format!("0x{}", hex::encode(extrinsic_blake2_256)),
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
