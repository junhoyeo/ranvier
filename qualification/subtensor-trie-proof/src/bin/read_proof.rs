// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read one storage key from an RPC proof under an independently authenticated root.
use sp_core::{Blake2Hasher, H256};
use sp_trie::{read_trie_value, LayoutV1, StorageProof};
use std::{env, fs};

fn bytes(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s.strip_prefix("0x").ok_or("missing 0x prefix")?).map_err(|e| e.to_string())
}
fn run() -> Result<(), String> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() != 4 {
        return Err("usage: read_proof ROOT_H256 BLOCK_H256 KEY_HEX PROOF_JSON".into());
    }
    let root = bytes(&args[0])?;
    if root.len() != 32 || bytes(&args[1])?.len() != 32 {
        return Err("root and block must be 32 bytes".into());
    }
    let key = bytes(&args[2])?;
    let proof: serde_json::Value =
        serde_json::from_slice(&fs::read(&args[3]).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    if proof["result"]["at"].as_str() != Some(args[1].as_str()) {
        return Err("proof block mismatch".into());
    }
    let nodes = proof["result"]["proof"]
        .as_array()
        .ok_or("missing proof")?
        .iter()
        .map(|n| bytes(n.as_str().ok_or("invalid node")?))
        .collect::<Result<Vec<_>, _>>()?;
    let db = StorageProof::new(nodes).into_memory_db::<Blake2Hasher>();
    let value = read_trie_value::<LayoutV1<Blake2Hasher>, _>(
        &db,
        &H256::from_slice(&root),
        &key,
        None,
        None,
    )
    .map_err(|e| format!("invalid proof: {e:?}"))?;
    let value = value.ok_or("key absent")?;
    println!(
        "{}",
        serde_json::json!({"state_root": args[0], "block_hash": args[1], "key": args[2], "value": format!("0x{}", hex::encode(value))})
    );
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("verification failed: {e}");
        std::process::exit(1);
    }
}
