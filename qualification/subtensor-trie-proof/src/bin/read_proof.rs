// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read one storage key from an RPC proof under an independently authenticated root.
//! Success authenticates either a value or absence; inspect JSON `value`, not just the exit code.
use sp_core::{Blake2Hasher, H256};
use sp_trie::{read_trie_value, LayoutV1, StorageProof};
use std::{env, fs};

fn bytes(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s.strip_prefix("0x").ok_or("missing 0x prefix")?).map_err(|e| e.to_string())
}
fn read(root: H256, key: &[u8], nodes: Vec<Vec<u8>>) -> Result<Option<Vec<u8>>, String> {
    let db = StorageProof::new(nodes).into_memory_db::<Blake2Hasher>();
    read_trie_value::<LayoutV1<Blake2Hasher>, _>(&db, &root, key, None, None)
        .map_err(|e| format!("invalid proof: {e:?}"))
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
    let value = read(H256::from_slice(&root), &key, nodes)?;
    let value = value.map(|bytes| format!("0x{}", hex::encode(bytes)));
    println!(
        "{}",
        serde_json::json!({"state_root": args[0], "block_hash": args[1], "key": args[2], "value": value})
    );
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("verification failed: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sp_trie::{Recorder, TrieDBBuilder, TrieDBMutBuilder};
    use trie_db::{Trie, TrieMut};

    #[test]
    fn proven_presence_and_absence_differ_from_incomplete_proof() {
        type Layout = LayoutV1<Blake2Hasher>;
        let mut db = StorageProof::new(Vec::<Vec<u8>>::new()).into_memory_db::<Blake2Hasher>();
        let mut root = H256::default();
        {
            let mut trie = TrieDBMutBuilder::<Layout>::new(&mut db, &mut root).build();
            trie.insert(b"present", b"value").unwrap();
            trie.insert(b"other", b"other value").unwrap();
        }
        let make_proof = |key: &[u8]| {
            let mut recorder = Recorder::<Layout>::new();
            {
                let trie = TrieDBBuilder::<Layout>::new(&db, &root)
                    .with_recorder(&mut recorder)
                    .build();
                trie.get(key).unwrap();
            }
            recorder
                .drain()
                .into_iter()
                .map(|node| node.data)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            read(root, b"present", make_proof(b"present")).unwrap(),
            Some(b"value".to_vec())
        );
        let absent_proof = make_proof(b"absent");
        assert_eq!(read(root, b"absent", absent_proof.clone()).unwrap(), None);
        assert!(read(root, b"absent", vec![]).is_err());
        let mut bad_root = root;
        bad_root.0[0] ^= 1;
        assert!(read(bad_root, b"absent", absent_proof).is_err());
    }
}
