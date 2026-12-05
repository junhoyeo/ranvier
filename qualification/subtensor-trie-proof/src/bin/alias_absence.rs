// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline trie check only. The supplied state root is NOT authenticated here.
use sp_core::{hashing::{blake2_128, twox_128}, Blake2Hasher, H256};
use sp_trie::{read_trie_value, LayoutV1, StorageProof};
use std::{env, fs, process};

fn alias_key(vault: &[u8; 20]) -> Vec<u8> {
    [twox_128(b"HashedAccounts").as_slice(), twox_128(b"EvmAliases").as_slice(),
        blake2_128(vault).as_slice(), vault].concat()
}

fn read_alias(root: H256, vault: &[u8; 20], nodes: Vec<Vec<u8>>) -> Result<Option<Vec<u8>>, String> {
    let db = StorageProof::new(nodes).into_memory_db::<Blake2Hasher>();
    read_trie_value::<LayoutV1<Blake2Hasher>, _>(&db, &root, &alias_key(vault), None, None)
        .map_err(|e| format!("incomplete or invalid proof: {e:?}"))
}

fn fixed_hex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(s.strip_prefix("0x").ok_or("hex requires 0x prefix")?)
        .map_err(|e| e.to_string())?;
    bytes.try_into().map_err(|_| format!("expected {N} bytes"))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 { return Err("usage: alias_absence ROOT_H256 VAULT_H160 RPC_PROOF_JSON".into()); }
    let root = H256::from(fixed_hex::<32>(&args[1])?);
    let vault = fixed_hex::<20>(&args[2])?;
    let raw = fs::read_to_string(&args[3]).map_err(|e| e.to_string())?;
    let response: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let proof = response.get("result").and_then(|r| r.get("proof"))
        .and_then(|v| v.as_array()).ok_or("expected JSON-RPC result.proof array")?;
    let nodes: Result<Vec<_>, _> = proof.iter().map(|n| {
        let s = n.as_str().ok_or("proof node is not a string")?;
        hex::decode(s.strip_prefix("0x").ok_or("proof node requires 0x prefix")?)
            .map_err(|_| "invalid proof node hex")
    }).collect();
    match read_alias(root, &vault, nodes.map_err(str::to_owned)?)? {
        Some(_) => Err("alias is present at supplied root".into()),
        None => {
            println!("alias absent at supplied root; ROOT FINALITY NOT VERIFIED");
            println!("storage_key=0x{}", hex::encode(alias_key(&vault)));
            Ok(())
        }
    }
}

fn main() { if let Err(e) = run() { eprintln!("{e}"); process::exit(1); } }

#[cfg(test)]
mod tests {
    use super::*;
    use sp_trie::{Recorder, TrieDBBuilder, TrieDBMutBuilder};
    use trie_db::{Trie, TrieMut};
    type Layout = LayoutV1<Blake2Hasher>;

    fn proof_for(vault: &[u8; 20], include: bool) -> (H256, Vec<Vec<u8>>) {
        let mut db = StorageProof::new(Vec::<Vec<u8>>::new()).into_memory_db::<Blake2Hasher>();
        let mut root = H256::default();
        let key = alias_key(vault);
        {
            let mut trie = TrieDBMutBuilder::<Layout>::new(&mut db, &mut root).build();
            trie.insert(b"another key", b"another value").unwrap();
            if include { trie.insert(&key, &[7u8; 32]).unwrap(); }
        }
        let mut recorder = Recorder::<Layout>::new();
        {
            let trie = TrieDBBuilder::<Layout>::new(&db, &root).with_recorder(&mut recorder).build();
            trie.get(&key).unwrap();
        }
        (root, recorder.drain().into_iter().map(|n| n.data).collect())
    }

    #[test]
    fn synthetic_absence_is_not_presence_or_incomplete_proof() {
        let vault = [1u8; 20];
        let (root, nodes) = proof_for(&vault, false);
        assert_eq!(read_alias(root, &vault, nodes.clone()).unwrap(), None);
        assert!(read_alias(root, &vault, vec![]).is_err());
        let mut wrong = root; wrong.0[0] ^= 1;
        assert!(read_alias(wrong, &vault, nodes.clone()).is_err());
        let mut corrupt = nodes; corrupt[0][0] ^= 1;
        assert!(read_alias(root, &vault, corrupt).is_err());
        let (root, nodes) = proof_for(&vault, true);
        assert_eq!(read_alias(root, &vault, nodes).unwrap(), Some(vec![7u8; 32]));
    }
    #[test]
    fn exact_key_changes_with_address() {
        let a = [1u8; 20]; let b = [2u8; 20];
        let key = alias_key(&a);
        // Independently generated with xxhash and hashlib; see alias-key-vector.py.
        assert_eq!(hex::encode(&key), "20d87d155b8660279cd539f3787891707f2c3d8844cf5f8061dabe50000f60e2e392a4a5e34b5797e64d765d73e9f9030101010101010101010101010101010101010101");
        assert_eq!(key.len(), 68);
        assert_eq!(&key[48..], &a);
        assert_ne!(key, alias_key(&b));
    }
}
