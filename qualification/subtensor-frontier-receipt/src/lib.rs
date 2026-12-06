//! Narrow verifier for private spec-498 qualification evidence, not a general chain client.
use ethereum::{ReceiptV4, TransactionV3};
use parity_scale_codec::{Compact, Decode, Encode};
use sp_core::{
    hashing::{blake2_256, twox_128},
    Blake2Hasher, H256,
};
use sp_trie::{read_trie_value, LayoutV1, StorageProof};
use subtensor_grandpa_finality_qualification::verify_extrinsic_inclusion;

pub struct Evidence<'a> {
    pub export: &'a [u8],
    pub finalized_hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub header: &'a [u8],
    pub extrinsic_index: usize,
    pub extrinsic: &'a [u8],
    pub receipt_proof: Vec<Vec<u8>>,
    pub expected_transaction_hash: [u8; 32],
}

pub struct VerifiedReceipt {
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub substrate_index: usize,
    pub ethereum_block_hash: [u8; 32],
    pub transaction_hash: [u8; 32],
    pub ethereum_index: usize,
    pub receipt: ReceiptV4,
}

fn decode_exact<T: Decode + Encode>(bytes: &[u8]) -> Result<T, String> {
    let mut input = bytes;
    let value = T::decode(&mut input).map_err(|e| format!("SCALE decode: {e}"))?;
    if !input.is_empty() || value.encode() != bytes {
        return Err("noncanonical or trailing SCALE bytes".into());
    }
    Ok(value)
}

fn transaction(extrinsic: &[u8]) -> Result<TransactionV3, String> {
    let mut input = extrinsic;
    let Compact(len) =
        Compact::<u32>::decode(&mut input).map_err(|e| format!("extrinsic length: {e}"))?;
    let prefix_len = extrinsic.len() - input.len();
    if Compact(len).encode().as_slice() != &extrinsic[..prefix_len] || len as usize != input.len() {
        return Err("invalid extrinsic length".into());
    }
    if input.len() < 3 || !matches!(input[0], 4 | 5) || input[1..3] != [21, 0] {
        return Err("not a bare Ethereum.transact extrinsic".into());
    }
    decode_exact(&input[3..])
}

#[derive(Encode, Decode)]
struct Hashes {
    block_hash: [u8; 32],
    transaction_hashes: Vec<[u8; 32]>,
}
#[derive(Encode, Decode)]
enum FrontierPostLog {
    #[codec(index = 1)]
    Hashes(Hashes),
}

#[derive(Encode, Decode)]
struct Header {
    parent: [u8; 32],
    #[codec(compact)]
    number: u32,
    state_root: [u8; 32],
    extrinsics_root: [u8; 32],
    digest: Vec<DigestItem>,
}
#[derive(Encode, Decode, Clone)]
enum DigestItem {
    #[codec(index = 0)]
    Other(Vec<u8>),
    #[codec(index = 4)]
    Consensus([u8; 4], Vec<u8>),
    #[codec(index = 5)]
    Seal([u8; 4], Vec<u8>),
    #[codec(index = 6)]
    PreRuntime([u8; 4], Vec<u8>),
    #[codec(index = 8)]
    RuntimeEnvironmentUpdated,
}

fn digest(header: &[u8]) -> Result<Hashes, String> {
    let header: Header = decode_exact(header)?;
    let mut found = None;
    for item in header.digest {
        match item {
            DigestItem::Consensus(id, payload) if id == *b"fron" => {
                if found.is_some() {
                    return Err("multiple Frontier consensus logs".into());
                }
                let FrontierPostLog::Hashes(value) = decode_exact(&payload)?;
                found = Some(value);
            }
            DigestItem::PreRuntime(id, _) if id == *b"fron" => {
                return Err("Frontier pre-log not supported".into())
            }
            _ => {}
        }
    }
    found.ok_or_else(|| "missing Frontier post-log".into())
}

pub fn verify(e: Evidence<'_>) -> Result<VerifiedReceipt, String> {
    let header = verify_extrinsic_inclusion(
        e.export,
        e.finalized_hash,
        e.block_hash,
        e.extrinsic_index,
        e.extrinsic,
    )?;
    if blake2_256(e.header) != header.block_hash {
        return Err("header hash mismatch".into());
    }
    let tx = transaction(e.extrinsic)?;
    let tx_hash: [u8; 32] = tx.hash().0;
    if tx_hash != e.expected_transaction_hash {
        return Err("transaction hash mismatch".into());
    }
    let hashes = digest(e.header)?;
    let indices: Vec<_> = hashes
        .transaction_hashes
        .iter()
        .enumerate()
        .filter_map(|(i, h)| (h == &tx_hash).then_some(i))
        .collect();
    if indices.len() != 1 {
        return Err("transaction hash absent or ambiguous in Frontier digest".into());
    }
    let index = indices[0];
    let key = [twox_128(b"Ethereum"), twox_128(b"CurrentReceipts")].concat();
    let db = StorageProof::new(e.receipt_proof).into_memory_db::<Blake2Hasher>();
    let raw = read_trie_value::<LayoutV1<Blake2Hasher>, _>(
        &db,
        &H256::from(header.state_root),
        &key,
        None,
        None,
    )
    .map_err(|e| format!("receipt trie proof: {e:?}"))?
    .ok_or("receipt value absent")?;
    let receipts: Vec<ReceiptV4> = decode_exact(&raw)?;
    if receipts.len() != hashes.transaction_hashes.len() {
        return Err("receipt count mismatch".into());
    }
    let receipt = receipts
        .into_iter()
        .nth(index)
        .ok_or("receipt index missing")?;
    if !matches!(
        (&tx, &receipt),
        (TransactionV3::Legacy(_), ReceiptV4::Legacy(_))
            | (TransactionV3::EIP2930(_), ReceiptV4::EIP2930(_))
            | (TransactionV3::EIP1559(_), ReceiptV4::EIP1559(_))
            | (TransactionV3::EIP7702(_), ReceiptV4::EIP7702(_))
    ) {
        return Err("receipt and transaction type mismatch".into());
    }
    Ok(VerifiedReceipt {
        block_hash: header.block_hash,
        state_root: header.state_root,
        substrate_index: e.extrinsic_index,
        ethereum_block_hash: hashes.block_hash,
        transaction_hash: tx_hash,
        ethereum_index: index,
        receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethereum::EnvelopedDecodable;

    #[test]
    fn synthetic_finality_transaction_and_receipt_mutations() {
        use sp_core::{crypto::Pair as _, ed25519};
        use sp_trie::{
            LayoutV0, Recorder, Trie, TrieConfiguration, TrieDBBuilder, TrieDBMutBuilder, TrieMut,
        };
        let capture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../contracts/tao-proof/qualification/evidence/capture.json"
        ))
        .unwrap();
        let raw = hex::decode(
            capture["transactions"][2]["raw_signed_transaction"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
        )
        .unwrap();
        let tx = <TransactionV3 as EnvelopedDecodable>::decode(&raw).unwrap();
        let hash = tx.hash().0;
        let other_raw = hex::decode(
            capture["transactions"][3]["raw_signed_transaction"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
        )
        .unwrap();
        let other_tx = <TransactionV3 as EnvelopedDecodable>::decode(&other_raw).unwrap();
        let other_hash = other_tx.hash().0;
        let mut other_body = vec![5u8, 21, 0];
        other_body.extend_from_slice(&other_tx.encode());
        let mut other_xt = Compact(other_body.len() as u32).encode();
        other_xt.extend_from_slice(&other_body);
        let unrelated_xt = vec![8u8, 5, 0];
        let mut body = vec![5u8, 21, 0];
        body.extend_from_slice(&tx.encode());
        let mut xt = Compact(body.len() as u32).encode();
        xt.extend_from_slice(&body);
        let receipt = ReceiptV4::Legacy(ethereum::EIP658ReceiptData {
            status_code: 1,
            used_gas: 21_000u64.into(),
            logs_bloom: Default::default(),
            logs: vec![ethereum::Log {
                address: Default::default(),
                topics: vec![],
                data: vec![1, 2, 3],
            }],
        });
        let other_receipt = ReceiptV4::Legacy(ethereum::EIP658ReceiptData {
            status_code: 0,
            used_gas: 1u64.into(),
            logs_bloom: Default::default(),
            logs: vec![],
        });
        let key = [twox_128(b"Ethereum"), twox_128(b"CurrentReceipts")].concat();
        let mut db = StorageProof::new(Vec::<Vec<u8>>::new()).into_memory_db::<Blake2Hasher>();
        let mut state_root = H256::default();
        {
            let mut trie =
                TrieDBMutBuilder::<LayoutV1<Blake2Hasher>>::new(&mut db, &mut state_root).build();
            trie.insert(&key, &vec![other_receipt, receipt].encode())
                .unwrap();
        }
        let mut recorder = Recorder::<LayoutV1<Blake2Hasher>>::new();
        {
            let trie = TrieDBBuilder::<LayoutV1<Blake2Hasher>>::new(&db, &state_root)
                .with_recorder(&mut recorder)
                .build();
            assert!(trie.get(&key).unwrap().is_some());
        }
        let proof: Vec<Vec<u8>> = recorder.drain().into_iter().map(|r| r.data).collect();
        let ext_root = <LayoutV0<Blake2Hasher> as TrieConfiguration>::ordered_trie_root([
            other_xt.as_slice(),
            unrelated_xt.as_slice(),
            xt.as_slice(),
        ]);
        let genesis: [u8; 32] =
            hex::decode("3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650")
                .unwrap()
                .try_into()
                .unwrap();
        let frontier = FrontierPostLog::Hashes(Hashes {
            block_hash: [4; 32],
            transaction_hashes: vec![other_hash, hash],
        });
        let header = Header {
            parent: genesis,
            number: 1,
            state_root: state_root.0,
            extrinsics_root: ext_root.0,
            digest: vec![DigestItem::Consensus(*b"fron", frontier.encode())],
        }
        .encode();
        let block_hash = blake2_256(&header);
        // Public //One development authority: a synthetic fixture, not a node-produced block.
        let seed: [u8; 32] =
            hex::decode("0b9081aceaa5dcc6a6164b18291e05a42967d87b71178dd264ddb77396354f4f")
                .unwrap()
                .try_into()
                .unwrap();
        let authority = ed25519::Pair::from_seed(&seed);
        let round = 1u64;
        let number = 1u32;
        let set_id = 0u64;
        let payload = (1u8, block_hash, number, round, set_id).encode();
        let signature = authority.sign(&payload);
        let mut justification = (round, block_hash, number).encode();
        justification.extend_from_slice(&Compact(1u32).encode());
        justification
            .extend_from_slice(&(block_hash, number, signature.0, authority.public().0).encode());
        justification.extend_from_slice(&Compact(0u32).encode());
        let mut export = 1u64.encode();
        export.extend_from_slice(&header);
        export.extend_from_slice(&Compact(3u32).encode());
        export.extend_from_slice(&other_xt);
        export.extend_from_slice(&unrelated_xt);
        export.extend_from_slice(&xt);
        export.push(1);
        export.extend_from_slice(&Compact(1u32).encode());
        export.extend_from_slice(b"FRNK");
        export.extend_from_slice(&justification.encode());
        let verify_it = |export: &[u8],
                         hdr: &[u8],
                         extrinsic: &[u8],
                         proof: Vec<Vec<u8>>,
                         expected: [u8; 32],
                         index: usize| {
            verify(Evidence {
                export,
                finalized_hash: block_hash,
                block_hash,
                header: hdr,
                extrinsic_index: index,
                extrinsic,
                receipt_proof: proof,
                expected_transaction_hash: expected,
            })
        };
        let result = verify_it(&export, &header, &xt, proof.clone(), hash, 2).unwrap();
        assert_eq!(result.substrate_index, 2);
        assert_eq!(result.ethereum_index, 1);
        let ReceiptV4::Legacy(r) = result.receipt else {
            panic!("wrong receipt type")
        };
        assert_eq!(r.status_code, 1);
        assert_eq!(r.logs[0].data, [1, 2, 3]);
        assert!(verify_it(&export, &header, &xt, proof.clone(), [0; 32], 2).is_err());
        assert!(verify_it(&export, &header, &xt, proof.clone(), hash, 0).is_err());
        let mut bad_header = header.clone();
        bad_header[0] ^= 1;
        assert!(verify_it(&export, &bad_header, &xt, proof.clone(), hash, 2).is_err());
        let mut bad_xt = xt.clone();
        *bad_xt.last_mut().unwrap() ^= 1;
        assert!(verify_it(&export, &header, &bad_xt, proof.clone(), hash, 2).is_err());
        let mut bad_proof = proof.clone();
        for node in &mut bad_proof {
            node[0] ^= 1;
        }
        assert!(verify_it(&export, &header, &xt, bad_proof, hash, 2).is_err());
        let mut bad_export = export.clone();
        *bad_export.last_mut().unwrap() ^= 1;
        assert!(verify_it(&bad_export, &header, &xt, proof, hash, 2).is_err());
    }

    #[test]
    fn captured_envelopes_survive_scale_conversion_and_tampering_fails() {
        let capture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../contracts/tao-proof/qualification/evidence/capture.json"
        ))
        .unwrap();
        for row in capture["transactions"].as_array().unwrap() {
            let raw = hex::decode(
                row["raw_signed_transaction"]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("0x"),
            )
            .unwrap();
            let expected = row["tx"].as_str().unwrap().trim_start_matches("0x");
            let tx = <TransactionV3 as EnvelopedDecodable>::decode(&raw).unwrap();
            assert_eq!(hex::encode(tx.hash().0), expected);
            let mut body = vec![5u8, 21, 0];
            body.extend_from_slice(&tx.encode());
            let mut ext = Compact(body.len() as u32).encode();
            ext.extend_from_slice(&body);
            assert_eq!(transaction(&ext).unwrap(), tx);
            let mut trailing = ext.clone();
            trailing.push(0);
            assert!(transaction(&trailing).is_err());
            let mut wrong = Compact(body.len() as u32).encode();
            body[1] ^= 1;
            wrong.extend_from_slice(&body);
            assert!(transaction(&wrong).is_err());
        }
    }

    #[test]
    fn strict_frontier_digest_rejects_duplicate_and_extra_bytes() {
        let hashes = Hashes {
            block_hash: [7; 32],
            transaction_hashes: vec![[3; 32]],
        };
        let payload = FrontierPostLog::Hashes(hashes).encode();
        let log = DigestItem::Consensus(*b"fron", payload.clone());
        let mut header = Header {
            parent: [0; 32],
            number: 1,
            state_root: [0; 32],
            extrinsics_root: [0; 32],
            digest: vec![log.clone()],
        };
        assert_eq!(
            digest(&header.encode()).unwrap().transaction_hashes,
            vec![[3; 32]]
        );
        header.digest.push(log);
        assert!(digest(&header.encode()).is_err());
        header.digest.pop();
        let mut extra = payload;
        extra.push(0);
        header.digest = vec![DigestItem::Consensus(*b"fron", extra)];
        assert!(digest(&header.encode()).is_err());
        header.digest = vec![DigestItem::PreRuntime(*b"fron", vec![])];
        assert!(digest(&header.encode()).is_err());
    }
}
