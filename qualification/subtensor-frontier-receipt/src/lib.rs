//! Narrow verifier for private spec-498 qualification evidence, not a general chain client.
use ethereum::{ReceiptV4, TransactionV3};
use parity_scale_codec::{Compact, Decode, Encode};
use sp_core::{
    hashing::{blake2_256, sha2_256, twox_128},
    Blake2Hasher, H256,
};
use sp_trie::{read_trie_value, LayoutV1, StorageProof};
use subtensor_grandpa_finality_qualification::{verify_block_body, verify_export_with_ancestor};

const RUNTIME_SHA256: &str = "7521dae347c93a9d380c9216afc260ff7a272afd10331f734305c9eb95f04f1e";
#[cfg(target_arch = "wasm32")]
mod browser;

pub struct Evidence<'a> {
    pub export: &'a [u8],
    pub finalized_hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub header: &'a [u8],
    pub extrinsic_index: usize,
    pub extrinsic: &'a [u8],
    pub receipt_proof: Vec<Vec<u8>>,
    pub parent_code_proof: Vec<Vec<u8>>,
    pub target_code_proof: Vec<Vec<u8>>,
    pub parent_pending_proof: Vec<Vec<u8>>,
    pub target_pending_proof: Vec<Vec<u8>>,
    pub allowed_transaction_hashes: Vec<[u8; 32]>,
    pub expected_transaction_hash: [u8; 32],
}

pub struct VerifiedReceipt {
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub parent_hash: [u8; 32],
    pub parent_state_root: [u8; 32],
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

fn verify_code(root: [u8; 32], nodes: Vec<Vec<u8>>) -> Result<(), String> {
    let db = StorageProof::new(nodes).into_memory_db::<Blake2Hasher>();
    let code =
        read_trie_value::<LayoutV1<Blake2Hasher>, _>(&db, &H256::from(root), b":code", None, None)
            .map_err(|e| format!("runtime trie proof: {e:?}"))?
            .ok_or("runtime code absent")?;
    if hex::encode(sha2_256(&code)) != RUNTIME_SHA256 {
        return Err("runtime code hash mismatch".into());
    }
    Ok(())
}

fn check_dev_signer(tx: &TransactionV3) -> Result<(), String> {
    let TransactionV3::Legacy(t) = tx else {
        return Err("only legacy transactions supported".into());
    };
    if t.signature.chain_id() != Some(42) {
        return Err("legacy signature must bind chain id 42".into());
    }
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(t.signature.r().as_bytes());
    signature[32..].copy_from_slice(t.signature.s().as_bytes());
    let signature =
        k256::ecdsa::Signature::from_slice(&signature).map_err(|_| "invalid signature")?;
    let recovery_id = k256::ecdsa::RecoveryId::from_byte(t.signature.standard_v())
        .ok_or("invalid recovery id")?;
    let message = ethereum::LegacyTransactionMessage::from(t.clone()).hash();
    let public = k256::ecdsa::VerifyingKey::recover_from_prehash(
        message.as_bytes(),
        &signature,
        recovery_id,
    )
    .map_err(|_| "signature recovery failed")?;
    let point = public.to_encoded_point(false);
    let address = sp_core::hashing::keccak_256(&point.as_bytes()[1..]);
    if hex::encode(&address[12..]) != "f24ff3a9cf04c71dbc94d0b566f7a27b94566cac" {
        return Err("not the pinned Alith dev signer".into());
    }
    Ok(())
}

fn verify_pending_empty(root: [u8; 32], nodes: Vec<Vec<u8>>) -> Result<(), String> {
    let db = StorageProof::new(nodes).into_memory_db::<Blake2Hasher>();
    let key = [
        twox_128(b"MevShield"),
        twox_128(b"CounterForPendingExtrinsics"),
    ]
    .concat();
    let value =
        read_trie_value::<LayoutV1<Blake2Hasher>, _>(&db, &H256::from(root), &key, None, None)
            .map_err(|e| format!("pending counter trie proof: {e:?}"))?;
    if let Some(bytes) = value {
        let count: u32 = decode_exact(&bytes)?;
        if count != 0 {
            return Err("pending shield queue is not empty".into());
        }
    }
    Ok(())
}

fn direct_bare_occurrences(
    body: &[Vec<u8>],
    hash: [u8; 32],
    allowed: &[[u8; 32]],
) -> Result<usize, String> {
    let mut transactions = Vec::new();
    let mut timestamps = 0;
    let mut announcements = 0;
    for ext in body {
        let mut rest = ext.as_slice();
        let Compact(len) =
            Compact::<u32>::decode(&mut rest).map_err(|_| "invalid body extrinsic length")?;
        let consumed = ext.len() - rest.len();
        if Compact(len).encode().as_slice() != &ext[..consumed]
            || len as usize != rest.len()
            || rest.len() < 3
            || !matches!(rest[0], 4 | 5)
        {
            return Err("unsupported body extrinsic format".into());
        }
        match &rest[1..3] {
            [2, 0] => {
                let _: Compact<u64> = decode_exact(&rest[3..])?;
                timestamps += 1;
            }
            [30, 0] => {
                let key: Option<Vec<u8>> = decode_exact(&rest[3..])?;
                if key.as_ref().is_some_and(|v| v.len() != 1184) {
                    return Err("invalid shield key length".into());
                }
                announcements += 1;
            }
            [21, 0] => {
                let tx = transaction(ext)?;
                check_dev_signer(&tx)?;
                let tx_hash = tx.hash().0;
                transactions.push(tx_hash);
            }
            _ => return Err("body contains a call outside the qualification allowlist".into()),
        }
    }
    if timestamps != 1 || announcements != 1 {
        return Err("expected one timestamp and one shield announcement".into());
    }
    if transactions != allowed {
        return Err("body transactions differ from trusted intent list".into());
    }
    Ok(transactions.iter().filter(|h| **h == hash).count())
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
    let (header, body) = verify_block_body(e.export, e.finalized_hash, e.block_hash)?;
    if blake2_256(e.header) != header.block_hash {
        return Err("header hash mismatch".into());
    }
    if body.get(e.extrinsic_index).map(Vec::as_slice) != Some(e.extrinsic) {
        return Err("extrinsic bytes or index mismatch".into());
    }
    let decoded_header: Header = decode_exact(e.header)?;
    if header.block_number <= 1 {
        return Err("genesis parent is not supported".into());
    }
    if decoded_header
        .digest
        .iter()
        .any(|d| matches!(d, DigestItem::RuntimeEnvironmentUpdated))
    {
        return Err("runtime environment updated in target block".into());
    }
    let parent =
        verify_export_with_ancestor(e.export, e.finalized_hash, Some(decoded_header.parent))?
            .ancestor
            .ok_or("missing authenticated parent")?;
    if parent.block_number + 1 != header.block_number {
        return Err("parent number mismatch".into());
    }
    verify_code(parent.state_root, e.parent_code_proof)?;
    verify_code(header.state_root, e.target_code_proof)?;
    verify_pending_empty(parent.state_root, e.parent_pending_proof)?;
    verify_pending_empty(header.state_root, e.target_pending_proof)?;
    let tx = transaction(e.extrinsic)?;
    let tx_hash: [u8; 32] = tx.hash().0;
    if tx_hash != e.expected_transaction_hash {
        return Err("transaction hash mismatch".into());
    }
    if direct_bare_occurrences(&body, tx_hash, &e.allowed_transaction_hashes)? != 1 {
        return Err("selected direct bare transaction absent or ambiguous".into());
    }
    let hashes = digest(e.header)?;
    if hashes.transaction_hashes != e.allowed_transaction_hashes {
        return Err("Frontier digest differs from trusted intent list".into());
    }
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
        parent_hash: parent.block_hash,
        parent_state_root: parent.state_root,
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
        assert!(check_dev_signer(&tx).is_ok());
        let mut unbound = tx.encode();
        let v_offset = unbound.len() - 72;
        unbound[v_offset..v_offset + 8].copy_from_slice(&27u64.to_le_bytes());
        let unbound: TransactionV3 = decode_exact(&unbound).unwrap();
        assert!(check_dev_signer(&unbound).is_err());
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
        let timestamp_xt = vec![16u8, 5, 2, 0, 4];
        let shield_xt = vec![16u8, 5, 30, 0, 0];
        let mut body = vec![5u8, 21, 0];
        body.extend_from_slice(&tx.encode());
        let mut xt = Compact(body.len() as u32).encode();
        xt.extend_from_slice(&body);
        let receipt = ReceiptV4::Legacy(ethereum::EIP658ReceiptData {
            status_code: 1,
            used_gas: 21_000u64.into(),
            logs_bloom: Default::default(),
            logs: vec![ethereum::Log {
                address: [0x11; 20].into(),
                topics: vec![[0x22; 32].into(), [0x33; 32].into()],
                data: vec![0x44, 0x00, 0x55, 0xff],
            }],
        });
        let other_receipt = ReceiptV4::Legacy(ethereum::EIP658ReceiptData {
            status_code: 0,
            used_gas: 1u64.into(),
            logs_bloom: Default::default(),
            logs: vec![],
        });
        let receipt_value = vec![other_receipt, receipt].encode();
        let key = [twox_128(b"Ethereum"), twox_128(b"CurrentReceipts")].concat();
        let mut db = StorageProof::new(Vec::<Vec<u8>>::new()).into_memory_db::<Blake2Hasher>();
        let mut state_root = H256::default();
        {
            let mut trie =
                TrieDBMutBuilder::<LayoutV1<Blake2Hasher>>::new(&mut db, &mut state_root).build();
            trie.insert(&key, &receipt_value).unwrap();
            trie.insert(
                b":code",
                include_bytes!("../../subtensor-grandpa-finality/fixtures/subtensor.wasm"),
            )
            .unwrap();
        }
        let mut recorder = Recorder::<LayoutV1<Blake2Hasher>>::new();
        {
            let trie = TrieDBBuilder::<LayoutV1<Blake2Hasher>>::new(&db, &state_root)
                .with_recorder(&mut recorder)
                .build();
            assert!(trie.get(&key).unwrap().is_some());
            assert!(trie.get(b":code").unwrap().is_some());
            let pending_key = [
                twox_128(b"MevShield"),
                twox_128(b"CounterForPendingExtrinsics"),
            ]
            .concat();
            assert!(trie.get(&pending_key).unwrap().is_none());
        }
        let proof: Vec<Vec<u8>> = recorder.drain().into_iter().map(|r| r.data).collect();
        let ext_root = <LayoutV0<Blake2Hasher> as TrieConfiguration>::ordered_trie_root([
            timestamp_xt.as_slice(),
            shield_xt.as_slice(),
            other_xt.as_slice(),
            xt.as_slice(),
        ]);
        let genesis: [u8; 32] =
            hex::decode("3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650")
                .unwrap()
                .try_into()
                .unwrap();
        let mut parent_db =
            StorageProof::new(Vec::<Vec<u8>>::new()).into_memory_db::<Blake2Hasher>();
        let mut parent_root = H256::default();
        {
            let mut trie =
                TrieDBMutBuilder::<LayoutV1<Blake2Hasher>>::new(&mut parent_db, &mut parent_root)
                    .build();
            trie.insert(
                b":code",
                include_bytes!("../../subtensor-grandpa-finality/fixtures/subtensor.wasm"),
            )
            .unwrap();
            trie.insert(b"parent-only", b"distinct").unwrap();
        }
        let mut parent_recorder = Recorder::<LayoutV1<Blake2Hasher>>::new();
        {
            let trie = TrieDBBuilder::<LayoutV1<Blake2Hasher>>::new(&parent_db, &parent_root)
                .with_recorder(&mut parent_recorder)
                .build();
            assert!(trie.get(b":code").unwrap().is_some());
            let pending_key = [
                twox_128(b"MevShield"),
                twox_128(b"CounterForPendingExtrinsics"),
            ]
            .concat();
            assert!(trie.get(&pending_key).unwrap().is_none());
        }
        let parent_proof: Vec<Vec<u8>> = parent_recorder
            .drain()
            .into_iter()
            .map(|r| r.data)
            .collect();
        assert_ne!(parent_root, state_root);
        assert!(verify_code(parent_root.0, proof.clone()).is_err());
        assert!(verify_code(state_root.0, parent_proof.clone()).is_err());
        assert!(verify_pending_empty(parent_root.0, proof.clone()).is_err());
        assert!(verify_pending_empty(state_root.0, parent_proof.clone()).is_err());
        let empty_root =
            <LayoutV0<Blake2Hasher> as TrieConfiguration>::ordered_trie_root(Vec::<Vec<u8>>::new());
        let parent_header = Header {
            parent: genesis,
            number: 1,
            state_root: parent_root.0,
            extrinsics_root: empty_root.0,
            digest: vec![],
        }
        .encode();
        let parent_hash = blake2_256(&parent_header);
        let frontier = FrontierPostLog::Hashes(Hashes {
            block_hash: [4; 32],
            transaction_hashes: vec![other_hash, hash],
        });
        let header = Header {
            parent: parent_hash,
            number: 2,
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
        let number = 2u32;
        let set_id = 0u64;
        let payload = (1u8, block_hash, number, round, set_id).encode();
        let signature = authority.sign(&payload);
        let mut justification = (round, block_hash, number).encode();
        justification.extend_from_slice(&Compact(1u32).encode());
        justification
            .extend_from_slice(&(block_hash, number, signature.0, authority.public().0).encode());
        justification.extend_from_slice(&Compact(0u32).encode());
        let mut export = 2u64.encode();
        export.extend_from_slice(&parent_header);
        export.extend_from_slice(&Compact(0u32).encode());
        export.push(0);
        export.extend_from_slice(&header);
        export.extend_from_slice(&Compact(4u32).encode());
        export.extend_from_slice(&timestamp_xt);
        export.extend_from_slice(&shield_xt);
        export.extend_from_slice(&other_xt);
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
                receipt_proof: proof.clone(),
                parent_code_proof: parent_proof.clone(),
                target_code_proof: proof.clone(),
                parent_pending_proof: parent_proof.clone(),
                target_pending_proof: proof,
                allowed_transaction_hashes: vec![other_hash, hash],
                expected_transaction_hash: expected,
            })
        };
        for swapped in 0..4 {
            let result = verify(Evidence {
                export: &export,
                finalized_hash: block_hash,
                block_hash,
                header: &header,
                extrinsic_index: 3,
                extrinsic: &xt,
                receipt_proof: proof.clone(),
                parent_code_proof: if swapped == 0 {
                    proof.clone()
                } else {
                    parent_proof.clone()
                },
                target_code_proof: if swapped == 1 {
                    parent_proof.clone()
                } else {
                    proof.clone()
                },
                parent_pending_proof: if swapped == 2 {
                    proof.clone()
                } else {
                    parent_proof.clone()
                },
                target_pending_proof: if swapped == 3 {
                    parent_proof.clone()
                } else {
                    proof.clone()
                },
                allowed_transaction_hashes: vec![other_hash, hash],
                expected_transaction_hash: hash,
            });
            assert!(result.is_err());
        }
        let result = verify_it(&export, &header, &xt, proof.clone(), hash, 3).unwrap();
        assert_eq!(result.substrate_index, 3);
        assert_eq!(result.ethereum_index, 1);
        let candidates = vec![
            timestamp_xt.clone(),
            shield_xt.clone(),
            other_xt.clone(),
            xt.clone(),
        ];
        assert_eq!(
            direct_bare_occurrences(&candidates, hash, &[other_hash, hash]).unwrap(),
            1
        );
        assert!(direct_bare_occurrences(&candidates, hash, &[hash]).is_err());
        assert!(direct_bare_occurrences(&candidates, hash, &[hash, other_hash]).is_err());
        assert!(direct_bare_occurrences(&candidates, hash, &[other_hash, hash, [0; 32]]).is_err());
        let mut general = candidates.clone();
        general[0][1] = 0x45;
        assert!(direct_bare_occurrences(&general, hash, &[other_hash, hash]).is_err());
        assert!(verify_code([0; 32], proof.clone()).is_err());
        assert!(verify_pending_empty([0; 32], proof.clone()).is_err());
        let ReceiptV4::Legacy(r) = result.receipt else {
            panic!("wrong receipt type")
        };
        assert_eq!(r.status_code, 1);
        assert_eq!(r.used_gas.to_string(), "21000");
        assert_eq!(r.logs.len(), 1);
        assert_eq!(r.logs[0].address.as_bytes(), &[0x11; 20]);
        assert_eq!(r.logs[0].topics.len(), 2);
        assert_eq!(r.logs[0].topics[0].as_bytes(), &[0x22; 32]);
        assert_eq!(r.logs[0].topics[1].as_bytes(), &[0x33; 32]);
        assert_eq!(r.logs[0].data, [0x44, 0x00, 0x55, 0xff]);
        assert!(verify_it(&export, &header, &xt, proof.clone(), [0; 32], 3).is_err());
        assert!(verify_it(&export, &header, &xt, proof.clone(), hash, 0).is_err());
        let mut bad_header = header.clone();
        bad_header[0] ^= 1;
        assert!(verify_it(&export, &bad_header, &xt, proof.clone(), hash, 3).is_err());
        let mut bad_xt = xt.clone();
        *bad_xt.last_mut().unwrap() ^= 1;
        assert!(verify_it(&export, &header, &bad_xt, proof.clone(), hash, 3).is_err());
        // Corrupt only the receipt value node; all code and counter proofs remain intact.
        let mut altered_receipt_proof = proof.clone();
        let value_node = altered_receipt_proof
            .iter_mut()
            .find(|node| **node == receipt_value)
            .expect("fixture receipt value is an external trie node");
        *value_node.last_mut().unwrap() ^= 1;
        let receipt_error = verify(Evidence {
            export: &export,
            finalized_hash: block_hash,
            block_hash,
            header: &header,
            extrinsic_index: 3,
            extrinsic: &xt,
            receipt_proof: altered_receipt_proof,
            parent_code_proof: parent_proof.clone(),
            target_code_proof: proof.clone(),
            parent_pending_proof: parent_proof.clone(),
            target_pending_proof: proof.clone(),
            allowed_transaction_hashes: vec![other_hash, hash],
            expected_transaction_hash: hash,
        })
        .err()
        .expect("altered receipt value must fail");
        assert!(
            receipt_error.starts_with("receipt trie proof:"),
            "{receipt_error}"
        );
        let mut bad_proof = proof.clone();
        for node in &mut bad_proof {
            node[0] ^= 1;
        }
        assert!(verify_it(&export, &header, &xt, bad_proof, hash, 3).is_err());
        let mut bad_export = export.clone();
        *bad_export.last_mut().unwrap() ^= 1;
        assert!(verify_it(&bad_export, &header, &xt, proof, hash, 3).is_err());
    }

    #[test]
    fn wrong_authenticated_runtime_code_is_rejected() {
        use sp_trie::{Recorder, Trie, TrieDBBuilder, TrieDBMutBuilder, TrieMut};
        let mut db = StorageProof::new(Vec::<Vec<u8>>::new()).into_memory_db::<Blake2Hasher>();
        let mut root = H256::default();
        {
            let mut trie =
                TrieDBMutBuilder::<LayoutV1<Blake2Hasher>>::new(&mut db, &mut root).build();
            trie.insert(b":code", b"not the pinned runtime").unwrap();
        }
        let mut recorder = Recorder::<LayoutV1<Blake2Hasher>>::new();
        {
            let trie = TrieDBBuilder::<LayoutV1<Blake2Hasher>>::new(&db, &root)
                .with_recorder(&mut recorder)
                .build();
            assert!(trie.get(b":code").unwrap().is_some());
        }
        let nodes = recorder.drain().into_iter().map(|r| r.data).collect();
        assert_eq!(
            verify_code(root.0, nodes).err().as_deref(),
            Some("runtime code hash mismatch")
        );
    }

    #[test]
    fn pending_counter_absent_zero_or_nonzero() {
        use sp_trie::{Recorder, Trie, TrieDBBuilder, TrieDBMutBuilder, TrieMut};
        let key = [
            twox_128(b"MevShield"),
            twox_128(b"CounterForPendingExtrinsics"),
        ]
        .concat();
        for count in [None, Some(0u32), Some(1u32)] {
            let mut db = StorageProof::new(Vec::<Vec<u8>>::new()).into_memory_db::<Blake2Hasher>();
            let mut root = H256::default();
            {
                let mut trie =
                    TrieDBMutBuilder::<LayoutV1<Blake2Hasher>>::new(&mut db, &mut root).build();
                trie.insert(b"other", b"some value").unwrap();
                if let Some(value) = count {
                    trie.insert(&key, &value.encode()).unwrap();
                }
            }
            let mut recorder = Recorder::<LayoutV1<Blake2Hasher>>::new();
            {
                let trie = TrieDBBuilder::<LayoutV1<Blake2Hasher>>::new(&db, &root)
                    .with_recorder(&mut recorder)
                    .build();
                let _ = trie.get(&key).unwrap();
            }
            let nodes = recorder.drain().into_iter().map(|r| r.data).collect();
            assert_eq!(
                verify_pending_empty(root.0, nodes).is_ok(),
                count != Some(1)
            );
        }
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
