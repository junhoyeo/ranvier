// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bounded WASI adapter for the two public Autopilot examples.
use super::{
    decode_exact, read_trie_value, sha2_256, twox_128, verify, Blake2Hasher, Evidence, Header,
    LayoutV1, ReceiptV4, StorageProof, VerifiedReceipt, H256,
};
use serde_json::Value;

const WASM_INPUT_MAX: usize = 5 * 1024 * 1024;
const WASM_OUTPUT_MAX: usize = 128 * 1024;

fn json_bytes(value: &Value) -> Result<Vec<u8>, String> {
    let text = value.as_str().ok_or("expected hexadecimal string")?;
    if text == "@spec-498" {
        return Err("runtime proof shorthand is only accepted once in each code proof".into());
    }
    hex::decode(text.strip_prefix("0x").unwrap_or(text)).map_err(|e| e.to_string())
}

fn json_hash(value: &Value) -> Result<[u8; 32], String> {
    json_bytes(value)?
        .try_into()
        .map_err(|_| "expected 32-byte hash".into())
}

fn json_proof(
    value: &Value,
    expected_at: [u8; 32],
    require_runtime_node: bool,
) -> Result<Vec<Vec<u8>>, String> {
    if json_hash(&value["at"])? != expected_at {
        return Err("proof `at` differs from its authenticated block".into());
    }
    let nodes = value["proof"].as_array().ok_or("missing proof nodes")?;
    if nodes.len() > 256 {
        return Err("too many proof nodes".into());
    }
    let runtime_nodes = nodes
        .iter()
        .filter(|node| node.as_str() == Some("@spec-498"))
        .count();
    if require_runtime_node {
        if runtime_nodes != 1 {
            return Err("code proof must contain exactly one immutable runtime node".into());
        }
    } else if runtime_nodes != 0 {
        return Err("runtime proof shorthand is not allowed in this proof".into());
    }
    nodes
        .iter()
        .map(|node| {
            if node.as_str() == Some("@spec-498") {
                Ok(subtensor_grandpa_finality_qualification::spec_498_runtime_node())
            } else {
                json_bytes(node)
            }
        })
        .collect()
}

fn log_json(receipt: &ReceiptV4) -> Result<Vec<Value>, String> {
    let raw = match receipt {
        ReceiptV4::Legacy(value)
        | ReceiptV4::EIP2930(value)
        | ReceiptV4::EIP1559(value)
        | ReceiptV4::EIP7702(value) => value,
    };
    if raw.logs.len() > 32 {
        return Err("too many receipt logs".into());
    }
    raw.logs
        .iter()
        .map(|log| {
            if log.topics.len() > 4 || log.data.len() > 16 * 1024 {
                return Err("receipt log exceeds browser bounds".into());
            }
            Ok(serde_json::json!({
                "address": format!("0x{}", hex::encode(log.address.as_bytes())),
                "topics": log.topics.iter().map(|topic| format!("0x{}", hex::encode(topic.as_bytes()))).collect::<Vec<_>>(),
                "data": format!("0x{}", hex::encode(&log.data)),
            }))
        })
        .collect()
}

fn receipt_succeeded(receipt: &ReceiptV4) -> bool {
    match receipt {
        ReceiptV4::Legacy(value)
        | ReceiptV4::EIP2930(value)
        | ReceiptV4::EIP1559(value)
        | ReceiptV4::EIP7702(value) => value.status_code == 1,
    }
}

// On this profile, Frontier stores Solidity slots under two Blake2_128Concat
// keys. Neither the RPC key nor the root supplied with a witness is trusted.
fn account_key(item: &[u8], address: &[u8]) -> Vec<u8> {
    let mut key = twox_128(b"EVM").to_vec();
    key.extend(twox_128(item));
    key.extend(sp_core::hashing::blake2_128(address));
    key.extend(address);
    key
}

fn read_value(root: [u8; 32], proof: Vec<Vec<u8>>, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let db = StorageProof::new(proof).into_memory_db::<Blake2Hasher>();
    read_trie_value::<LayoutV1<Blake2Hasher>, _>(&db, &H256::from(root), key, None, None)
        .map_err(|e| format!("invalid storage proof: {e:?}"))
}

fn verify_storage(
    record: &Value,
    verified: &VerifiedReceipt,
    logs: &[Value],
    registry: bool,
) -> Result<(), String> {
    let [log] = logs else {
        return Err("expected one event".into());
    };
    let address = json_bytes(&log["address"])?;
    if address.len() != 20 {
        return Err("expected a contract address".into());
    }
    let id = json_hash(&log["topics"][if registry { 2 } else { 1 }])?;
    let digest = json_hash(&log["topics"][if registry { 3 } else { 2 }])?;
    let mut mapping = [0u8; 64];
    mapping[..32].copy_from_slice(&id);
    mapping[63] = if registry { 0 } else { 3 };
    let mapped = sp_core::hashing::keccak_256(&mapping);
    let prefix = account_key(b"AccountStorages", &address);
    for (side, at, root) in [
        ("before", verified.parent_hash, verified.parent_state_root),
        ("after", verified.block_hash, verified.state_root),
    ] {
        let witness = &record[side];
        let nodes = json_proof(&witness["storage"], at, false)?;
        let read = |slot: [u8; 32]| -> Result<[u8; 32], String> {
            let mut key = prefix.clone();
            key.extend(sp_core::hashing::blake2_128(&slot));
            key.extend(slot);
            match read_value(root, nodes.clone(), &key)? {
                None => Ok([0; 32]),
                Some(bytes) => bytes
                    .try_into()
                    .map_err(|_| "wrong EVM storage width".into()),
            }
        };
        let mut expected = [0u8; 32];
        if side == "after" {
            if registry {
                expected = digest;
            } else {
                expected[31] = 1;
            }
        }
        if read(mapped)? != expected {
            return Err("wrong statement or settlement flag".into());
        }
        if !registry {
            for (name, offset) in [
                ("balances", 0u8),
                ("counters", 1),
                ("pending", 2),
                ("risk", 4),
            ] {
                let mut slot = [0u8; 32];
                slot[31] = offset;
                if read(slot)? != json_hash(&witness[name])? {
                    return Err(format!("wrong market {name}"));
                }
            }
        }
        let programs = witness["programs"]
            .as_array()
            .ok_or("expected contract code proofs")?;
        if programs.len() != 2 {
            return Err("wrong code proof count".into());
        }
        for (i, program) in programs.iter().enumerate() {
            let contract = json_bytes(&program["address"])?;
            if contract.len() != 20 || (i == 0 && address != contract) {
                return Err("unexpected code address".into());
            }
            let key = account_key(b"AccountCodes", &contract);
            let raw = read_value(root, json_proof(&program["proof"], at, false)?, &key)?
                .ok_or("missing contract code")?;
            let code = decode_exact::<Vec<u8>>(&raw)?;
            if code.is_empty() || sha2_256(&code) != json_hash(&program["sha256"])? {
                return Err("contract runtime hash mismatch".into());
            }
        }
    }
    Ok(())
}

fn verify_browser_json(input: &[u8]) -> Result<Vec<u8>, String> {
    if input.len() > WASM_INPUT_MAX {
        return Err("input exceeds browser verification bound".into());
    }
    let frame: Value = serde_json::from_slice(input).map_err(|e| e.to_string())?;
    if frame["version"].as_u64() != Some(1) {
        return Err("unsupported browser receipt version".into());
    }
    let export = json_bytes(&frame["export"])?;
    if export.len() > 2 * 1024 * 1024 {
        return Err("finality export exceeds browser bound".into());
    }
    let finalized_hash = json_hash(&frame["finalizedHash"])?;
    let expected = &frame["expected"];
    let expected_hashes = expected["transactionHashes"]
        .as_array()
        .ok_or("missing expected transaction hashes")?;
    let expected_blocks = expected["blockHashes"]
        .as_array()
        .ok_or("missing expected block hashes")?;
    let expected_roots = expected["stateRoots"]
        .as_array()
        .ok_or("missing expected state roots")?;
    let records = frame["transactions"]
        .as_array()
        .ok_or("missing transaction records")?;
    if records.len() != 2
        || expected_hashes.len() != 2
        || expected_blocks.len() != 2
        || expected_roots.len() != 2
    {
        return Err("exactly two pinned transaction records are required".into());
    }
    let mut output = Vec::with_capacity(2);
    let mut previous_number = 0;
    for index in 0..2 {
        let record = &records[index];
        let block_hash = json_hash(&record["blockHash"])?;
        let tx_hash = json_hash(&record["transactionHash"])?;
        if tx_hash != json_hash(&expected_hashes[index])?
            || block_hash != json_hash(&expected_blocks[index])?
        {
            return Err("record differs from pinned transaction or block hash".into());
        }
        let header = json_bytes(&record["headerScale"])?;
        let extrinsic = json_bytes(&record["extrinsicScale"])?;
        if header.len() > 64 * 1024 || extrinsic.len() > 256 * 1024 {
            return Err("header or extrinsic exceeds browser bound".into());
        }
        let number = decode_exact::<Header>(&header)?.number;
        if number <= previous_number || record["blockNumber"].as_u64() != Some(number.into()) {
            return Err("unexpected registration or settlement height".into());
        }
        previous_number = number;
        let substrate_index = usize::try_from(
            record["extrinsicIndex"]
                .as_u64()
                .ok_or("missing extrinsic index")?,
        )
        .map_err(|_| "extrinsic index overflow")?;
        let allowed = record["allowedTransactionHashes"]
            .as_array()
            .ok_or("missing allowed transaction hashes")?;
        if allowed.len() != 1 || json_hash(&allowed[0])? != tx_hash {
            return Err("only the pinned transaction may appear in the Frontier log".into());
        }
        let parent_hash = json_hash(&record["parentHash"])?;
        let verified = verify(Evidence {
            export: &export,
            finalized_hash,
            block_hash,
            header: &header,
            extrinsic_index: substrate_index,
            extrinsic: &extrinsic,
            receipt_proof: json_proof(&record["receiptProof"], block_hash, false)?,
            parent_code_proof: json_proof(&record["parentCodeProof"], parent_hash, true)?,
            target_code_proof: json_proof(&record["targetCodeProof"], block_hash, true)?,
            parent_pending_proof: json_proof(&record["parentPendingProof"], parent_hash, false)?,
            target_pending_proof: json_proof(&record["targetPendingProof"], block_hash, false)?,
            allowed_transaction_hashes: vec![tx_hash],
            expected_transaction_hash: tx_hash,
        })?;
        if verified.state_root != json_hash(&expected_roots[index])? {
            return Err("authenticated state root differs from pinned root".into());
        }
        if verified.parent_hash != parent_hash {
            return Err("authenticated parent hash differs from record parent hash".into());
        }
        if !receipt_succeeded(&verified.receipt) {
            return Err("Ethereum receipt status_code is not success".into());
        }
        let logs = log_json(&verified.receipt)?;
        if record["expectedLogs"].as_array() != Some(&logs) {
            return Err("receipt logs differ from expected logs".into());
        }
        verify_storage(record, &verified, &logs, index == 0)?;
        output.push(serde_json::json!({
            "transactionHash": format!("0x{}", hex::encode(verified.transaction_hash)),
            "blockHash": format!("0x{}", hex::encode(verified.block_hash)),
            "stateRoot": format!("0x{}", hex::encode(verified.state_root)),
            "parentHash": format!("0x{}", hex::encode(verified.parent_hash)),
            "parentStateRoot": format!("0x{}", hex::encode(verified.parent_state_root)),
            "ethereumBlockHash": format!("0x{}", hex::encode(verified.ethereum_block_hash)),
            "substrateIndex": verified.substrate_index,
            "ethereumIndex": verified.ethereum_index,
            "logs": logs,
        }));
    }
    let bytes = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "ok": true,
        "finalizedHash": format!("0x{}", hex::encode(finalized_hash)),
        "transactions": output,
    }))
    .map_err(|e| e.to_string())?;
    if bytes.len() > WASM_OUTPUT_MAX {
        return Err("verified receipt exceeds browser output bound".into());
    }
    Ok(bytes)
}

/// Allocate caller-owned linear memory for `verify_json`. The returned pointer
/// is valid for exactly `len` bytes until `dealloc` is called.
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len > WASM_INPUT_MAX {
        return core::ptr::null_mut();
    }
    let bytes = vec![0u8; len].into_boxed_slice();
    Box::into_raw(bytes) as *mut u8
}

/// Free a pointer returned by `alloc` or `verify_json` after JavaScript copies
/// the corresponding bytes.
///
/// # Safety
/// The pointer and length must describe a live buffer returned by this instance.
/// The caller must free that buffer exactly once.
#[no_mangle]
pub unsafe extern "C" fn dealloc(pointer: *mut u8, len: usize) {
    if !pointer.is_null() {
        drop(Box::from_raw(core::slice::from_raw_parts_mut(pointer, len)));
    }
}

/// Verify a UTF-8 JSON frame. Returns `(pointer << 32) | length` for an owned
/// UTF-8 JSON response. The response is `{version:1,ok:true,...}` on success
/// and `{version:1,ok:false,error:"..."}` for ordinary validation failures.
/// JavaScript must copy and then call `dealloc`.
///
/// # Safety
/// The pointer must address `len` initialized bytes from this instance's `alloc`
/// and the caller must not mutate or free the buffer during verification.
#[no_mangle]
pub unsafe extern "C" fn verify_json(pointer: *const u8, len: usize) -> u64 {
    let result = if pointer.is_null() || len > WASM_INPUT_MAX {
        Err("invalid browser input pointer or length".to_string())
    } else {
        verify_browser_json(core::slice::from_raw_parts(pointer, len))
    };
    let bytes = match result {
        Ok(bytes) => bytes,
        Err(error) => serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "ok": false,
            "error": error,
        }))
        .unwrap_or_else(|_| b"{\"version\":1,\"ok\":false,\"error\":\"encoding failed\"}".to_vec()),
    };
    let len = bytes.len();
    let pointer = Box::into_raw(bytes.into_boxed_slice()) as *mut u8;
    ((pointer as u64) << 32) | u64::try_from(len).unwrap_or(0)
}
