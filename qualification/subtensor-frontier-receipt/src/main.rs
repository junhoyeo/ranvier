use ethereum::ReceiptV4;
use std::{env, fs};
use subtensor_frontier_receipt_qualification::{verify, Evidence};

fn bytes(value: &serde_json::Value) -> Result<Vec<u8>, String> {
    let value = value.as_str().ok_or("expected hex string")?;
    hex::decode(value.strip_prefix("0x").unwrap_or(value)).map_err(|e| e.to_string())
}
fn hash(value: &serde_json::Value) -> Result<[u8; 32], String> {
    bytes(value)?
        .try_into()
        .map_err(|_| "expected 32-byte hash".into())
}
fn receipt_proof(value: &serde_json::Value, block_hash: [u8; 32]) -> Result<Vec<Vec<u8>>, String> {
    if hash(&value["at"])? != block_hash {
        return Err("receipt proof at does not match block hash".into());
    }
    value["proof"]
        .as_array()
        .ok_or("missing receipt proof nodes")?
        .iter()
        .map(bytes)
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrong_proof_at_is_rejected() {
        let proof =
            serde_json::json!({"at": format!("0x{}", hex::encode([3u8; 32])), "proof": ["0x0102"]});
        assert_eq!(receipt_proof(&proof, [3; 32]).unwrap(), vec![vec![1, 2]]);
        assert!(receipt_proof(&proof, [4; 32]).is_err());
    }
}
fn run() -> Result<(), String> {
    let path = env::args()
        .nth(1)
        .ok_or("usage: subtensor-frontier-receipt-qualification <evidence.json>")?;
    let data: serde_json::Value =
        serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let export = fs::read(data["export"].as_str().ok_or("missing export path")?)
        .map_err(|e| e.to_string())?;
    let header = bytes(&data["header_scale"])?;
    let extrinsic = bytes(&data["extrinsic_scale"])?;
    let block_hash = hash(&data["block_hash"])?;
    let proof = receipt_proof(&data["receipt_proof"], block_hash)?;
    let parent_at = hash(&data["parent_code_proof"]["at"])?;
    let parent_code_proof = receipt_proof(&data["parent_code_proof"], parent_at)?;
    let target_code_proof = receipt_proof(&data["target_code_proof"], block_hash)?;
    let parent_pending_proof = receipt_proof(&data["parent_pending_proof"], parent_at)?;
    let target_pending_proof = receipt_proof(&data["target_pending_proof"], block_hash)?;
    let allowed_transaction_hashes = data["allowed_transaction_hashes"]
        .as_array()
        .ok_or("missing trusted intent hashes")?
        .iter()
        .map(hash)
        .collect::<Result<Vec<_>, _>>()?;
    let verified = verify(Evidence {
        export: &export,
        finalized_hash: hash(&data["finalized_hash"])?,
        block_hash,
        header: &header,
        extrinsic_index: usize::try_from(
            data["extrinsic_index"]
                .as_u64()
                .ok_or("missing extrinsic index")?,
        )
        .map_err(|e| e.to_string())?,
        extrinsic: &extrinsic,
        receipt_proof: proof,
        parent_code_proof,
        target_code_proof,
        parent_pending_proof,
        target_pending_proof,
        allowed_transaction_hashes,
        expected_transaction_hash: hash(&data["transaction_hash"])?,
    })?;
    if parent_at != verified.parent_hash {
        return Err("parent code proof at does not match authenticated parent".into());
    }
    let receipt = match verified.receipt {
        ReceiptV4::Legacy(r)
        | ReceiptV4::EIP2930(r)
        | ReceiptV4::EIP1559(r)
        | ReceiptV4::EIP7702(r) => r,
    };
    let logs: Vec<_> = receipt.logs.iter().map(|log| serde_json::json!({
        "address": format!("0x{}", hex::encode(log.address.as_bytes())),
        "topics": log.topics.iter().map(|t| format!("0x{}", hex::encode(t.as_bytes()))).collect::<Vec<_>>(),
        "data": format!("0x{}", hex::encode(&log.data)),
    })).collect();
    println!(
        "{}",
        serde_json::json!({
            "block_hash": format!("0x{}", hex::encode(verified.block_hash)),
            "state_root": format!("0x{}", hex::encode(verified.state_root)),
        "parent_hash": format!("0x{}", hex::encode(verified.parent_hash)),
        "parent_state_root": format!("0x{}", hex::encode(verified.parent_state_root)),
            "substrate_index": verified.substrate_index,
            "ethereum_block_hash": format!("0x{}", hex::encode(verified.ethereum_block_hash)),
            "transaction_hash": format!("0x{}", hex::encode(verified.transaction_hash)),
            "ethereum_index": verified.ethereum_index,
            "status": receipt.status_code,
            "cumulative_gas_used": receipt.used_gas.to_string(),
            "logs": logs,
        })
    );
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("verification failed: {e}");
        std::process::exit(1);
    }
}
