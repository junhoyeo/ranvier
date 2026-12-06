// SPDX-License-Identifier: AGPL-3.0-or-later
//! Provisional replay-envelope codec and #219 queue hashing, not admission.
//!
//! The witness is deliberately excluded. Callers must authenticate it to the
//! parent root, count its actual bytes in the work evaluator, and establish
//! all queue/deposit facts against the vault. No codec result authorizes a PV.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

pub const DA_DOMAIN: &[u8] = b"ranvier/da-envelope/v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplayEnvelope {
    /// BCS enum discriminant 0. This layout is proposed, not frozen.
    V1(ReplayEnvelopeV1),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayEnvelopeV1 {
    pub parent_root: [u8; 32],
    pub parent_version: u64,
    /// U256, 32-byte big-endian.
    pub forced_from: [u8; 32],
    pub forced_acc_from: [u8; 32],
    /// U256, 32-byte big-endian. Vault checks anchor and due prefix.
    pub anchor_block: [u8; 32],
    /// None or exactly two ordered system-deposit records.
    pub issuance: Option<[DepositV1; 2]>,
    pub forced: Vec<ForcedV1>,
    pub ordinary: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositV1 {
    pub receiver: [u8; 32],
    pub refund: [u8; 32],
    pub amount_rao: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForcedV1 {
    /// U256, 32-byte big-endian, equal to from + position.
    pub index: [u8; 32],
    pub enqueuer: [u8; 20],
    /// U256, 32-byte big-endian, from queue record.
    pub deadline: [u8; 32],
    /// Exact bytes enqueued. Opaque malformed bytes may be a forced Discard.
    pub signed_bytes: Vec<u8>,
}

/// Caller-supplied diagnostic limits are not trusted execution policy. A guest
/// must derive its limits from its independently pinned compiled spec.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_envelope_bytes: usize,
    pub max_forced_items: usize,
    pub max_ordinary_items: usize,
    pub max_signed_bytes: usize,
}

impl ReplayEnvelope {
    /// Check canonical BCS and simple shape limits. This does not verify
    /// signatures, outputs, queue membership, maturity or state transitions.
    /// The byte cap must be enforced before allocating or reading input; this
    /// function alone does not bound allocation in the enclosing I/O layer.
    pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Self> {
        ensure!(bytes.len() <= limits.max_envelope_bytes, "oversized envelope");
        let envelope: Self = bcs::from_bytes(bytes).context("invalid replay envelope")?;
        ensure!(bcs::to_bytes(&envelope)? == bytes, "noncanonical replay envelope");
        let Self::V1(body) = &envelope;
        ensure!(body.forced.len() <= limits.max_forced_items && body.ordinary.len() <= limits.max_ordinary_items,
            "too many transaction items");
        if let Some(records) = &body.issuance {
            for record in records {
                ensure!(record.amount_rao > 0 && record.receiver != [0; 32] && record.refund != [0; 32],
                    "invalid issuance record");
            }
        }
        let mut index = body.forced_from;
        for item in &body.forced {
            ensure!(item.index == index, "noncontiguous forced index");
            ensure!(!item.signed_bytes.is_empty() && item.signed_bytes.len() <= limits.max_signed_bytes,
                "invalid forced byte length");
            index = increment(index).context("forced index overflow")?;
        }
        for item in &body.ordinary {
            ensure!(!item.is_empty() && item.len() <= limits.max_signed_bytes, "invalid ordinary byte length");
        }
        Ok(envelope)
    }

    pub fn da_commitment(bytes: &[u8]) -> Result<[u8; 32]> {
        let len = u64::try_from(bytes.len())?;
        let mut hasher = Keccak256::new();
        hasher.update(DA_DOMAIN);
        hasher.update(len.to_be_bytes());
        hasher.update(bytes);
        Ok(hasher.finalize().into())
    }
}

/// Derive a candidate checkpoint over exactly the envelope's forced bytes. The
/// vault must compare both `from`/starting checkpoint and the end checkpoint
/// against its own queue storage. This helper does not authenticate records.
pub fn forced_checkpoint(body: &ReplayEnvelopeV1) -> Result<([u8; 32], [u8; 32])> {
    let mut index = body.forced_from;
    let mut accumulator = body.forced_acc_from;
    for item in &body.forced {
        ensure!(item.index == index, "noncontiguous forced index");
        let mut preimage = [0u8; 160];
        preimage[..32].copy_from_slice(&accumulator);
        preimage[32..64].copy_from_slice(&index);
        preimage[76..96].copy_from_slice(&item.enqueuer);
        preimage[96..128].copy_from_slice(&Keccak256::digest(&item.signed_bytes));
        preimage[128..].copy_from_slice(&item.deadline);
        accumulator = Keccak256::digest(preimage).into();
        index = increment(index).context("forced index overflow")?;
    }
    Ok((index, accumulator))
}

fn increment(mut value: [u8; 32]) -> Option<[u8; 32]> {
    for byte in value.iter_mut().rev() {
        let (next, overflow) = byte.overflowing_add(1);
        *byte = next;
        if !overflow { return Some(value); }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(value: &str) -> Vec<u8> {
        assert_eq!(value.len() % 2, 0);
        value.as_bytes().chunks_exact(2).map(|part| {
            u8::from_str_radix(std::str::from_utf8(part).unwrap(), 16).unwrap()
        }).collect()
    }
    fn fixture() -> (ReplayEnvelope, Vec<u8>, serde_json::Value) {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../fixtures/v3-replay-envelope/asymmetric.json"
        )).unwrap();
        let bytes = decode_hex(vector["envelope_bcs_hex"].as_str().unwrap());
        let limits = Limits { max_envelope_bytes: 1024, max_forced_items: 2,
            max_ordinary_items: 2, max_signed_bytes: 1024 };
        (ReplayEnvelope::decode(&bytes, &limits).unwrap(), bytes, vector)
    }
    #[test]
    fn matches_independent_bcs_and_keccak_vectors() {
        let (envelope, bytes, vector) = fixture();
        assert_eq!(bcs::to_bytes(&envelope).unwrap(), bytes);
        let ReplayEnvelope::V1(body) = envelope;
        assert_eq!(body.parent_version, 7);
        let (end, hash) = forced_checkpoint(&body).unwrap();
        assert_eq!(end.as_slice(), decode_hex(vector["forced_to_hex"].as_str().unwrap()));
        assert_eq!(hash.as_slice(), decode_hex(vector["forced_acc_to_hex"].as_str().unwrap()));
        assert_eq!(ReplayEnvelope::da_commitment(&bytes).unwrap().as_slice(),
            decode_hex(vector["da_commitment_hex"].as_str().unwrap()));
    }
    #[test]
    fn rejects_bad_lengths_indices_and_noncanonical_data() {
        let (envelope, bytes, _) = fixture();
        let limits = Limits { max_envelope_bytes: 1024, max_forced_items: 2,
            max_ordinary_items: 2, max_signed_bytes: 1024 };
        let mut trailing = bytes.clone(); trailing.push(0);
        assert!(ReplayEnvelope::decode(&trailing, &limits).is_err());
        let mut nonminimal = vec![0x80, 0]; nonminimal.extend_from_slice(&bytes[1..]);
        assert!(ReplayEnvelope::decode(&nonminimal, &limits).is_err());
        assert!(ReplayEnvelope::decode(&bytes, &Limits { max_envelope_bytes: bytes.len() - 1, ..limits }).is_err());
        let ReplayEnvelope::V1(mut body) = envelope;
        body.forced[0].index[31] += 1;
        assert!(forced_checkpoint(&body).is_err());
        assert!(ReplayEnvelope::decode(&bcs::to_bytes(&ReplayEnvelope::V1(body.clone())).unwrap(), &limits).is_err());
        body.forced_from = [0xff; 32]; body.forced[0].index = body.forced_from;
        assert!(forced_checkpoint(&body).is_err());
    }
    #[test]
    fn forced_bytes_are_opaque_but_bound() {
        let (envelope, bytes, _) = fixture();
        let ReplayEnvelope::V1(mut body) = envelope;
        let original = forced_checkpoint(&body).unwrap().1;
        body.forced[0].signed_bytes[0] ^= 0xff;
        assert_ne!(forced_checkpoint(&body).unwrap().1, original);
        let altered = bcs::to_bytes(&ReplayEnvelope::V1(body)).unwrap();
        assert_ne!(ReplayEnvelope::da_commitment(&bytes).unwrap(), ReplayEnvelope::da_commitment(&altered).unwrap());
    }
}
