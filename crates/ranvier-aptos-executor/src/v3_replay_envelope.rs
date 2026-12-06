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
/// Provisional BCS domain; subject to joint vault review before freezing.
pub const ENVELOPE_DOMAIN: [u8; 21] = *b"ranvier/v3/replay/v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplayEnvelope {
    /// BCS enum discriminant 0. This layout is proposed, not frozen.
    V1(ReplayEnvelopeV1),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayEnvelopeV1 {
    pub domain: [u8; 21],
    /// Chain id as U256 big-endian; the vault checks the actual chain.
    pub chain_id: [u8; 32],
    pub vault: [u8; 20],
    pub queue: [u8; 20],
    pub instance: [u8; 32],
    /// Must equal the commitment derived from the same compiled spec.
    pub spec_commitment: [u8; 32],
    pub predecessor: [u8; 32],
    pub height: u64,
    pub epoch: u64,
    pub mode: u8,
    pub parent_root: [u8; 32],
    pub parent_version: u64,
    /// U256, 32-byte big-endian.
    pub forced_from: [u8; 32],
    pub forced_acc_from: [u8; 32],
    /// U256, 32-byte big-endian. Vault checks anchor and due prefix.
    pub anchor_block: [u8; 32],
    /// Ordered zero or more system-deposit records; cap comes from the spec.
    pub issuance: Vec<DepositV1>,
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
    pub max_deposit_items: usize,
    pub max_forced_items: usize,
    pub max_ordinary_items: usize,
    pub max_forced_signed_bytes: usize,
    pub max_ordinary_signed_bytes: usize,
}

/// The parsed envelope remains tied to the exact bytes used for its DA digest.
/// It is not an authenticated queue, state or deployment context.
pub struct DecodedReplay<'a> {
    encoded: &'a [u8],
    envelope: ReplayEnvelope,
}

impl<'a> DecodedReplay<'a> {
    pub fn decode(bytes: &'a [u8], limits: &Limits) -> Result<Self> {
        let envelope = ReplayEnvelope::decode(bytes, limits)?;
        Ok(Self { encoded: bytes, envelope })
    }

    /// Execution must derive all inputs from this parsed envelope.
    pub fn envelope(&self) -> &ReplayEnvelope { &self.envelope }

    pub fn da_commitment(&self) -> Result<[u8; 32]> {
        ReplayEnvelope::da_commitment(self.encoded)
    }

    pub fn forced_checkpoint(&self) -> Result<([u8; 32], [u8; 32])> {
        let ReplayEnvelope::V1(body) = &self.envelope;
        forced_checkpoint(body)
    }

    /// Fold the exact ordered deposit records against a proposed old prefix.
    /// The vault must independently validate old/new prefixes and maturity;
    /// this operation does not authenticate either the prefix or records.
    pub fn deposit_prefix(
        &self,
        old: ranvier_core::tao_deposits::DepositPrefix,
    ) -> Result<ranvier_core::tao_deposits::DepositPrefix> {
        use ranvier_core::tao_deposits::TaoDeposit;
        let ReplayEnvelope::V1(body) = &self.envelope;
        body.issuance.iter().try_fold(old, |prefix, item| {
            prefix.append(&body.instance, &TaoDeposit {
                move_receiver: item.receiver,
                native_refund_account: item.refund,
                amount_rao: item.amount_rao,
            }).context("deposit prefix overflow or zero amount")
        })
    }
}

impl ReplayEnvelope {
    /// Check canonical BCS and simple shape limits. This does not verify
    /// signatures, outputs, queue membership, maturity or state transitions.
    /// The byte cap must be enforced before allocating or reading input; this
    /// function alone does not bound allocation in the enclosing I/O layer.
    fn decode(bytes: &[u8], limits: &Limits) -> Result<Self> {
        ensure!(bytes.len() <= limits.max_envelope_bytes, "oversized envelope");
        preflight(bytes, limits)?;
        let envelope: Self = bcs::from_bytes(bytes).context("invalid replay envelope")?;
        ensure!(bcs::to_bytes(&envelope)? == bytes, "noncanonical replay envelope");
        let Self::V1(body) = &envelope;
        ensure!(body.domain == ENVELOPE_DOMAIN && body.mode <= 1, "invalid domain or mode");
        ensure!(body.forced.len() <= limits.max_forced_items && body.ordinary.len() <= limits.max_ordinary_items,
            "too many transaction items");
        ensure!(body.issuance.len() <= limits.max_deposit_items, "too many deposits");
        for record in &body.issuance {
            ensure!(record.amount_rao > 0 && record.receiver != [0; 32] && record.refund != [0; 32],
                "invalid issuance record");
        }
        let mut index = body.forced_from;
        for item in &body.forced {
            ensure!(item.index == index, "noncontiguous forced index");
            ensure!(!item.signed_bytes.is_empty() && item.signed_bytes.len() <= limits.max_forced_signed_bytes,
                "invalid forced byte length");
            index = increment(index).context("forced index overflow")?;
        }
        for item in &body.ordinary {
            ensure!(!item.is_empty() && item.len() <= limits.max_ordinary_signed_bytes, "invalid ordinary byte length");
        }
        Ok(envelope)
    }

    fn da_commitment(bytes: &[u8]) -> Result<[u8; 32]> {
        let len = u64::try_from(bytes.len())?;
        let mut hasher = Keccak256::new();
        hasher.update(DA_DOMAIN);
        hasher.update(len.to_be_bytes());
        hasher.update(bytes);
        Ok(hasher.finalize().into())
    }
}

/// Scan the BCS structure without allocating any attacker-selected vectors.
/// This is a separate bound from input I/O, which must reject oversized hints
/// before allocating them. The deserializer still validates the full encoding.
fn preflight(bytes: &[u8], limits: &Limits) -> Result<()> {
    fn take(bytes: &[u8], cursor: &mut usize, length: usize) -> Result<()> {
        let end = cursor.checked_add(length).context("length overflow")?;
        ensure!(end <= bytes.len(), "truncated envelope");
        *cursor = end;
        Ok(())
    }
    fn uleb(bytes: &[u8], cursor: &mut usize) -> Result<usize> {
        let mut value = 0u32;
        for i in 0..5 {
            let byte = *bytes.get(*cursor).context("truncated length")?;
            *cursor += 1;
            let part = u32::from(byte & 0x7f);
            ensure!(i < 4 || part <= 0x0f, "length overflow");
            value |= part << (7 * i);
            if byte & 0x80 == 0 {
                ensure!(i == 0 || part != 0, "nonminimal length");
                return usize::try_from(value).context("length exceeds usize");
            }
        }
        anyhow::bail!("length overflow")
    }
    let mut cursor = 0usize;
    ensure!(uleb(bytes, &mut cursor)? == 0, "unsupported envelope version");
    // Domain and context, then parent root/version, cursor, checkpoint, anchor.
    take(bytes, &mut cursor, 21 + 32 + 20 + 20 + 32 + 32 + 32 + 8 + 8 + 1)?;
    take(bytes, &mut cursor, 32 + 8 + 32 + 32 + 32)?;
    let deposits = uleb(bytes, &mut cursor)?;
    ensure!(deposits <= limits.max_deposit_items, "too many deposits");
    let deposit_bytes = deposits.checked_mul(32 + 32 + 8).context("deposit length overflow")?;
    take(bytes, &mut cursor, deposit_bytes)?;
    let forced = uleb(bytes, &mut cursor)?;
    ensure!(forced <= limits.max_forced_items, "too many forced items");
    for _ in 0..forced {
        take(bytes, &mut cursor, 32 + 20 + 32)?;
        let n = uleb(bytes, &mut cursor)?;
        ensure!(n > 0 && n <= limits.max_forced_signed_bytes, "invalid forced byte length");
        take(bytes, &mut cursor, n)?;
    }
    let ordinary = uleb(bytes, &mut cursor)?;
    ensure!(ordinary <= limits.max_ordinary_items, "too many ordinary items");
    for _ in 0..ordinary {
        let n = uleb(bytes, &mut cursor)?;
        ensure!(n > 0 && n <= limits.max_ordinary_signed_bytes, "invalid ordinary byte length");
        take(bytes, &mut cursor, n)?;
    }
    ensure!(cursor == bytes.len(), "trailing envelope bytes");
    Ok(())
}

/// #219 queue genesis checkpoint, using ABI dynamic-string encoding. This is a
/// candidate identity only; the vault pins chain and queue independently.
pub fn forced_genesis(chain_id: [u8; 32], queue: [u8; 20]) -> [u8; 32] {
    const DOMAIN: &[u8] = b"ranvier/forced-queue/v3";
    let mut abi = [0u8; 160];
    abi[31] = 96; // ABI offset to the dynamic string tail.
    abi[32..64].copy_from_slice(&chain_id);
    abi[76..96].copy_from_slice(&queue);
    abi[127] = DOMAIN.len() as u8;
    abi[128..128 + DOMAIN.len()].copy_from_slice(DOMAIN);
    Keccak256::digest(&abi).into()
}

/// Derive a candidate checkpoint over exactly the envelope's forced bytes.
/// The vault checks `from` against its cursor and the end checkpoint against
/// queue storage; it does not parse the envelope or directly check `acc_from`.
/// Binding the start and records through a matching end relies on Keccak
/// collision/second-preimage resistance and the unambiguous ABI encoding. An
/// empty range has the identity checkpoint. This helper alone authenticates
/// neither records nor queue history.
fn forced_checkpoint(body: &ReplayEnvelopeV1) -> Result<([u8; 32], [u8; 32])> {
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
        accumulator = Keccak256::digest(&preimage).into();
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
        let limits = Limits { max_envelope_bytes: 1024, max_deposit_items: 4, max_forced_items: 2,
            max_ordinary_items: 2, max_forced_signed_bytes: 1024, max_ordinary_signed_bytes: 1024 };
        (ReplayEnvelope::decode(&bytes, &limits).unwrap(), bytes, vector)
    }
    #[test]
    fn queue_genesis_matches_independent_abi_vector() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../fixtures/v3-replay-envelope/genesis.json"
        )).unwrap();
        let chain: [u8; 32] = decode_hex(vector["chain_id_hex"].as_str().unwrap()).try_into().unwrap();
        let queue: [u8; 20] = decode_hex(vector["queue_hex"].as_str().unwrap()).try_into().unwrap();
        assert_eq!(forced_genesis(chain, queue).as_slice(),
            decode_hex(vector["checkpoint_hex"].as_str().unwrap()));
    }
    #[test]
    fn decoded_replay_binds_hash_and_checkpoint_to_same_bytes() {
        let (_, bytes, vector) = fixture();
        let limits = Limits { max_envelope_bytes: 1024, max_deposit_items: 4,
            max_forced_items: 2, max_ordinary_items: 2,
            max_forced_signed_bytes: 1024, max_ordinary_signed_bytes: 1024 };
        let decoded = DecodedReplay::decode(&bytes, &limits).unwrap();
        let ReplayEnvelope::V1(body) = decoded.envelope();
        assert_eq!(body.ordinary[0], [0x45, 0x67]);
        assert_eq!(decoded.da_commitment().unwrap().as_slice(),
            decode_hex(vector["da_commitment_hex"].as_str().unwrap()));
        assert_eq!(decoded.forced_checkpoint().unwrap().1.as_slice(),
            decode_hex(vector["forced_acc_to_hex"].as_str().unwrap()));
    }
    #[test]
    fn matches_independent_bcs_and_keccak_vectors() {
        let (envelope, bytes, vector) = fixture();
        assert_eq!(bcs::to_bytes(&envelope).unwrap(), bytes);
        let ReplayEnvelope::V1(body) = envelope;
        assert_eq!(body.domain, ENVELOPE_DOMAIN);
        assert_eq!(body.chain_id[30..], [0x21, 0x05]);
        assert_eq!(body.vault, [0x55; 20]);
        assert_eq!(body.queue, [0x66; 20]);
        assert_eq!(body.spec_commitment, [0x88; 32]);
        assert_eq!((body.height, body.epoch, body.mode), (3, 4, 1));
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
        let limits = Limits { max_envelope_bytes: 1024, max_deposit_items: 4, max_forced_items: 2,
            max_ordinary_items: 2, max_forced_signed_bytes: 1024, max_ordinary_signed_bytes: 1024 };
        let mut trailing = bytes.clone(); trailing.push(0);
        assert!(ReplayEnvelope::decode(&trailing, &limits).is_err());
        let mut nonminimal = vec![0x80, 0]; nonminimal.extend_from_slice(&bytes[1..]);
        assert!(ReplayEnvelope::decode(&nonminimal, &limits).is_err());
        assert!(ReplayEnvelope::decode(&bytes, &Limits { max_envelope_bytes: bytes.len() - 1, ..limits }).is_err());
        let ReplayEnvelope::V1(mut body) = envelope;
        let mut bad_domain = body.clone(); bad_domain.domain[0] ^= 1;
        assert!(ReplayEnvelope::decode(&bcs::to_bytes(&ReplayEnvelope::V1(bad_domain)).unwrap(), &limits).is_err());
        let mut bad_mode = body.clone(); bad_mode.mode = 2;
        assert!(ReplayEnvelope::decode(&bcs::to_bytes(&ReplayEnvelope::V1(bad_mode)).unwrap(), &limits).is_err());
        body.forced[0].index[31] += 1;
        assert!(forced_checkpoint(&body).is_err());
        assert!(ReplayEnvelope::decode(&bcs::to_bytes(&ReplayEnvelope::V1(body.clone())).unwrap(), &limits).is_err());
        body.forced_from = [0xff; 32]; body.forced[0].index = body.forced_from;
        assert!(forced_checkpoint(&body).is_err());
    }
    #[test]
    fn independent_two_deposit_multibyte_and_u256_carry_vector() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../fixtures/v3-replay-envelope/carry.json"
        )).unwrap();
        let bytes = decode_hex(vector["envelope_bcs_hex"].as_str().unwrap());
        let limits = Limits { max_envelope_bytes: 4096, max_deposit_items: 4, max_forced_items: 2,
            max_ordinary_items: 128, max_forced_signed_bytes: 8, max_ordinary_signed_bytes: 1 };
        let ReplayEnvelope::V1(body) = ReplayEnvelope::decode(&bytes, &limits).unwrap();
        assert_eq!(body.issuance[0].amount_rao, 123);
        assert_eq!(body.issuance[1].amount_rao, 456);
        assert_eq!(body.forced.len(), 2);
        assert_eq!(body.ordinary.len(), 128);
        let (to, hash) = forced_checkpoint(&body).unwrap();
        assert_eq!(to.as_slice(), decode_hex(vector["forced_to_hex"].as_str().unwrap()));
        assert_eq!(hash.as_slice(), decode_hex(vector["forced_acc_to_hex"].as_str().unwrap()));
        assert_eq!(ReplayEnvelope::da_commitment(&bytes).unwrap().as_slice(),
            decode_hex(vector["da_commitment_hex"].as_str().unwrap()));
        assert!(ReplayEnvelope::decode(&bytes, &Limits { max_forced_signed_bytes: 1, ..limits }).is_err());
        assert!(ReplayEnvelope::decode(&bytes, &Limits { max_ordinary_items: 127, ..limits }).is_err());
    }
    #[test]
    fn deposit_fold_matches_independent_sha256_vector_and_checks_overflow() {
        use ranvier_core::tao_deposits::DepositPrefix;
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../fixtures/v3-replay-envelope/carry.json"
        )).unwrap();
        let bytes = decode_hex(vector["envelope_bcs_hex"].as_str().unwrap());
        let limits = Limits { max_envelope_bytes: 4096, max_deposit_items: 4,
            max_forced_items: 2, max_ordinary_items: 128,
            max_forced_signed_bytes: 8, max_ordinary_signed_bytes: 2 };
        let replay = DecodedReplay::decode(&bytes, &limits).unwrap();
        let old = DepositPrefix { count: 7, digest: [0x24; 32], cumulative_rao: 1000 };
        let end = replay.deposit_prefix(old).unwrap();
        assert_eq!(end.count, 9);
        assert_eq!(end.cumulative_rao, 1579);
        assert_eq!(end.digest.as_slice(), decode_hex(vector["deposit_end_digest_hex"].as_str().unwrap()));
        assert!(replay.deposit_prefix(DepositPrefix { count: u64::MAX, ..old }).is_err());
        assert!(replay.deposit_prefix(DepositPrefix { cumulative_rao: u128::MAX, ..old }).is_err());
        let (empty, empty_bytes, _) = fixture();
        let encoded = bcs::to_bytes(&empty).unwrap();
        assert_eq!(empty_bytes, encoded);
        let empty = DecodedReplay::decode(&encoded, &limits).unwrap();
        assert_eq!(empty.deposit_prefix(old).unwrap(), old);
    }
    #[test]
    fn deposit_counts_are_bounded_and_allow_odd_tail() {
        let (ReplayEnvelope::V1(mut body), _, _) = fixture();
        let deposit = DepositV1 { receiver: [1; 32], refund: [2; 32], amount_rao: 1 };
        let limits = Limits { max_envelope_bytes: 4096, max_deposit_items: 4,
            max_forced_items: 2, max_ordinary_items: 2,
            max_forced_signed_bytes: 8, max_ordinary_signed_bytes: 8 };
        for count in [0, 1, 2, 4] {
            body.issuance = vec![deposit.clone(); count];
            let bytes = bcs::to_bytes(&ReplayEnvelope::V1(body.clone())).unwrap();
            assert!(ReplayEnvelope::decode(&bytes, &limits).is_ok());
        }
        body.issuance = vec![deposit; 5];
        let bytes = bcs::to_bytes(&ReplayEnvelope::V1(body)).unwrap();
        assert!(ReplayEnvelope::decode(&bytes, &limits).is_err());
    }
    #[test]
    fn preflight_rejects_claimed_giant_counts_and_lengths_before_deserialization() {
        let (_, bytes, _) = fixture();
        let limits = Limits { max_envelope_bytes: 1024, max_deposit_items: 4, max_forced_items: 2,
            max_ordinary_items: 2, max_forced_signed_bytes: 3, max_ordinary_signed_bytes: 2 };
        // BCS enum + fixed header + zero-deposit count. Replace forced Vec length.
        let offset = 1 + 21 + 32 + 20 + 20 + 32 + 32 + 32 + 8 + 8 + 1
            + 32 + 8 + 32 + 32 + 32 + 1;
        let mut oversized = bytes[..offset].to_vec();
        oversized.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0f]);
        assert!(preflight(&oversized, &limits).is_err());
        assert!(ReplayEnvelope::decode(&oversized, &limits).is_err());
        assert!(ReplayEnvelope::decode(&bytes, &Limits { max_forced_signed_bytes: 2, ..limits }).is_err());
        assert!(ReplayEnvelope::decode(&bytes, &Limits { max_ordinary_signed_bytes: 1, ..limits }).is_err());
    }
    #[test]
    fn empty_range_is_identity_and_wrong_start_changes_nonempty_chain() {
        let (ReplayEnvelope::V1(mut body), _, _) = fixture();
        let original = forced_checkpoint(&body).unwrap();
        body.forced_acc_from[0] ^= 1;
        assert_ne!(forced_checkpoint(&body).unwrap().1, original.1);
        body.forced.clear();
        assert_eq!(forced_checkpoint(&body).unwrap(), (body.forced_from, body.forced_acc_from));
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
