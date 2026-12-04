//! Canonical chain-83 system-deposit witness vector and its diagnostic public values.
//!
//! This module fixes bytes only. It carries no authority: a witness is the
//! measured input description of one system-deposit window (the private Move
//! `0x1::tao_deposit` mint path), not a right to mint, settle, or pay. Whoever
//! accepts a transition must still authenticate the old prefix against its own
//! accepted boundary and the end prefix against independent historical records
//! outside any guest; nothing here does that.
//!
//! The witness vector is the canonical small BCS encoding of the serde tuple
//! `(instance: [u8;32], pre_version: u64, pre_state_root: [u8;32],
//! old: (u64, [u8;32], u128), end: (u64, [u8;32], u128),
//! records: Vec<([u8;32], [u8;32], u64)>)`: fixed-width little-endian
//! integers, one ULEB128 length for the record vector, and raw fixed-size byte
//! arrays. It is a qualification-only domain: the instance is externally fixed
//! (the retained private #133 chain-83 instance) and must be pinned by whoever
//! consumes the vector, so a caller can never select its own vault identity.
//! The untagged layout is not a general structural-disjointness guarantee for
//! arbitrary instance bytes; disjointness from the tagged offline wire types
//! (`RVAPAR01` parent snapshots, `RVRBAT01`/`RVQBAT01` batch envelopes) holds
//! for this domain because the instance is fixed, not because raw bytes
//! cannot coincidentally start with a tag. The guest consumes the vector as
//! the second of two SP1 `read_vec` records, after the raw parent snapshot
//! record, and must fail closed on any trailing byte. A future format change
//! must change the public-values domain string below, which is the version
//! carrier.
//!
//! Records carry no explicit index and no signer: the Move dispatch index is
//! derived as `old.count + position`, and the deposit workstream's SHA-256
//! prefix fold ([`crate::tao_deposits`], domain
//! `ranvier/tao-deposit/v1`) is recomputed from `old` over the ordered
//! records and must land exactly on `end`.
//!
//! The public values are the diagnostic commitment a correctly executing
//! system-mint replay must publish: big-endian fixed-width integers and raw
//! 32-byte digests, no padding and no length prefixes. Every post-state field
//! is derived by execution; the measured reference for this fixture comes from
//! an independent native execution, never from a zkVM run of the same code.

use crate::tao_deposits::{DepositPrefix, TaoDeposit};

/// Domain separator and format version of the diagnostic public values.
pub const PUBLIC_DOMAIN: &[u8] = b"ranvier/qualification/system-deposit/v1\0";

/// One canonical witness vector. All fields are measured facts about a
/// chain-83 deposit window; none of them is user-selectable authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositWitness {
    /// The retained private vault instance this window was measured on.
    pub instance: [u8; 32],
    /// Parent snapshot version the replay starts from.
    pub pre_version: u64,
    /// Parent snapshot sparse-Merkle state root the replay starts from.
    pub pre_state_root: [u8; 32],
    /// Deposit prefix consumed before this window ([`DepositPrefix`]).
    pub old: DepositPrefix,
    /// Deposit prefix after this window; the fold must land exactly here.
    pub end: DepositPrefix,
    /// Ordered deposit records; dispatch index is `old.count + position`.
    pub records: Vec<TaoDeposit>,
}

/// Decode error. Decoding is strict: exact lengths, minimal ULEB128, no
/// trailing bytes, bounded record count, no zero-amount record (the #116
/// fold can never consume one, so a canonical witness never carries one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessError {
    Truncated,
    TrailingBytes,
    NonMinimalUleb128,
    TooManyRecords,
    ZeroAmountRecord,
}

fn read_u64(bytes: &[u8], at: &mut usize) -> Result<u64, WitnessError> {
    let end = at.checked_add(8).ok_or(WitnessError::Truncated)?;
    let raw = bytes.get(*at..end).ok_or(WitnessError::Truncated)?;
    *at = end;
    Ok(u64::from_le_bytes(raw.try_into().unwrap()))
}

fn read_u128(bytes: &[u8], at: &mut usize) -> Result<u128, WitnessError> {
    let end = at.checked_add(16).ok_or(WitnessError::Truncated)?;
    let raw = bytes.get(*at..end).ok_or(WitnessError::Truncated)?;
    *at = end;
    Ok(u128::from_le_bytes(raw.try_into().unwrap()))
}

fn read_array32(bytes: &[u8], at: &mut usize) -> Result<[u8; 32], WitnessError> {
    let end = at.checked_add(32).ok_or(WitnessError::Truncated)?;
    let raw = bytes.get(*at..end).ok_or(WitnessError::Truncated)?;
    *at = end;
    Ok(raw.try_into().unwrap())
}

/// Minimal canonical ULEB128, exactly as BCS emits it.
fn read_uleb128(bytes: &[u8], at: &mut usize) -> Result<u64, WitnessError> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = *bytes.get(*at).ok_or(WitnessError::Truncated)?;
        *at += 1;
        let last = byte & 0x80 == 0;
        let payload = u64::from(byte & 0x7f);
        if shift >= 64 || (shift == 63 && payload > 1) {
            return Err(WitnessError::Truncated);
        }
        value |= payload << shift;
        if last {
            // A multi-byte encoding ending in zero is non-minimal; canonical
            // BCS never emits it and decoders must reject it.
            if shift > 0 && payload == 0 {
                return Err(WitnessError::NonMinimalUleb128);
            }
            return Ok(value);
        }
        shift += 7;
    }
}

fn write_uleb128(value: u64, out: &mut Vec<u8>) {
    let mut value = value;
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

impl DepositWitness {
    /// Canonical BCS encoding of the witness tuple.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(185 + 72 * self.records.len());
        out.extend_from_slice(&self.instance);
        out.extend_from_slice(&self.pre_version.to_le_bytes());
        out.extend_from_slice(&self.pre_state_root);
        out.extend_from_slice(&self.old.count.to_le_bytes());
        out.extend_from_slice(&self.old.digest);
        out.extend_from_slice(&self.old.cumulative_rao.to_le_bytes());
        out.extend_from_slice(&self.end.count.to_le_bytes());
        out.extend_from_slice(&self.end.digest);
        out.extend_from_slice(&self.end.cumulative_rao.to_le_bytes());
        write_uleb128(self.records.len() as u64, &mut out);
        for record in &self.records {
            out.extend_from_slice(&record.move_receiver);
            out.extend_from_slice(&record.native_refund_account);
            out.extend_from_slice(&record.amount_rao.to_le_bytes());
        }
        out
    }

    /// Strict decode of exactly one canonical witness vector.
    pub fn decode(bytes: &[u8]) -> Result<Self, WitnessError> {
        let mut at = 0usize;
        let instance = read_array32(bytes, &mut at)?;
        let pre_version = read_u64(bytes, &mut at)?;
        let pre_state_root = read_array32(bytes, &mut at)?;
        let old = DepositPrefix {
            count: read_u64(bytes, &mut at)?,
            digest: read_array32(bytes, &mut at)?,
            cumulative_rao: read_u128(bytes, &mut at)?,
        };
        let end = DepositPrefix {
            count: read_u64(bytes, &mut at)?,
            digest: read_array32(bytes, &mut at)?,
            cumulative_rao: read_u128(bytes, &mut at)?,
        };
        let count = read_uleb128(bytes, &mut at)?;
        // Each record is 72 bytes; reject counts that cannot fit before
        // allocating, so a hostile length cannot force a huge allocation.
        // The arithmetic stays in u64 and converts with try_from, never a
        // narrowing `as` cast, so the guard holds on every pointer width.
        let record_bytes = count.checked_mul(72).ok_or(WitnessError::TooManyRecords)?;
        let remaining = (bytes.len() - at) as u64;
        if remaining < record_bytes {
            return Err(WitnessError::TooManyRecords);
        }
        let allocation = usize::try_from(count).map_err(|_| WitnessError::TooManyRecords)?;
        let mut records = Vec::with_capacity(allocation);
        for _ in 0..count {
            let record = TaoDeposit {
                move_receiver: read_array32(bytes, &mut at)?,
                native_refund_account: read_array32(bytes, &mut at)?,
                amount_rao: read_u64(bytes, &mut at)?,
            };
            if record.amount_rao == 0 {
                return Err(WitnessError::ZeroAmountRecord);
            }
            records.push(record);
        }
        if at != bytes.len() {
            return Err(WitnessError::TrailingBytes);
        }
        Ok(Self {
            instance,
            pre_version,
            pre_state_root,
            old,
            end,
            records,
        })
    }

    /// Recompute the #116 SHA-256 prefix fold from `old` over the ordered
    /// records. `None` means the fold overflowed or a record was invalid.
    pub fn fold(&self) -> Option<DepositPrefix> {
        let mut prefix = self.old;
        for record in &self.records {
            prefix = prefix.append(&self.instance, record)?;
        }
        Some(prefix)
    }

    /// The fold lands exactly on `end`: this is the internal consistency the
    /// guest must recompute. It is not acceptance of `old` or `end`.
    pub fn verifies_fold(&self) -> bool {
        self.fold() == Some(self.end)
    }

    /// The Move dispatch index of record `position`, derived from the old
    /// prefix count. Records carry no explicit index.
    pub fn dispatch_index(&self, position: usize) -> Option<u64> {
        self.old.count.checked_add(position as u64)
    }
}

/// Diagnostic public values of one system-deposit replay. Everything after
/// `end` is derived by executing the window, never echoed from the witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemDepositPublicValues {
    pub instance: [u8; 32],
    pub pre_version: u64,
    pub pre_state_root: [u8; 32],
    pub old: DepositPrefix,
    pub end: DepositPrefix,
    pub post_version: u64,
    pub post_state_root: [u8; 32],
    /// SHA3-256 of the canonical BCS `Vec<TransactionOutput>` the replay produced.
    pub outputs_sha3: [u8; 32],
    /// TaoCoin supply before the window, read from the parent state.
    pub pre_total_supply: u128,
    /// TaoCoin supply after the window, read from the post state.
    pub post_total_supply: u128,
}

impl SystemDepositPublicValues {
    /// The 328-byte diagnostic commitment: domain, then big-endian
    /// fixed-width integers and raw 32-byte digests, no padding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(328);
        out.extend_from_slice(PUBLIC_DOMAIN);
        out.extend_from_slice(&self.instance);
        out.extend_from_slice(&self.pre_version.to_be_bytes());
        out.extend_from_slice(&self.pre_state_root);
        out.extend_from_slice(&self.old.count.to_be_bytes());
        out.extend_from_slice(&self.old.digest);
        out.extend_from_slice(&self.old.cumulative_rao.to_be_bytes());
        out.extend_from_slice(&self.end.count.to_be_bytes());
        out.extend_from_slice(&self.end.digest);
        out.extend_from_slice(&self.end.cumulative_rao.to_be_bytes());
        out.extend_from_slice(&self.post_version.to_be_bytes());
        out.extend_from_slice(&self.post_state_root);
        out.extend_from_slice(&self.outputs_sha3);
        out.extend_from_slice(&self.pre_total_supply.to_be_bytes());
        out.extend_from_slice(&self.post_total_supply.to_be_bytes());
        out
    }

    /// The witness-carried prefix of these public values: instance, pre-state,
    /// and both deposit endpoints, with every executed field zeroed. Useful
    /// for checking that a published commitment matches its witness.
    pub fn witness_prefix(witness: &DepositWitness) -> Self {
        Self {
            instance: witness.instance,
            pre_version: witness.pre_version,
            pre_state_root: witness.pre_state_root,
            old: witness.old,
            end: witness.end,
            post_version: 0,
            post_state_root: [0; 32],
            outputs_sha3: [0; 32],
            pre_total_supply: 0,
            post_total_supply: 0,
        }
    }
}
