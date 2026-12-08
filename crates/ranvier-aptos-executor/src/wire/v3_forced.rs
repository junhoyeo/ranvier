// SPDX-License-Identifier: AGPL-3.0-or-later
//! Exact forced-queue commitment derivation for the v3 execution envelope.
//! L1 authenticates the resulting end checkpoint against its immutable queue.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

pub const DEADLINE_BLOCKS: u64 = 7_200;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForcedRecord {
    pub index: [u8; 32],
    pub enqueuer: [u8; 20],
    pub enqueue_block: [u8; 32],
    pub signed_transaction: Vec<u8>,
}

fn keccak(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).into()
}

fn word(value: u64) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    bytes
}

fn add(value: [u8; 32], increment: u64) -> Result<[u8; 32]> {
    let mut bytes = value;
    let mut carry = u128::from(increment);
    for byte in bytes.iter_mut().rev() {
        carry += u128::from(*byte);
        *byte = (carry & 255) as u8;
        carry >>= 8;
    }
    ensure!(carry == 0, "forced queue u256 overflow");
    Ok(bytes)
}

/// Solidity `keccak256(abi.encode("ranvier/forced-queue/v3", chain, queue))`.
pub fn initial_checkpoint(chain_id: [u8; 32], queue: [u8; 20]) -> [u8; 32] {
    let domain = b"ranvier/forced-queue/v3";
    let mut abi = Vec::with_capacity(160);
    abi.extend_from_slice(&word(96));
    abi.extend_from_slice(&chain_id);
    abi.extend_from_slice(&[0; 12]);
    abi.extend_from_slice(&queue);
    abi.extend_from_slice(&word(domain.len() as u64));
    abi.extend_from_slice(domain);
    abi.resize(160, 0);
    keccak(&abi)
}

/// Recompute every consumed queue item from exact bytes, never a host digest.
/// Signature/VM outcomes and work charging are enforced by the caller.
pub fn authenticate_prefix(
    chain_id: [u8; 32],
    queue: [u8; 20],
    from: [u8; 32],
    start_accumulator: [u8; 32],
    anchor: [u8; 32],
    records: &[ForcedRecord],
    max_count: usize,
) -> Result<([u8; 32], [u8; 32])> {
    ensure!(
        records.len() <= max_count,
        "forced prefix exceeds policy cap"
    );
    if from == [0; 32] {
        ensure!(
            start_accumulator == initial_checkpoint(chain_id, queue),
            "wrong initial forced checkpoint"
        );
    }
    let mut cursor = from;
    let mut accumulator = start_accumulator;
    for record in records {
        ensure!(record.index == cursor, "noncontiguous forced prefix");
        ensure!(
            record.enqueue_block <= anchor,
            "forced item enqueued after anchor"
        );
        ensure!(
            !record.signed_transaction.is_empty(),
            "empty forced transaction"
        );
        let deadline =
            add(record.enqueue_block, DEADLINE_BLOCKS).context("forced deadline overflow")?;
        // All five Solidity ABI arguments are static, each exactly 32 bytes.
        let mut abi = Vec::with_capacity(160);
        abi.extend_from_slice(&accumulator);
        abi.extend_from_slice(&record.index);
        abi.extend_from_slice(&[0; 12]);
        abi.extend_from_slice(&record.enqueuer);
        abi.extend_from_slice(&keccak(&record.signed_transaction));
        abi.extend_from_slice(&deadline);
        accumulator = keccak(&abi);
        cursor = add(cursor, 1)?;
    }
    Ok((cursor, accumulator))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_prefix_preserves_the_queue_domain_checkpoint() {
        let chain = word(42);
        let queue = [0x22; 20];
        let start = initial_checkpoint(chain, queue);
        assert_ne!(start, [0; 32]);
        assert_eq!(
            authenticate_prefix(chain, queue, word(0), start, word(100), &[], 2).unwrap(),
            (word(0), start)
        );
        assert!(authenticate_prefix(chain, queue, word(0), [0; 32], word(100), &[], 2).is_err());
    }

    #[test]
    fn solidity_abi_known_vector_matches() {
        let initial = initial_checkpoint(word(42), [0x22; 20]);
        assert_eq!(
            initial.to_vec(),
            ranvier_core::sha256::hex_decode(
                "014f5c0d69d0e54fff0bef2c030907cdaa88aa5b4624cc341ac8b22310929b6c"
            )
            .unwrap()
        );
        let record = ForcedRecord {
            index: word(0),
            enqueuer: [0x33; 20],
            enqueue_block: word(100),
            signed_transaction: vec![1, 2],
        };
        let (to, end) = authenticate_prefix(
            word(42),
            [0x22; 20],
            word(0),
            initial,
            word(100),
            &[record],
            2,
        )
        .unwrap();
        assert_eq!(to, word(1));
        assert_eq!(
            end.to_vec(),
            ranvier_core::sha256::hex_decode(
                "525d1830b9c934b42d0cb09c174d95d0432f227e064ecef5f7c33b4e0bd3eb13"
            )
            .unwrap()
        );
    }

    #[test]
    fn prefix_rejects_gaps_after_anchor_empty_and_overflow() {
        let chain = word(42);
        let queue = [0x22; 20];
        let start = initial_checkpoint(chain, queue);
        let row = ForcedRecord {
            index: word(0),
            enqueuer: [0x33; 20],
            enqueue_block: word(100),
            signed_transaction: vec![1, 2],
        };
        let run =
            |r: ForcedRecord| authenticate_prefix(chain, queue, word(0), start, word(100), &[r], 2);
        assert!(run(row.clone()).is_ok());
        assert!(run(ForcedRecord {
            index: word(1),
            ..row.clone()
        })
        .is_err());
        assert!(run(ForcedRecord {
            enqueue_block: word(101),
            ..row.clone()
        })
        .is_err());
        assert!(run(ForcedRecord {
            signed_transaction: vec![],
            ..row.clone()
        })
        .is_err());
        assert!(authenticate_prefix(chain, queue, word(0), start, word(100), &[row], 0).is_err());
        assert!(add([255; 32], 1).is_err());
        assert!(authenticate_prefix(
            chain,
            queue,
            word(0),
            start,
            [255; 32],
            &[ForcedRecord {
                index: word(0),
                enqueuer: [0x33; 20],
                enqueue_block: [255; 32],
                signed_transaction: vec![1],
            }],
            2
        )
        .is_err());
    }
}
