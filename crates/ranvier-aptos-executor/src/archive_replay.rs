// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sequential replay from an externally authenticated checkpoint and records.
//!
//! This module does not fetch L1 data or authenticate inclusion, acceptance,
//! finality, deployment identity, or the checkpoint. Callers must establish
//! those facts independently before using this diagnostic.

use crate::wire::{decode_snapshot, execute_serial_transition, pin_snapshot_rows};
use anyhow::{ensure, Context, Result};
use aptos_types::transaction::TransactionOutput;
use std::collections::BTreeMap;

/// An externally authenticated checkpoint, not necessarily genesis.
#[derive(Clone, Debug)]
pub struct Checkpoint {
    pub root: String,
    pub version: u64,
    pub chain_id: u8,
}

/// Commitments obtained by the caller from one accepted archive record.
/// The bytes must be a native `RVABAT01` or test-Tao batch; publication-v2
/// and fixture-only envelopes are deliberately unsupported.
#[derive(Clone, Debug)]
pub struct Record {
    pub batch: Vec<u8>,
    pub batch_sha256: [u8; 32],
    pub outputs_sha3: String,
    pub post_root: String,
    pub post_version: u64,
}

pub struct ReplayResult {
    pub checkpoint: Checkpoint,
    pub snapshot: Vec<u8>,
    pub records_replayed: usize,
}

/// Execute actual signed inputs, apply their resulting writes and check every
/// supplied commitment. This does not authenticate the supplied commitments.
pub fn replay(snapshot: &[u8], anchor: &Checkpoint, records: &[Record]) -> Result<ReplayResult> {
    ensure!(!records.is_empty(), "empty replay");
    let initial = decode_snapshot(snapshot).context("invalid checkpoint snapshot")?;
    ensure!(
        initial.root == anchor.root
            && initial.version == anchor.version
            && initial.chain_id == anchor.chain_id,
        "checkpoint mismatch"
    );
    let mut rows: BTreeMap<Vec<u8>, Vec<u8>> = initial.entries.into_iter().collect();
    let mut state = snapshot.to_vec();
    let mut current = anchor.clone();
    for (i, record) in records.iter().enumerate() {
        ensure!(
            ranvier_core::sha256::sha256(&record.batch) == record.batch_sha256,
            "record {i}: batch SHA-256 mismatch"
        );
        let result = execute_serial_transition(&state, &record.batch)
            .with_context(|| format!("record {i}: unsupported or invalid batch"))?;
        ensure!(
            result.parent_root == current.root
                && result.parent_version == current.version
                && result.chain_id == current.chain_id,
            "record {i}: parent mismatch"
        );
        let outputs: Vec<TransactionOutput> = bcs::from_bytes(&result.outputs_bcs)?;
        ensure!(
            result.kept == u64::try_from(outputs.len())?,
            "record {i}: discarded transaction"
        );
        let version = current
            .version
            .checked_add(result.kept)
            .context("version overflow")?;
        ensure!(
            result.outputs_digest == record.outputs_sha3
                && result.final_root == record.post_root
                && version == record.post_version,
            "record {i}: execution commitment mismatch"
        );
        for (key, value) in result.changes {
            if let Some(value) = value {
                rows.insert(key, value);
            } else {
                rows.remove(&key);
            }
        }
        state = pin_snapshot_rows(
            version,
            rows.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            &result.final_root,
        )?
        .into_bytes();
        let post = decode_snapshot(&state).context("invalid replayed snapshot")?;
        ensure!(
            post.chain_id == current.chain_id,
            "record {i}: chain id changed"
        );
        current = Checkpoint {
            root: result.final_root,
            version,
            chain_id: post.chain_id,
        };
    }
    Ok(ReplayResult {
        checkpoint: current,
        snapshot: state,
        records_replayed: records.len(),
    })
}
