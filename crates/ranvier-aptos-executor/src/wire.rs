//! Offline BCS inputs for the node's native executor. No reference JSON or live chain access.
pub mod chain83_local;
pub mod deposit_transition;
mod ledger;
pub mod withdrawal_projection;
pub mod chain83_alpha;
pub mod chain184_alpha;
pub mod chain184_envelope;
pub mod chain184_settlement;
// Source-only sparse prototype: not enabled by any qualified guest yet.
pub mod chain184_sparse_alpha;
pub mod chain184_sparse_qualification;
pub mod chain184_qualification;
// Source-only batched settlement prototype: no qualified guest uses it yet.
pub mod chain184_batch;
pub mod general_user_output;
// Diagnostic-only generic serial replay; not a v3 public-value codec.
pub mod general_chunk;
pub mod v3_accounting;
pub mod v3_fees;
pub mod v3_forced;
pub mod v3_withdrawals;
#[cfg(feature = "v3-escrow-vm")]
pub mod v3_general;
// Local Ethereum-wallet experiment: native only, never part of a guest build.
#[cfg(not(target_os = "zkvm"))]
pub mod chain184_wallet;
pub mod chain83_alpha_envelope;
pub mod sparse_deposit_transition;
pub mod chain184_issuance_effects;
pub mod chain184_unified;
use crate::{
    apply_outputs, state_commitment, AptosExecutor, ExecutionSettings, StateSnapshot, APTOS_PIN,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{CurrentTimeMicroseconds, OnChainConfig},
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus},
};
pub use deposit_transition::execute_chain83_genesis_deposits;
pub use ledger::{
    batch_digest, decode_snapshot, execute_native, execute_serial_fixture_payment,
    execute_serial_transition, observe_test_storage_fees, pin_snapshot_rows, NativeOutput,
    PinnedParent, SerialTransition, SnapshotRows, StorageFeeObservation,
};
#[cfg(not(target_os = "zkvm"))]
pub use ledger::{execute_native_for_head, ExpectedParent};
use ranvier_core::Mode;
use serde::{Deserialize, Serialize};
use std::time::Instant;

// Different file types and incompatible future formats must not be interchangeable.
const PARENT_V1: [u8; 8] = *b"RVAPAR01";
const BATCH_V1: [u8; 8] = *b"RVABAT01";
const TEST_TAO_BATCH_V1: [u8; 8] = *b"RVRBAT01";

/// A discriminator for dispatch; callers still have to validate the envelope against its parent.
pub fn is_test_tao_batch(bytes: &[u8]) -> bool {
    bytes.starts_with(&TEST_TAO_BATCH_V1)
}

#[derive(Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

impl TStateView for Parent {
    type Key = StateKey;

    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        // This materialized snapshot has no earlier history or hot-state cache.
        Ok(StateSlot::from_db_get(
            self.values.get(key).cloned().map(|v| (self.version, v)),
        ))
    }
}

#[derive(Serialize, Deserialize)]
struct Batch {
    tag: [u8; 8],
    build_identity: String,
    chain_id: u8,
    parent_version: u64,
    parent_root: HashValue,
    transactions: Vec<Vec<u8>>,
}

pub fn encode_parent(version: u64, values: StateSnapshot) -> Result<Vec<u8>> {
    ensure!(version < u64::MAX, "parent version exhausted");
    Ok(bcs::to_bytes(&Parent {
        tag: PARENT_V1,
        version,
        values,
    })?)
}

pub fn encode_batch(
    parent_version: u64,
    parent_root: HashValue,
    chain_id: u8,
    txns: &[SignedTransaction],
) -> Result<Vec<u8>> {
    encode(
        BATCH_V1,
        APTOS_PIN,
        parent_version,
        parent_root,
        chain_id,
        txns,
    )
}

pub fn encode_test_tao_batch(
    spec: &crate::profile::TestTaoSpec,
    parent_version: u64,
    parent_root: HashValue,
    txns: &[SignedTransaction],
) -> Result<Vec<u8>> {
    encode(
        TEST_TAO_BATCH_V1,
        &spec.execution_spec_id,
        parent_version,
        parent_root,
        crate::profile::TEST_TAO_CHAIN_ID,
        txns,
    )
}

fn encode(
    tag: [u8; 8],
    identity: &str,
    parent_version: u64,
    parent_root: HashValue,
    chain_id: u8,
    txns: &[SignedTransaction],
) -> Result<Vec<u8>> {
    let transactions = txns.iter().map(bcs::to_bytes).collect::<Result<_, _>>()?;
    Ok(bcs::to_bytes(&Batch {
        tag,
        build_identity: identity.into(),
        chain_id,
        parent_version,
        parent_root,
        transactions,
    })?)
}

struct Prepared {
    test_tao: Option<crate::profile::TestTaoSpec>,
    parent: Parent,
    txns: Vec<SignedTransaction>,
    parent_root: HashValue,
    batch_digest: HashValue,
    timestamp_us: u64,
    chain_id: u8,
    executor: AptosExecutor,
}

impl Prepared {
    fn load(parent_bytes: &[u8], batch_bytes: &[u8], workers: usize) -> Result<Self> {
        ensure!(
            parent_bytes.starts_with(&PARENT_V1),
            "not a native Aptos parent v1"
        );
        let batch = Self::decode_batch(batch_bytes)?;
        let parent: Parent = bcs::from_bytes(parent_bytes).context("invalid Aptos snapshot BCS")?;
        ensure!(
            bcs::to_bytes(&parent)? == parent_bytes,
            "noncanonical Aptos snapshot bytes"
        );
        let root = state_commitment(&parent.values)?;
        Self::from_verified(parent, root, batch, batch_bytes, workers)
    }

    fn decode_batch(batch_bytes: &[u8]) -> Result<Batch> {
        ensure!(
            batch_bytes.starts_with(&BATCH_V1) || is_test_tao_batch(batch_bytes),
            "not a native Aptos batch v1"
        );
        let batch: Batch = bcs::from_bytes(batch_bytes).context("invalid Aptos batch BCS")?;
        if batch.tag == BATCH_V1 {
            ensure!(
                batch.build_identity == APTOS_PIN,
                "Aptos build pin mismatch"
            );
        } else {
            ensure!(
                batch.chain_id == crate::profile::TEST_TAO_CHAIN_ID,
                "wrong Ranvier test chain id"
            );
        }
        ensure!(
            batch.chain_id > 1,
            "offline node execution requires a non-mainnet chain id"
        );
        Ok(batch)
    }

    fn from_verified(
        parent: Parent,
        root: HashValue,
        batch: Batch,
        batch_bytes: &[u8],
        workers: usize,
    ) -> Result<Self> {
        ensure!(
            parent.version < u64::MAX && parent.version == batch.parent_version,
            "Aptos parent version mismatch or exhausted"
        );
        ensure!(
            root == batch.parent_root,
            "Aptos parent state root mismatch"
        );
        let test_tao = crate::profile::classify(&parent.values)?;
        match &test_tao {
            Some(spec) => ensure!(
                batch.tag == TEST_TAO_BATCH_V1 && batch.build_identity == spec.execution_spec_id,
                "test TaoCoin batch/parent execution spec mismatch"
            ),
            None => ensure!(
                batch.tag == BATCH_V1,
                "Ranvier batch requires test TaoCoin framework"
            ),
        }
        let chain = ChainId::fetch_config(&parent).context("missing chain id in Aptos parent")?;
        ensure!(
            chain.id() == batch.chain_id,
            "Aptos parent chain id mismatch"
        );
        let clock = CurrentTimeMicroseconds::fetch_config(&parent)
            .context("missing clock in Aptos parent")?;
        let txns = batch
            .transactions
            .iter()
            .enumerate()
            .map(|(i, bytes)| -> Result<SignedTransaction> {
                let tx: SignedTransaction = bcs::from_bytes(bytes)
                    .with_context(|| format!("transaction {i}: invalid signed Aptos BCS"))?;
                ensure!(tx.chain_id() == chain, "transaction {i}: chain id mismatch");
                ensure!(
                    &bcs::to_bytes(&tx)? == bytes,
                    "transaction {i}: noncanonical signed bytes"
                );
                Ok(tx)
            })
            .collect::<Result<Vec<_>>>()?;
        let executor = AptosExecutor::new(ExecutionSettings {
            concurrency_level: workers,
            ..Default::default()
        })?;
        Ok(Self {
            test_tao,
            parent,
            txns,
            executor,
            parent_root: root,
            batch_digest: HashValue::sha3_256_of(batch_bytes),
            timestamp_us: clock.microseconds,
            chain_id: chain.id(),
        })
    }

    fn run(&self, mode: Mode) -> Result<(Vec<TransactionOutput>, u64)> {
        // Do not include copying the caller's input in the VM interval. Upstream
        // signature verification and fresh per-block module caches are included.
        let txns = self.txns.clone();
        let start = Instant::now();
        let outputs = self.execute_outputs(mode, txns)?;
        let elapsed_us = u64::try_from(start.elapsed().as_micros())?;
        self.check_output_count(&outputs)?;
        Ok((outputs, elapsed_us))
    }

    fn execute_outputs(
        &self,
        mode: Mode,
        txns: Vec<SignedTransaction>,
    ) -> Result<Vec<TransactionOutput>> {
        self.executor.execute(&self.parent, txns, mode)
    }

    fn check_output_count(&self, outputs: &[TransactionOutput]) -> Result<()> {
        ensure!(
            outputs.len() == self.txns.len(),
            "VM output count does not match submitted batch"
        );
        Ok(())
    }

    fn report(
        &self,
        outputs: &[TransactionOutput],
        include_bytes: bool,
    ) -> Result<serde_json::Value> {
        let mut state = self.parent.values.clone();
        apply_outputs(&mut state, outputs);
        crate::profile::check_unchanged(&self.test_tao, &state)?;
        let final_root = state_commitment(&state)?;
        let canonical = bcs::to_bytes(outputs)?;
        let statuses: Vec<String> = outputs
            .iter()
            .map(|o| match o.status() {
                TransactionStatus::Keep(ExecutionStatus::Success) => "success".into(),
                TransactionStatus::Keep(ExecutionStatus::MoveAbort { code, .. }) => {
                    format!("move_abort:{code}")
                }
                TransactionStatus::Keep(other) => format!("keep:{other:?}"),
                TransactionStatus::Discard(code) => format!("discard:{code:?}"),
                TransactionStatus::Retry => "retry".into(),
            })
            .collect();
        let mut result = serde_json::json!({
            "backend": if self.test_tao.is_some() { "Ranvier" } else { AptosExecutor::BACKEND }, "aptos_pin": APTOS_PIN,
            "parent_version": self.parent.version, "chain_id": self.chain_id, "timestamp_us": self.timestamp_us,
            "parent_state_root": format!("{:x}", self.parent_root), "batch_digest": format!("{:x}", self.batch_digest),
            "outputs_digest": format!("{:x}", HashValue::sha3_256_of(&canonical)),
            "final_state_root": format!("{final_root:x}"), "transaction_count": self.txns.len(), "statuses": statuses,
        });
        if let Some(spec) = &self.test_tao {
            result["execution_spec"] = serde_json::to_value(spec)?;
        }
        if include_bytes {
            result["outputs_bcs"] = ranvier_core::sha256::hex(&canonical).into();
        }
        Ok(result)
    }
}

/// Verify the input binding, then execute the batch. This never modifies the
/// input files or a persistent head. Only the signature verification and native
/// VM execution interval contributes to `execution_us`.
pub fn execute(parent: &[u8], batch: &[u8], mode: Mode, workers: usize) -> Result<String> {
    let input = Prepared::load(parent, batch, workers)?;
    let (outputs, elapsed) = input.run(mode)?;
    let mut report = input.report(&outputs, true)?;
    report["execution_us"] = elapsed.into();
    report["mode"] = mode.as_str().into();
    report["workers"] = (if mode == Mode::SequentialOnly {
        1
    } else {
        workers
    })
    .into();
    Ok(report.to_string())
}

/// Compare the two execution paths on identical inputs, alternating pair order
/// and retaining the native pool. Timing excludes comparing, serializing and
/// committing outputs; these checks run outside the measured interval.
pub fn benchmark(
    parent: &[u8],
    batch: &[u8],
    workers: usize,
    rounds: usize,
    warmup: usize,
) -> Result<String> {
    ensure!(
        workers >= 2 && rounds > 0,
        "benchmark requires at least two workers and a measured round"
    );
    let start = Instant::now();
    let input = Prepared::load(parent, batch, workers)?;
    let preparation_us = u64::try_from(start.elapsed().as_micros())?;
    let mut baseline: Option<Vec<TransactionOutput>> = None;
    let mut samples = Vec::new();
    let n = rounds
        .checked_add(warmup)
        .context("benchmark round count overflow")?;
    for pair in 0..n {
        let mut modes = [Mode::SequentialOnly, Mode::ParallelOnly];
        if pair % 2 == 1 {
            modes.reverse();
        }
        for mode in modes {
            let (outputs, elapsed) = input.run(mode)?;
            if let Some(expected) = &baseline {
                ensure!(
                    expected == &outputs,
                    "VM outputs diverged in pair {pair} ({})",
                    mode.as_str()
                );
            } else {
                baseline = Some(outputs);
            }
            if pair >= warmup {
                samples.push(serde_json::json!({"round": pair-warmup, "mode":mode.as_str(),"workers":if mode==Mode::SequentialOnly { 1 } else { workers },"execution_us":elapsed,"transaction_count":input.txns.len()}));
            }
        }
    }
    let mut result = input.report(&baseline.context("benchmark produced no outputs")?, false)?;
    result["preparation_us"] = preparation_us.into();
    result["rounds"] = rounds.into();
    result["warmup"] = warmup.into();
    result["workers"] = workers.into();
    result["samples"] = samples.into();
    Ok(result.to_string())
}
