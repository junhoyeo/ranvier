//! Validator: replay verification, bounded latency scoring, checkpoints, weights.
//!
//! A validator never trusts a miner receipt. It rebuilds the receipt from the
//! manifest and the parent snapshot with its own backend, then compares every
//! semantic field: status, abort code, state writes, emitted events, gas, sequence
//! numbers, and the final state root. Any difference, including a receipt that
//! fails to abort a policy violating transaction, scores zero.
//!
//! Utility follows the proposal:
//!
//! ```text
//! u = C * D * (tau / (tau + L))
//! ```
//!
//! `C` is exact correctness, `D` is deadline compliance, `L` is the measured
//! latency in milliseconds, and `tau` is the latency at which a correct miner
//! earns half the maximum utility. A timeout counts as a deadline failure, so
//! dropping a hard batch never improves a score.
//!
//! Weight commitments here are local. The SHA-256 commitment covers the normalized
//! weights and a salt; `chain_commit_hash` models the legacy hash. Neither submits
//! weights. The separate Testnet operator path is documented in `docs/testnet-operator.md`.

use crate::archive::Archive;
use crate::checkpoint::{CheckpointEntry, CheckpointManifest};
use crate::error::{Error, Result};
use crate::execution::SharedBackend;
use crate::keys::Hotkey;
use crate::miner::SignedReceipt;
use crate::subtensor::{chain_commit_hash, normalize_weights};
use ranvier_core::executor::{Mode, TransactionTrace};
use ranvier_core::json::Json;
use ranvier_core::models::{
    digest_of, InputManifest, ResultReceipt, StateWrite, TransactionResult, ZERO_DIGEST,
};
use ranvier_core::sha256::{hex, sha256_hex};
use ranvier_core::state;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

pub const DEFAULT_TAU_MS: i64 = 250;
pub const DEFAULT_DEADLINE_MS: i64 = 2_000;
pub const WEIGHTS_DOMAIN: &[u8] = b"ranvier/v1/weights-commitment";

/// How a validator rebuilds the batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayMode {
    /// One transaction after another, in manifest order. This needs no hint and is
    /// always available.
    Serial,
    /// Execute the waves the miner published, each wave across worker threads, and
    /// compare the result with the serial semantics the receipt claims.
    Parallel { workers: usize },
}

impl ReplayMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "serial" => Some(ReplayMode::Serial),
            "parallel" => Some(ReplayMode::Parallel {
                workers: default_workers(),
            }),
            other => other
                .strip_prefix("parallel:")
                .and_then(|workers| workers.parse::<usize>().ok())
                .map(|workers| ReplayMode::Parallel { workers }),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ReplayMode::Serial => "serial",
            ReplayMode::Parallel { .. } => "parallel",
        }
    }

    pub fn workers(&self) -> usize {
        match self {
            ReplayMode::Serial => 1,
            ReplayMode::Parallel { workers } => (*workers).max(1),
        }
    }
}

fn default_workers() -> usize {
    std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1)
}

/// What the replay actually did. Travels in the verification outcome so a report
/// can compare a serial replay with a parallel one without re-deriving the stats.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplaySummary {
    pub mode: String,
    pub workers: i64,
    pub waves: i64,
    pub max_wave_size: i64,
    /// True when the observed access sets inside every wave were disjoint and the
    /// hint matched what happened.
    pub hint_verified: bool,
}

impl Default for ReplaySummary {
    fn default() -> Self {
        Self {
            mode: "serial".to_string(),
            workers: 1,
            waves: 0,
            max_wave_size: 0,
            hint_verified: false,
        }
    }
}

impl ReplaySummary {
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("mode".to_string(), Json::Str(self.mode.clone()));
        map.insert("workers".to_string(), Json::Int(self.workers));
        map.insert("waves".to_string(), Json::Int(self.waves));
        map.insert("max_wave_size".to_string(), Json::Int(self.max_wave_size));
        map.insert("hint_verified".to_string(), Json::Bool(self.hint_verified));
        Json::Object(map)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerificationOutcome {
    pub accepted: bool,
    pub mismatches: Vec<String>,
    pub expected_digest: Option<String>,
    pub observed_digest: String,
    pub replay_micros: u64,
    pub replay: ReplaySummary,
}

impl VerificationOutcome {
    pub fn correctness(&self) -> i64 {
        if self.accepted {
            1
        } else {
            0
        }
    }

    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("accepted".to_string(), Json::Bool(self.accepted));
        map.insert(
            "mismatches".to_string(),
            Json::Array(
                self.mismatches
                    .iter()
                    .map(|item| Json::Str(item.clone()))
                    .collect(),
            ),
        );
        map.insert(
            "expected_digest".to_string(),
            match &self.expected_digest {
                Some(digest) => Json::Str(digest.clone()),
                None => Json::Null,
            },
        );
        map.insert(
            "observed_digest".to_string(),
            Json::Str(self.observed_digest.clone()),
        );
        map.insert(
            "replay_micros".to_string(),
            Json::Int(self.replay_micros as i64),
        );
        map.insert("replay".to_string(), self.replay.to_json());
        Json::Object(map)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BatchScore {
    pub hotkey: String,
    pub profile: String,
    pub manifest_digest: String,
    pub correctness: i64,
    pub deadline_compliance: i64,
    pub latency_ms: i64,
    pub utility: f64,
    pub outcome: VerificationOutcome,
    /// The latency the miner claims inside its signed receipt. Recorded for
    /// comparison only: the score uses the latency the validator measured.
    pub claimed_latency_ms: i64,
}

impl BatchScore {
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("hotkey".to_string(), Json::Str(self.hotkey.clone()));
        map.insert("profile".to_string(), Json::Str(self.profile.clone()));
        map.insert(
            "manifest_digest".to_string(),
            Json::Str(self.manifest_digest.clone()),
        );
        map.insert("correctness".to_string(), Json::Int(self.correctness));
        map.insert(
            "deadline_compliance".to_string(),
            Json::Int(self.deadline_compliance),
        );
        map.insert("latency_ms".to_string(), Json::Int(self.latency_ms));
        map.insert(
            "claimed_latency_ms".to_string(),
            Json::Int(self.claimed_latency_ms),
        );
        map.insert(
            "utility_micro".to_string(),
            Json::Int((self.utility * 1_000_000.0).round() as i64),
        );
        map.insert("accepted".to_string(), Json::Bool(self.outcome.accepted));
        map.insert(
            "mismatches".to_string(),
            Json::Array(
                self.outcome
                    .mismatches
                    .iter()
                    .map(|item| Json::Str(item.clone()))
                    .collect(),
            ),
        );
        Json::Object(map)
    }

    pub fn utility_micro(&self) -> i64 {
        (self.utility * 1_000_000.0).round() as i64
    }
}

/// `u = C * D * (tau / (tau + L))`.
pub fn bounded_latency_utility(
    correctness: i64,
    latency_ms: i64,
    tau_ms: i64,
    deadline_ms: i64,
) -> Result<f64> {
    if tau_ms <= 0 {
        return Err(Error::validation("tau_ms: must be positive"));
    }
    if deadline_ms < 0 {
        return Err(Error::validation("deadline_ms: must not be negative"));
    }
    if correctness <= 0 {
        return Ok(0.0);
    }
    if latency_ms > deadline_ms {
        return Ok(0.0);
    }
    let bounded = latency_ms.max(0) as f64;
    Ok(tau_ms as f64 / (tau_ms as f64 + bounded))
}

/// One weight commitment: the salt, the off chain commitment digest, and the
/// normalized weights.
#[derive(Debug, Clone, PartialEq)]
pub struct WeightsCommit {
    pub salt: Vec<u8>,
    pub commitment: String,
    pub weights: BTreeMap<String, u16>,
}

impl WeightsCommit {
    pub fn salt_u16(&self) -> Vec<u16> {
        self.salt.iter().map(|byte| *byte as u16).collect()
    }

    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("salt".to_string(), Json::Str(hex(&self.salt)));
        map.insert("commitment".to_string(), Json::Str(self.commitment.clone()));
        map.insert("weights".to_string(), weights_json(&self.weights));
        Json::Object(map)
    }
}

fn weights_json(weights: &BTreeMap<String, u16>) -> Json {
    let mut map = BTreeMap::new();
    for (hotkey, value) in weights {
        map.insert(hotkey.clone(), Json::Int(*value as i64));
    }
    Json::Object(map)
}

#[derive(Debug)]
pub struct Validator {
    archive: Option<Arc<Archive>>,
    backend: SharedBackend,
    tau_ms: i64,
    deadline_ms: i64,
    hotkey: String,
}

impl Validator {
    pub fn new(
        archive: Option<Arc<Archive>>,
        backend: SharedBackend,
        tau_ms: i64,
        deadline_ms: i64,
        hotkey: impl Into<String>,
    ) -> Self {
        Self {
            archive,
            backend,
            tau_ms,
            deadline_ms,
            hotkey: hotkey.into(),
        }
    }

    pub fn with_archive(mut self, archive: Arc<Archive>) -> Self {
        self.archive = Some(archive);
        self
    }

    pub fn tau_ms(&self) -> i64 {
        self.tau_ms
    }

    pub fn deadline_ms(&self) -> i64 {
        self.deadline_ms
    }

    pub fn hotkey_name(&self) -> &str {
        &self.hotkey
    }

    // -- verification -------------------------------------------------------

    /// Replay the batch serially and compare the miner receipt field by field.
    pub fn verify(
        &self,
        signed: &SignedReceipt,
        manifest: &InputManifest,
        snapshot: Option<&Json>,
    ) -> Result<VerificationOutcome> {
        self.verify_with(signed, manifest, snapshot, ReplayMode::Serial)
    }

    /// Replay with an explicit mode. Both modes end in the same comparison, so a
    /// parallel replay can accept a batch only when its result is identical to what
    /// serial execution would have produced.
    pub fn verify_with(
        &self,
        signed: &SignedReceipt,
        manifest: &InputManifest,
        snapshot: Option<&Json>,
        mode: ReplayMode,
    ) -> Result<VerificationOutcome> {
        let observed = signed.receipt.digest();
        let mut mismatches: Vec<String> = Vec::new();

        if manifest.digest() != signed.input_digest {
            mismatches.push(format!(
                "input digest: manifest is {} while the receipt claims {}",
                manifest.digest(),
                signed.input_digest
            ));
        }
        if signed.receipt.manifest_digest != manifest.digest() {
            mismatches
                .push("receipt manifest digest does not match the batch under review".to_string());
        }
        if !signed.verify(Some(&manifest.digest())) {
            mismatches.push(
                "hotkey attestation does not verify over the input and output digests".to_string(),
            );
        }
        if signed.output_digest != signed.receipt.digest() {
            mismatches.push("output digest does not match the receipt commitment".to_string());
        }

        let owned;
        let authoritative: &Json = match snapshot {
            Some(value) => value,
            None => {
                let archive = self.archive.as_ref().ok_or_else(|| {
                    Error::validation(
                        "validator: no snapshot supplied and no archive is configured",
                    )
                })?;
                owned = archive.get_state(&manifest.parent_state_root)?;
                &owned
            }
        };
        if state::state_root(authoritative) != manifest.parent_state_root {
            mismatches.push(
                "parent state snapshot does not hash to the manifest parent state root".to_string(),
            );
            return Ok(VerificationOutcome {
                accepted: false,
                mismatches,
                expected_digest: None,
                observed_digest: observed,
                replay_micros: 0,
                replay: ReplaySummary::default(),
            });
        }

        let started = Instant::now();
        let (replayed, summary) = match mode {
            ReplayMode::Serial => {
                let replay =
                    match self
                        .backend
                        .execute(manifest, authoritative, Mode::SequentialOnly)
                    {
                        Ok(outcome) => outcome,
                        Err(error) => {
                            mismatches.push(format!("replay failed: {}", error));
                            return Ok(VerificationOutcome {
                                accepted: false,
                                mismatches,
                                expected_digest: None,
                                observed_digest: observed,
                                replay_micros: started.elapsed().as_micros() as u64,
                                replay: ReplaySummary::default(),
                            });
                        }
                    };
                (replay.receipt, ReplaySummary::default())
            }
            ReplayMode::Parallel { workers } => {
                match self.parallel_replay(
                    manifest,
                    authoritative,
                    signed,
                    workers,
                    &mut mismatches,
                ) {
                    Ok(result) => result,
                    Err(error) => {
                        mismatches.push(error.message.clone());
                        return Ok(VerificationOutcome {
                            accepted: false,
                            mismatches,
                            expected_digest: None,
                            observed_digest: observed,
                            replay_micros: started.elapsed().as_micros() as u64,
                            replay: ReplaySummary {
                                mode: ReplayMode::Parallel { workers }.as_str().to_string(),
                                workers: workers as i64,
                                ..ReplaySummary::default()
                            },
                        });
                    }
                }
            }
        };
        let replay_micros = started.elapsed().as_micros() as u64;
        mismatches.extend(compare_receipts(&replayed, &signed.receipt));
        Ok(VerificationOutcome {
            accepted: mismatches.is_empty(),
            mismatches,
            expected_digest: Some(replayed.digest()),
            observed_digest: observed,
            replay_micros,
            replay: summary,
        })
    }

    /// Replay the batch by waves.
    ///
    /// Each wave runs its transactions on separate threads against the state that
    /// the previous waves produced. Inside a wave every transaction executes as a
    /// single transaction manifest whose parent root is the wave input, which is why
    /// a conflict free wave is exactly equivalent to running those transactions in
    /// order. The hint is checked twice: against its own key sets before any work is
    /// spent, and against the key sets this replay observed.
    fn parallel_replay(
        &self,
        manifest: &InputManifest,
        snapshot: &Json,
        signed: &SignedReceipt,
        workers: usize,
        mismatches: &mut Vec<String>,
    ) -> Result<(ResultReceipt, ReplaySummary)> {
        let hint = signed.hint.as_ref().ok_or_else(|| {
            Error::validation(
                "parallel replay: the receipt carries no execution hint; replay serially or ask the miner for a hint",
            )
        })?;
        hint.validate(&signed.receipt)?;
        let mut hint_verified = true;
        if let Err(error) = hint.check_conflict_free() {
            // The claimed schedule contradicts itself. Replay serially so the
            // comparison stays meaningful, and keep the rejection.
            mismatches.push(error.message);
            hint_verified = false;
            let replay = self
                .backend
                .execute(manifest, snapshot, Mode::SequentialOnly)
                .map_err(Error::from)?;
            return Ok((
                replay.receipt,
                ReplaySummary {
                    mode: ReplayMode::Parallel { workers }.as_str().to_string(),
                    workers: workers as i64,
                    waves: hint.wave_count() as i64,
                    max_wave_size: hint.max_wave_size() as i64,
                    hint_verified,
                },
            ));
        }

        let mut working = snapshot.clone();
        let mut results: Vec<Option<TransactionResult>> = vec![None; manifest.transactions.len()];
        // Authoritative observed traces, one per transaction, in manifest order.
        // The schedule check below derives the conflict free schedule from what
        // actually happened during this replay, not from what the miner claimed.
        let mut observed_traces: Vec<TransactionTrace> =
            Vec::with_capacity(manifest.transactions.len());

        for (position, wave) in hint.waves.iter().enumerate() {
            for index in wave {
                if manifest.transactions.get(*index as usize).is_none() {
                    return Err(Error::validation(format!(
                        "hint: wave {} names index {}",
                        position, index
                    )));
                }
            }
            let executed = execute_wave(self.backend.as_ref(), manifest, wave, &working, workers)?;
            let observed: Vec<TransactionTrace> =
                executed.iter().map(|item| item.2.clone()).collect();
            if let Err(error) = hint.check_observed_wave(position, &observed) {
                mismatches.push(error.message);
                hint_verified = false;
            }
            observed_traces.extend(observed);
            // Every write in a conflict free wave addresses a key no other member
            // touches, so the wave is applied in one state update. Applying per
            // transaction would clone the state once per member, which is the cost
            // that made an earlier hinted replay slower than a serial one.
            let mut wave_writes: Vec<StateWrite> = Vec::new();
            for (index, result, _) in executed {
                if result.status == ranvier_core::models::STATUS_SUCCESS {
                    wave_writes.extend(result.writes.iter().cloned());
                }
                let slot = results
                    .get_mut(index as usize)
                    .ok_or_else(|| Error::execution("validator: a replay result has no slot"))?;
                *slot = Some(result);
            }
            if !wave_writes.is_empty() {
                working = state::apply_writes(&working, &wave_writes)?;
            }
        }

        let transactions: Vec<TransactionResult> = results
            .into_iter()
            .enumerate()
            .map(|(position, result)| {
                result.ok_or_else(|| {
                    Error::execution(format!(
                        "parallel replay: index {} was never executed",
                        position
                    ))
                })
            })
            .collect::<Result<Vec<_>>>()?;

        // Order invariant, checked against the authoritative observed traces.
        //
        // `build_waves` derives, from the access sets this replay actually
        // produced, the earliest schedule on which wave ordered execution is
        // provably equivalent to serial execution: a transaction may only run
        // once every earlier transaction whose writes it depends on has
        // completed. If the miner published a different schedule, the waves this
        // replay executed do not carry that guarantee, and a receipt rebuilt
        // under them can silently diverge from serial semantics (for example a
        // budget check that reads a pre-spend value because its transaction was
        // scheduled ahead of the spend). Fail closed: report the mismatch and
        // fall back to the verified serial receipt as the comparison baseline,
        // so the outcome is always judged against serial semantics and the
        // batch is rejected regardless of whether the submitted receipt
        // happens to match the mis-scheduled replay.
        observed_traces.sort_by_key(|trace| trace.index);
        let canonical = crate::hint::build_waves(&observed_traces);
        if canonical != hint.waves {
            mismatches.push(
                "hint: the published schedule is not the conflict free schedule derived from the observed access sets; parallel replay cannot prove serial equivalence and fails closed".to_string(),
            );
            hint_verified = false;
            let serial = self
                .backend
                .execute(manifest, snapshot, Mode::SequentialOnly)
                .map_err(Error::from)?;
            return Ok((
                serial.receipt,
                ReplaySummary {
                    mode: ReplayMode::Parallel { workers }.as_str().to_string(),
                    workers: workers as i64,
                    waves: hint.wave_count() as i64,
                    max_wave_size: hint.max_wave_size() as i64,
                    hint_verified,
                },
            ));
        }

        let total_gas_used = ranvier_core::models::checked_total_gas(&transactions)?;
        let receipt = ResultReceipt {
            manifest_digest: manifest.digest(),
            parent_state_root: state::state_root(snapshot),
            final_state_root: state::state_root(&working),
            worker_name: manifest.vm.name.clone(),
            worker_version: manifest.vm.version.clone(),
            transactions,
            total_gas_used,
        };
        receipt.validate()?;
        Ok((
            receipt,
            ReplaySummary {
                mode: ReplayMode::Parallel { workers }.as_str().to_string(),
                workers: workers as i64,
                waves: hint.wave_count() as i64,
                max_wave_size: hint.max_wave_size() as i64,
                hint_verified,
            },
        ))
    }

    // -- scoring ------------------------------------------------------------

    pub fn score(
        &self,
        outcome: VerificationOutcome,
        latency_ms: i64,
        hotkey: &str,
        profile: &str,
        manifest_digest: &str,
    ) -> Result<BatchScore> {
        let bounded_latency = latency_ms.max(0);
        let deadline_compliance = if bounded_latency <= self.deadline_ms {
            1
        } else {
            0
        };
        let utility = bounded_latency_utility(
            outcome.correctness(),
            bounded_latency,
            self.tau_ms,
            self.deadline_ms,
        )?;
        Ok(BatchScore {
            hotkey: hotkey.to_string(),
            profile: profile.to_string(),
            manifest_digest: manifest_digest.to_string(),
            correctness: outcome.correctness(),
            deadline_compliance,
            latency_ms: bounded_latency,
            utility,
            outcome,
            claimed_latency_ms: 0,
        })
    }

    /// Score a receipt with a latency the validator measured over the exchange.
    ///
    /// The latency is a required argument because the value inside the signed
    /// receipt is a claim by the miner, and a miner that can set its own reward
    /// input will set it well. The claimed value is copied into the score for
    /// comparison, never into the utility.
    pub fn evaluate(
        &self,
        signed: &SignedReceipt,
        manifest: &InputManifest,
        profile: &str,
        latency_ms: i64,
        snapshot: Option<&Json>,
    ) -> Result<BatchScore> {
        self.evaluate_with(
            signed,
            manifest,
            profile,
            latency_ms,
            snapshot,
            ReplayMode::Serial,
        )
    }

    pub fn evaluate_with(
        &self,
        signed: &SignedReceipt,
        manifest: &InputManifest,
        profile: &str,
        latency_ms: i64,
        snapshot: Option<&Json>,
        mode: ReplayMode,
    ) -> Result<BatchScore> {
        let outcome = self.verify_with(signed, manifest, snapshot, mode)?;
        let hotkey = signed.hotkey.clone();
        let digest = manifest.digest();
        let mut score = self.score(outcome, latency_ms, &hotkey, profile, &digest)?;
        score.claimed_latency_ms = signed.latency_ms;
        Ok(score)
    }

    /// Measure the exchange and score it. `started` is the instant the validator
    /// handed the batch to the miner, or the instant it began its own execution when
    /// it runs the miner in process.
    pub fn evaluate_measured(
        &self,
        signed: &SignedReceipt,
        manifest: &InputManifest,
        profile: &str,
        started: Instant,
        snapshot: Option<&Json>,
        mode: ReplayMode,
    ) -> Result<BatchScore> {
        let elapsed = started.elapsed().as_millis() as i64;
        self.evaluate_with(signed, manifest, profile, elapsed, snapshot, mode)
    }

    // -- weights ------------------------------------------------------------

    /// Build the local dry-run weight commitment for a scoring round. With no salt
    /// supplied the salt is derived from the weights, so it is not secret. This is
    /// not a Subtensor commit or reveal.
    pub fn commit_weights(
        &self,
        weights: &BTreeMap<String, f64>,
        salt: Option<Vec<u8>>,
    ) -> Result<WeightsCommit> {
        let normalized = normalize_weights(weights)?;
        let encoded = weights_json(&normalized).encode();
        let salt = salt.unwrap_or_else(|| {
            let mut material = Vec::new();
            material.extend_from_slice(b"ranvier-salt");
            material.extend_from_slice(encoded.as_bytes());
            sha256_bytes(&material).to_vec()
        });
        let mut preimage = Vec::new();
        preimage.extend_from_slice(WEIGHTS_DOMAIN);
        preimage.extend_from_slice(&salt);
        preimage.extend_from_slice(encoded.as_bytes());
        Ok(WeightsCommit {
            salt,
            commitment: sha256_hex(&preimage),
            weights: normalized,
        })
    }

    /// Recompute the commitment from the revealed salt and weights.
    pub fn verify_commitment(&self, commit: &WeightsCommit) -> bool {
        let mut preimage = Vec::new();
        preimage.extend_from_slice(WEIGHTS_DOMAIN);
        preimage.extend_from_slice(&commit.salt);
        preimage.extend_from_slice(weights_json(&commit.weights).encode().as_bytes());
        sha256_hex(&preimage) == commit.commitment
    }

    /// The legacy-style commit hash for this model's weights and salt. A dry-run
    /// helper; the actual Subtensor submission does not use it.
    pub fn chain_commit_hash(
        &self,
        validator: &Hotkey,
        netuid_index: u16,
        commit: &WeightsCommit,
        uids: &[u16],
        values: &[u16],
    ) -> [u8; 32] {
        chain_commit_hash(
            &validator.public_key_bytes(),
            netuid_index,
            uids,
            values,
            &commit.salt_u16(),
            0,
        )
    }
}

/// Run one wave across `workers` threads and return the results in index order.
///
/// Every member executes against the same wave input state with the single
/// transaction entry point, which returns the access set the validator needs to
/// prove the wave was conflict free. Building a one transaction manifest and
/// running it through the full receipt path would clone the state for every member
/// and erase the benefit of the schedule.
fn execute_wave(
    backend: &dyn crate::execution::ExecutionBackend,
    manifest: &InputManifest,
    wave: &[i64],
    wave_state: &Json,
    workers: usize,
) -> Result<Vec<(i64, TransactionResult, TransactionTrace)>> {
    if wave.is_empty() {
        return Ok(Vec::new());
    }
    // Threads are expensive next to a transaction that costs microseconds. A narrow
    // wave runs on the calling thread so the schedule never pays more in thread
    // startup than it saves in parallelism.
    const MIN_ITEMS_PER_THREAD: usize = 8;
    let threads = workers
        .max(1)
        .min(wave.len().div_ceil(MIN_ITEMS_PER_THREAD).max(1))
        .min(wave.len());
    let chunk = wave.len().div_ceil(threads.max(1)).max(1);
    let mut collected: Vec<(i64, TransactionResult, TransactionTrace)> =
        Vec::with_capacity(wave.len());
    let run = &backend.prepare_wave(manifest, wave_state)?;
    if threads == 1 {
        for index in wave {
            let transaction = manifest.transactions.get(*index as usize).ok_or_else(|| {
                Error::validation(format!("hint: index {} is outside the batch", index))
            })?;
            let (result, trace) = run(transaction)?;
            collected.push((*index, result, trace));
        }
        collected.sort_by_key(|(index, _, _)| *index);
        return Ok(collected);
    }
    std::thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::new();
        for slice in wave.chunks(chunk) {
            handles.push(scope.spawn(
                move || -> Result<Vec<(i64, TransactionResult, TransactionTrace)>> {
                    let mut local = Vec::with_capacity(slice.len());
                    for index in slice {
                        let transaction =
                            manifest.transactions.get(*index as usize).ok_or_else(|| {
                                Error::validation(format!(
                                    "hint: index {} is outside the batch",
                                    index
                                ))
                            })?;
                        let (result, trace) = run(transaction)?;
                        local.push((*index, result, trace));
                    }
                    Ok(local)
                },
            ));
        }
        for handle in handles {
            let part = handle
                .join()
                .map_err(|_| Error::execution("validator: a replay worker panicked"))??;
            collected.extend(part);
        }
        Ok(())
    })?;
    collected.sort_by_key(|(index, _, _)| *index);
    Ok(collected)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    ranvier_core::sha256::sha256(data)
}

/// Compare two receipts on every field a verifier cares about. The execution mode
/// is transport metadata and is deliberately not compared.
pub fn compare_receipts(expected: &ResultReceipt, observed: &ResultReceipt) -> Vec<String> {
    let mut mismatches = Vec::new();
    if expected.transactions.len() != observed.transactions.len() {
        mismatches.push(format!(
            "transaction count: expected {}, observed {}",
            expected.transactions.len(),
            observed.transactions.len()
        ));
        return mismatches;
    }
    for (left, right) in expected
        .transactions
        .iter()
        .zip(observed.transactions.iter())
    {
        mismatches.extend(compare_transactions(left, right));
    }
    if expected.total_gas_used != observed.total_gas_used {
        mismatches.push(format!(
            "total gas expected {}, observed {}",
            expected.total_gas_used, observed.total_gas_used
        ));
    }
    if expected.final_state_root != observed.final_state_root {
        mismatches.push(format!(
            "final state root expected {}, observed {}",
            expected.final_state_root, observed.final_state_root
        ));
    }
    if expected.manifest_digest != observed.manifest_digest {
        mismatches.push("manifest digest differs".to_string());
    }
    if expected.parent_state_root != observed.parent_state_root {
        mismatches.push("parent state root differs".to_string());
    }
    if expected.worker_name != observed.worker_name {
        mismatches.push(format!(
            "worker name expected {}, observed {}",
            expected.worker_name, observed.worker_name
        ));
    }
    mismatches
}

fn compare_transactions(expected: &TransactionResult, observed: &TransactionResult) -> Vec<String> {
    let mut mismatches = Vec::new();
    if expected.index != observed.index {
        mismatches.push(format!(
            "position: expected index {}, observed {}",
            expected.index, observed.index
        ));
        return mismatches;
    }
    if expected.status != observed.status {
        mismatches.push(format!(
            "index {}: status expected {}, observed {}",
            expected.index, expected.status, observed.status
        ));
    }
    if expected.abort_code != observed.abort_code {
        mismatches.push(format!(
            "index {}: abort code expected {:?}, observed {:?}",
            expected.index, expected.abort_code, observed.abort_code
        ));
    }
    if expected.gas_used != observed.gas_used {
        mismatches.push(format!(
            "index {}: gas expected {}, observed {}",
            expected.index, expected.gas_used, observed.gas_used
        ));
    }
    if expected.sequence_number != observed.sequence_number {
        mismatches.push(format!(
            "index {}: sequence expected {}, observed {}",
            expected.index, expected.sequence_number, observed.sequence_number
        ));
    }
    if expected.writes != observed.writes {
        mismatches.push(format!("index {}: state writes differ", expected.index));
    }
    if expected.events != observed.events {
        mismatches.push(format!("index {}: events differ", expected.index));
    }
    mismatches
}

/// Builds the checkpoint from accepted scores and publishes its commitment.
#[derive(Debug)]
pub struct CheckpointPublisher {
    archive: Arc<Archive>,
    netuid: u16,
    validator_hotkey: String,
}

impl CheckpointPublisher {
    pub fn new(archive: Arc<Archive>, netuid: u16, validator_hotkey: impl Into<String>) -> Self {
        Self {
            archive,
            netuid,
            validator_hotkey: validator_hotkey.into(),
        }
    }

    pub fn build(
        &self,
        scores: &[BatchScore],
        epoch: i64,
        height: i64,
        parent_checkpoint: &str,
    ) -> Result<CheckpointManifest> {
        let mut entries = Vec::new();
        let mut total_transactions = 0i64;
        for score in scores {
            if !score.outcome.accepted {
                continue;
            }
            let manifest = self.archive.get_manifest(&score.manifest_digest)?;
            total_transactions += manifest.transactions.len() as i64;
            let final_state_root = match self.archive.get_receipt(&score.outcome.observed_digest) {
                Ok(receipt) => receipt.final_state_root,
                Err(_) => ZERO_DIGEST.to_string(),
            };
            entries.push(CheckpointEntry {
                manifest_digest: score.manifest_digest.clone(),
                result_digest: score.outcome.observed_digest.clone(),
                miner_hotkey: score.hotkey.clone(),
                validator_hotkey: self.validator_hotkey.clone(),
                score_micro: score.utility_micro(),
                final_state_root,
            });
        }
        let state_root_value = entries
            .iter()
            .rev()
            .find(|entry| entry.final_state_root != ZERO_DIGEST)
            .map(|entry| entry.final_state_root.clone())
            .unwrap_or_else(|| ZERO_DIGEST.to_string());
        let mut checkpoint =
            CheckpointManifest::new(self.netuid as i64, epoch, height, parent_checkpoint);
        checkpoint.state_root = state_root_value;
        checkpoint.entries = entries;
        checkpoint.total_transactions = total_transactions;
        checkpoint.validate()?;
        Ok(checkpoint)
    }

    /// Persist a local checkpoint. No extrinsic is signed, submitted, or journaled.
    pub fn persist(
        &self,
        scores: &[BatchScore],
        epoch: i64,
        height: i64,
        parent_checkpoint: &str,
    ) -> Result<CheckpointManifest> {
        let checkpoint = self.build(scores, epoch, height, parent_checkpoint)?;
        self.archive.put_checkpoint(&checkpoint)?;
        Ok(checkpoint)
    }
}

/// The local dry-run commitment for a round of weights. It is not sent to any
/// chain by this function.
pub fn weight_round(
    validator: &Hotkey,
    netuid: u16,
    scores: &[BatchScore],
) -> Result<(BTreeMap<String, f64>, WeightsCommit)> {
    let mut totals: BTreeMap<String, f64> = BTreeMap::new();
    for score in scores {
        if score.correctness == 0 {
            continue;
        }
        *totals.entry(score.hotkey.clone()).or_insert(0.0) += score.utility;
    }
    if totals.is_empty() {
        return Err(Error::validation(
            "weights: no accepted batch produced a weight for any miner",
        ));
    }
    let max: f64 = totals.values().cloned().fold(0.0, f64::max);
    let mut normalized = BTreeMap::new();
    for (hotkey, value) in &totals {
        normalized.insert(hotkey.clone(), if max > 0.0 { value / max } else { 0.0 });
    }
    let commitment = Validator::new(
        None,
        crate::execution::reference_backend(),
        DEFAULT_TAU_MS,
        DEFAULT_DEADLINE_MS,
        "validator",
    )
    .commit_weights(&normalized, None)?;
    let _ = (validator, netuid);
    Ok((normalized, commitment))
}

/// Digest of the raw weights map, used in reports.
pub fn weights_digest(weights: &BTreeMap<String, u16>) -> String {
    digest_of(&weights_json(weights))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::{Coordinator, CoordinatorConfig, TransactionSpec};
    use crate::execution::reference_backend;
    use crate::miner::Miner;
    use crate::workload::WorkloadGenerator;
    use ranvier_core::executor::Mode;
    use ranvier_core::json::Json;
    use std::collections::BTreeMap;

    fn harness() -> (tempfile::TempDir, Arc<Archive>, Coordinator, Miner) {
        let directory = tempfile::TempDir::new().unwrap();
        let archive = Arc::new(Archive::open(directory.path()).unwrap());
        let coordinator = Coordinator::new(
            archive.clone(),
            reference_backend(),
            CoordinatorConfig::default(),
        );
        let workload = WorkloadGenerator::new(7)
            .build("independent_transfers", 4)
            .unwrap();
        coordinator.initialize(&workload.state).unwrap();
        let hotkey = Hotkey::from_seed(crate::keys::Scheme::Ed25519, [3u8; 32]).unwrap();
        let miner = Miner::new(
            archive.clone(),
            reference_backend(),
            hotkey,
            Mode::SequentialOnly,
        );
        (directory, archive, coordinator, miner)
    }

    fn manifest_for(
        coordinator: &Coordinator,
        workload: &crate::workload::Workload,
    ) -> InputManifest {
        coordinator
            .compile_manifest(
                &workload.transactions,
                1,
                &"ab".repeat(32),
                1_800_000_000,
                0,
                Some(&workload.parent_state_root),
            )
            .unwrap()
    }

    #[test]
    fn a_correct_receipt_is_accepted() {
        let (_directory, archive, coordinator, miner) = harness();
        let workload = WorkloadGenerator::new(7)
            .build("independent_transfers", 4)
            .unwrap();
        let manifest = manifest_for(&coordinator, &workload);
        let signed = miner.execute_batch(&manifest, &workload.state).unwrap();
        let validator = Validator::new(
            Some(archive),
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let outcome = validator
            .verify(&signed, &manifest, Some(&workload.state))
            .unwrap();
        assert!(outcome.accepted, "mismatches: {:?}", outcome.mismatches);
        assert_eq!(
            outcome.expected_digest.as_deref(),
            Some(signed.output_digest.as_str())
        );
    }

    #[test]
    fn a_receipt_with_a_tampered_gas_field_is_rejected() {
        let (_directory, archive, coordinator, miner) = harness();
        let workload = WorkloadGenerator::new(7)
            .build("independent_transfers", 4)
            .unwrap();
        let manifest = manifest_for(&coordinator, &workload);
        let mut signed = miner.execute_batch(&manifest, &workload.state).unwrap();
        signed.receipt.transactions[0].gas_used += 1;
        signed.receipt.total_gas_used += 1;
        signed.output_digest = signed.receipt.digest();
        // Re-sign so only the semantic field differs.
        let message =
            crate::keys::attestation_message(&signed.input_digest, &signed.output_digest).unwrap();
        signed.signature = miner.hotkey().sign_hex(&message);
        let validator = Validator::new(
            Some(archive),
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let outcome = validator
            .verify(&signed, &manifest, Some(&workload.state))
            .unwrap();
        assert!(!outcome.accepted);
        assert!(outcome.mismatches.iter().any(|item| item.contains("gas")));
    }

    #[test]
    fn a_missing_abort_is_rejected() {
        let (_directory, archive, coordinator, miner) = harness();
        let workload = WorkloadGenerator::new(5)
            .build("policy_violation_traps", 5)
            .unwrap();
        coordinator.initialize(&workload.state).unwrap();
        let manifest = manifest_for(&coordinator, &workload);
        let mut signed = miner.execute_batch(&manifest, &workload.state).unwrap();
        // Claim every trap succeeded.
        for result in signed.receipt.transactions.iter_mut() {
            result.status = "success".to_string();
            result.abort_code = None;
        }
        signed.output_digest = signed.receipt.digest();
        let message =
            crate::keys::attestation_message(&signed.input_digest, &signed.output_digest).unwrap();
        signed.signature = miner.hotkey().sign_hex(&message);
        let validator = Validator::new(
            Some(archive),
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let outcome = validator
            .verify(&signed, &manifest, Some(&workload.state))
            .unwrap();
        assert!(!outcome.accepted);
        assert!(outcome
            .mismatches
            .iter()
            .any(|item| item.contains("status")));
    }

    #[test]
    fn a_forged_signature_is_rejected_before_replay() {
        let (_directory, archive, coordinator, miner) = harness();
        let workload = WorkloadGenerator::new(7)
            .build("independent_transfers", 4)
            .unwrap();
        let manifest = manifest_for(&coordinator, &workload);
        let mut signed = miner.execute_batch(&manifest, &workload.state).unwrap();
        signed.signature = "00".repeat(64);
        let validator = Validator::new(
            Some(archive),
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let outcome = validator
            .verify(&signed, &manifest, Some(&workload.state))
            .unwrap();
        assert!(!outcome.accepted);
        assert!(outcome
            .mismatches
            .iter()
            .any(|item| item.contains("attestation")));
    }

    #[test]
    fn utility_is_bounded_and_deadline_aware() {
        assert_eq!(bounded_latency_utility(0, 10, 250, 2_000).unwrap(), 0.0);
        assert_eq!(bounded_latency_utility(1, 2_001, 250, 2_000).unwrap(), 0.0);
        let half = bounded_latency_utility(1, 250, 250, 2_000).unwrap();
        assert!((half - 0.5).abs() < 1e-9);
        assert_eq!(bounded_latency_utility(1, -10, 250, 2_000).unwrap(), 1.0);
        assert!(bounded_latency_utility(1, 1, 0, 2_000).is_err());
    }

    #[test]
    fn scoring_multiplies_correctness_and_deadline_compliance() {
        let validator = Validator::new(
            None,
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let accepted = VerificationOutcome {
            accepted: true,
            mismatches: vec![],
            expected_digest: None,
            observed_digest: ZERO_DIGEST.to_string(),
            replay_micros: 1,
            replay: ReplaySummary::default(),
        };
        let score = validator
            .score(accepted.clone(), 500, "miner", "profile", ZERO_DIGEST)
            .unwrap();
        assert_eq!(score.correctness, 1);
        assert_eq!(score.deadline_compliance, 1);
        assert!(score.utility > 0.0);

        let late = validator
            .score(accepted, 5_000, "miner", "profile", ZERO_DIGEST)
            .unwrap();
        assert_eq!(late.deadline_compliance, 0);
        assert_eq!(late.utility, 0.0);
    }

    #[test]
    fn weights_commit_and_reveal_agree() {
        let validator = Validator::new(
            None,
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let mut weights = BTreeMap::new();
        weights.insert("miner-a".to_string(), 0.7);
        weights.insert("miner-b".to_string(), 0.3);
        let commit = validator.commit_weights(&weights, None).unwrap();
        assert!(validator.verify_commitment(&commit));
        let mut tampered = commit.clone();
        tampered.weights.insert("miner-a".to_string(), 1);
        assert!(!validator.verify_commitment(&tampered));
    }

    #[test]
    fn the_chain_commit_hash_matches_the_reveal_arguments() {
        let validator = Validator::new(
            None,
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let hotkey = Hotkey::from_seed(crate::keys::Scheme::Sr25519, [8u8; 32]).unwrap();
        let mut weights = BTreeMap::new();
        weights.insert("miner".to_string(), 1.0);
        let commit = validator.commit_weights(&weights, None).unwrap();
        let uids = vec![0u16, 1];
        let values = vec![10u16, 20];
        let first = validator.chain_commit_hash(&hotkey, 1, &commit, &uids, &values);
        let second = validator.chain_commit_hash(&hotkey, 1, &commit, &uids, &values);
        assert_eq!(first, second);
        let third = validator.chain_commit_hash(&hotkey, 2, &commit, &uids, &values);
        assert_ne!(first, third);
    }

    #[test]
    fn the_score_uses_the_measured_latency_and_keeps_the_claim_for_audit() {
        let (_directory, archive, coordinator, miner) = harness();
        let workload = WorkloadGenerator::new(7)
            .build("independent_transfers", 4)
            .unwrap();
        let manifest = manifest_for(&coordinator, &workload);
        let signed = miner.execute_batch(&manifest, &workload.state).unwrap();
        let validator = Validator::new(
            Some(archive),
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let mut claimed = signed.clone();
        claimed.latency_ms = 1;
        let score = validator
            .evaluate(
                &claimed,
                &manifest,
                "independent_transfers",
                500,
                Some(&workload.state),
            )
            .unwrap();
        assert_eq!(score.latency_ms, 500);
        assert_eq!(score.claimed_latency_ms, 1);
        assert_eq!(score.utility, 250.0 / 750.0);
    }

    #[test]
    fn the_checkpoint_contains_only_accepted_batches() {
        let (_directory, archive, coordinator, miner) = harness();
        let workload = WorkloadGenerator::new(7)
            .build("independent_transfers", 4)
            .unwrap();
        let manifest = manifest_for(&coordinator, &workload);
        let signed = miner.execute_batch(&manifest, &workload.state).unwrap();
        let validator = Validator::new(
            Some(archive.clone()),
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let accepted = validator
            .evaluate(
                &signed,
                &manifest,
                "independent_transfers",
                120,
                Some(&workload.state),
            )
            .unwrap();
        let mut rejected = accepted.clone();
        rejected.outcome.accepted = false;
        let publisher = CheckpointPublisher::new(archive, 1, "validator:test");
        let checkpoint = publisher
            .build(&[accepted.clone(), rejected], 0, 1, ZERO_DIGEST)
            .unwrap();
        assert_eq!(checkpoint.entries.len(), 1);
        assert_eq!(
            checkpoint.entries[0].manifest_digest,
            accepted.manifest_digest
        );
        assert_eq!(checkpoint.total_transactions, 4);
        assert!(checkpoint.state_root != ZERO_DIGEST);
    }

    #[test]
    fn a_parallel_replay_needs_an_execution_hint() {
        let (_directory, archive, coordinator, miner) = harness();
        let workload = WorkloadGenerator::new(7)
            .build("independent_transfers", 4)
            .unwrap();
        let manifest = manifest_for(&coordinator, &workload);
        let mut signed = miner.execute_batch(&manifest, &workload.state).unwrap();
        signed.hint = None;
        let validator = Validator::new(
            Some(archive),
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let outcome = validator
            .verify_with(
                &signed,
                &manifest,
                Some(&workload.state),
                ReplayMode::Parallel { workers: 4 },
            )
            .unwrap();
        assert!(!outcome.accepted);
        assert!(outcome
            .mismatches
            .iter()
            .any(|item| item.contains("no execution hint")));
    }

    #[test]
    fn a_parallel_replay_reproduces_the_serial_receipt() {
        let (_directory, archive, coordinator, miner) = harness();
        let workload = WorkloadGenerator::new(7)
            .build("independent_transfers", 8)
            .unwrap();
        let manifest = manifest_for(&coordinator, &workload);
        let signed = miner.execute_batch(&manifest, &workload.state).unwrap();
        assert!(
            signed.hint.is_some(),
            "the miner publishes a hint by default"
        );
        let validator = Validator::new(
            Some(archive),
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let serial = validator
            .verify_with(
                &signed,
                &manifest,
                Some(&workload.state),
                ReplayMode::Serial,
            )
            .unwrap();
        let parallel = validator
            .verify_with(
                &signed,
                &manifest,
                Some(&workload.state),
                ReplayMode::Parallel { workers: 4 },
            )
            .unwrap();
        assert!(serial.accepted);
        assert!(parallel.accepted, "mismatches: {:?}", parallel.mismatches);
        assert_eq!(serial.expected_digest, parallel.expected_digest);
        assert_eq!(parallel.replay.mode, "parallel");
        assert!(parallel.replay.waves >= 1);
        assert!(parallel.replay.hint_verified);
        assert_eq!(parallel.replay.workers, 4);
    }

    #[test]
    fn a_hint_that_merges_conflicting_transactions_is_rejected() {
        let (_directory, archive, coordinator, miner) = harness();
        let workload = WorkloadGenerator::new(8)
            .build("shared_budget_contention", 6)
            .unwrap();
        coordinator.initialize(&workload.state).unwrap();
        let manifest = manifest_for(&coordinator, &workload);
        let mut signed = miner.execute_batch(&manifest, &workload.state).unwrap();
        let hint = signed.hint.as_mut().unwrap();
        // Both transactions read and write the treasury balance, so they must never
        // share a wave. Claim that they do.
        assert!(hint.waves.len() > 1);
        let mut merged: Vec<i64> = hint.waves.iter().flatten().copied().collect();
        merged.sort_unstable();
        hint.waves = vec![merged];
        let validator = Validator::new(
            Some(archive),
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let outcome = validator
            .verify_with(
                &signed,
                &manifest,
                Some(&workload.state),
                ReplayMode::Parallel { workers: 4 },
            )
            .unwrap();
        assert!(!outcome.accepted);
        assert!(outcome
            .mismatches
            .iter()
            .any(|item| item.contains("conflict")));
        assert!(!outcome.replay.hint_verified);
    }

    #[test]
    fn an_unused_sender_keeps_its_sequence() {
        let (_directory, archive, coordinator, miner) = harness();
        let workload = WorkloadGenerator::new(7)
            .build("independent_transfers", 4)
            .unwrap();
        let manifest = manifest_for(&coordinator, &workload);
        let signed = miner.execute_batch(&manifest, &workload.state).unwrap();
        let validator = Validator::new(
            Some(archive),
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:test",
        );
        let outcome = validator
            .verify(&signed, &manifest, Some(&workload.state))
            .unwrap();
        assert!(outcome.accepted);
        let final_state =
            state::apply_result_writes(&workload.state, &signed.receipt.transactions).unwrap();
        assert_eq!(state::sequence(&final_state, "acct:09"), Some(0));
        assert_eq!(state::sequence(&final_state, "acct:00"), Some(1));
    }

    fn _unused(_spec: TransactionSpec, _value: Json) {}
}
