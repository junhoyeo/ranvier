//! Benchmark harness.
//!
//! The harness measures the same batch four ways in one process:
//!
//! * `miner_micros`: parallel execution exactly as the miner runs it, including
//!   building the execution hint.
//! * `serial_replay_micros`: the validator replaying transaction by transaction.
//! * `parallel_replay_micros`: the validator replaying the hinted waves across
//!   worker threads.
//! * `baseline_micros`: the coordinator only serial execution, which is the
//!   comparison point for the whole protocol.
//!
//! Every path must commit to the same receipt, and the harness fails the run when
//! they disagree instead of reporting a number for a batch whose semantics drifted.
//! Timings never enter a commitment.

use crate::archive::Archive;
use crate::checkpoint::CheckpointManifest;
use crate::coordinator::{Coordinator, CoordinatorConfig};
use crate::error::Result;
use crate::execution::reference_backend;
use crate::keys::{Hotkey, Scheme};
use crate::miner::Miner;
use crate::validator::{
    CheckpointPublisher, ReplayMode, Validator, DEFAULT_DEADLINE_MS, DEFAULT_TAU_MS,
};
use crate::workload::{WorkloadGenerator, PROFILES};
use ranvier_core::executor::Mode;
use ranvier_core::json::Json;
use ranvier_core::models::ZERO_DIGEST;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct BenchmarkConfig {
    pub profiles: Vec<String>,
    pub size: usize,
    pub rounds: usize,
    pub seed: u64,
    pub tau_ms: i64,
    pub deadline_ms: i64,
    pub netuid: u16,
    pub mode: Mode,
    pub workers: usize,
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self {
            profiles: PROFILES.iter().map(|profile| profile.to_string()).collect(),
            size: 8,
            rounds: 1,
            seed: 7,
            tau_ms: DEFAULT_TAU_MS,
            deadline_ms: DEFAULT_DEADLINE_MS,
            netuid: 1,
            mode: Mode::BothComparison,
            workers: std::thread::available_parallelism()
                .map(|value| value.get())
                .unwrap_or(1),
        }
    }
}

impl BenchmarkConfig {
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert(
            "profiles".to_string(),
            Json::Array(
                self.profiles
                    .iter()
                    .map(|item| Json::Str(item.clone()))
                    .collect(),
            ),
        );
        map.insert("size".to_string(), Json::Int(self.size as i64));
        map.insert("rounds".to_string(), Json::Int(self.rounds as i64));
        map.insert("seed".to_string(), Json::Int(self.seed as i64));
        map.insert("tau_ms".to_string(), Json::Int(self.tau_ms));
        map.insert("deadline_ms".to_string(), Json::Int(self.deadline_ms));
        map.insert("netuid".to_string(), Json::Int(self.netuid as i64));
        map.insert(
            "mode".to_string(),
            Json::Str(self.mode.as_str().to_string()),
        );
        map.insert("workers".to_string(), Json::Int(self.workers as i64));
        Json::Object(map)
    }
}

/// One measured batch. Every duration is in microseconds; the report converts to
/// milliseconds for display and keeps the exact integer in the JSON.
#[derive(Debug, Clone)]
pub struct BatchBenchmark {
    pub profile: String,
    pub round: usize,
    pub manifest_digest: String,
    pub transactions: usize,
    /// The in process execution time the miner measured, without signing or
    /// archiving. This is the number to compare against the serial baseline.
    pub execution_micros: u64,
    pub miner_micros: u64,
    pub serial_replay_micros: u64,
    pub parallel_replay_micros: u64,
    pub checkpoint_micros: u64,
    pub baseline_micros: u64,
    pub hint_waves: i64,
    pub hint_max_wave_size: i64,
    pub serial_accepted: bool,
    pub parallel_accepted: bool,
    pub mismatches: Vec<String>,
    pub utility: f64,
}

impl BatchBenchmark {
    pub fn both_accepted(&self) -> bool {
        self.serial_accepted && self.parallel_accepted
    }

    /// The validator side cost with a serial replay and with a parallel replay.
    pub fn serial_total_micros(&self) -> u64 {
        self.miner_micros + self.serial_replay_micros + self.checkpoint_micros
    }

    pub fn parallel_total_micros(&self) -> u64 {
        self.miner_micros + self.parallel_replay_micros + self.checkpoint_micros
    }

    pub fn replay_speedup(&self) -> f64 {
        if self.parallel_replay_micros == 0 {
            return 0.0;
        }
        self.serial_replay_micros as f64 / self.parallel_replay_micros as f64
    }

    pub fn baseline_speedup(&self) -> f64 {
        if self.baseline_micros == 0 {
            return 0.0;
        }
        self.serial_total_micros() as f64 / self.baseline_micros as f64
    }

    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("profile".to_string(), Json::Str(self.profile.clone()));
        map.insert("round".to_string(), Json::Int(self.round as i64));
        map.insert(
            "manifest_digest".to_string(),
            Json::Str(self.manifest_digest.clone()),
        );
        map.insert(
            "transactions".to_string(),
            Json::Int(self.transactions as i64),
        );
        map.insert(
            "miner_micros".to_string(),
            Json::Int(self.miner_micros as i64),
        );
        map.insert(
            "execution_micros".to_string(),
            Json::Int(self.execution_micros as i64),
        );
        map.insert(
            "serial_replay_micros".to_string(),
            Json::Int(self.serial_replay_micros as i64),
        );
        map.insert(
            "parallel_replay_micros".to_string(),
            Json::Int(self.parallel_replay_micros as i64),
        );
        map.insert(
            "checkpoint_micros".to_string(),
            Json::Int(self.checkpoint_micros as i64),
        );
        map.insert(
            "baseline_micros".to_string(),
            Json::Int(self.baseline_micros as i64),
        );
        map.insert("hint_waves".to_string(), Json::Int(self.hint_waves));
        map.insert(
            "hint_max_wave_size".to_string(),
            Json::Int(self.hint_max_wave_size),
        );
        map.insert(
            "serial_accepted".to_string(),
            Json::Bool(self.serial_accepted),
        );
        map.insert(
            "parallel_accepted".to_string(),
            Json::Bool(self.parallel_accepted),
        );
        map.insert(
            "utility_micro".to_string(),
            Json::Int((self.utility * 1_000_000.0).round() as i64),
        );
        map.insert(
            "mismatches".to_string(),
            Json::Array(
                self.mismatches
                    .iter()
                    .map(|item| Json::Str(item.clone()))
                    .collect(),
            ),
        );
        Json::Object(map)
    }
}

#[derive(Debug, Clone)]
pub struct BenchmarkReport {
    pub config: BenchmarkConfig,
    pub batches: Vec<BatchBenchmark>,
    pub checkpoints: Vec<CheckpointManifest>,
    pub generated_at: String,
}

impl BenchmarkReport {
    fn interval_values(&self) -> Vec<(&'static str, Vec<u64>)> {
        vec![
            (
                "execution_micros",
                self.batches
                    .iter()
                    .map(|batch| batch.execution_micros)
                    .collect(),
            ),
            (
                "miner_micros",
                self.batches
                    .iter()
                    .map(|batch| batch.miner_micros)
                    .collect(),
            ),
            (
                "serial_replay_micros",
                self.batches
                    .iter()
                    .map(|batch| batch.serial_replay_micros)
                    .collect(),
            ),
            (
                "parallel_replay_micros",
                self.batches
                    .iter()
                    .map(|batch| batch.parallel_replay_micros)
                    .collect(),
            ),
            (
                "checkpoint_micros",
                self.batches
                    .iter()
                    .map(|batch| batch.checkpoint_micros)
                    .collect(),
            ),
            (
                "baseline_micros",
                self.batches
                    .iter()
                    .map(|batch| batch.baseline_micros)
                    .collect(),
            ),
        ]
    }

    pub fn interval_summary(&self) -> BTreeMap<String, Json> {
        let mut summary = BTreeMap::new();
        for (name, values) in self.interval_values() {
            let mut sorted = values.clone();
            sorted.sort_unstable();
            let count = sorted.len();
            let total: u64 = sorted.iter().sum();
            let mean = if count == 0 {
                0.0
            } else {
                total as f64 / count as f64
            };
            let median = if count == 0 {
                0.0
            } else if count % 2 == 1 {
                sorted[count / 2] as f64
            } else {
                (sorted[count / 2 - 1] + sorted[count / 2]) as f64 / 2.0
            };
            let mut entry = BTreeMap::new();
            entry.insert("count".to_string(), Json::Int(count as i64));
            entry.insert(
                "mean_ms".to_string(),
                Json::Str(format!("{:.3}", mean / 1_000.0)),
            );
            entry.insert(
                "median_ms".to_string(),
                Json::Str(format!("{:.3}", median / 1_000.0)),
            );
            entry.insert(
                "min_ms".to_string(),
                Json::Str(format!(
                    "{:.3}",
                    sorted.first().copied().unwrap_or(0) as f64 / 1_000.0
                )),
            );
            entry.insert(
                "max_ms".to_string(),
                Json::Str(format!(
                    "{:.3}",
                    sorted.last().copied().unwrap_or(0) as f64 / 1_000.0
                )),
            );
            summary.insert(name.to_string(), Json::Object(entry));
        }
        summary
    }

    pub fn accepted_batches(&self) -> usize {
        self.batches
            .iter()
            .filter(|batch| batch.both_accepted())
            .count()
    }

    pub fn parallel_confirmed(&self) -> usize {
        self.batches
            .iter()
            .filter(|batch| batch.parallel_accepted)
            .count()
    }

    pub fn throughput(&self) -> BTreeMap<String, f64> {
        let transactions: usize = self.batches.iter().map(|batch| batch.transactions).sum();
        let serial_micros: u64 = self
            .batches
            .iter()
            .map(|batch| batch.execution_micros + batch.serial_replay_micros)
            .sum();
        let parallel_micros: u64 = self
            .batches
            .iter()
            .map(|batch| batch.execution_micros + batch.parallel_replay_micros)
            .sum();
        let baseline_micros: u64 = self.batches.iter().map(|batch| batch.baseline_micros).sum();
        let mut map = BTreeMap::new();
        map.insert("transactions".to_string(), transactions as f64);
        let rate = |micros: u64| {
            if micros == 0 {
                0.0
            } else {
                transactions as f64 / (micros as f64 / 1_000_000.0)
            }
        };
        map.insert(
            "node_serial_transactions_per_sec".to_string(),
            rate(serial_micros),
        );
        map.insert(
            "node_parallel_transactions_per_sec".to_string(),
            rate(parallel_micros),
        );
        map.insert(
            "baseline_transactions_per_sec".to_string(),
            rate(baseline_micros),
        );
        map
    }

    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("config".to_string(), self.config.to_json());
        map.insert(
            "generated_at".to_string(),
            Json::Str(self.generated_at.clone()),
        );
        map.insert(
            "intervals".to_string(),
            Json::Object(self.interval_summary()),
        );
        let mut throughput = BTreeMap::new();
        for (key, value) in self.throughput() {
            throughput.insert(key, Json::Str(format!("{:.2}", value)));
        }
        map.insert("throughput".to_string(), Json::Object(throughput));
        map.insert(
            "batches".to_string(),
            Json::Array(self.batches.iter().map(BatchBenchmark::to_json).collect()),
        );
        map.insert(
            "accepted_batches".to_string(),
            Json::Int(self.accepted_batches() as i64),
        );
        map.insert(
            "parallel_confirmed_batches".to_string(),
            Json::Int(self.parallel_confirmed() as i64),
        );
        map.insert(
            "total_batches".to_string(),
            Json::Int(self.batches.len() as i64),
        );
        Json::Object(map)
    }

    pub fn to_markdown(&self) -> String {
        let mut lines = Vec::new();
        lines.push("# Ranvier node benchmark report".to_string());
        lines.push(String::new());
        lines.push(format!(
            "Generated at {} in one process: the reference executor was called directly, with no subprocess and no JSON-RPC hop on the execution path.",
            self.generated_at
        ));
        lines.push(String::new());
        lines.push("Configuration".to_string());
        lines.push(String::new());
        lines.push(format!("- Profiles: {}", self.config.profiles.join(", ")));
        lines.push(format!("- Transactions per batch: {}", self.config.size));
        lines.push(format!("- Rounds per profile: {}", self.config.rounds));
        lines.push(format!("- Execution mode: {}", self.config.mode.as_str()));
        lines.push(format!("- Replay workers: {}", self.config.workers));
        lines.push(format!("- Latency constant tau: {} ms", self.config.tau_ms));
        lines.push(format!("- Deadline: {} ms", self.config.deadline_ms));
        lines.push(String::new());
        lines.push("Interval summary in milliseconds".to_string());
        lines.push(String::new());
        lines.push("| Interval | Count | Mean | Median | Min | Max |".to_string());
        lines.push("| --- | --- | --- | --- | --- | --- |".to_string());
        for (name, value) in self.interval_summary() {
            let field = |key: &str| {
                value
                    .get(key)
                    .and_then(Json::as_str)
                    .unwrap_or("0.000")
                    .to_string()
            };
            let count = value.get("count").and_then(Json::as_i64).unwrap_or(0);
            lines.push(format!(
                "| {} | {} | {} | {} | {} | {} |",
                name,
                count,
                field("mean_ms"),
                field("median_ms"),
                field("min_ms"),
                field("max_ms")
            ));
        }
        lines.push(String::new());
        lines.push("Throughput".to_string());
        lines.push(String::new());
        for (key, value) in self.throughput() {
            if key == "transactions" {
                lines.push(format!("- Transactions per batch: {}", value as i64));
            } else {
                lines.push(format!("- {}: {:.2}", key, value));
            }
        }
        lines.push(String::new());
        lines.push("Per batch".to_string());
        lines.push(String::new());
        lines.push(
            "| Profile | Round | Transactions | Node execution | Miner call | Serial replay | Parallel replay | Baseline | Waves | Max wave | Accepted | Utility |"
                .to_string(),
        );
        lines.push(
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |".to_string(),
        );
        for batch in &self.batches {
            lines.push(format!(
                "| {} | {} | {} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {} | {} | {} | {:.4} |",
                batch.profile,
                batch.round,
                batch.transactions,
                batch.execution_micros as f64 / 1_000.0,
                batch.miner_micros as f64 / 1_000.0,
                batch.serial_replay_micros as f64 / 1_000.0,
                batch.parallel_replay_micros as f64 / 1_000.0,
                batch.baseline_micros as f64 / 1_000.0,
                batch.hint_waves,
                batch.hint_max_wave_size,
                batch.both_accepted(),
                batch.utility
            ));
        }
        lines.push(String::new());
        lines.push(
            "The baseline is the coordinator only serial execution of the same batch. The serial and parallel replay columns are both validator work on the same receipt, so the difference between them is the effect of hinted replay alone."
                .to_string(),
        );
        lines.push(String::new());
        lines.push(format!(
            "{} of {} batches were accepted by both replay modes. A parallel replay accepts a batch only when its result matches the miner receipt field for field.",
            self.accepted_batches(),
            self.batches.len()
        ));
        lines.join("\n") + "\n"
    }

    pub fn write(&self, directory: impl AsRef<Path>) -> Result<(PathBuf, PathBuf)> {
        let directory = directory.as_ref();
        std::fs::create_dir_all(directory)?;
        let json_path = directory.join("benchmark_report.json");
        let markdown_path = directory.join("benchmark_report.md");
        std::fs::write(&json_path, self.to_json().encode() + "\n")?;
        std::fs::write(&markdown_path, self.to_markdown())?;
        Ok((json_path, markdown_path))
    }
}

pub struct Benchmark {
    pub config: BenchmarkConfig,
    pub root: PathBuf,
}

impl Benchmark {
    pub fn new(config: BenchmarkConfig, root: impl Into<PathBuf>) -> Self {
        Self {
            config,
            root: root.into(),
        }
    }

    pub fn run(&self) -> Result<BenchmarkReport> {
        let mut batches = Vec::new();
        let mut checkpoints = Vec::new();
        let started = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let mut seed = self.config.seed;

        for round in 0..self.config.rounds {
            let rotated = WorkloadGenerator::rotate_seed(
                &seed.to_string(),
                round as i64 + 1,
                &"00".repeat(32),
            );
            seed = WorkloadGenerator::parse_seed(&rotated)?;
            for profile in &self.config.profiles {
                let (batch, checkpoint) = self.run_batch(profile, round, seed)?;
                batches.push(batch);
                checkpoints.push(checkpoint);
            }
        }

        Ok(BenchmarkReport {
            config: self.config.clone(),
            batches,
            checkpoints,
            generated_at: format!("{}", started),
        })
    }

    fn run_batch(
        &self,
        profile: &str,
        round: usize,
        seed: u64,
    ) -> Result<(BatchBenchmark, CheckpointManifest)> {
        let directory = self.root.join(format!("{}-{}", profile, round));
        std::fs::create_dir_all(&directory)?;
        let archive = Arc::new(Archive::open(&directory)?);
        let generator = WorkloadGenerator::new(seed);
        let workload = generator.build(profile, self.config.size)?;

        let config = CoordinatorConfig {
            mode: self.config.mode,
            ..CoordinatorConfig::default()
        };
        let coordinator = Coordinator::new(archive.clone(), reference_backend(), config);
        coordinator.initialize(&workload.state)?;
        let manifest = coordinator.compile_manifest(
            &workload.transactions,
            round as i64 + 1,
            &"ab".repeat(32),
            1_800_000_000 + round as i64,
            round as i64,
            Some(&workload.parent_state_root),
        )?;

        let hotkey = Hotkey::from_seed(Scheme::Ed25519, seed_bytes(seed))
            .map_err(|error| crate::error::Error::key(error.message))?;
        let miner = Miner::new(
            archive.clone(),
            reference_backend(),
            hotkey.clone(),
            self.config.mode,
        );
        let miner_started = Instant::now();
        let signed = miner.execute_batch(&manifest, &workload.state)?;
        let miner_micros = miner_started.elapsed().as_micros() as u64;
        // The validator times the exchange. The claim inside the receipt is ignored.
        let measured_ms = (miner_micros / 1_000) as i64;

        let validator = Validator::new(
            Some(archive.clone()),
            reference_backend(),
            self.config.tau_ms,
            self.config.deadline_ms,
            "validator:benchmark",
        );
        let serial_started = Instant::now();
        let serial_outcome = validator.verify_with(
            &signed,
            &manifest,
            Some(&workload.state),
            ReplayMode::Serial,
        )?;
        let serial_replay_micros = serial_started.elapsed().as_micros() as u64;

        let parallel_started = Instant::now();
        let parallel_outcome = validator.verify_with(
            &signed,
            &manifest,
            Some(&workload.state),
            ReplayMode::Parallel {
                workers: self.config.workers,
            },
        )?;
        let parallel_replay_micros = parallel_started.elapsed().as_micros() as u64;

        if serial_outcome.accepted != parallel_outcome.accepted {
            return Err(crate::error::Error::integrity(format!(
                "benchmark: serial and parallel replay disagree on {} (serial {:?}, parallel {:?})",
                profile, serial_outcome.mismatches, parallel_outcome.mismatches
            )));
        }
        let mut mismatches = parallel_outcome.mismatches.clone();
        mismatches.extend(serial_outcome.mismatches.clone());

        let score = validator.score(
            parallel_outcome.clone(),
            measured_ms,
            &signed.hotkey,
            profile,
            &manifest.digest(),
        )?;

        let publisher =
            CheckpointPublisher::new(archive.clone(), self.config.netuid, "validator:benchmark");
        let checkpoint_started = Instant::now();
        let checkpoint = publisher.persist(
            std::slice::from_ref(&score),
            round as i64,
            round as i64 + 1,
            ZERO_DIGEST,
        )?;
        let checkpoint_micros = checkpoint_started.elapsed().as_micros() as u64;

        let baseline_started = Instant::now();
        let baseline = coordinator.run_baseline(&manifest)?;
        let baseline_micros = baseline_started.elapsed().as_micros() as u64;
        if baseline.digest() != signed.receipt.digest() {
            return Err(crate::error::Error::integrity(format!(
                "benchmark: the baseline commitment {} differs from the node receipt {}",
                baseline.digest(),
                signed.receipt.digest()
            )));
        }

        Ok((
            BatchBenchmark {
                profile: profile.to_string(),
                round,
                manifest_digest: manifest.digest(),
                transactions: manifest.transactions.len(),
                execution_micros: signed.execution_micros,
                miner_micros,
                serial_replay_micros,
                parallel_replay_micros,
                checkpoint_micros,
                baseline_micros,
                hint_waves: parallel_outcome.replay.waves,
                hint_max_wave_size: parallel_outcome.replay.max_wave_size,
                serial_accepted: serial_outcome.accepted,
                parallel_accepted: parallel_outcome.accepted,
                mismatches,
                utility: score.utility,
            },
            checkpoint,
        ))
    }
}

fn seed_bytes(seed: u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (index, chunk) in seed.to_le_bytes().iter().enumerate() {
        bytes[index] = *chunk;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(profiles: &[&str], size: usize, rounds: usize) -> BenchmarkConfig {
        BenchmarkConfig {
            size,
            rounds,
            profiles: profiles.iter().map(|item| item.to_string()).collect(),
            workers: 4,
            ..BenchmarkConfig::default()
        }
    }

    #[test]
    fn a_single_round_benchmark_reports_every_profile() {
        let directory = tempfile::TempDir::new().unwrap();
        let report = Benchmark::new(
            config(&["independent_transfers", "policy_violation_traps"], 4, 1),
            directory.path(),
        )
        .run()
        .unwrap();
        assert_eq!(report.batches.len(), 2);
        assert_eq!(report.accepted_batches(), 2);
        assert_eq!(report.parallel_confirmed(), 2);
        assert_eq!(report.checkpoints.len(), 2);
        let json = report.to_json();
        assert_eq!(json.get("total_batches").and_then(Json::as_i64), Some(2));
        let markdown = report.to_markdown();
        assert!(markdown.contains("# Ranvier node benchmark report"));
        assert!(markdown.contains("Parallel replay"));
    }

    #[test]
    fn serial_and_parallel_replay_accept_the_same_batches() {
        let directory = tempfile::TempDir::new().unwrap();
        let report = Benchmark::new(
            config(&["shared_budget_contention"], 8, 1),
            directory.path(),
        )
        .run()
        .unwrap();
        let batch = &report.batches[0];
        assert!(batch.serial_accepted);
        assert!(batch.parallel_accepted);
        assert_eq!(batch.mismatches, Vec::<String>::new());
        assert!(batch.hint_waves >= 1);
    }

    #[test]
    fn the_report_writes_both_formats() {
        let directory = tempfile::TempDir::new().unwrap();
        let report = Benchmark::new(config(&["hot_object_updates"], 3, 1), directory.path())
            .run()
            .unwrap();
        let (json_path, markdown_path) = report.write(directory.path().join("out")).unwrap();
        assert!(json_path.exists());
        assert!(markdown_path.exists());
        let text = std::fs::read_to_string(markdown_path).unwrap();
        assert!(text.contains("Interval summary"));
    }

    #[test]
    fn every_round_rotates_the_seed() {
        let directory = tempfile::TempDir::new().unwrap();
        let report = Benchmark::new(config(&["hot_object_updates"], 2, 2), directory.path())
            .run()
            .unwrap();
        assert_eq!(report.batches.len(), 2);
        assert_ne!(
            report.batches[0].manifest_digest,
            report.batches[1].manifest_digest
        );
    }

    #[test]
    fn throughput_counts_every_transaction_for_both_replay_modes() {
        let directory = tempfile::TempDir::new().unwrap();
        let report = Benchmark::new(config(&["read_heavy_queries"], 5, 1), directory.path())
            .run()
            .unwrap();
        let throughput = report.throughput();
        assert_eq!(throughput["transactions"], 5.0);
        assert!(throughput["baseline_transactions_per_sec"] > 0.0);
        assert!(throughput["node_serial_transactions_per_sec"] > 0.0);
        assert!(throughput["node_parallel_transactions_per_sec"] > 0.0);
    }

    #[test]
    fn the_parallel_replay_speedup_is_reported_per_batch() {
        let directory = tempfile::TempDir::new().unwrap();
        let report = Benchmark::new(config(&["independent_transfers"], 8, 1), directory.path())
            .run()
            .unwrap();
        let batch = &report.batches[0];
        assert!(batch.replay_speedup() > 0.0);
        assert!(batch.serial_total_micros() >= batch.miner_micros);
    }
}
