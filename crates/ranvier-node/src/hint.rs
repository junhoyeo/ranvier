//! Execution hints: the conflict free wave schedule a miner publishes with a
//! receipt.
//!
//! A receipt tells a validator what the batch produced. A hint tells it how the
//! batch can be rebuilt without replaying it one transaction at a time: a
//! partition of the transaction indices into waves, plus the read and write key
//! sets each transaction touched while the miner executed it. Two transactions may
//! share a wave only when neither reads a key the other writes and neither writes
//! a key the other reads, so a wave can run in parallel and still produce the
//! serial result.
//!
//! The waves are built from the executor access trace, not from a guess about the
//! payload shape. For each transaction in order the wave number is one more than
//! the highest wave of any earlier transaction it conflicts with, which guarantees
//! two things at once:
//!
//! * every wave is internally conflict free, and
//! * every dependency points from an earlier wave to a later one, so executing the
//!   waves in order and each wave in parallel is equivalent to serial execution.
//!
//! Conflicts are hierarchical (`ranvier_core::state::keys_conflict`): a write to
//! `capabilities/cap:1` conflicts with a read of `capabilities/cap:1/nonces/0`,
//! because the write replaces the whole entry the read descends into. Exact
//! string equality alone would hide that dependency and let a schedule reorder
//! two dependent transactions across waves.
//!
//! A hint is untrusted input. A validator checks that it covers every index exactly
//! once, that the digests match the receipt it came with, and, after it has
//! executed the waves itself, that the read and write sets it observed are really
//! disjoint inside each wave. A miner that publishes a schedule that is not
//! conflict free is rejected instead of being trusted.

use crate::error::{Error, Result};
use ranvier_core::executor::{TracedOutcome, TransactionTrace};
use ranvier_core::json::Json;
use ranvier_core::models::{digest_of, ResultReceipt};
use ranvier_core::state;
use std::collections::BTreeMap;

pub const HINT_VERSION: i64 = 1;

/// The schedule a miner attaches to a signed receipt.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutionHint {
    pub version: i64,
    pub manifest_digest: String,
    pub output_digest: String,
    /// Waves in execution order. Every transaction index appears exactly once.
    pub waves: Vec<Vec<i64>>,
    /// Read keys per transaction index, sorted.
    pub reads: Vec<Vec<String>>,
    /// Write keys per transaction index, sorted.
    pub writes: Vec<Vec<String>>,
}

impl ExecutionHint {
    /// Build the hint from a traced execution. The digests come from the receipt the
    /// trace produced, so a hint can never describe a different batch than the
    /// receipt it travels with.
    pub fn from_trace(traced: &TracedOutcome) -> Self {
        let receipt = &traced.outcome.receipt;
        Self {
            version: HINT_VERSION,
            manifest_digest: receipt.manifest_digest.clone(),
            output_digest: receipt.digest(),
            waves: build_waves(&traced.traces),
            reads: traced
                .traces
                .iter()
                .map(|trace| trace.reads.clone())
                .collect(),
            writes: traced
                .traces
                .iter()
                .map(|trace| trace.writes.clone())
                .collect(),
        }
    }

    pub fn transaction_count(&self) -> usize {
        self.reads.len()
    }

    pub fn wave_count(&self) -> usize {
        self.waves.len()
    }

    pub fn max_wave_size(&self) -> usize {
        self.waves.iter().map(|wave| wave.len()).max().unwrap_or(0)
    }

    /// The average number of transactions a wave can run at once. One means the
    /// schedule is fully serial, which is what a batch of dependent payments looks
    /// like.
    pub fn mean_wave_size(&self) -> f64 {
        if self.waves.is_empty() {
            return 0.0;
        }
        self.transaction_count() as f64 / self.waves.len() as f64
    }

    /// Structural validation that does not require executing anything. It proves
    /// that the schedule covers the batch and that the hint is bound to the receipt.
    pub fn validate(&self, receipt: &ResultReceipt) -> Result<()> {
        if self.version != HINT_VERSION {
            return Err(Error::validation(format!(
                "hint: unsupported version {}, expected {}",
                self.version, HINT_VERSION
            )));
        }
        if self.manifest_digest != receipt.manifest_digest {
            return Err(Error::integrity(
                "hint: manifest digest does not match the receipt",
            ));
        }
        if self.output_digest != receipt.digest() {
            return Err(Error::integrity(
                "hint: output digest does not match the receipt commitment",
            ));
        }
        let count = receipt.transactions.len();
        if self.reads.len() != count || self.writes.len() != count {
            return Err(Error::validation(format!(
                "hint: {} read sets and {} write sets for {} transactions",
                self.reads.len(),
                self.writes.len(),
                count
            )));
        }
        let mut seen = vec![false; count];
        for (position, wave) in self.waves.iter().enumerate() {
            if wave.is_empty() {
                return Err(Error::validation(format!(
                    "hint: wave {} is empty",
                    position
                )));
            }
            for index in wave {
                if *index < 0 || *index as usize >= count {
                    return Err(Error::validation(format!(
                        "hint: wave {} carries index {}, outside the batch",
                        position, index
                    )));
                }
                if seen[*index as usize] {
                    return Err(Error::validation(format!(
                        "hint: index {} appears more than once",
                        index
                    )));
                }
                seen[*index as usize] = true;
            }
        }
        if let Some(missing) = seen.iter().position(|value| !value) {
            return Err(Error::validation(format!(
                "hint: index {} is not scheduled",
                missing
            )));
        }
        Ok(())
    }

    /// Check the hint against its own key sets. This catches a schedule that is
    /// internally inconsistent before any replay work is spent.
    pub fn check_conflict_free(&self) -> Result<()> {
        for (position, wave) in self.waves.iter().enumerate() {
            let entries: Vec<(i64, &[String], &[String])> = wave
                .iter()
                .map(|index| {
                    Ok::<_, Error>((
                        *index,
                        self.reads
                            .get(*index as usize)
                            .ok_or_else(|| {
                                Error::validation(format!("hint: no read set for index {}", index))
                            })?
                            .as_slice(),
                        self.writes
                            .get(*index as usize)
                            .ok_or_else(|| {
                                Error::validation(format!("hint: no write set for index {}", index))
                            })?
                            .as_slice(),
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            if let Some((left, right)) = conflicting_pair(entries) {
                return Err(Error::validation(format!(
                    "hint: wave {} runs index {} and index {} together, but they conflict",
                    position, left, right
                )));
            }
        }
        Ok(())
    }

    /// Check a wave against the sets a validator observed while replaying it. This
    /// is the check that matters: the hint is what the miner claims, and the
    /// observed sets are what actually happened.
    pub fn check_observed_wave(
        &self,
        position: usize,
        observed: &[TransactionTrace],
    ) -> Result<()> {
        let entries: Vec<(i64, &[String], &[String])> = observed
            .iter()
            .map(|trace| (trace.index, trace.reads.as_slice(), trace.writes.as_slice()))
            .collect();
        if let Some((left, right)) = conflicting_pair(entries) {
            return Err(Error::validation(format!(
                "hint: wave {} ran index {} and index {} together, but the observed access sets conflict",
                position, left, right
            )));
        }
        Ok(())
    }

    pub fn verify_observed(&self, wave_position: usize, observed: &[TransactionTrace]) -> bool {
        self.check_observed_wave(wave_position, observed).is_ok()
    }

    pub fn digest(&self) -> String {
        digest_of(&self.to_json())
    }

    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("version".to_string(), Json::Int(self.version));
        map.insert(
            "manifest_digest".to_string(),
            Json::Str(self.manifest_digest.clone()),
        );
        map.insert(
            "output_digest".to_string(),
            Json::Str(self.output_digest.clone()),
        );
        map.insert(
            "waves".to_string(),
            Json::Array(
                self.waves
                    .iter()
                    .map(|wave| Json::Array(wave.iter().map(|index| Json::Int(*index)).collect()))
                    .collect(),
            ),
        );
        map.insert(
            "reads".to_string(),
            Json::Array(self.reads.iter().map(|keys| string_array(keys)).collect()),
        );
        map.insert(
            "writes".to_string(),
            Json::Array(self.writes.iter().map(|keys| string_array(keys)).collect()),
        );
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> Result<Self> {
        let int = |key: &str| -> Result<i64> {
            value
                .get(key)
                .and_then(Json::as_i64)
                .ok_or_else(|| Error::validation(format!("hint.{}: expected an integer", key)))
        };
        let text = |key: &str| -> Result<String> {
            value
                .get(key)
                .and_then(Json::as_str)
                .map(|item| item.to_string())
                .ok_or_else(|| Error::validation(format!("hint.{}: expected a string", key)))
        };
        let waves = value
            .get("waves")
            .and_then(Json::as_array)
            .ok_or_else(|| Error::validation("hint.waves: expected an array"))?
            .iter()
            .map(|wave| {
                wave.as_array()
                    .ok_or_else(|| Error::validation("hint.waves: expected arrays of indices"))?
                    .iter()
                    .map(|index| {
                        index.as_i64().ok_or_else(|| {
                            Error::validation("hint.waves: expected integer indices")
                        })
                    })
                    .collect::<Result<Vec<i64>>>()
            })
            .collect::<Result<Vec<Vec<i64>>>>()?;
        let keys = |name: &str| -> Result<Vec<Vec<String>>> {
            value
                .get(name)
                .and_then(Json::as_array)
                .ok_or_else(|| Error::validation(format!("hint.{}: expected an array", name)))?
                .iter()
                .map(|entry| {
                    entry
                        .as_array()
                        .ok_or_else(|| {
                            Error::validation(format!("hint.{}: expected arrays", name))
                        })?
                        .iter()
                        .map(|key| {
                            key.as_str().map(|item| item.to_string()).ok_or_else(|| {
                                Error::validation(format!("hint.{}: expected strings", name))
                            })
                        })
                        .collect::<Result<Vec<String>>>()
                })
                .collect()
        };
        Ok(Self {
            version: int("version")?,
            manifest_digest: text("manifest_digest")?,
            output_digest: text("output_digest")?,
            waves,
            reads: keys("reads")?,
            writes: keys("writes")?,
        })
    }
}

fn string_array(keys: &[String]) -> Json {
    Json::Array(keys.iter().map(|key| Json::Str(key.clone())).collect())
}

/// Two access sets conflict when either reads what the other writes, or when both
/// write the same key.
pub fn disjoint_keys(
    left_reads: &[String],
    left_writes: &[String],
    right_reads: &[String],
    right_writes: &[String],
) -> bool {
    let overlaps = |left: &[String], right: &[String]| {
        left.iter().any(|key| {
            right
                .iter()
                .any(|candidate| state::keys_conflict(key, candidate))
        })
    };
    !(overlaps(left_reads, right_writes)
        || overlaps(right_reads, left_writes)
        || overlaps(left_writes, right_writes))
}

/// Slash-delimited ancestors, excluding the key itself. Prefixes are slices of
/// trace keys; similarly named siblings (e.g. `cap:1` and `cap:10`) stay distinct.
fn ancestors(key: &str) -> impl Iterator<Item = &str> {
    key.match_indices('/').map(move |(end, _)| &key[..end])
}

/// Highest value registered for a conflicting key. The descendant maximum at
/// each ancestor avoids scanning a subtree when a later access targets its root.
#[derive(Default)]
struct AccessIndex<'a, T> {
    exact: BTreeMap<&'a str, T>,
    descendants: BTreeMap<&'a str, T>,
}

impl<'a, T: Ord + Copy> AccessIndex<'a, T> {
    fn register(&mut self, key: &'a str, value: T) {
        let update = |old: &mut T| *old = (*old).max(value);
        self.exact.entry(key).and_modify(update).or_insert(value);
        for ancestor in ancestors(key) {
            self.descendants
                .entry(ancestor)
                .and_modify(update)
                .or_insert(value);
        }
    }

    fn conflict(&self, key: &str) -> Option<T> {
        ancestors(key)
            .chain(std::iter::once(key))
            .filter_map(|ancestor| self.exact.get(ancestor))
            .chain(self.descendants.get(key))
            .copied()
            .max()
    }
}

/// Build the waves with a greedy level assignment.
///
/// The result is deterministic for a given trace, uses the fewest waves the greedy
/// order allows, and keeps the serial order inside each wave.
///
/// The rule is that a transaction sits one wave after the highest wave of any
/// earlier transaction it conflicts with. Two lookup tables carry the highest wave
/// that has read and written each key so far, which turns the pairwise comparison
/// into one pass over the keys instead of a quadratic scan.
pub fn build_waves(traces: &[TransactionTrace]) -> Vec<Vec<i64>> {
    let mut writers = AccessIndex::default();
    let mut readers = AccessIndex::default();
    let mut levels = Vec::with_capacity(traces.len());
    for trace in traces {
        let mut dependency = None;
        for key in &trace.reads {
            dependency = dependency.max(writers.conflict(key));
        }
        for key in &trace.writes {
            dependency = dependency
                .max(writers.conflict(key))
                .max(readers.conflict(key));
        }
        let level = dependency.map_or(0usize, |previous| previous + 1);
        levels.push(level);
        for key in &trace.reads {
            readers.register(key, level);
        }
        for key in &trace.writes {
            writers.register(key, level);
        }
    }
    let wave_count = levels
        .iter()
        .copied()
        .max()
        .map(|value| value + 1)
        .unwrap_or(0);
    let mut waves: Vec<Vec<i64>> = vec![Vec::new(); wave_count];
    for (position, level) in levels.iter().enumerate() {
        waves[*level].push(traces[position].index);
    }
    waves
}

/// Find a conflicting pair inside one wave, if any.
///
/// Every key is registered with the transaction that read it and the transaction
/// that wrote it, so a later read against an earlier write, a later write against an
/// earlier read, and two writes of one key are all detected in one pass.
fn conflicting_pair<'a, I>(entries: I) -> Option<(i64, i64)>
where
    I: IntoIterator<Item = (i64, &'a [String], &'a [String])>,
{
    let mut writers = AccessIndex::default();
    let mut readers = AccessIndex::default();
    for (index, reads, writes) in entries {
        for key in reads {
            if let Some(writer) = writers.conflict(key) {
                return Some((writer, index));
            }
        }
        for key in writes {
            if let Some(writer) = writers.conflict(key) {
                return Some((writer, index));
            }
            if let Some(reader) = readers.conflict(key) {
                return Some((reader, index));
            }
        }
        for key in reads {
            readers.register(key, index);
        }
        for key in writes {
            writers.register(key, index);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ranvier_core::executor::{Mode, ReferenceExecutor};
    use ranvier_core::json::parse;
    use ranvier_core::models::{
        BlockContext, GasParameters, InputManifest, PolicyModuleDescriptor, Transaction,
        VmDescriptor,
    };
    use ranvier_core::state;
    use std::collections::BTreeMap;

    fn state_fixture() -> Json {
        parse(
            r#"{
                "accounts": {"alice": {"balance": 1000}, "bob": {"balance": 0}, "carol": {"balance": 500}},
                "capabilities": {},
                "objects": {"obj:1": {"value": 5}},
                "sequences": {"alice": 0, "bob": 0, "carol": 0}
            }"#,
        )
        .unwrap()
    }

    fn transaction(index: i64, sender: &str, sequence: i64, payload: Json) -> Transaction {
        Transaction {
            index,
            sender: sender.to_string(),
            sequence_number: sequence,
            payload,
        }
    }

    fn transfer(to: &str, amount: i64) -> Json {
        let mut map = BTreeMap::new();
        map.insert("kind".to_string(), Json::Str("transfer".to_string()));
        map.insert("to".to_string(), Json::Str(to.to_string()));
        map.insert("amount".to_string(), Json::Int(amount));
        Json::Object(map)
    }

    fn hot(object: &str, delta: i64) -> Json {
        let mut map = BTreeMap::new();
        map.insert("kind".to_string(), Json::Str("hot_update".to_string()));
        map.insert("object".to_string(), Json::Str(object.to_string()));
        map.insert("delta".to_string(), Json::Int(delta));
        Json::Object(map)
    }

    fn manifest(state: &Json, transactions: Vec<Transaction>) -> InputManifest {
        InputManifest {
            version: 1,
            network_domain: "ranvier-testnet".to_string(),
            epoch: 0,
            round: 0,
            parent_state_root: state::state_root(state),
            gas_parameters: GasParameters {
                max_gas_per_tx: 200_000,
                gas_unit_price: 100,
            },
            vm: VmDescriptor {
                name: "ranvier-reference".to_string(),
                version: "0.1.0".to_string(),
            },
            policy_module: PolicyModuleDescriptor {
                address: "0xranvier".to_string(),
                module: "payment_vault".to_string(),
                version: 1,
            },
            block_context: BlockContext {
                height: 1,
                hash: "ab".repeat(32),
                timestamp_secs: 1_000,
            },
            transactions,
        }
    }

    fn traced(state: &Json, transactions: Vec<Transaction>) -> TracedOutcome {
        ReferenceExecutor::default()
            .execute_traced(&manifest(state, transactions), state, Mode::SequentialOnly)
            .unwrap()
    }

    #[test]
    fn independent_transactions_share_one_wave() {
        let state = state_fixture();
        let traced = traced(
            &state,
            vec![
                transaction(0, "alice", 0, transfer("bob", 10)),
                transaction(1, "carol", 0, hot("obj:1", 3)),
            ],
        );
        let hint = ExecutionHint::from_trace(&traced);
        assert_eq!(hint.wave_count(), 1);
        assert_eq!(hint.max_wave_size(), 2);
        hint.validate(&traced.outcome.receipt).unwrap();
        hint.check_conflict_free().unwrap();
    }

    #[test]
    fn a_shared_recipient_serializes_the_transactions() {
        let state = state_fixture();
        let traced = traced(
            &state,
            vec![
                transaction(0, "alice", 0, transfer("bob", 10)),
                transaction(1, "carol", 0, transfer("bob", 5)),
            ],
        );
        let hint = ExecutionHint::from_trace(&traced);
        assert_eq!(hint.wave_count(), 2);
        assert_eq!(hint.waves, vec![vec![0], vec![1]]);
        hint.check_conflict_free().unwrap();
    }

    #[test]
    fn the_wave_number_is_one_more_than_the_highest_conflict() {
        let state = state_fixture();
        // A reads and writes the bob balance, B is independent, C touches bob again,
        // so C must land after A, and B may join either wave.
        let traced = traced(
            &state,
            vec![
                transaction(0, "alice", 0, transfer("bob", 10)),
                transaction(1, "carol", 0, hot("obj:1", 1)),
                transaction(2, "carol", 1, transfer("bob", 1)),
            ],
        );
        let hint = ExecutionHint::from_trace(&traced);
        assert_eq!(hint.waves[0], vec![0, 1]);
        assert_eq!(hint.waves[1], vec![2]);
        hint.check_conflict_free().unwrap();
    }

    #[test]
    fn the_same_sender_never_shares_a_wave() {
        let state = state_fixture();
        let traced = traced(
            &state,
            vec![
                transaction(0, "alice", 0, transfer("bob", 1)),
                transaction(1, "alice", 1, transfer("bob", 1)),
            ],
        );
        let hint = ExecutionHint::from_trace(&traced);
        assert_eq!(hint.wave_count(), 2);
    }

    #[test]
    fn a_hint_round_trips_through_json() {
        let state = state_fixture();
        let traced = traced(
            &state,
            vec![
                transaction(0, "alice", 0, transfer("bob", 1)),
                transaction(1, "carol", 0, hot("obj:1", 2)),
            ],
        );
        let hint = ExecutionHint::from_trace(&traced);
        let restored = ExecutionHint::from_json(&hint.to_json()).unwrap();
        assert_eq!(restored, hint);
        assert_eq!(restored.digest(), hint.digest());
    }

    #[test]
    fn a_hint_for_another_receipt_is_rejected() {
        let state = state_fixture();
        let first = traced(&state, vec![transaction(0, "alice", 0, transfer("bob", 1))]);
        let second = traced(&state, vec![transaction(0, "alice", 0, transfer("bob", 2))]);
        let hint = ExecutionHint::from_trace(&first);
        assert!(hint.validate(&second.outcome.receipt).is_err());
        assert!(hint.validate(&first.outcome.receipt).is_ok());
    }

    #[test]
    fn a_partition_that_misses_an_index_is_rejected() {
        let state = state_fixture();
        let traced = traced(
            &state,
            vec![
                transaction(0, "alice", 0, transfer("bob", 1)),
                transaction(1, "carol", 0, hot("obj:1", 2)),
            ],
        );
        let mut hint = ExecutionHint::from_trace(&traced);
        hint.waves = vec![vec![0]];
        assert!(hint.validate(&traced.outcome.receipt).is_err());
        hint.waves = vec![vec![0, 1, 1]];
        assert!(hint.validate(&traced.outcome.receipt).is_err());
        hint.waves = vec![vec![0, 1, 0]];
        assert!(hint.validate(&traced.outcome.receipt).is_err());
    }

    #[test]
    fn a_conflicting_wave_is_detected_from_the_hint_itself() {
        let state = state_fixture();
        let traced = traced(
            &state,
            vec![
                transaction(0, "alice", 0, transfer("bob", 1)),
                transaction(1, "carol", 0, transfer("bob", 2)),
            ],
        );
        let mut hint = ExecutionHint::from_trace(&traced);
        hint.waves = vec![vec![0, 1]];
        hint.validate(&traced.outcome.receipt).unwrap();
        let error = hint.check_conflict_free().unwrap_err();
        assert!(error.message.contains("conflict") || error.message.contains("together"));
    }

    #[test]
    fn the_stats_describe_the_available_parallelism() {
        let state = state_fixture();
        let traced = traced(
            &state,
            vec![
                transaction(0, "alice", 0, transfer("bob", 1)),
                transaction(1, "carol", 0, hot("obj:1", 2)),
                transaction(2, "carol", 1, transfer("bob", 3)),
            ],
        );
        let hint = ExecutionHint::from_trace(&traced);
        assert_eq!(hint.transaction_count(), 3);
        assert_eq!(hint.wave_count(), 2);
        assert_eq!(hint.max_wave_size(), 2);
        assert!((hint.mean_wave_size() - 1.5).abs() < 1e-9);
    }

    #[test]
    fn a_write_to_an_entry_conflicts_with_reads_under_it() {
        // Transfer writes `accounts/bob/balance`; a read-kind transaction that
        // inspects `accounts/bob/balance/meta` descends into that entry, so the
        // two may not share a wave even though the exact strings differ.
        let state = state_fixture();
        let deep_read = traced(
            &state,
            vec![
                transaction(0, "alice", 0, transfer("bob", 1)),
                transaction(
                    1,
                    "carol",
                    0,
                    parse(r#"{"kind":"read","key":"accounts/bob/balance/meta"}"#).unwrap(),
                ),
            ],
        );
        let hint = ExecutionHint::from_trace(&deep_read);
        assert_eq!(hint.wave_count(), 2, "waves {:?}", hint.waves);
        hint.check_conflict_free().unwrap();
        // A sibling path that is not under the written entry shares the wave.
        let sibling = traced(
            &state,
            vec![
                transaction(0, "alice", 0, transfer("bob", 1)),
                transaction(
                    1,
                    "carol",
                    0,
                    parse(r#"{"kind":"read","key":"accounts/bob/owner"}"#).unwrap(),
                ),
            ],
        );
        assert_eq!(ExecutionHint::from_trace(&sibling).wave_count(), 1);
    }

    #[test]
    fn canonical_waves_match_published_waves_for_every_fixture_profile_shape() {
        // Golden equivalence: the schedule a miner publishes is exactly what
        // build_waves derives from the observed traces. This is the property the
        // validator checks against authoritative observed traces.
        let state = state_fixture();
        let traced = traced(
            &state,
            vec![
                transaction(0, "alice", 0, transfer("bob", 1)),
                transaction(1, "carol", 0, hot("obj:1", 2)),
                transaction(2, "carol", 1, transfer("bob", 3)),
                transaction(3, "alice", 1, transfer("alice", 4)),
            ],
        );
        let hint = ExecutionHint::from_trace(&traced);
        assert_eq!(build_waves(&traced.traces), hint.waves);
        // The self transfer nets to zero balance writes, but it still reads
        // `sequences/alice`, which transaction 0 writes, so it follows in the
        // next wave next to the bob chain.
        assert_eq!(hint.waves[0], vec![0, 1]);
        assert_eq!(hint.waves[1], vec![2, 3]);
    }

    #[test]
    fn indexed_lookup_matches_hierarchical_conflicts() {
        let accesses = [
            ("accounts/bob", 1),
            ("accounts/bob/balance", 4),
            ("accounts/bobcat", 8),
            ("objects/x", 3),
            ("accounts/bob", 2),
        ];
        let mut index = AccessIndex::default();
        for (key, value) in accesses {
            index.register(key, value);
        }
        for query in [
            "accounts",
            "accounts/bob",
            "accounts/bob/name",
            "accounts/bob/balance",
            "accounts/bobcat",
            "accounts/bobby",
            "objects/x/data",
            "sequences",
        ] {
            let expected = accesses
                .iter()
                .filter(|(key, _)| state::keys_conflict(key, query))
                .map(|(_, value)| *value)
                .max();
            assert_eq!(index.conflict(query), expected, "{query}");
        }
    }

    #[test]
    fn disjointness_covers_every_direction() {
        let k = vec!["k".to_string()];
        let x = vec!["x".to_string()];
        let y = vec!["y".to_string()];
        assert!(
            disjoint_keys(&x, &x, &y, &y),
            "different keys never conflict"
        );
        assert!(
            disjoint_keys(&k, &[], &k, &[]),
            "two reads of one key are fine"
        );
        assert!(
            !disjoint_keys(&k, &[], &[], &k),
            "a read against a write conflicts"
        );
        assert!(
            !disjoint_keys(&[], &k, &k, &[]),
            "a write against a read conflicts"
        );
        assert!(
            !disjoint_keys(&[], &k, &[], &k),
            "two writes of one key conflict"
        );
    }
}
