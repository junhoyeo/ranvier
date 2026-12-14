//! Deterministic multi workload batch generation.
//!
//! A validator must be able to describe a batch without trusting anybody, and a
//! miner must not be able to reuse a cached output. Both come from the same
//! property: the state and the ordered transactions are a pure function of
//! (round seed, profile, size).
//!
//! Seeds rotate every round from the previous seed, the round number, and the
//! parent block hash, so a miner that saw a batch before cannot precompute the
//! next one. The generator covers the five profiles the network scores:
//!
//! * `independent_transfers` measures throughput with disjoint accounts.
//! * `shared_budget_contention` drives one capability from two agents, so the
//!   budget is a real hot spot.
//! * `hot_object_updates` writes one object from several agents, which is the
//!   worst case for optimistic execution.
//! * `read_heavy_queries` reads keys and never writes them, which should never
//!   conflict.
//! * `policy_violation_traps` submits payments that must abort: wrong recipient,
//!   expired capability, replayed nonce, over budget, and wrong agent. A miner
//!   that reports any of them as successful is caught by replay.

use crate::coordinator::TransactionSpec;
use crate::error::{Error, Result};
use ranvier_core::json::Json;
use ranvier_core::models::digest_of;
use ranvier_core::state;
use std::collections::{BTreeMap, BTreeSet};

pub const PROFILES: [&str; 5] = [
    "independent_transfers",
    "shared_budget_contention",
    "hot_object_updates",
    "read_heavy_queries",
    "policy_violation_traps",
];

pub const DEFAULT_ACCOUNTS: usize = 12;
pub const DEFAULT_AGENTS: usize = 4;
pub const DEFAULT_OBJECTS: usize = 4;

/// A generated batch: the parent snapshot and the ordered transactions.
#[derive(Debug, Clone)]
pub struct Workload {
    pub profile: String,
    pub seed: u64,
    pub state: Json,
    pub parent_state_root: String,
    pub transactions: Vec<TransactionSpec>,
}

impl Workload {
    pub fn size(&self) -> usize {
        self.transactions.len()
    }
}

/// SplitMix64. Small, fast, and fully specified here, which is what determinism
/// needs. Every draw the generator makes goes through this one function.
#[derive(Debug, Clone, Copy)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `low..high`, inclusive, without modulo bias for the small ranges
    /// the generator uses.
    pub fn range(&mut self, low: i64, high: i64) -> i64 {
        if high <= low {
            return low;
        }
        let span = (high - low + 1) as u64;
        let limit = u64::MAX - (u64::MAX % span);
        loop {
            let value = self.next_u64();
            if value < limit {
                return low + (value % span) as i64;
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct WorkloadGenerator {
    pub seed: u64,
}

impl WorkloadGenerator {
    pub fn new(seed: u64) -> Self {
        Self { seed }
    }

    /// Accept a decimal or a 64 character hex seed, the form the CLI receives.
    pub fn parse_seed(value: &str) -> Result<u64> {
        if value.len() == 64 && value.chars().all(|character| character.is_ascii_hexdigit()) {
            return u64::from_str_radix(&value[value.len() - 16..], 16)
                .map_err(|error| Error::validation(format!("seed: {}", error)));
        }
        value
            .parse::<u64>()
            .map_err(|error| Error::validation(format!("seed: {}", error)))
    }

    /// The next round seed. Depends on the previous seed, the round, and the parent
    /// block hash, so it cannot be predicted without the chain.
    pub fn rotate_seed(previous: &str, round: i64, block_hash: &str) -> String {
        let mut map = BTreeMap::new();
        map.insert(
            "kind".to_string(),
            Json::Str("ranvier/batch-seed/v1".to_string()),
        );
        map.insert("previous".to_string(), Json::Str(previous.to_string()));
        map.insert("round".to_string(), Json::Int(round));
        map.insert("block_hash".to_string(), Json::Str(block_hash.to_string()));
        digest_of(&Json::Object(map))
    }

    fn profile_seed(&self, profile: &str) -> u64 {
        let digest = digest_of(&Json::Str(profile.to_string()));
        u64::from_str_radix(&digest[..16], 16).unwrap_or(0) ^ self.seed
    }

    /// The base snapshot every profile starts from. The treasury is funded so
    /// vault payments can settle.
    pub fn build_state(&self, accounts: usize, agents: usize, objects: usize) -> Json {
        let mut rng = DeterministicRng::new(self.seed ^ 0x5EED);
        let mut root: BTreeMap<String, Json> = BTreeMap::new();
        let mut account_section = BTreeMap::new();
        let mut sequence_section = BTreeMap::new();
        for index in 0..accounts {
            let address = format!("acct:{:02}", index);
            account_section.insert(
                address.clone(),
                object(vec![(
                    "balance",
                    Json::Int(rng.range(1_000, 50_000) * 1_000_000),
                )]),
            );
            sequence_section.insert(address, Json::Int(0));
        }
        for index in 0..agents {
            let address = format!("agent:{:02}", index);
            account_section.insert(
                address.clone(),
                object(vec![("balance", Json::Int(100_000_000))]),
            );
            sequence_section.insert(address, Json::Int(0));
        }
        account_section.insert(
            "vault:treasury".to_string(),
            object(vec![("balance", Json::Int(100_000_000_000))]),
        );
        sequence_section.insert("vault:treasury".to_string(), Json::Int(0));

        let mut capabilities = BTreeMap::new();
        capabilities.insert(
            "cap:main".to_string(),
            capability(
                "vault:treasury",
                "acct:00",
                "agent:00",
                5_000_000_000,
                10_000_000_000,
                0,
                10_000,
                &["acct:01", "acct:02", "acct:03"],
            ),
        );
        capabilities.insert(
            "cap:contended".to_string(),
            capability(
                "vault:treasury",
                "acct:00",
                "agent:01",
                900_000_000,
                10_000_000_000,
                0,
                10_000,
                &["acct:01", "acct:02"],
            ),
        );
        capabilities.insert(
            "cap:expired".to_string(),
            capability(
                "vault:treasury",
                "acct:00",
                "agent:02",
                1_000_000_000,
                1_000,
                0,
                10,
                &["acct:01"],
            ),
        );

        let mut object_section = BTreeMap::new();
        for index in 0..objects {
            object_section.insert(
                format!("obj:{:02}", index),
                object(vec![("value", Json::Int(rng.range(0, 500)))]),
            );
        }

        root.insert("accounts".to_string(), Json::Object(account_section));
        root.insert("capabilities".to_string(), Json::Object(capabilities));
        root.insert("objects".to_string(), Json::Object(object_section));
        root.insert("sequences".to_string(), Json::Object(sequence_section));
        Json::Object(root)
    }

    pub fn build(&self, profile: &str, size: usize) -> Result<Workload> {
        if !PROFILES.contains(&profile) {
            return Err(Error::validation(format!(
                "profile: expected one of {:?}, received {}",
                PROFILES, profile
            )));
        }
        if size == 0 {
            return Err(Error::validation("size: expected at least one transaction"));
        }
        let base = self.build_state(DEFAULT_ACCOUNTS, DEFAULT_AGENTS, DEFAULT_OBJECTS);
        let mut rng = DeterministicRng::new(self.profile_seed(profile));
        let mut sequences: BTreeMap<String, i64> = BTreeMap::new();
        if let Some(section) = base.get("sequences").and_then(Json::as_object) {
            for (key, value) in section {
                if let Some(number) = value.as_i64() {
                    sequences.insert(key.clone(), number);
                }
            }
        }
        let transactions = match profile {
            "independent_transfers" => self.independent_transfers(&mut rng, size, &mut sequences),
            "shared_budget_contention" => {
                self.shared_budget_contention(&mut rng, size, &mut sequences)
            }
            "hot_object_updates" => self.hot_object_updates(&mut rng, size, &mut sequences),
            "read_heavy_queries" => self.read_heavy_queries(&mut rng, size, &mut sequences),
            "policy_violation_traps" => self.policy_violation_traps(size, &mut sequences),
            other => {
                return Err(Error::validation(format!(
                    "profile: unknown profile {}",
                    other
                )))
            }
        };
        let parent_state_root = state::state_root(&base);
        Ok(Workload {
            profile: profile.to_string(),
            seed: self.seed,
            state: base,
            parent_state_root,
            transactions,
        })
    }

    fn sequence_of(sequences: &BTreeMap<String, i64>, sender: &str) -> i64 {
        *sequences.get(sender).unwrap_or(&0)
    }

    fn independent_transfers(
        &self,
        rng: &mut DeterministicRng,
        size: usize,
        sequences: &mut BTreeMap<String, i64>,
    ) -> Vec<TransactionSpec> {
        let mut transactions = Vec::with_capacity(size);
        for index in 0..size {
            // Twelve independent senders, so the profile actually measures
            // independence instead of serializing on a handful of sequence keys.
            let sender = format!("acct:{:02}", index % DEFAULT_ACCOUNTS);
            let recipient = format!("acct:{:02}", (index + 6) % DEFAULT_ACCOUNTS);
            transactions.push(TransactionSpec::new(
                sender.clone(),
                Self::sequence_of(sequences, &sender),
                object(vec![
                    ("kind", Json::Str("transfer".to_string())),
                    ("to", Json::Str(recipient)),
                    ("amount", Json::Int(rng.range(1, 50) * 1_000_000)),
                ]),
            ));
            let entry = sequences.entry(sender).or_insert(0);
            *entry += 1;
        }
        transactions
    }

    fn shared_budget_contention(
        &self,
        rng: &mut DeterministicRng,
        size: usize,
        sequences: &mut BTreeMap<String, i64>,
    ) -> Vec<TransactionSpec> {
        let mut transactions = Vec::with_capacity(size);
        for index in 0..size {
            let (sender, capability) = if index % 2 == 0 {
                ("agent:00", "cap:main")
            } else {
                ("agent:01", "cap:contended")
            };
            transactions.push(TransactionSpec::new(
                sender,
                Self::sequence_of(sequences, sender),
                object(vec![
                    ("kind", Json::Str("vault_pay".to_string())),
                    ("capability", Json::Str(capability.to_string())),
                    ("nonce", Json::Int(index as i64)),
                    ("to", Json::Str(format!("acct:{:02}", 1 + index % 2))),
                    ("amount", Json::Int(rng.range(20, 60) * 1_000_000)),
                    ("statement", Json::Str(format!("batch-{}", index))),
                ]),
            ));
            let entry = sequences.entry(sender.to_string()).or_insert(0);
            *entry += 1;
        }
        transactions
    }

    fn hot_object_updates(
        &self,
        rng: &mut DeterministicRng,
        size: usize,
        sequences: &mut BTreeMap<String, i64>,
    ) -> Vec<TransactionSpec> {
        let mut transactions = Vec::with_capacity(size);
        for index in 0..size {
            let sender = format!("agent:{:02}", index % 4);
            let target = if index % 3 == 0 { "obj:00" } else { "obj:01" };
            transactions.push(TransactionSpec::new(
                sender.clone(),
                Self::sequence_of(sequences, &sender),
                object(vec![
                    ("kind", Json::Str("hot_update".to_string())),
                    ("object", Json::Str(target.to_string())),
                    ("delta", Json::Int(rng.range(-5, 9))),
                ]),
            ));
            let entry = sequences.entry(sender).or_insert(0);
            *entry += 1;
        }
        transactions
    }

    fn read_heavy_queries(
        &self,
        rng: &mut DeterministicRng,
        size: usize,
        sequences: &mut BTreeMap<String, i64>,
    ) -> Vec<TransactionSpec> {
        let mut transactions = Vec::with_capacity(size);
        for index in 0..size {
            let sender = format!("agent:{:02}", index % 4);
            let target = format!("accounts/acct:{:02}/balance", rng.range(0, 11));
            transactions.push(TransactionSpec::new(
                sender.clone(),
                Self::sequence_of(sequences, &sender),
                object(vec![
                    ("kind", Json::Str("read".to_string())),
                    ("key", Json::Str(target)),
                ]),
            ));
            let entry = sequences.entry(sender).or_insert(0);
            *entry += 1;
        }
        transactions
    }

    fn policy_violation_traps(
        &self,
        size: usize,
        sequences: &mut BTreeMap<String, i64>,
    ) -> Vec<TransactionSpec> {
        let patterns = [
            "not_allowed",
            "expired",
            "replay",
            "over_budget",
            "wrong_agent",
        ];
        let mut transactions = Vec::with_capacity(size);
        for index in 0..size {
            let pattern = patterns[index % patterns.len()];
            let (sender, capability, recipient, amount, nonce) = match pattern {
                "not_allowed" => ("agent:00", "cap:main", "acct:09", 1_000_000, index as i64),
                "expired" => (
                    "agent:02",
                    "cap:expired",
                    "acct:01",
                    1_000_000,
                    index as i64,
                ),
                "replay" => ("agent:00", "cap:main", "acct:01", 1_000_000, 0),
                "over_budget" => (
                    "agent:01",
                    "cap:contended",
                    "acct:01",
                    5_000_000_000,
                    index as i64,
                ),
                _ => ("agent:03", "cap:main", "acct:01", 1_000_000, index as i64),
            };
            transactions.push(TransactionSpec::new(
                sender,
                Self::sequence_of(sequences, sender),
                object(vec![
                    ("kind", Json::Str("vault_pay".to_string())),
                    ("capability", Json::Str(capability.to_string())),
                    ("nonce", Json::Int(nonce)),
                    ("to", Json::Str(recipient.to_string())),
                    ("amount", Json::Int(amount)),
                    ("statement", Json::Str(format!("trap-{}", pattern))),
                ]),
            ));
            let entry = sequences.entry(sender.to_string()).or_insert(0);
            *entry += 1;
        }
        transactions
    }
}

fn object(pairs: Vec<(&str, Json)>) -> Json {
    let mut map = BTreeMap::new();
    for (key, value) in pairs {
        map.insert(key.to_string(), value);
    }
    Json::Object(map)
}

#[allow(clippy::too_many_arguments)]
fn capability(
    vault: &str,
    owner: &str,
    agent: &str,
    budget_total: i64,
    expires_at: i64,
    nonce_min: i64,
    nonce_max: i64,
    allowed: &[&str],
) -> Json {
    let mut map = BTreeMap::new();
    map.insert("vault".to_string(), Json::Str(vault.to_string()));
    map.insert("owner".to_string(), Json::Str(owner.to_string()));
    map.insert("agent".to_string(), Json::Str(agent.to_string()));
    map.insert("budget_total".to_string(), Json::Int(budget_total));
    map.insert("budget_spent".to_string(), Json::Int(0));
    map.insert("expires_at".to_string(), Json::Int(expires_at));
    map.insert("nonce_min".to_string(), Json::Int(nonce_min));
    map.insert("nonce_max".to_string(), Json::Int(nonce_max));
    map.insert(
        "allowed_recipients".to_string(),
        Json::Array(
            allowed
                .iter()
                .map(|value| Json::Str(value.to_string()))
                .collect(),
        ),
    );
    map.insert("revoked".to_string(), Json::Bool(false));
    map.insert("nonces".to_string(), Json::Array(Vec::new()));
    Json::Object(map)
}

/// The union of every sender a profile can produce, used by the validator loop to
/// advance sequence numbers between batches.
pub fn senders(transactions: &[TransactionSpec]) -> BTreeSet<String> {
    transactions
        .iter()
        .map(|spec| spec.sender.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_seed_produces_the_same_batch() {
        let first = WorkloadGenerator::new(11)
            .build("independent_transfers", 8)
            .unwrap();
        let second = WorkloadGenerator::new(11)
            .build("independent_transfers", 8)
            .unwrap();
        assert_eq!(first.parent_state_root, second.parent_state_root);
        assert_eq!(first.transactions, second.transactions);
    }

    #[test]
    fn a_different_seed_produces_a_different_batch() {
        let first = WorkloadGenerator::new(11)
            .build("shared_budget_contention", 8)
            .unwrap();
        let second = WorkloadGenerator::new(12)
            .build("shared_budget_contention", 8)
            .unwrap();
        assert_ne!(first.parent_state_root, second.parent_state_root);
        assert_ne!(first.transactions, second.transactions);
    }

    #[test]
    fn every_profile_builds_the_requested_size() {
        for profile in PROFILES {
            let workload = WorkloadGenerator::new(3).build(profile, 9).unwrap();
            assert_eq!(workload.size(), 9, "profile {}", profile);
            assert_eq!(
                workload.parent_state_root,
                ranvier_core::state::state_root(&workload.state)
            );
        }
    }

    #[test]
    fn sequence_numbers_advance_per_sender() {
        let workload = WorkloadGenerator::new(5)
            .build("hot_object_updates", 12)
            .unwrap();
        let mut expected: BTreeMap<String, i64> = BTreeMap::new();
        for transaction in &workload.transactions {
            let next = expected.entry(transaction.sender.clone()).or_insert(0);
            assert_eq!(
                transaction.sequence_number, *next,
                "sender {}",
                transaction.sender
            );
            *next += 1;
        }
    }

    #[test]
    fn seed_rotation_depends_on_the_round_and_the_block() {
        let first = WorkloadGenerator::rotate_seed("1", 1, &"aa".repeat(32));
        let second = WorkloadGenerator::rotate_seed("1", 2, &"aa".repeat(32));
        let third = WorkloadGenerator::rotate_seed("2", 1, &"aa".repeat(32));
        let fourth = WorkloadGenerator::rotate_seed("1", 1, &"bb".repeat(32));
        assert_eq!(first.len(), 64);
        assert_ne!(first, second);
        assert_ne!(first, third);
        assert_ne!(first, fourth);
        assert_eq!(
            first,
            WorkloadGenerator::rotate_seed("1", 1, &"aa".repeat(32))
        );
    }

    #[test]
    fn unknown_profiles_are_rejected() {
        assert!(WorkloadGenerator::new(1)
            .build("random_workload", 4)
            .is_err());
        assert!(WorkloadGenerator::new(1)
            .build("independent_transfers", 0)
            .is_err());
    }

    #[test]
    fn the_trap_profile_uses_every_violation_pattern() {
        let workload = WorkloadGenerator::new(2)
            .build("policy_violation_traps", 10)
            .unwrap();
        let statements: BTreeSet<String> = workload
            .transactions
            .iter()
            .filter_map(|transaction| {
                transaction
                    .payload
                    .get("statement")
                    .and_then(Json::as_str)
                    .map(|value| value.to_string())
            })
            .collect();
        assert!(statements.contains("trap-not_allowed"));
        assert!(statements.contains("trap-expired"));
        assert!(statements.contains("trap-replay"));
        assert!(statements.contains("trap-over_budget"));
        assert!(statements.contains("trap-wrong_agent"));
    }

    #[test]
    fn the_generator_rng_is_reproducible_and_bounded() {
        let mut rng = DeterministicRng::new(9);
        let first: Vec<i64> = (0..5).map(|_| rng.range(10, 20)).collect();
        let mut again = DeterministicRng::new(9);
        let second: Vec<i64> = (0..5).map(|_| again.range(10, 20)).collect();
        assert_eq!(first, second);
        assert!(first.iter().all(|value| (10..=20).contains(value)));
    }
}
