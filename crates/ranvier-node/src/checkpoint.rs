//! Checkpoint models.
//!
//! A checkpoint is the compact public claim a validator publishes: for every
//! batch it accepted, the manifest digest, the receipt digest, both hotkeys, the
//! score in micro units, and the final state root. The full bodies stay in the
//! archive, so any third party can fetch them by digest and reproduce the work.
//!
//! The compact commitment payload matches the Python reference encoder byte for
//! byte. Decoding or archiving a checkpoint does not attest its contents or
//! establish chain inclusion, eligibility, or a permissible weight row.

use crate::error::{Error, Result};
use ranvier_core::json::Json;
use ranvier_core::models::{check_digest, digest_of, require_fields, require_safe, ZERO_DIGEST};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub struct CheckpointEntry {
    pub manifest_digest: String,
    pub result_digest: String,
    pub miner_hotkey: String,
    pub validator_hotkey: String,
    pub score_micro: i64,
    pub final_state_root: String,
}

impl CheckpointEntry {
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert(
            "manifest_digest".to_string(),
            Json::Str(self.manifest_digest.clone()),
        );
        map.insert(
            "result_digest".to_string(),
            Json::Str(self.result_digest.clone()),
        );
        map.insert(
            "miner_hotkey".to_string(),
            Json::Str(self.miner_hotkey.clone()),
        );
        map.insert(
            "validator_hotkey".to_string(),
            Json::Str(self.validator_hotkey.clone()),
        );
        map.insert("score_micro".to_string(), Json::Int(self.score_micro));
        map.insert(
            "final_state_root".to_string(),
            Json::Str(self.final_state_root.clone()),
        );
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> Result<Self> {
        let object = require_fields(
            value,
            "checkpoint_entry",
            &[
                "manifest_digest",
                "result_digest",
                "miner_hotkey",
                "validator_hotkey",
                "score_micro",
                "final_state_root",
            ],
        )?;
        let text = |key: &str| -> Result<String> {
            object
                .get(key)
                .and_then(Json::as_str)
                .map(|value| value.to_string())
                .ok_or_else(|| {
                    Error::validation(format!("checkpoint_entry.{}: expected a string", key))
                })
        };
        let entry = Self {
            manifest_digest: text("manifest_digest")?,
            result_digest: text("result_digest")?,
            miner_hotkey: text("miner_hotkey")?,
            validator_hotkey: text("validator_hotkey")?,
            score_micro: object
                .get("score_micro")
                .and_then(Json::as_i64)
                .ok_or_else(|| {
                    Error::validation("checkpoint_entry.score_micro: expected an integer")
                })?,
            final_state_root: text("final_state_root")?,
        };
        entry.validate()?;
        Ok(entry)
    }

    /// Digests are 64 lowercase hex characters, hotkeys are nonempty labels and the
    /// score is a nonnegative safe integer. No other relationship is imposed here.
    pub fn validate(&self) -> Result<()> {
        check_digest(&self.manifest_digest, "checkpoint_entry.manifest_digest")?;
        check_digest(&self.result_digest, "checkpoint_entry.result_digest")?;
        check_digest(&self.final_state_root, "checkpoint_entry.final_state_root")?;
        if self.miner_hotkey.is_empty() || self.validator_hotkey.is_empty() {
            return Err(Error::validation(
                "checkpoint_entry: hotkeys must be nonempty",
            ));
        }
        require_safe(self.score_micro, "checkpoint_entry.score_micro", 0)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CheckpointManifest {
    pub version: i64,
    pub netuid: i64,
    pub epoch: i64,
    pub height: i64,
    pub parent_checkpoint: String,
    pub state_root: String,
    pub entries: Vec<CheckpointEntry>,
    pub total_transactions: i64,
}

impl CheckpointManifest {
    pub fn new(netuid: i64, epoch: i64, height: i64, parent_checkpoint: impl Into<String>) -> Self {
        Self {
            version: 1,
            netuid,
            epoch,
            height,
            parent_checkpoint: parent_checkpoint.into(),
            state_root: ZERO_DIGEST.to_string(),
            entries: Vec::new(),
            total_transactions: 0,
        }
    }

    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("version".to_string(), Json::Int(self.version));
        map.insert("netuid".to_string(), Json::Int(self.netuid));
        map.insert("epoch".to_string(), Json::Int(self.epoch));
        map.insert("height".to_string(), Json::Int(self.height));
        map.insert(
            "parent_checkpoint".to_string(),
            Json::Str(self.parent_checkpoint.clone()),
        );
        map.insert("state_root".to_string(), Json::Str(self.state_root.clone()));
        map.insert(
            "entries".to_string(),
            Json::Array(self.entries.iter().map(CheckpointEntry::to_json).collect()),
        );
        map.insert(
            "total_transactions".to_string(),
            Json::Int(self.total_transactions),
        );
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> Result<Self> {
        let object = require_fields(
            value,
            "checkpoint",
            &[
                "version",
                "netuid",
                "epoch",
                "height",
                "parent_checkpoint",
                "state_root",
                "entries",
                "total_transactions",
            ],
        )?;
        let text = |key: &str| -> Result<String> {
            object
                .get(key)
                .and_then(Json::as_str)
                .map(|value| value.to_string())
                .ok_or_else(|| Error::validation(format!("checkpoint.{}: expected a string", key)))
        };
        let int = |key: &str| -> Result<i64> {
            object.get(key).and_then(Json::as_i64).ok_or_else(|| {
                Error::validation(format!("checkpoint.{}: expected an integer", key))
            })
        };
        let entries = object
            .get("entries")
            .and_then(Json::as_array)
            .ok_or_else(|| Error::validation("checkpoint.entries: expected an array"))?
            .iter()
            .map(CheckpointEntry::from_json)
            .collect::<Result<Vec<_>>>()?;
        let checkpoint = Self {
            version: int("version")?,
            netuid: int("netuid")?,
            epoch: int("epoch")?,
            height: int("height")?,
            parent_checkpoint: text("parent_checkpoint")?,
            state_root: text("state_root")?,
            entries,
            total_transactions: int("total_transactions")?,
        };
        checkpoint.validate_fields()?;
        Ok(checkpoint)
    }

    /// Generic schema rules for typed callers. `version` is a positive safe integer
    /// (not pinned to 1); epoch, height, netuid and total_transactions are
    /// nonnegative safe integers. Counts, roots and ordering are consumer policy.
    pub fn validate(&self) -> Result<()> {
        self.validate_fields()?;
        self.entries.iter().try_for_each(CheckpointEntry::validate)
    }

    fn validate_fields(&self) -> Result<()> {
        require_safe(self.version, "checkpoint.version", 1)?;
        require_safe(self.netuid, "checkpoint.netuid", 0)?;
        require_safe(self.epoch, "checkpoint.epoch", 0)?;
        require_safe(self.height, "checkpoint.height", 0)?;
        require_safe(self.total_transactions, "checkpoint.total_transactions", 0)?;
        check_digest(&self.parent_checkpoint, "checkpoint.parent_checkpoint")?;
        check_digest(&self.state_root, "checkpoint.state_root")?;
        Ok(())
    }

    pub fn digest(&self) -> String {
        digest_of(&self.to_json())
    }

    /// The compact payload published through `Commitments::set_commitment`.
    pub fn commitment_payload(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert(
            "kind".to_string(),
            Json::Str("ranvier/checkpoint-commitment/v1".to_string()),
        );
        map.insert("digest".to_string(), Json::Str(self.digest()));
        map.insert("height".to_string(), Json::Int(self.height));
        map.insert("state_root".to_string(), Json::Str(self.state_root.clone()));
        map.insert(
            "entries".to_string(),
            Json::Int(self.entries.len() as i64),
        );
        Json::Object(map)
    }

    pub fn commitment_bytes(&self) -> Vec<u8> {
        self.commitment_payload().encode().into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CheckpointManifest {
        let mut checkpoint = CheckpointManifest::new(1, 0, 5, ZERO_DIGEST);
        checkpoint.state_root = "11".repeat(32);
        checkpoint.entries.push(CheckpointEntry {
            manifest_digest: "22".repeat(32),
            result_digest: "33".repeat(32),
            miner_hotkey: "miner".to_string(),
            validator_hotkey: "validator".to_string(),
            score_micro: 900_000,
            final_state_root: "11".repeat(32),
        });
        checkpoint.total_transactions = 8;
        checkpoint
    }

    #[test]
    fn checkpoint_round_trips_through_json() {
        let checkpoint = sample();
        let restored = CheckpointManifest::from_json(&checkpoint.to_json()).unwrap();
        assert_eq!(restored, checkpoint);
        assert_eq!(restored.digest(), checkpoint.digest());
    }

    #[test]
    fn commitment_payload_is_compact() {
        let checkpoint = sample();
        let payload = checkpoint.commitment_payload();
        assert_eq!(
            payload.get("kind").and_then(Json::as_str),
            Some("ranvier/checkpoint-commitment/v1")
        );
        assert_eq!(payload.get("entries").and_then(Json::as_i64), Some(1));
        assert!(checkpoint.commitment_bytes().len() < 512);
    }

    #[test]
    fn invalid_digests_are_rejected() {
        let mut checkpoint = sample();
        checkpoint.state_root = "not-a-digest".to_string();
        assert!(checkpoint.validate().is_err());
    }

    #[test]
    fn typed_numbers_cannot_exceed_the_wire_bound() {
        let mut checkpoint = sample();
        checkpoint.height = ranvier_core::json::MAX_SAFE_INTEGER + 1;
        assert!(checkpoint.validate().is_err());
        checkpoint.height = 5;
        checkpoint.entries[0].score_micro = ranvier_core::json::MAX_SAFE_INTEGER + 1;
        assert!(checkpoint.validate().is_err());
    }

    #[test]
    fn archive_refuses_an_invalid_checkpoint_before_storing_it() {
        let directory = tempfile::TempDir::new().unwrap();
        let archive = crate::archive::Archive::open(directory.path()).unwrap();
        let mut bad = sample();
        bad.entries[0].score_micro = -1;
        assert!(archive.put_checkpoint(&bad).is_err());
        assert!(!archive.has(&bad.digest()));
        assert!(archive.list_digests("checkpoint").unwrap().is_empty());
        let digest = archive.put_checkpoint(&sample()).unwrap();
        assert_eq!(archive.get_checkpoint(&digest).unwrap(), sample());
    }
}
