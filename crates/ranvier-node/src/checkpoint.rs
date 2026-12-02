//! Checkpoint models.
//!
//! A checkpoint is the compact public claim a validator publishes: for every
//! batch it accepted, the manifest digest, the receipt digest, both hotkeys, the
//! score in micro units, and the final state root. The full bodies stay in the
//! archive, so any third party can fetch them by digest and reproduce the work.
//!
//! The bytes that reach the chain are the commitment payload only, and they match
//! the Python reference encoder byte for byte.

use crate::error::{Error, Result};
use ranvier_core::json::Json;
use ranvier_core::models::{digest_of, ZERO_DIGEST};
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
        let object = value
            .as_object()
            .ok_or_else(|| Error::validation("checkpoint_entry: expected an object"))?;
        let text = |key: &str| -> Result<String> {
            object
                .get(key)
                .and_then(Json::as_str)
                .map(|value| value.to_string())
                .ok_or_else(|| Error::validation(format!("checkpoint_entry.{}: expected a string", key)))
        };
        Ok(Self {
            manifest_digest: text("manifest_digest")?,
            result_digest: text("result_digest")?,
            miner_hotkey: text("miner_hotkey")?,
            validator_hotkey: text("validator_hotkey")?,
            score_micro: object
                .get("score_micro")
                .and_then(Json::as_i64)
                .ok_or_else(|| Error::validation("checkpoint_entry.score_micro: expected an integer"))?,
            final_state_root: text("final_state_root")?,
        })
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
        let object = value
            .as_object()
            .ok_or_else(|| Error::validation("checkpoint: expected an object"))?;
        let text = |key: &str| -> Result<String> {
            object
                .get(key)
                .and_then(Json::as_str)
                .map(|value| value.to_string())
                .ok_or_else(|| Error::validation(format!("checkpoint.{}: expected a string", key)))
        };
        let int = |key: &str| -> Result<i64> {
            object
                .get(key)
                .and_then(Json::as_i64)
                .ok_or_else(|| Error::validation(format!("checkpoint.{}: expected an integer", key)))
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
        checkpoint.validate()?;
        Ok(checkpoint)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version < 1 {
            return Err(Error::validation("checkpoint.version: expected a positive version"));
        }
        if self.netuid < 0 || self.epoch < 0 || self.height < 0 {
            return Err(Error::validation(
                "checkpoint: netuid, epoch, and height must not be negative",
            ));
        }
        if self.parent_checkpoint.len() != 64 || self.state_root.len() != 64 {
            return Err(Error::validation(
                "checkpoint: parent_checkpoint and state_root must be 64 hex characters",
            ));
        }
        if self.total_transactions < 0 {
            return Err(Error::validation(
                "checkpoint.total_transactions: expected a non negative count",
            ));
        }
        for entry in &self.entries {
            if entry.manifest_digest.len() != 64 || entry.result_digest.len() != 64 {
                return Err(Error::validation(
                    "checkpoint entry: digests must be 64 hex characters",
                ));
            }
        }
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
}
