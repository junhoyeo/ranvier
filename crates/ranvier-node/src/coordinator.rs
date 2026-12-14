//! Coordinator: ordering, immutable manifests, idempotent submission, canonical head.
//!
//! The coordinator is the only writer. It fixes transaction order, compiles the
//! immutable manifest every other role executes, and advances the canonical head
//! only after the resulting state root has been recomputed locally from the
//! receipt writes.
//!
//! # Commit protocol
//!
//! 1. Resolve the idempotency key. A retry with the same key and the same manifest
//!    returns the stored receipt. A retry with the same key and a different
//!    manifest is a conflict.
//! 2. Load the parent snapshot by its content address and compare it with the head.
//! 3. Execute through the configured backend and check the receipt binding.
//! 4. Re-apply the receipt writes locally and require the resulting state root to
//!    equal the root the backend committed to.
//! 5. Archive the state and the receipt, replace the head atomically, then record
//!    the idempotency entry.
//!
//! That order is what makes crash recovery simple. A crash before the head
//! replacement leaves only unreachable blobs. A crash after the head replacement
//! but before the idempotency write is repaired under an archive-wide writer lock
//! before the next submission, even if the state root did not change.

use crate::archive::Archive;
use crate::error::{Error, Result};
use crate::execution::{reference_backend, SharedBackend};
use crate::keys::Hotkey;
use ranvier_core::executor::Mode;
use ranvier_core::json::Json;
use ranvier_core::models::{
    digest_of, BlockContext, GasParameters, InputManifest, PolicyModuleDescriptor, ResultReceipt,
    Transaction, VmDescriptor, ZERO_DIGEST,
};
use ranvier_core::state;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::sync::Arc;
use std::time::Instant;

pub const DEFAULT_NETWORK_DOMAIN: &str = "ranvier-testnet";

#[derive(Debug, Clone)]
pub struct CoordinatorConfig {
    pub network_domain: String,
    pub epoch: i64,
    pub vm: VmDescriptor,
    pub policy: PolicyModuleDescriptor,
    pub gas_parameters: GasParameters,
    pub mode: Mode,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            network_domain: DEFAULT_NETWORK_DOMAIN.to_string(),
            epoch: 0,
            vm: VmDescriptor {
                name: "ranvier-reference".to_string(),
                version: "0.1.0".to_string(),
            },
            policy: PolicyModuleDescriptor {
                address: "0xranvier".to_string(),
                module: "payment_vault".to_string(),
                version: 1,
            },
            gas_parameters: GasParameters {
                max_gas_per_tx: 200_000,
                gas_unit_price: 100,
            },
            mode: Mode::SequentialOnly,
        }
    }
}

/// One transaction as the coordinator receives it, before it becomes immutable.
#[derive(Debug, Clone, PartialEq)]
pub struct TransactionSpec {
    pub sender: String,
    pub sequence_number: i64,
    pub payload: Json,
}

impl TransactionSpec {
    pub fn new(sender: impl Into<String>, sequence_number: i64, payload: Json) -> Self {
        Self {
            sender: sender.into(),
            sequence_number,
            payload,
        }
    }

    /// Read a transaction from the wire format. The `index` field is optional and
    /// must agree with the position when a caller supplies it, because silently
    /// renumbering would break the link between caller intent and committed order.
    pub fn from_json(value: &Json, position: usize) -> Result<Self> {
        let object = value.as_object().ok_or_else(|| {
            Error::validation(format!("transactions[{}]: expected an object", position))
        })?;
        if let Some(index) = object.get("index").and_then(Json::as_i64) {
            if index != position as i64 {
                return Err(Error::validation(format!(
                    "transactions[{}]: supplied index {} does not match the position",
                    position, index
                )));
            }
        }
        let sender = object.get("sender").and_then(Json::as_str).ok_or_else(|| {
            Error::validation(format!(
                "transactions[{}].sender: expected a string",
                position
            ))
        })?;
        let sequence_number = object
            .get("sequence_number")
            .and_then(Json::as_i64)
            .ok_or_else(|| {
                Error::validation(format!(
                    "transactions[{}].sequence_number: expected an integer",
                    position
                ))
            })?;
        let payload = object.get("payload").cloned().ok_or_else(|| {
            Error::validation(format!("transactions[{}].payload: missing", position))
        })?;
        if payload.as_object().is_none() {
            return Err(Error::validation(format!(
                "transactions[{}].payload: expected an object",
                position
            )));
        }
        Ok(Self {
            sender: sender.to_string(),
            sequence_number,
            payload,
        })
    }

    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("sender".to_string(), Json::Str(self.sender.clone()));
        map.insert(
            "sequence_number".to_string(),
            Json::Int(self.sequence_number),
        );
        map.insert("payload".to_string(), self.payload.clone());
        Json::Object(map)
    }
}

/// The canonical head. Height, state root, receipt digest, parent root, and round
/// travel together so a reader can verify the chain of custody without the archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub height: i64,
    pub state_root: String,
    pub receipt_digest: String,
    pub parent_state_root: String,
    pub round: i64,
}

impl Head {
    pub fn genesis(state_root: impl Into<String>) -> Self {
        Self {
            height: 0,
            state_root: state_root.into(),
            receipt_digest: ZERO_DIGEST.to_string(),
            parent_state_root: ZERO_DIGEST.to_string(),
            round: 0,
        }
    }

    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("height".to_string(), Json::Int(self.height));
        map.insert("state_root".to_string(), Json::Str(self.state_root.clone()));
        map.insert(
            "receipt_digest".to_string(),
            Json::Str(self.receipt_digest.clone()),
        );
        map.insert(
            "parent_state_root".to_string(),
            Json::Str(self.parent_state_root.clone()),
        );
        map.insert("round".to_string(), Json::Int(self.round));
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> Result<Self> {
        let int = |key: &str| -> Result<i64> {
            value
                .get(key)
                .and_then(Json::as_i64)
                .ok_or_else(|| Error::validation(format!("head.{}: expected an integer", key)))
        };
        let text = |key: &str| -> Result<String> {
            value
                .get(key)
                .and_then(Json::as_str)
                .map(|value| value.to_string())
                .ok_or_else(|| Error::validation(format!("head.{}: expected a string", key)))
        };
        Ok(Self {
            height: int("height")?,
            state_root: text("state_root")?,
            receipt_digest: text("receipt_digest")?,
            parent_state_root: text("parent_state_root")?,
            round: int("round")?,
        })
    }
}

/// A request identity that is stable across retries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyKey {
    pub key: String,
    pub manifest_digest: String,
}

impl IdempotencyKey {
    pub fn from_manifest(manifest: &InputManifest) -> Self {
        let mut map = BTreeMap::new();
        map.insert(
            "kind".to_string(),
            Json::Str("ranvier/request-key/v1".to_string()),
        );
        map.insert(
            "network_domain".to_string(),
            Json::Str(manifest.network_domain.clone()),
        );
        map.insert("epoch".to_string(), Json::Int(manifest.epoch));
        map.insert("round".to_string(), Json::Int(manifest.round));
        map.insert(
            "parent_state_root".to_string(),
            Json::Str(manifest.parent_state_root.clone()),
        );
        map.insert(
            "transaction_root".to_string(),
            Json::Str(manifest.transaction_root()),
        );
        Self {
            key: digest_of(&Json::Object(map)),
            manifest_digest: manifest.digest(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Submission {
    pub receipt: ResultReceipt,
    pub receipt_digest: String,
    pub request_key: String,
    pub replayed: bool,
    pub committed: bool,
    pub execution_micros: u64,
}

impl Submission {
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("receipt".to_string(), self.receipt.to_json());
        map.insert(
            "receipt_digest".to_string(),
            Json::Str(self.receipt_digest.clone()),
        );
        map.insert(
            "request_key".to_string(),
            Json::Str(self.request_key.clone()),
        );
        map.insert("replayed".to_string(), Json::Bool(self.replayed));
        map.insert("committed".to_string(), Json::Bool(self.committed));
        map.insert(
            "execution_micros".to_string(),
            Json::Int(self.execution_micros as i64),
        );
        Json::Object(map)
    }
}

#[derive(Debug)]
pub struct Coordinator {
    archive: Arc<Archive>,
    backend: SharedBackend,
    config: CoordinatorConfig,
}

impl Coordinator {
    pub fn new(archive: Arc<Archive>, backend: SharedBackend, config: CoordinatorConfig) -> Self {
        Self {
            archive,
            backend,
            config,
        }
    }

    pub fn with_default_backend(archive: Arc<Archive>, config: CoordinatorConfig) -> Self {
        Self::new(archive, reference_backend(), config)
    }

    pub fn archive(&self) -> &Arc<Archive> {
        &self.archive
    }

    pub fn config(&self) -> &CoordinatorConfig {
        &self.config
    }

    pub fn backend(&self) -> &SharedBackend {
        &self.backend
    }

    // -- genesis and head ---------------------------------------------------

    /// Write the genesis state and head. Idempotent: a second call returns the
    /// existing head instead of overwriting it.
    pub fn initialize(&self, snapshot: &Json) -> Result<Head> {
        let _guard = self.lock_writer()?;
        if let Some(head) = self.read_head()? {
            return Ok(head);
        }
        let root = self.archive.put_state(snapshot)?;
        let head = Head::genesis(root);
        self.archive.write_head(&head.to_json())?;
        Ok(head)
    }

    fn lock_writer(&self) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(self.archive.root().join("coordinator.lock"))?;
        file.lock()?;
        Ok(file)
    }

    fn read_head(&self) -> Result<Option<Head>> {
        match self.archive.read_head()? {
            Some(value) => Ok(Some(Head::from_json(&value)?)),
            None => Ok(None),
        }
    }

    pub fn head(&self) -> Result<Head> {
        self.read_head()?
            .ok_or_else(|| Error::coordinator("coordinator: the chain has not been initialized"))
    }

    // -- manifest compilation ----------------------------------------------

    /// Fix the order of a batch and archive the immutable manifest.
    pub fn compile_manifest(
        &self,
        transactions: &[TransactionSpec],
        height: i64,
        block_hash: &str,
        timestamp_secs: i64,
        round: i64,
        parent_state_root: Option<&str>,
    ) -> Result<InputManifest> {
        let head = self.head()?;
        let ordered: Vec<Transaction> = transactions
            .iter()
            .enumerate()
            .map(|(position, spec)| Transaction {
                index: position as i64,
                sender: spec.sender.clone(),
                sequence_number: spec.sequence_number,
                payload: spec.payload.clone(),
            })
            .collect();
        let manifest = InputManifest {
            version: 1,
            network_domain: self.config.network_domain.clone(),
            epoch: self.config.epoch,
            round,
            parent_state_root: parent_state_root.unwrap_or(&head.state_root).to_string(),
            gas_parameters: self.config.gas_parameters.clone(),
            vm: self.config.vm.clone(),
            policy_module: self.config.policy.clone(),
            block_context: BlockContext {
                height,
                hash: block_hash.to_string(),
                timestamp_secs,
            },
            transactions: ordered,
        };
        // Validate everything the executor will later rely on.
        let round_trip = InputManifest::from_json(&manifest.to_json())?;
        if round_trip != manifest {
            return Err(Error::integrity(
                "coordinator: the manifest does not survive a canonical round trip",
            ));
        }
        self.archive.put_manifest(&manifest)?;
        Ok(manifest)
    }

    pub fn request_key(&self, manifest: &InputManifest) -> IdempotencyKey {
        IdempotencyKey::from_manifest(manifest)
    }

    // -- submission ---------------------------------------------------------

    pub fn submit(&self, manifest: &InputManifest, mode: Mode) -> Result<Submission> {
        let _guard = self.lock_writer()?;
        let raw_head = self
            .archive
            .read_head()?
            .ok_or_else(|| Error::coordinator("coordinator: genesis is not initialized"))?;
        let head = Head::from_json(&raw_head)?;
        self.recover_request_index(&raw_head, &head, manifest)?;
        let key = IdempotencyKey::from_manifest(manifest);

        if let Some(record) = self.archive.get_idempotency(&key.key)? {
            let stored_manifest = record
                .get("manifest_digest")
                .and_then(Json::as_str)
                .ok_or_else(|| Error::integrity("idempotency: record has no manifest digest"))?;
            if stored_manifest != manifest.digest() {
                return Err(Error::conflict(format!(
                    "coordinator: request key {} was already used for manifest {}, which differs from {}",
                    key.key,
                    stored_manifest,
                    manifest.digest()
                )));
            }
            let receipt_digest = record
                .get("receipt_digest")
                .and_then(Json::as_str)
                .ok_or_else(|| Error::integrity("idempotency: record has no receipt digest"))?
                .to_string();
            let receipt = self.archive.get_receipt(&receipt_digest)?;
            return Ok(Submission {
                receipt,
                receipt_digest,
                request_key: key.key,
                replayed: true,
                committed: true,
                execution_micros: 0,
            });
        }

        if manifest.parent_state_root != head.state_root {
            return Err(Error::stale(format!(
                "coordinator: manifest parent state {} is not the current head state {}",
                manifest.parent_state_root, head.state_root
            )));
        }
        if manifest.epoch != self.config.epoch {
            return Err(Error::coordinator(format!(
                "coordinator: manifest epoch {} does not match the active epoch {}",
                manifest.epoch, self.config.epoch
            )));
        }

        let snapshot = self.archive.get_state(&manifest.parent_state_root)?;
        let started = Instant::now();
        let outcome = self.backend.execute(manifest, &snapshot, mode)?;
        let execution_micros = started.elapsed().as_micros() as u64;
        self.check_receipt(manifest, &outcome.receipt)?;

        let new_state = state::apply_result_writes(&snapshot, &outcome.receipt.transactions)?;
        let computed_root = state::state_root(&new_state);
        if computed_root != outcome.receipt.final_state_root {
            return Err(Error::coordinator(format!(
                "coordinator: the receipt writes hash to {} instead of the committed final state root {}",
                computed_root, outcome.receipt.final_state_root
            )));
        }

        self.archive.put_manifest(manifest)?;
        let receipt_digest = self.archive.put_receipt(&outcome.receipt)?;
        self.archive.put_state(&new_state)?;

        let new_head = Head {
            height: head.height + 1,
            state_root: outcome.receipt.final_state_root.clone(),
            receipt_digest: receipt_digest.clone(),
            parent_state_root: head.state_root.clone(),
            round: manifest.round,
        };

        let mut record = BTreeMap::new();
        record.insert("key".to_string(), Json::Str(key.key.clone()));
        record.insert("manifest_digest".to_string(), Json::Str(manifest.digest()));
        record.insert(
            "receipt_digest".to_string(),
            Json::Str(receipt_digest.clone()),
        );
        record.insert(
            "resulting_state_root".to_string(),
            Json::Str(outcome.receipt.final_state_root.clone()),
        );
        record.insert("height_after".to_string(), Json::Int(new_head.height));
        let record = Json::Object(record);
        let mut raw = new_head.to_json();
        raw.as_object_mut()
            .unwrap()
            .insert("request".into(), record.clone());
        self.archive.write_head(&raw)?;
        self.archive.put_idempotency(&key.key, &record)?;

        Ok(Submission {
            receipt: outcome.receipt,
            receipt_digest,
            request_key: key.key,
            replayed: false,
            committed: true,
            execution_micros,
        })
    }

    /// Legacy direct submissions could publish a receipt and a request record
    /// without ever archiving their input manifest. Scan only on that upgrade path.
    fn has_legacy_request(&self, head: &Head, manifest_digest: &str) -> Result<bool> {
        for entry in std::fs::read_dir(self.archive.root().join("idempotency"))? {
            let path = entry?.path();
            if path.extension().and_then(|v| v.to_str()) != Some("json") {
                continue;
            }
            let Some(key) = path.file_stem().and_then(|v| v.to_str()) else {
                continue;
            };
            if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            if let Some(record) = self.archive.get_idempotency(key)? {
                if record.get("key").and_then(Json::as_str) == Some(key)
                    && record.get("manifest_digest").and_then(Json::as_str) == Some(manifest_digest)
                    && record.get("receipt_digest").and_then(Json::as_str)
                        == Some(head.receipt_digest.as_str())
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn recover_request_index(
        &self,
        raw: &Json,
        head: &Head,
        incoming: &InputManifest,
    ) -> Result<()> {
        if head.height == 0 {
            return Ok(());
        }
        let receipt = self.archive.get_receipt(&head.receipt_digest)?;
        let key = if let Some(request) = raw.get("request") {
            if request.get("manifest_digest").and_then(Json::as_str)
                != Some(receipt.manifest_digest.as_str())
            {
                return Err(Error::integrity(
                    "head: request manifest differs from committed receipt",
                ));
            }
            request
                .get("key")
                .and_then(Json::as_str)
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| Error::integrity("head: invalid request key"))?
                .to_owned()
        } else if incoming.digest() == receipt.manifest_digest {
            IdempotencyKey::from_manifest(incoming).key
        } else if self.archive.has(&receipt.manifest_digest) {
            IdempotencyKey::from_manifest(&self.archive.get_manifest(&receipt.manifest_digest)?).key
        } else if self.has_legacy_request(head, &receipt.manifest_digest)? {
            return Ok(());
        } else {
            return Err(Error::integrity(
                "retry the last committed manifest to repair its request entry",
            ));
        };
        if self.archive.get_idempotency(&key)?.is_none() {
            let record = Json::Object(BTreeMap::from([
                ("key".into(), Json::Str(key.clone())),
                ("manifest_digest".into(), Json::Str(receipt.manifest_digest)),
                (
                    "receipt_digest".into(),
                    Json::Str(head.receipt_digest.clone()),
                ),
                (
                    "resulting_state_root".into(),
                    Json::Str(head.state_root.clone()),
                ),
                ("height_after".into(), Json::Int(head.height)),
                ("recovered".into(), Json::Bool(true)),
            ]));
            self.archive.put_idempotency(&key, &record)?;
        }
        Ok(())
    }

    fn check_receipt(&self, manifest: &InputManifest, receipt: &ResultReceipt) -> Result<()> {
        if receipt.manifest_digest != manifest.digest() {
            return Err(Error::coordinator(
                "coordinator: the backend returned a receipt for a different manifest",
            ));
        }
        if receipt.parent_state_root != manifest.parent_state_root {
            return Err(Error::coordinator(
                "coordinator: the receipt does not carry the manifest parent state root",
            ));
        }
        if receipt.transactions.len() != manifest.transactions.len() {
            return Err(Error::coordinator(
                "coordinator: the receipt does not cover every transaction",
            ));
        }
        receipt.validate()?;
        Ok(())
    }

    // -- serial baseline ----------------------------------------------------

    /// Execute the batch once, serially, without the miner layer. This is the
    /// comparison point the benchmark reports against.
    pub fn run_baseline(&self, manifest: &InputManifest) -> Result<ResultReceipt> {
        let snapshot = self.archive.get_state(&manifest.parent_state_root)?;
        let outcome = self
            .backend
            .execute(manifest, &snapshot, Mode::SequentialOnly)?;
        Ok(outcome.receipt)
    }

    pub fn state(&self) -> Result<Json> {
        let head = self.head()?;
        self.archive.get_state(&head.state_root)
    }

    /// The state at an arbitrary height, for audits.
    pub fn state_at_receipt(&self, receipt_digest: &str) -> Result<Json> {
        let receipt = self.archive.get_receipt(receipt_digest)?;
        self.archive.get_state(&receipt.final_state_root)
    }

    /// The identifying information a peer needs to verify this coordinator.
    pub fn identity(&self, hotkey: &Hotkey) -> Json {
        let mut map = BTreeMap::new();
        map.insert(
            "network_domain".to_string(),
            Json::Str(self.config.network_domain.clone()),
        );
        map.insert("epoch".to_string(), Json::Int(self.config.epoch));
        map.insert("hotkey".to_string(), Json::Str(hotkey.public_key_hex()));
        map.insert("ss58".to_string(), Json::Str(hotkey.ss58_address()));
        map.insert(
            "scheme".to_string(),
            Json::Str(hotkey.scheme_name().to_string()),
        );
        map.insert("vm".to_string(), Json::Str(self.config.vm.name.clone()));
        map.insert(
            "vm_version".to_string(),
            Json::Str(self.config.vm.version.clone()),
        );
        Json::Object(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::reference_backend;
    use ranvier_core::models::TransactionResult;

    fn state_fixture() -> Json {
        ranvier_core::json::parse(
            r#"{
                "accounts": {"alice": {"balance": 1000}, "bob": {"balance": 0}},
                "capabilities": {},
                "objects": {},
                "sequences": {"alice": 0, "bob": 0}
            }"#,
        )
        .unwrap()
    }

    fn transfer(amount: i64) -> TransactionSpec {
        let mut payload = BTreeMap::new();
        payload.insert("kind".to_string(), Json::Str("transfer".to_string()));
        payload.insert("to".to_string(), Json::Str("bob".to_string()));
        payload.insert("amount".to_string(), Json::Int(amount));
        TransactionSpec::new("alice", 0, Json::Object(payload))
    }

    fn setup() -> (tempfile::TempDir, Arc<Archive>, Coordinator) {
        let directory = tempfile::TempDir::new().unwrap();
        let archive = Arc::new(Archive::open(directory.path()).unwrap());
        let coordinator = Coordinator::new(
            archive.clone(),
            reference_backend(),
            CoordinatorConfig::default(),
        );
        coordinator.initialize(&state_fixture()).unwrap();
        (directory, archive, coordinator)
    }

    #[test]
    fn genesis_is_idempotent() {
        let (_directory, _archive, coordinator) = setup();
        let head = coordinator.head().unwrap();
        assert_eq!(head.height, 0);
        let again = coordinator.initialize(&state_fixture()).unwrap();
        assert_eq!(again, head);
    }

    #[test]
    fn submission_advances_the_head_and_writes_the_idempotency_record() {
        let (_directory, archive, coordinator) = setup();
        let manifest = coordinator
            .compile_manifest(
                &[transfer(100)],
                1,
                &"ab".repeat(32),
                1_800_000_000,
                0,
                None,
            )
            .unwrap();
        let submission = coordinator.submit(&manifest, Mode::SequentialOnly).unwrap();
        assert!(!submission.replayed);
        assert!(submission.committed);
        let head = coordinator.head().unwrap();
        assert_eq!(head.height, 1);
        assert_eq!(head.state_root, submission.receipt.final_state_root);
        assert_eq!(
            state::balance(&coordinator.state().unwrap(), "alice"),
            Some(900)
        );
        assert!(archive.has(&submission.receipt_digest));
    }

    #[test]
    fn a_retry_returns_the_stored_receipt() {
        let (_directory, _archive, coordinator) = setup();
        let manifest = coordinator
            .compile_manifest(&[transfer(10)], 1, &"ab".repeat(32), 100, 0, None)
            .unwrap();
        let first = coordinator.submit(&manifest, Mode::SequentialOnly).unwrap();
        let second = coordinator.submit(&manifest, Mode::SequentialOnly).unwrap();
        assert!(second.replayed);
        assert_eq!(second.receipt_digest, first.receipt_digest);
        assert_eq!(coordinator.head().unwrap().height, 1);
    }

    #[test]
    fn the_same_key_with_a_different_manifest_is_a_conflict() {
        let (_directory, _archive, coordinator) = setup();
        let manifest = coordinator
            .compile_manifest(&[transfer(10)], 1, &"ab".repeat(32), 100, 0, None)
            .unwrap();
        coordinator.submit(&manifest, Mode::SequentialOnly).unwrap();
        let mut repriced = manifest.clone();
        repriced.gas_parameters.gas_unit_price += 1;
        let key_a = IdempotencyKey::from_manifest(&manifest);
        let key_b = IdempotencyKey::from_manifest(&repriced);
        assert_eq!(key_a.key, key_b.key, "re-pricing keeps the request key");
        assert_ne!(key_a.manifest_digest, key_b.manifest_digest);
        let error = coordinator
            .submit(&repriced, Mode::SequentialOnly)
            .unwrap_err();
        assert_eq!(error.kind, crate::error::ErrorKind::Conflict);
    }

    #[test]
    fn a_stale_parent_state_is_rejected() {
        let (_directory, _archive, coordinator) = setup();
        let first = coordinator
            .compile_manifest(&[transfer(10)], 1, &"ab".repeat(32), 100, 0, None)
            .unwrap();
        coordinator.submit(&first, Mode::SequentialOnly).unwrap();
        let second = coordinator
            .compile_manifest(
                &[transfer(10)],
                2,
                &"ab".repeat(32),
                101,
                1,
                Some(ZERO_DIGEST),
            )
            .unwrap();
        let error = coordinator
            .submit(&second, Mode::SequentialOnly)
            .unwrap_err();
        assert_eq!(error.kind, crate::error::ErrorKind::Stale);
    }

    #[test]
    fn a_batch_that_aborts_still_advances_the_head() {
        let (_directory, _archive, coordinator) = setup();
        let manifest = coordinator
            .compile_manifest(&[transfer(10_000)], 1, &"ab".repeat(32), 100, 0, None)
            .unwrap();
        let submission = coordinator.submit(&manifest, Mode::SequentialOnly).unwrap();
        let result: &TransactionResult = &submission.receipt.transactions[0];
        assert_eq!(result.status, ranvier_core::models::STATUS_ABORT);
        assert_eq!(coordinator.head().unwrap().height, 1);
    }

    #[test]
    fn the_baseline_matches_the_submitted_receipt() {
        let (_directory, _archive, coordinator) = setup();
        let manifest = coordinator
            .compile_manifest(&[transfer(25)], 1, &"ab".repeat(32), 100, 0, None)
            .unwrap();
        let submission = coordinator.submit(&manifest, Mode::SequentialOnly).unwrap();
        let baseline = coordinator.run_baseline(&manifest).unwrap();
        assert_eq!(baseline.digest(), submission.receipt.digest());
    }

    #[test]
    fn compile_rejects_an_out_of_order_index() {
        let (_directory, _archive, coordinator) = setup();
        let mut value = transfer(1).to_json();
        if let Some(object) = value.as_object_mut() {
            object.insert("index".to_string(), Json::Int(1));
        }
        assert!(TransactionSpec::from_json(&value, 0).is_err());
        assert!(TransactionSpec::from_json(&transfer(1).to_json(), 0).is_ok());
        let _ = coordinator;
    }

    #[test]
    fn a_crash_between_head_and_idempotency_is_repaired_on_retry() {
        let (_directory, archive, coordinator) = setup();
        let manifest = coordinator
            .compile_manifest(&[transfer(5)], 1, &"ab".repeat(32), 100, 0, None)
            .unwrap();
        let submission = coordinator.submit(&manifest, Mode::SequentialOnly).unwrap();
        // Simulate a crash after the head write but before the idempotency record.
        std::fs::remove_file(archive.idempotency_path(&submission.request_key)).unwrap();
        let retry = coordinator.submit(&manifest, Mode::SequentialOnly).unwrap();
        assert!(retry.replayed);
        assert!(retry.committed);
        assert_eq!(retry.receipt_digest, submission.receipt_digest);
        let head = coordinator.head().unwrap();
        assert_eq!(head.height, 1);
        assert_eq!(head.state_root, submission.receipt.final_state_root);
        let record = archive
            .get_idempotency(&submission.request_key)
            .unwrap()
            .expect("the record was rebuilt");
        assert_eq!(record.get("recovered").and_then(Json::as_bool), Some(true));
    }

    #[test]
    fn legacy_direct_submission_does_not_block_the_next_commit() {
        let (_dir, archive, coordinator) = setup();
        let first = coordinator
            .compile_manifest(&[transfer(10)], 1, &"ab".repeat(32), 100, 0, None)
            .unwrap();
        let accepted = coordinator.submit(&first, Mode::SequentialOnly).unwrap();
        archive
            .write_head(&coordinator.head().unwrap().to_json())
            .unwrap();
        std::fs::remove_file(archive.path_for(&first.digest()).unwrap()).unwrap();

        let next = coordinator
            .compile_manifest(&[transfer(5)], 2, &"bc".repeat(32), 101, 1, None)
            .unwrap();
        coordinator.submit(&next, Mode::SequentialOnly).unwrap();
        let replay = coordinator.submit(&first, Mode::SequentialOnly).unwrap();
        assert!(replay.replayed && replay.committed);
        assert_eq!(replay.receipt_digest, accepted.receipt_digest);
        assert_eq!(coordinator.head().unwrap().height, 2);
    }

    #[test]
    fn unchanged_state_retry_does_not_commit_a_second_height() {
        let (_directory, archive, coordinator) = setup();
        let batch = coordinator
            .compile_manifest(&[transfer(10_000)], 1, &"ab".repeat(32), 100, 0, None)
            .unwrap();
        let original = coordinator.submit(&batch, Mode::SequentialOnly).unwrap();
        assert_eq!(original.receipt.final_state_root, batch.parent_state_root);
        std::fs::remove_file(archive.idempotency_path(&original.request_key)).unwrap();
        let retry = coordinator.submit(&batch, Mode::SequentialOnly).unwrap();
        assert!(retry.replayed && retry.committed);
        assert_eq!(coordinator.head().unwrap().height, 1);
    }

    #[test]
    fn a_different_next_submission_repairs_the_preceding_commit() {
        let (_directory, archive, coordinator) = setup();
        let first = coordinator
            .compile_manifest(&[transfer(10_000)], 1, &"ab".repeat(32), 100, 0, None)
            .unwrap();
        let original = coordinator.submit(&first, Mode::SequentialOnly).unwrap();
        std::fs::remove_file(archive.idempotency_path(&original.request_key)).unwrap();
        let next = coordinator
            .compile_manifest(&[transfer(10)], 2, &"bc".repeat(32), 101, 1, None)
            .unwrap();
        coordinator.submit(&next, Mode::SequentialOnly).unwrap();
        let retry = coordinator.submit(&first, Mode::SequentialOnly).unwrap();
        assert!(retry.replayed && retry.committed);
        assert_eq!(retry.receipt_digest, original.receipt_digest);
        assert_eq!(coordinator.head().unwrap().height, 2);
    }

    #[test]
    fn a_manifest_authored_against_an_old_parent_is_still_stale() {
        let (_directory, _archive, coordinator) = setup();
        let parent = coordinator.head().unwrap().state_root;
        let first = coordinator
            .compile_manifest(&[transfer(1)], 1, &"ab".repeat(32), 100, 0, Some(&parent))
            .unwrap();
        coordinator.submit(&first, Mode::SequentialOnly).unwrap();
        let other = coordinator
            .compile_manifest(&[transfer(2)], 2, &"ab".repeat(32), 101, 0, Some(&parent))
            .unwrap();
        let error = coordinator
            .submit(&other, Mode::SequentialOnly)
            .unwrap_err();
        assert_eq!(error.kind, crate::error::ErrorKind::Stale);
    }

    #[test]
    fn two_submissions_from_one_parent_commit_exactly_once() {
        let (_directory, _archive, coordinator) = setup();
        let parent = coordinator.head().unwrap().state_root;
        let first = coordinator
            .compile_manifest(&[transfer(10)], 1, &"ab".repeat(32), 100, 0, Some(&parent))
            .unwrap();
        // A batch that changes no state leaves the state root untouched, so a second
        // batch authored against the same root would be legitimate. Both of these
        // batches move funds, which is what makes exactly one of them valid.
        let second = coordinator
            .compile_manifest(&[transfer(5)], 1, &"ab".repeat(32), 100, 0, Some(&parent))
            .unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = [first, second]
            .into_iter()
            .map(|manifest| {
                let archive = Arc::new(Archive::open(_directory.path()).unwrap());
                let writer =
                    Coordinator::with_default_backend(archive, CoordinatorConfig::default());
                let start = barrier.clone();
                std::thread::spawn(move || {
                    start.wait();
                    writer.submit(&manifest, Mode::SequentialOnly)
                })
            })
            .collect();
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        let committed = results
            .iter()
            .filter(|result| matches!(result, Ok(submission) if submission.committed))
            .count();
        let stale = results
            .iter()
            .filter(|result| matches!(result, Err(error) if error.kind == crate::error::ErrorKind::Stale))
            .count();
        assert_eq!(committed, 1, "exactly one submission owns the parent root");
        assert_eq!(stale, 1);
        assert_eq!(coordinator.head().unwrap().height, 1);
    }
}
