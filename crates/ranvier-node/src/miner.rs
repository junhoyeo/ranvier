//! Miner role: execute a batch in process and attest the result.
//!
//! A receipt is only useful when a validator can bind it to the inputs and to the
//! miner identity, so the attestation covers both digests. The signed envelope
//! carries the receipt body, the two digests, the hotkey, the scheme, the
//! signature, and the timings. The receipt body itself is the committed form from
//! `ranvier-core`, which excludes execution mode and metrics.

use crate::archive::Archive;
use crate::error::{Error, Result};
use crate::execution::SharedBackend;
use crate::hint::ExecutionHint;
use crate::keys::{attestation_message, verify_hotkey_signature, Hotkey};
use ranvier_core::executor::Mode;
use ranvier_core::json::Json;
use ranvier_core::models::{digest_of, InputManifest, ResultReceipt};
use std::collections::BTreeMap;
use std::sync::Arc;

/// A receipt plus the miner attestation.
#[derive(Debug, Clone, PartialEq)]
pub struct SignedReceipt {
    pub input_digest: String,
    pub output_digest: String,
    pub hotkey: String,
    pub scheme: String,
    pub signature: String,
    pub receipt: ResultReceipt,
    pub latency_ms: i64,
    pub worker: String,
    pub execution_mode: String,
    pub execution_micros: u64,
    /// The conflict free wave schedule the miner claims, when it publishes one. A
    /// validator that replays in parallel needs it. A validator that replays
    /// serially ignores it, so a hint can never weaken serial verification.
    pub hint: Option<ExecutionHint>,
}

impl SignedReceipt {
    /// Construct a signed receipt and enforce the bindings a validator will check.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        receipt: ResultReceipt,
        hotkey: &Hotkey,
        scheme: String,
        signature: String,
        latency_ms: i64,
        worker: String,
        execution_mode: String,
        execution_micros: u64,
    ) -> Result<Self> {
        let input_digest = receipt.manifest_digest.clone();
        let output_digest = receipt.digest();
        let signed = Self {
            input_digest,
            output_digest,
            hotkey: hotkey.public_key_hex(),
            scheme,
            signature,
            receipt,
            latency_ms,
            worker,
            execution_mode,
            execution_micros,
            hint: None,
        };
        signed.check_bindings()?;
        Ok(signed)
    }

    fn check_bindings(&self) -> Result<()> {
        if self.input_digest != self.receipt.manifest_digest {
            return Err(Error::validation(
                "signed_receipt: input digest does not match the receipt manifest digest",
            ));
        }
        if self.output_digest != self.receipt.digest() {
            return Err(Error::validation(
                "signed_receipt: output digest does not match the receipt commitment",
            ));
        }
        if self.signature.is_empty() {
            return Err(Error::validation("signed_receipt: signature is empty"));
        }
        if self.hotkey.len() != 64 {
            return Err(Error::validation(
                "signed_receipt: hotkey must be 64 hex characters",
            ));
        }
        Ok(())
    }

    pub fn message(&self) -> Result<Vec<u8>> {
        attestation_message(&self.input_digest, &self.output_digest).map_err(Error::from)
    }

    /// Verify the hotkey attestation. `expected_input` lets a validator require
    /// that the signature covers the batch under review.
    pub fn verify(&self, expected_input: Option<&str>) -> bool {
        if let Some(expected) = expected_input {
            if self.input_digest != expected {
                return false;
            }
        }
        let Ok(message) = self.message() else {
            return false;
        };
        verify_hotkey_signature(&self.scheme, &self.hotkey, &message, &self.signature)
    }

    pub fn digest(&self) -> String {
        digest_of(&self.to_json())
    }

    /// A hint that travels with a receipt must describe that receipt.
    fn check_hint(&self) -> Result<()> {
        if let Some(hint) = &self.hint {
            hint.validate(&self.receipt)?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("version".to_string(), Json::Int(1));
        map.insert(
            "input_digest".to_string(),
            Json::Str(self.input_digest.clone()),
        );
        map.insert(
            "output_digest".to_string(),
            Json::Str(self.output_digest.clone()),
        );
        map.insert("hotkey".to_string(), Json::Str(self.hotkey.clone()));
        map.insert("scheme".to_string(), Json::Str(self.scheme.clone()));
        map.insert("signature".to_string(), Json::Str(self.signature.clone()));
        map.insert("latency_ms".to_string(), Json::Int(self.latency_ms));
        map.insert("worker".to_string(), Json::Str(self.worker.clone()));
        map.insert(
            "execution_mode".to_string(),
            Json::Str(self.execution_mode.clone()),
        );
        map.insert(
            "execution_micros".to_string(),
            Json::Int(self.execution_micros as i64),
        );
        map.insert("receipt".to_string(), self.receipt.to_json());
        if let Some(hint) = &self.hint {
            map.insert("execution_hint".to_string(), hint.to_json());
        }
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> Result<Self> {
        let text = |key: &str| -> Result<String> {
            value
                .get(key)
                .and_then(Json::as_str)
                .map(|value| value.to_string())
                .ok_or_else(|| Error::validation(format!("signed_receipt.{}: expected a string", key)))
        };
        let receipt = ResultReceipt::from_json(
            value
                .get("receipt")
                .ok_or_else(|| Error::validation("signed_receipt.receipt: missing"))?,
        )?;
        let signed = Self {
            input_digest: text("input_digest")?,
            output_digest: text("output_digest")?,
            hotkey: text("hotkey")?,
            scheme: text("scheme")?,
            signature: text("signature")?,
            receipt,
            latency_ms: value
                .get("latency_ms")
                .and_then(Json::as_i64)
                .unwrap_or(0),
            worker: text("worker")?,
            execution_mode: text("execution_mode")?,
            execution_micros: value
                .get("execution_micros")
                .and_then(Json::as_i64)
                .unwrap_or(0) as u64,
            hint: match value.get("execution_hint") {
                Some(Json::Null) | None => None,
                Some(hint) => Some(ExecutionHint::from_json(hint)?),
            },
        };
        signed.check_bindings()?;
        signed.check_hint()?;
        Ok(signed)
    }
}

/// The miner. It owns the execution backend and the hotkey, and it archives every
/// receipt it produces so a validator can fetch the body by digest.
#[derive(Debug)]
pub struct Miner {
    archive: Arc<Archive>,
    backend: SharedBackend,
    hotkey: Hotkey,
    mode: Mode,
    worker_version: String,
    hints: bool,
}

impl Miner {
    pub fn new(
        archive: Arc<Archive>,
        backend: SharedBackend,
        hotkey: Hotkey,
        mode: Mode,
    ) -> Self {
        Self {
            archive,
            backend,
            hotkey,
            mode,
            worker_version: env!("CARGO_PKG_VERSION").to_string(),
            hints: true,
        }
    }

    /// Publish an execution hint with every receipt. Enabled by default because the
    /// trace costs the same single sequential pass and it is what makes parallel
    /// validation possible.
    pub fn with_hints(mut self, enabled: bool) -> Self {
        self.hints = enabled;
        self
    }

    pub fn hints_enabled(&self) -> bool {
        self.hints
    }

    pub fn hotkey(&self) -> &Hotkey {
        &self.hotkey
    }

    pub fn hotkey_address(&self) -> String {
        self.hotkey.public_key_hex()
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn archive(&self) -> &Arc<Archive> {
        &self.archive
    }

    pub fn backend(&self) -> &SharedBackend {
        &self.backend
    }

    pub fn execute_batch(&self, manifest: &InputManifest, snapshot: &Json) -> Result<SignedReceipt> {
        let started = std::time::Instant::now();
        let (receipt, hint) = if self.hints {
            let traced = self
                .backend
                .execute_traced(manifest, snapshot, self.mode)
                .map_err(Error::from)?;
            let hint = ExecutionHint::from_trace(&traced);
            (traced.outcome.receipt, Some(hint))
        } else {
            let outcome = self
                .backend
                .execute(manifest, snapshot, self.mode)
                .map_err(Error::from)?;
            (outcome.receipt, None)
        };
        let micros = started.elapsed().as_micros() as u64;
        if receipt.manifest_digest != manifest.digest() {
            return Err(Error::execution(
                "miner: the backend returned a receipt for a different manifest",
            ));
        }
        let message = attestation_message(&manifest.digest(), &receipt.digest())
            .map_err(Error::from)?;
        let signature = self.hotkey.sign_hex(&message);
        let worker = format!("{}/{}", self.backend.name(), self.backend.version());
        let mut signed = SignedReceipt::new(
            receipt,
            &self.hotkey,
            self.hotkey.scheme_name().to_string(),
            signature,
            (micros / 1_000) as i64,
            worker,
            self.mode.as_str().to_string(),
            micros,
        )?;
        signed.hint = hint;
        signed.check_hint()?;
        self.archive.put_receipt(&signed.receipt)?;
        let _ = &self.worker_version;
        Ok(signed)
    }

    /// Load the parent snapshot the manifest names. The archive is the only place
    /// a miner reads state from, so it cannot be fed a snapshot the coordinator
    /// never published.
    pub fn parent_state(&self, manifest: &InputManifest) -> Result<Json> {
        self.archive.get_state(&manifest.parent_state_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::reference_backend;
    use ranvier_core::json::{self, Json};
    use ranvier_core::models::{BlockContext, GasParameters, PolicyModuleDescriptor, Transaction, VmDescriptor};
    use ranvier_core::state;
    use std::collections::BTreeMap;

    fn state_fixture() -> Json {
        json::parse(
            r#"{
                "accounts": {"alice": {"balance": 1000}, "bob": {"balance": 0}},
                "capabilities": {},
                "objects": {},
                "sequences": {"alice": 0, "bob": 0}
            }"#,
        )
        .unwrap()
    }

    fn manifest(state: &Json) -> InputManifest {
        let mut payload = BTreeMap::new();
        payload.insert("kind".to_string(), Json::Str("transfer".to_string()));
        payload.insert("to".to_string(), Json::Str("bob".to_string()));
        payload.insert("amount".to_string(), Json::Int(100));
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
                timestamp_secs: 1_800_000_000,
            },
            transactions: vec![Transaction {
                index: 0,
                sender: "alice".to_string(),
                sequence_number: 0,
                payload: Json::Object(payload),
            }],
        }
    }

    fn miner() -> (tempfile::TempDir, Miner) {
        let directory = tempfile::TempDir::new().unwrap();
        let archive = Arc::new(Archive::open(directory.path()).unwrap());
        let hotkey = Hotkey::from_seed(crate::keys::Scheme::Ed25519, [1u8; 32]).unwrap();
        let miner = Miner::new(archive, reference_backend(), hotkey, Mode::SequentialOnly);
        (directory, miner)
    }

    #[test]
    fn a_receipt_is_bound_to_both_digests() {
        let (_directory, miner) = miner();
        let state = state_fixture();
        let manifest = manifest(&state);
        let signed = miner.execute_batch(&manifest, &state).unwrap();
        assert_eq!(signed.input_digest, manifest.digest());
        assert_eq!(signed.output_digest, signed.receipt.digest());
        assert!(signed.verify(Some(&manifest.digest())));
        assert!(signed.verify(None));
        assert!(!signed.verify(Some(&"00".repeat(32))));
    }

    #[test]
    fn a_receipt_survives_a_json_round_trip() {
        let (_directory, miner) = miner();
        let state = state_fixture();
        let manifest = manifest(&state);
        let signed = miner.execute_batch(&manifest, &state).unwrap();
        let restored = SignedReceipt::from_json(&signed.to_json()).unwrap();
        assert_eq!(restored, signed);
        assert_eq!(restored.digest(), signed.digest());
        assert!(restored.verify(None));
    }

    #[test]
    fn tampering_with_the_body_breaks_the_binding() {
        let (_directory, miner) = miner();
        let state = state_fixture();
        let signed = miner.execute_batch(&manifest(&state), &state).unwrap();
        let mut value = signed.to_json();
        if let Some(object) = value.as_object_mut() {
            if let Some(receipt) = object.get_mut("receipt").and_then(Json::as_object_mut) {
                receipt.insert(
                    "worker_version".to_string(),
                    Json::Str("9.9.9".to_string()),
                );
            }
        }
        assert!(SignedReceipt::from_json(&value).is_err());
    }

    #[test]
    fn a_signature_for_another_receipt_does_not_verify() {
        let (_directory, miner) = miner();
        let state = state_fixture();
        let first = miner.execute_batch(&manifest(&state), &state).unwrap();
        let mut other_state = state_fixture();
        if let Some(accounts) = other_state.as_object_mut().and_then(|root| root.get_mut("accounts")).and_then(Json::as_object_mut) {
            accounts.insert(
                "alice".to_string(),
                json::parse(r#"{"balance": 500}"#).unwrap(),
            );
        }
        let second = miner.execute_batch(&manifest(&other_state), &other_state).unwrap();
        let mut swapped = second.clone();
        swapped.signature = first.signature.clone();
        assert!(!swapped.verify(None));
    }

    #[test]
    fn the_receipt_is_archived_by_digest() {
        let (_directory, miner) = miner();
        let state = state_fixture();
        let signed = miner.execute_batch(&manifest(&state), &state).unwrap();
        let stored = miner
            .archive()
            .get_receipt(&signed.output_digest)
            .unwrap();
        assert_eq!(stored.digest(), signed.output_digest);
    }
}
