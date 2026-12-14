//! Content addressed archive.
//!
//! Every artifact the node keeps is stored under the SHA-256 digest of its
//! canonical encoding:
//!
//! ```text
//! <root>/blobs/<aa>/<bb>/<digest>   canonical JSON body
//! <root>/index/<kind>/<digest>      empty marker used for typed discovery
//! <root>/head.json                  canonical head written by the coordinator
//! <root>/idempotency/<key>.json     request key to result mapping
//! <root>/subtensor/                 recorded extrinsics and their hashes
//! ```
//!
//! Writes are atomic: the body is written to a temporary file in the destination
//! directory, flushed with `fsync`, renamed onto the content address, and the
//! directory itself is flushed. A crash therefore leaves either the previous state
//! or the new one, never a half written blob that later hashes to something else.
//!
//! Reads re-hash the payload, so bit rot or tampering is detected before a role
//! parses the bytes.

use crate::error::{Error, Result};
use ranvier_core::json::{self, Json};
use ranvier_core::models::{digest_of, InputManifest, ResultReceipt};
use ranvier_core::sha256::{hex, hex_decode, sha256_hex};
use ranvier_core::state;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::checkpoint::CheckpointManifest;

pub const KINDS: [&str; 5] = ["manifest", "state", "receipt", "checkpoint", "object"];
pub const HEAD_FILE: &str = "head.json";

static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ArchiveStats {
    pub blobs: usize,
    pub bytes: u64,
    pub manifests: usize,
    pub states: usize,
    pub receipts: usize,
    pub checkpoints: usize,
}

impl ArchiveStats {
    pub fn to_json(&self) -> Json {
        let mut map = std::collections::BTreeMap::new();
        map.insert("blobs".to_string(), Json::Int(self.blobs as i64));
        map.insert("bytes".to_string(), Json::Int(self.bytes as i64));
        map.insert("manifests".to_string(), Json::Int(self.manifests as i64));
        map.insert("states".to_string(), Json::Int(self.states as i64));
        map.insert("receipts".to_string(), Json::Int(self.receipts as i64));
        map.insert(
            "checkpoints".to_string(),
            Json::Int(self.checkpoints as i64),
        );
        Json::Object(map)
    }
}

/// The content addressed store.
///
/// Cloning is cheap and safe: the only mutable state is the directory flush lock,
/// and content addressed writes are idempotent by construction.
#[derive(Debug)]
pub struct Archive {
    root: PathBuf,
    lock: Mutex<()>,
}

impl Archive {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("blobs"))?;
        fs::create_dir_all(root.join("index"))?;
        fs::create_dir_all(root.join("idempotency"))?;
        fs::create_dir_all(root.join("subtensor"))?;
        Ok(Self {
            root,
            lock: Mutex::new(()),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn head_path(&self) -> PathBuf {
        self.root.join(HEAD_FILE)
    }

    pub fn path_for(&self, digest: &str) -> Result<PathBuf> {
        if digest.len() != 64
            || !digest
                .chars()
                .all(|character| character.is_ascii_hexdigit())
        {
            return Err(Error::validation(format!(
                "digest: expected 64 hex characters, received {}",
                digest
            )));
        }
        Ok(self
            .root
            .join("blobs")
            .join(&digest[0..2])
            .join(&digest[2..4])
            .join(digest))
    }

    fn check_kind(kind: &str) -> Result<()> {
        if KINDS.contains(&kind) {
            Ok(())
        } else {
            Err(Error::validation(format!(
                "kind: unknown artifact kind {}",
                kind
            )))
        }
    }

    // -- raw access ---------------------------------------------------------

    pub fn put_bytes(&self, data: &[u8]) -> Result<String> {
        let digest = sha256_hex(data);
        let target = self.path_for(&digest)?;
        if target.exists() {
            self.check_file(&target, &digest)?;
            return Ok(digest);
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let temporary = self.temporary_path(target.parent().expect("blob path has a parent"));
        {
            let mut handle = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            handle.write_all(data)?;
            handle.flush()?;
            handle.sync_all()?;
        }
        match fs::rename(&temporary, &target) {
            Ok(()) => {}
            Err(error) => {
                let _ = fs::remove_file(&temporary);
                // A concurrent writer that won the race leaves a valid blob.
                if target.exists() {
                    self.check_file(&target, &digest)?;
                    return Ok(digest);
                }
                return Err(Error::io(format!(
                    "archive: cannot publish {}: {}",
                    digest, error
                )));
            }
        }
        self.sync_directory(target.parent().expect("blob path has a parent"))?;
        Ok(digest)
    }

    pub fn get_bytes(&self, digest: &str) -> Result<Vec<u8>> {
        let target = self.path_for(digest)?;
        let data = fs::read(&target).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Error::not_found(format!("archive: no artifact with digest {}", digest))
            } else {
                Error::io(format!("archive: cannot read {}: {}", digest, error))
            }
        })?;
        let actual = sha256_hex(&data);
        if actual != digest {
            return Err(Error::integrity(format!(
                "archive: digest mismatch for {}, payload hashes to {}",
                digest, actual
            )));
        }
        Ok(data)
    }

    pub fn has(&self, digest: &str) -> bool {
        self.path_for(digest)
            .map(|path| path.exists())
            .unwrap_or(false)
    }

    fn check_file(&self, path: &Path, expected: &str) -> Result<()> {
        let data = fs::read(path)?;
        let actual = sha256_hex(&data);
        if actual != expected {
            return Err(Error::integrity(format!(
                "archive: {} hashes to {} instead of {}",
                path.display(),
                actual,
                expected
            )));
        }
        Ok(())
    }

    fn temporary_path(&self, directory: &Path) -> PathBuf {
        let counter = TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        directory.join(format!(".tmp-{}-{}-{}", std::process::id(), nanos, counter))
    }

    fn sync_directory(&self, directory: &Path) -> Result<()> {
        let _guard = self.lock.lock().map_err(|_| {
            Error::io("archive: the directory lock was poisoned by a previous panic")
        })?;
        match File::open(directory) {
            Ok(handle) => {
                handle.sync_all()?;
                Ok(())
            }
            Err(error) => Err(Error::io(format!(
                "archive: cannot flush {}: {}",
                directory.display(),
                error
            ))),
        }
    }

    /// Write a JSON document at a fixed path atomically. Used for the canonical
    /// head, the idempotency records, and the Subtensor journal.
    pub fn write_json_atomic(&self, path: &Path, value: &Json) -> Result<()> {
        let parent = path.parent().ok_or_else(|| {
            Error::io(format!(
                "archive: {} has no parent directory",
                path.display()
            ))
        })?;
        fs::create_dir_all(parent)?;
        let body = value.encode();
        let temporary = self.temporary_path(parent);
        {
            let mut handle = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            handle.write_all(body.as_bytes())?;
            handle.flush()?;
            handle.sync_all()?;
        }
        if let Err(error) = fs::rename(&temporary, path) {
            let _ = fs::remove_file(&temporary);
            return Err(Error::io(format!(
                "archive: cannot publish {}: {}",
                path.display(),
                error
            )));
        }
        self.sync_directory(parent)?;
        Ok(())
    }

    pub fn read_json(&self, path: &Path) -> Result<Option<Json>> {
        match fs::read(path) {
            Ok(bytes) => {
                let text = String::from_utf8(bytes).map_err(|error| {
                    Error::integrity(format!(
                        "archive: {} is not utf8: {}",
                        path.display(),
                        error
                    ))
                })?;
                Ok(Some(json::parse(&text)?))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::io(format!(
                "archive: cannot read {}: {}",
                path.display(),
                error
            ))),
        }
    }

    // -- typed access -------------------------------------------------------

    fn mark(&self, kind: &str, digest: &str) -> Result<()> {
        Self::check_kind(kind)?;
        let marker = self.root.join("index").join(kind).join(digest);
        if marker.exists() {
            return Ok(());
        }
        if let Some(parent) = marker.parent() {
            fs::create_dir_all(parent)?;
        }
        let _guard = self
            .lock
            .lock()
            .map_err(|_| Error::io("archive: the index lock was poisoned by a previous panic"))?;
        File::create(&marker)?.sync_all()?;
        Ok(())
    }

    pub fn put_object(&self, kind: &str, value: &Json) -> Result<String> {
        let digest = self.put_bytes(value.encode().as_bytes())?;
        self.mark(kind, &digest)?;
        Ok(digest)
    }

    pub fn get_object(&self, kind: &str, digest: &str) -> Result<Json> {
        Self::check_kind(kind)?;
        let bytes = self.get_bytes(digest)?;
        let text = String::from_utf8(bytes)
            .map_err(|error| Error::integrity(format!("archive: object is not utf8: {}", error)))?;
        json::parse(&text).map_err(Error::from)
    }

    pub fn list_digests(&self, kind: &str) -> Result<Vec<String>> {
        Self::check_kind(kind)?;
        let directory = self.root.join("index").join(kind);
        if !directory.exists() {
            return Ok(Vec::new());
        }
        let mut digests = Vec::new();
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                if let Some(name) = entry.file_name().to_str() {
                    digests.push(name.to_string());
                }
            }
        }
        digests.sort();
        Ok(digests)
    }

    pub fn put_manifest(&self, manifest: &InputManifest) -> Result<String> {
        let digest = self.put_object("manifest", &manifest.to_json())?;
        if digest != manifest.digest() {
            return Err(Error::integrity(
                "archive: manifest digest changed during encoding",
            ));
        }
        Ok(digest)
    }

    pub fn get_manifest(&self, digest: &str) -> Result<InputManifest> {
        let value = self.get_object("manifest", digest)?;
        let manifest = InputManifest::from_json(&value)?;
        if manifest.digest() != digest {
            return Err(Error::integrity(format!(
                "archive: manifest {} does not re-encode to the same digest",
                digest
            )));
        }
        Ok(manifest)
    }

    pub fn put_state(&self, snapshot: &Json) -> Result<String> {
        let root = state::state_root(snapshot);
        let digest = self.put_bytes(snapshot.encode().as_bytes())?;
        if digest != root {
            return Err(Error::integrity(
                "archive: state digest does not match the computed state root",
            ));
        }
        self.mark("state", &digest)?;
        Ok(digest)
    }

    pub fn get_state(&self, digest: &str) -> Result<Json> {
        let bytes = self.get_bytes(digest)?;
        let text = String::from_utf8(bytes)
            .map_err(|error| Error::integrity(format!("archive: state is not utf8: {}", error)))?;
        let snapshot = json::parse(&text)?;
        let root = state::state_root(&snapshot);
        if root != digest {
            return Err(Error::integrity(format!(
                "archive: state {} does not re-encode to the same root {}",
                digest, root
            )));
        }
        Ok(snapshot)
    }

    pub fn put_receipt(&self, receipt: &ResultReceipt) -> Result<String> {
        let digest = self.put_object("receipt", &receipt.to_json())?;
        if digest != receipt.digest() {
            return Err(Error::integrity(
                "archive: receipt digest changed during encoding",
            ));
        }
        Ok(digest)
    }

    pub fn get_receipt(&self, digest: &str) -> Result<ResultReceipt> {
        let value = self.get_object("receipt", digest)?;
        let receipt = ResultReceipt::from_json(&value)?;
        if receipt.digest() != digest {
            return Err(Error::integrity(format!(
                "archive: receipt {} does not re-encode to the same digest",
                digest
            )));
        }
        Ok(receipt)
    }

    pub fn put_checkpoint(&self, checkpoint: &CheckpointManifest) -> Result<String> {
        checkpoint.validate()?;
        let digest = self.put_object("checkpoint", &checkpoint.to_json())?;
        if digest != checkpoint.digest() {
            return Err(Error::integrity(
                "archive: checkpoint digest changed during encoding",
            ));
        }
        Ok(digest)
    }

    pub fn get_checkpoint(&self, digest: &str) -> Result<CheckpointManifest> {
        let value = self.get_object("checkpoint", digest)?;
        let checkpoint = CheckpointManifest::from_json(&value)?;
        if checkpoint.digest() != digest {
            return Err(Error::integrity(format!(
                "archive: checkpoint {} does not re-encode to the same digest",
                digest
            )));
        }
        Ok(checkpoint)
    }

    pub fn put_seed(&self, seed: &str) -> Result<String> {
        let mut map = std::collections::BTreeMap::new();
        map.insert(
            "kind".to_string(),
            Json::Str("ranvier/batch-seed/v1".to_string()),
        );
        map.insert("seed".to_string(), Json::Str(seed.to_string()));
        self.put_object("object", &Json::Object(map))
    }

    // -- idempotency --------------------------------------------------------

    pub fn idempotency_path(&self, key: &str) -> PathBuf {
        self.root.join("idempotency").join(format!("{}.json", key))
    }

    pub fn put_idempotency(&self, key: &str, record: &Json) -> Result<()> {
        self.write_json_atomic(&self.idempotency_path(key), record)
    }

    pub fn get_idempotency(&self, key: &str) -> Result<Option<Json>> {
        self.read_json(&self.idempotency_path(key))
    }

    // -- head ---------------------------------------------------------------

    pub fn write_head(&self, value: &Json) -> Result<()> {
        self.write_json_atomic(&self.head_path(), value)
    }

    pub fn read_head(&self) -> Result<Option<Json>> {
        self.read_json(&self.head_path())
    }

    // -- maintenance --------------------------------------------------------

    pub fn iter_blobs(&self) -> Result<Vec<(String, PathBuf)>> {
        let mut blobs = Vec::new();
        let base = self.root.join("blobs");
        if !base.exists() {
            return Ok(blobs);
        }
        for prefix in fs::read_dir(&base)? {
            let prefix = prefix?;
            if !prefix.file_type()?.is_dir() {
                continue;
            }
            for bucket in fs::read_dir(prefix.path())? {
                let bucket = bucket?;
                if !bucket.file_type()?.is_dir() {
                    continue;
                }
                for blob in fs::read_dir(bucket.path())? {
                    let blob = blob?;
                    if let Some(name) = blob.file_name().to_str() {
                        blobs.push((name.to_string(), blob.path()));
                    }
                }
            }
        }
        blobs.sort();
        Ok(blobs)
    }

    /// Re-hash every stored blob. Returns the number of verified artifacts, which
    /// is what the CLI reports after an integrity sweep.
    pub fn verify(&self) -> Result<usize> {
        let blobs = self.iter_blobs()?;
        for (digest, path) in &blobs {
            self.check_file(path, digest)?;
        }
        Ok(blobs.len())
    }

    pub fn stats(&self) -> Result<ArchiveStats> {
        let mut stats = ArchiveStats::default();
        for (_, path) in self.iter_blobs()? {
            stats.blobs += 1;
            stats.bytes += path.metadata().map(|meta| meta.len()).unwrap_or(0);
        }
        stats.manifests = self.list_digests("manifest")?.len();
        stats.states = self.list_digests("state")?.len();
        stats.receipts = self.list_digests("receipt")?.len();
        stats.checkpoints = self.list_digests("checkpoint")?.len();
        Ok(stats)
    }

    /// The digest of a file the node wrote outside the blob tree, used by the
    /// Subtensor journal to make submissions auditable after the fact.
    pub fn record_extrinsic(&self, name: &str, record: &Json) -> Result<PathBuf> {
        let path = self.root.join("subtensor").join(format!("{}.json", name));
        self.write_json_atomic(&path, record)?;
        Ok(path)
    }

    pub fn read_extrinsic(&self, name: &str) -> Result<Option<Json>> {
        self.read_json(&self.root.join("subtensor").join(format!("{}.json", name)))
    }
}

/// A stable digest for an arbitrary JSON document, exposed so callers do not have
/// to reach into `ranvier-core` for the common case.
pub fn digest(value: &Json) -> String {
    digest_of(value)
}

/// Hex decode with the archive error type.
pub fn decode_hex(value: &str) -> Result<Vec<u8>> {
    hex_decode(value).map_err(|error| Error::validation(format!("hex: {}", error)))
}

/// Hex encode.
pub fn encode_hex(value: &[u8]) -> String {
    hex(value)
}
