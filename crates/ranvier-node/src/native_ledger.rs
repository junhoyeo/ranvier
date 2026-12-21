//! Local canonical native state. The coordinator is the sole logical writer;
//! miners and validators execute against an immutable exported parent instead.
use anyhow::{bail, ensure, Context, Result};
use ranvier_aptos_executor::wire::{self, chain184_wallet};
use ranvier_core::Mode;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub domain: String,
    pub epoch: u64,
    pub chain_id: u8,
    pub genesis_version: u64,
    pub genesis_root: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub epoch: u64,
    pub sequence: u64,
    pub version: u64,
    pub state_root: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub key: String,
    pub parent: Head,
    pub head: Head,
    pub batch_digest: String,
    pub outputs_digest: String,
    pub outputs_bcs: Vec<u8>,
}

/// Sealed local execution. The only constructor runs the native VM against
/// a snapshot authenticated by the ledger. A peer cannot supply database writes.
pub struct Prepared {
    anchor: Anchor,
    receipt: Receipt,
    batch: Vec<u8>,
    changes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    pub execution_us: u64,
    // Populated only by the future shared execution adapter. No caller can
    // attach externally supplied bytes to a sealed preparation.
    witness: Option<CapturedWitness>,
}

/// Stored capture metadata. The spec ID is not verified against a pinned spec here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedWitness {
    pub parent_version: u64,
    pub parent_root: String,
    pub batch_digest: String,
    pub execution_spec_id: String,
    pub bytes: Vec<u8>,
}

/// Portable evidence for one ordinary native-ledger execution.
///
/// This is deliberately not a v3 sparse request: it preserves the complete
/// canonical parent, native batch (including signed transactions), and exact
/// VM output vector that the coordinator executed. Consumers still need to
/// authenticate the parent head and replay it under their own profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeExecutionWitnessV1 {
    tag: [u8; 8],
    pub parent_bcs: Vec<u8>,
    pub batch_bcs: Vec<u8>,
    pub outputs_bcs: Vec<u8>,
}

const NATIVE_EXECUTION_WITNESS_V1: [u8; 8] = *b"RVNWIT01";

impl NativeExecutionWitnessV1 {
    fn new(parent_bcs: Vec<u8>, batch_bcs: Vec<u8>, outputs_bcs: Vec<u8>) -> Self {
        Self {
            tag: NATIVE_EXECUTION_WITNESS_V1,
            parent_bcs,
            batch_bcs,
            outputs_bcs,
        }
    }

    /// Decode only the versioned native witness format; callers must still
    /// bind it to a trusted ledger head and independently replay it.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let witness: Self = bcs::from_bytes(bytes)?;
        ensure!(
            witness.tag == NATIVE_EXECUTION_WITNESS_V1 && bcs::to_bytes(&witness)? == bytes,
            "invalid canonical native execution witness"
        );
        ensure!(
            !witness.parent_bcs.is_empty()
                && !witness.batch_bcs.is_empty()
                && !witness.outputs_bcs.is_empty(),
            "empty native execution witness frame"
        );
        Ok(witness)
    }
}

// Detect accidental changes to the stored capture or receipt. This is not
// authentication; consumers must pin the spec and verify the witness and head.
fn capture_checksum(witness: &CapturedWitness, receipt: &Receipt) -> Result<String> {
    let bytes = bcs::to_bytes(&(
        b"ranvier/native-witness-storage/v1".as_slice(),
        witness.parent_version,
        &witness.parent_root,
        &witness.batch_digest,
        &witness.execution_spec_id,
        &witness.bytes,
        receipt,
    ))?;
    Ok(wire::batch_digest(&bytes))
}

fn native_execution_witness(
    parent_bcs: Vec<u8>,
    batch_bcs: Vec<u8>,
    receipt: &Receipt,
    execution_spec_id: &str,
) -> Result<CapturedWitness> {
    let bytes = bcs::to_bytes(&NativeExecutionWitnessV1::new(
        parent_bcs,
        batch_bcs,
        receipt.outputs_bcs.clone(),
    ))?;
    Ok(CapturedWitness {
        parent_version: receipt.parent.version,
        parent_root: receipt.parent.state_root.clone(),
        batch_digest: receipt.batch_digest.clone(),
        execution_spec_id: execution_spec_id.into(),
        bytes,
    })
}

fn check_native_execution_witness(
    witness: &CapturedWitness,
    receipt: &Receipt,
    expected_spec_id: &str,
    domain: &str,
) -> Result<()> {
    if !witness.bytes.starts_with(&NATIVE_EXECUTION_WITNESS_V1) {
        // Preserve retrieval of older optional capture formats. New normal
        // executions always use the self-describing format above.
        return Ok(());
    }
    let captured = NativeExecutionWitnessV1::decode(&witness.bytes)?;
    let (parent_version, parent_root) = match chain184_wallet::ledger_instance(domain)? {
        Some(instance) => {
            let parent = chain184_wallet::decode_snapshot(&captured.parent_bcs, &instance)?;
            (parent.version, parent.root)
        }
        None => {
            let parent = wire::decode_snapshot(&captured.parent_bcs)?;
            (parent.version, parent.root)
        }
    };
    ensure!(
        witness.execution_spec_id == expected_spec_id
            && parent_version == receipt.parent.version
            && parent_root == receipt.parent.state_root
            && wire::batch_digest(&captured.batch_bcs) == receipt.batch_digest
            && captured.outputs_bcs == receipt.outputs_bcs,
        "native execution witness does not match receipt"
    );
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessLookup {
    NotFound,
    Unavailable,
    Captured(CapturedWitness),
}

impl Prepared {
    pub fn receipt(&self) -> &Receipt {
        &self.receipt
    }
}

/// Verified parent retained for a single coordinator request. Peers can read
/// the encoded image; only this module can associate it with an anchor/head.
pub struct PinnedSnapshot {
    anchor: Anchor,
    head: Head,
    parent: wire::PinnedParent,
}
impl PinnedSnapshot {
    pub fn head(&self) -> &Head {
        &self.head
    }
    pub fn bytes(&self) -> &[u8] {
        self.parent.bytes()
    }
}

/// The stored build identity of a ledger. The wallet profile pins its
/// framework digest; every other domain keeps the existing rule.
fn build_id(domain: &str) -> Result<&str> {
    Ok(match chain184_wallet::ledger_instance(domain)? {
        Some(_) => chain184_wallet::FRAMEWORK_DIGEST,
        None => ranvier_aptos_executor::profile::ledger_build_id(domain)?,
    })
}

/// Execute against this anchor's profile when the caller has no separately supplied head.
/// Requests signed by the coordinator must use `execute_for_head` instead.
pub fn execute_for_anchor(
    anchor: &Anchor,
    parent: &[u8],
    batch: &[u8],
    mode: Mode,
    workers: usize,
) -> Result<wire::NativeOutput> {
    match chain184_wallet::ledger_instance(&anchor.domain)? {
        Some(instance) => chain184_wallet::execute_native(parent, batch, &instance, mode, workers),
        None => {
            let out = wire::execute_native(parent, batch, mode, workers)?;
            ranvier_aptos_executor::profile::validate_ledger_domain(
                &anchor.domain,
                out.test_tao.as_ref(),
            )?;
            Ok(out)
        }
    }
}

/// Execute a peer request on its signed parent, within the configured anchor's epoch and chain.
pub fn execute_for_head(
    anchor: &Anchor,
    expected: &Head,
    parent: &[u8],
    batch: &[u8],
    mode: Mode,
    workers: usize,
) -> Result<wire::NativeOutput> {
    ensure!(expected.epoch == anchor.epoch, "ledger epoch mismatch");
    let expected = wire::ExpectedParent {
        version: expected.version,
        state_root: &expected.state_root,
        chain_id: anchor.chain_id,
    };
    match chain184_wallet::ledger_instance(&anchor.domain)? {
        Some(instance) => chain184_wallet::execute_native_for_head(
            parent, batch, &instance, &expected, mode, workers,
        ),
        None => {
            wire::execute_native_for_head(parent, batch, &anchor.domain, &expected, mode, workers)
        }
    }
}

#[derive(Debug, Clone)]
pub struct Ledger {
    path: PathBuf,
    anchor: Anchor,
}

const SCHEMA: &str = "
CREATE TABLE ledger (id INTEGER PRIMARY KEY CHECK(id=1), anchor BLOB NOT NULL,
 pin TEXT NOT NULL, head BLOB NOT NULL) STRICT;
CREATE TABLE state (k BLOB PRIMARY KEY NOT NULL, v BLOB NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE windows (sequence INTEGER PRIMARY KEY, request_key TEXT NOT NULL UNIQUE,
 batch_digest TEXT NOT NULL UNIQUE, batch BLOB NOT NULL, receipt BLOB NOT NULL) STRICT;
";

fn connection(path: &Path, create: bool) -> Result<Connection> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = Connection::open_with_flags(path, flags)?;
    if create {
        // Refuse unrelated SQLite files before any persistent PRAGMA changes.
        let objects: i64 = conn.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        ensure!(
            objects == 0,
            "native ledger already initialized or database not empty"
        );
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        ensure!(mode == "wal", "SQLite WAL unavailable");
    } else {
        let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        ensure!(mode == "wal", "expected SQLite WAL ledger");
    }
    conn.pragma_update(None, "synchronous", "FULL")?;
    Ok(conn)
}

fn witness_storage_ready(c: &Connection) -> Result<bool> {
    let tables: u64 = c.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('window_witnesses','window_witness_markers')",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        tables == 0 || tables == 2,
        "incomplete witness storage schema"
    );
    Ok(tables == 2)
}

impl Ledger {
    /// Initialize exactly once. A second call fails without resetting state.
    pub fn initialize(path: &Path, anchor: &Anchor, genesis: &[u8]) -> Result<Self> {
        ensure!(
            !anchor.domain.trim().is_empty(),
            "empty native ledger domain"
        );
        let image = match chain184_wallet::ledger_instance(&anchor.domain)? {
            Some(instance) => chain184_wallet::decode_snapshot(genesis, &instance)?,
            None => {
                let image = wire::decode_snapshot(genesis)?;
                ranvier_aptos_executor::profile::validate_ledger_domain(
                    &anchor.domain,
                    image.test_tao.as_ref(),
                )?;
                image
            }
        };
        ensure!(
            image.chain_id == anchor.chain_id
                && image.root == anchor.genesis_root
                && image.version == anchor.genesis_version,
            "trusted native genesis mismatch"
        );
        let head = Head {
            epoch: anchor.epoch,
            sequence: 0,
            version: image.version,
            state_root: image.root,
        };
        let mut conn = connection(path, true)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let objects: i64 = tx.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        ensure!(
            objects == 0,
            "native ledger already initialized or database not empty"
        );
        tx.execute_batch(SCHEMA)?;
        tx.execute(
            "INSERT INTO ledger VALUES (1,?,?,?)",
            params![
                bcs::to_bytes(anchor)?,
                build_id(&anchor.domain)?,
                bcs::to_bytes(&head)?
            ],
        )?;
        {
            let mut stmt = tx.prepare("INSERT INTO state VALUES (?,?)")?;
            for (key, value) in image.entries {
                stmt.execute(params![key, value])?;
            }
        }
        tx.commit()?;
        // On Unix, a durable new database also needs a durable directory entry.
        #[cfg(unix)]
        {
            let dir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            std::fs::File::open(dir)?
                .sync_all()
                .context("sync native ledger directory after initialization")?;
        }
        Ok(Self {
            path: path.into(),
            anchor: anchor.clone(),
        })
    }

    pub fn open(path: &Path, anchor: &Anchor) -> Result<Self> {
        let ledger = Self {
            path: path.into(),
            anchor: anchor.clone(),
        };
        ledger.head()?;
        Ok(ledger)
    }

    fn read_head(&self, c: &Connection) -> Result<Head> {
        let (a, p, h): (Vec<u8>, String, Vec<u8>) =
            c.query_row("SELECT anchor,pin,head FROM ledger WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
        ensure!(
            p == build_id(&self.anchor.domain)? && a == bcs::to_bytes(&self.anchor)?,
            "native ledger trust anchor or build mismatch"
        );
        let head: Head = bcs::from_bytes(&h)?;
        ensure!(
            head.epoch == self.anchor.epoch && head.version >= self.anchor.genesis_version,
            "invalid native ledger head"
        );
        Ok(head)
    }
    pub fn head(&self) -> Result<Head> {
        self.read_head(&connection(&self.path, false)?)
    }

    /// Read a single SQLite snapshot. Release the transaction before hashing
    /// or executing; neither a network wait nor VM work holds the writer lock.
    pub fn pinned_snapshot(&self) -> Result<PinnedSnapshot> {
        let mut c = connection(&self.path, false)?;
        let tx = c.transaction()?;
        let head = self.read_head(&tx)?;
        let entries = {
            let mut stmt = tx.prepare("SELECT k,v FROM state")?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        tx.commit()?;
        let parent = wire::pin_snapshot_rows(head.version, entries, &head.state_root)?;
        Ok(PinnedSnapshot {
            anchor: self.anchor.clone(),
            head,
            parent,
        })
    }

    pub fn snapshot(&self) -> Result<(Head, Vec<u8>)> {
        let snapshot = self.pinned_snapshot()?;
        Ok((snapshot.head, snapshot.parent.into_bytes()))
    }

    /// Retries return their original outcome even after the head advances.
    /// Both the idempotency key and the complete batch must match the original
    /// request. Digest collisions, re-keyed requests, and different parents fail.
    pub fn lookup(&self, key: &str, expected: &Head, batch: &[u8]) -> Result<Option<Receipt>> {
        let mut c = connection(&self.path, false)?;
        let tx = c.transaction()?;
        self.read_head(&tx)?;
        history(&tx, key, expected, batch, &wire::batch_digest(batch))
    }

    /// Fetch a committed capture only for the exact request and parent.
    /// Uncaptured windows return unavailable; missing captured rows are errors.
    pub fn lookup_witness(
        &self,
        key: &str,
        expected: &Head,
        batch: &[u8],
    ) -> Result<WitnessLookup> {
        let mut c = connection(&self.path, false)?;
        let tx = c.transaction()?;
        self.read_head(&tx)?;
        let Some(receipt) = history(&tx, key, expected, batch, &wire::batch_digest(batch))? else {
            return Ok(WitnessLookup::NotFound);
        };
        if !witness_storage_ready(&tx)? {
            return Ok(WitnessLookup::Unavailable);
        }
        let has_witness: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM window_witness_markers WHERE sequence=?)",
            [receipt.head.sequence],
            |row| row.get(0),
        )?;
        let row: Option<(u64, String, String, String, Vec<u8>, String)> = tx.query_row(
            "SELECT parent_version,parent_root,batch_digest,spec_id,witness,witness_digest FROM window_witnesses WHERE sequence=?",
            [receipt.head.sequence],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
        ).optional()?;
        let Some((parent_version, parent_root, batch_digest, execution_spec_id, bytes, digest)) =
            row
        else {
            ensure!(!has_witness, "committed witness missing");
            return Ok(WitnessLookup::Unavailable);
        };
        ensure!(has_witness, "unexpected witness row");
        let witness = CapturedWitness {
            parent_version,
            parent_root,
            batch_digest,
            execution_spec_id,
            bytes,
        };
        ensure!(
            witness.parent_version == receipt.parent.version
                && witness.parent_root == receipt.parent.state_root
                && witness.batch_digest == receipt.batch_digest
                && !witness.execution_spec_id.is_empty()
                && !witness.bytes.is_empty()
                && capture_checksum(&witness, &receipt)? == digest,
            "corrupt committed witness"
        );
        check_native_execution_witness(
            &witness,
            &receipt,
            build_id(&self.anchor.domain)?,
            &self.anchor.domain,
        )?;
        Ok(WitnessLookup::Captured(witness))
    }

    pub fn prepare(
        &self,
        key: &str,
        expected: &Head,
        batch: &[u8],
        mode: Mode,
        workers: usize,
    ) -> Result<Prepared> {
        self.prepare_from_snapshot(key, expected, self.pinned_snapshot()?, batch, mode, workers)
    }

    pub fn prepare_from_snapshot(
        &self,
        key: &str,
        expected: &Head,
        snapshot: PinnedSnapshot,
        batch: &[u8],
        mode: Mode,
        workers: usize,
    ) -> Result<Prepared> {
        ensure!(!key.is_empty(), "empty idempotency key");
        ensure!(
            snapshot.anchor == self.anchor,
            "native snapshot trust anchor mismatch"
        );
        let parent = snapshot.head;
        ensure!(parent == *expected, "stale native parent");
        let parent_bcs = snapshot.parent.bytes().to_vec();
        let out = match chain184_wallet::ledger_instance(&self.anchor.domain)? {
            Some(instance) => {
                chain184_wallet::execute_native(&parent_bcs, batch, &instance, mode, workers)?
            }
            None => {
                let out = snapshot.parent.execute(batch, mode, workers)?;
                ranvier_aptos_executor::profile::validate_ledger_domain(
                    &self.anchor.domain,
                    out.test_tao.as_ref(),
                )?;
                out
            }
        };
        ensure!(
            out.chain_id == self.anchor.chain_id,
            "wrong chain for ledger"
        );
        let version = parent
            .version
            .checked_add(out.kept)
            .context("native version overflow")?;
        ensure!(version < u64::MAX, "native version exhausted");
        let sequence = parent
            .sequence
            .checked_add(1)
            .context("native sequence overflow")?;
        let head = Head {
            epoch: parent.epoch,
            sequence,
            version,
            state_root: out.final_root,
        };
        let receipt = Receipt {
            key: key.into(),
            parent,
            head,
            batch_digest: out.batch_digest,
            outputs_digest: out.outputs_digest,
            outputs_bcs: out.outputs_bcs,
        };
        let witness = native_execution_witness(
            parent_bcs,
            batch.to_vec(),
            &receipt,
            build_id(&self.anchor.domain)?,
        )?;
        Ok(Prepared {
            anchor: self.anchor.clone(),
            receipt,
            batch: batch.into(),
            changes: out.changes,
            execution_us: out.execution_us,
            witness: Some(witness),
        })
    }

    pub fn commit(&self, prepared: Prepared) -> Result<Receipt> {
        ensure!(
            self.anchor == prepared.anchor,
            "native prepared trust anchor mismatch"
        );
        let receipt = prepared.receipt;
        ensure!(
            wire::batch_digest(&prepared.batch) == receipt.batch_digest,
            "prepared input differs from receipt"
        );
        let mut c = connection(&self.path, false)?;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let head = self.read_head(&tx)?;
        if let Some(historical) = history(
            &tx,
            &receipt.key,
            &receipt.parent,
            &prepared.batch,
            &receipt.batch_digest,
        )? {
            return Ok(historical);
        }
        ensure!(head == receipt.parent, "stale native parent");
        {
            let mut up = tx.prepare(
                "INSERT INTO state(k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            )?;
            let mut del = tx.prepare("DELETE FROM state WHERE k=?")?;
            for (k, v) in prepared.changes {
                match v {
                    Some(v) => {
                        up.execute(params![k, v])?;
                    }
                    None => {
                        del.execute([k])?;
                    }
                }
            }
        }
        tx.execute(
            "INSERT INTO windows(sequence,request_key,batch_digest,batch,receipt) VALUES (?,?,?,?,?)",
            params![
                receipt.head.sequence,
                receipt.key,
                receipt.batch_digest,
                prepared.batch,
                bcs::to_bytes(&receipt)?
            ],
        )?;
        if let Some(witness) = prepared.witness {
            ensure!(
                witness.parent_version == receipt.parent.version
                    && witness.parent_root == receipt.parent.state_root
                    && witness.batch_digest == receipt.batch_digest
                    && !witness.execution_spec_id.is_empty()
                    && !witness.bytes.is_empty(),
                "invalid captured witness binding"
            );
            check_native_execution_witness(
                &witness,
                &receipt,
                build_id(&self.anchor.domain)?,
                &self.anchor.domain,
            )?;
            // The first capture installs the schema in the same transaction as
            // its receipt, so ordinary opens never need a writer transaction.
            if !witness_storage_ready(&tx)? {
                tx.execute_batch(
                    "CREATE TABLE window_witnesses (sequence INTEGER PRIMARY KEY, parent_version INTEGER NOT NULL, parent_root TEXT NOT NULL, batch_digest TEXT NOT NULL, spec_id TEXT NOT NULL, witness BLOB NOT NULL, witness_digest TEXT NOT NULL, FOREIGN KEY(sequence) REFERENCES windows(sequence)) STRICT;
                     CREATE TABLE window_witness_markers (sequence INTEGER PRIMARY KEY, FOREIGN KEY(sequence) REFERENCES windows(sequence)) STRICT;",
                )?;
            }
            tx.execute(
                "INSERT INTO window_witnesses VALUES (?,?,?,?,?,?,?)",
                params![
                    receipt.head.sequence,
                    witness.parent_version,
                    witness.parent_root,
                    witness.batch_digest,
                    witness.execution_spec_id,
                    witness.bytes,
                    capture_checksum(&witness, &receipt)?
                ],
            )?;
            tx.execute(
                "INSERT INTO window_witness_markers VALUES (?)",
                [receipt.head.sequence],
            )?;
        }
        let changed = tx.execute(
            "UPDATE ledger SET head=? WHERE id=1 AND head=?",
            params![bcs::to_bytes(&receipt.head)?, bcs::to_bytes(&head)?],
        )?;
        ensure!(changed == 1, "stale native parent");
        tx.commit()?;
        Ok(receipt)
    }
}

fn history(
    c: &Connection,
    key: &str,
    expected: &Head,
    batch: &[u8],
    digest: &str,
) -> Result<Option<Receipt>> {
    ensure!(!key.is_empty(), "empty idempotency key");
    let row: Option<(u64, Vec<u8>, Vec<u8>)> = c
        .query_row(
            "SELECT sequence,batch,receipt FROM windows WHERE request_key=? OR batch_digest=? LIMIT 1",
            params![key, digest],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    if let Some((sequence, original, bytes)) = row {
        let receipt: Receipt = bcs::from_bytes(&bytes)?;
        ensure!(
            receipt.head.sequence == sequence,
            "corrupt native receipt sequence"
        );
        if receipt.key != key
            || receipt.batch_digest != digest
            || receipt.parent != *expected
            || original != batch
        {
            bail!("conflicting idempotency key, batch or parent");
        }
        ensure!(
            wire::batch_digest(&receipt.outputs_bcs) == receipt.outputs_digest,
            "corrupt native receipt"
        );
        return Ok(Some(receipt));
    }
    Ok(None)
}

#[cfg(test)]
mod witness_storage_tests {
    use super::*;

    #[test]
    fn legacy_window_remains_retriable_without_migration() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("legacy.sqlite");
        let anchor = Anchor {
            domain: "test".into(),
            epoch: 1,
            chain_id: 4,
            genesis_version: 0,
            genesis_root: "root".into(),
        };
        let parent = Head {
            epoch: 1,
            sequence: 0,
            version: 0,
            state_root: "root".into(),
        };
        let head = Head {
            sequence: 1,
            ..parent.clone()
        };
        let batch = b"old batch";
        let receipt = Receipt {
            key: "old".into(),
            parent: parent.clone(),
            head: head.clone(),
            batch_digest: wire::batch_digest(batch),
            outputs_digest: wire::batch_digest(b"out"),
            outputs_bcs: b"out".to_vec(),
        };
        let mut c = connection(&path, true)?;
        let tx = c.transaction()?;
        tx.execute_batch(SCHEMA)?;
        tx.execute(
            "INSERT INTO ledger VALUES (1,?,?,?)",
            params![
                bcs::to_bytes(&anchor)?,
                ranvier_aptos_executor::profile::ledger_build_id(&anchor.domain)?,
                bcs::to_bytes(&head)?
            ],
        )?;
        tx.execute(
            "INSERT INTO windows VALUES (?,?,?,?,?)",
            params![
                1,
                "old",
                receipt.batch_digest,
                batch.as_slice(),
                bcs::to_bytes(&receipt)?
            ],
        )?;
        tx.commit()?;
        let ledger = Ledger::open(&path, &anchor)?;
        assert_eq!(ledger.lookup("old", &parent, batch)?, Some(receipt));
        assert_eq!(
            ledger.lookup_witness("old", &parent, batch)?,
            WitnessLookup::Unavailable
        );
        // A legacy WAL ledger still opens while another connection holds the
        // writer lock, without installing the optional capture schema.
        {
            let writer = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let reopened = Ledger::open(&path, &anchor)?;
            assert_eq!(reopened.head()?, head);
            assert_eq!(
                reopened.lookup_witness("old", &parent, batch)?,
                WitnessLookup::Unavailable
            );
            writer.rollback()?;
        }
        assert!(!witness_storage_ready(&c)?);
        // Old binaries' positional inserts retain the original five-column schema.
        c.execute(
            "INSERT INTO windows VALUES (?,?,?,?,?)",
            params![2, "other", "digest", b"b".as_slice(), b"r".as_slice()],
        )?;
        Ok(())
    }

    #[test]
    fn witness_storage_migrates_and_commits_atomically() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ledger.sqlite");
        let anchor = Anchor {
            domain: "test".into(),
            epoch: 1,
            chain_id: 4,
            genesis_version: 0,
            genesis_root: "root".into(),
        };
        let parent = Head {
            epoch: 1,
            sequence: 0,
            version: 0,
            state_root: "root".into(),
        };
        let mut c = connection(&path, true)?;
        let tx = c.transaction()?;
        tx.execute_batch(SCHEMA)?;
        tx.execute(
            "INSERT INTO ledger VALUES (1,?,?,?)",
            params![
                bcs::to_bytes(&anchor)?,
                ranvier_aptos_executor::profile::ledger_build_id(&anchor.domain)?,
                bcs::to_bytes(&parent)?
            ],
        )?;
        tx.commit()?;
        let ledger = Ledger::open(&path, &anchor)?;
        let batch = b"batch".to_vec();
        let outputs = b"outputs".to_vec();
        let receipt = Receipt {
            key: "one".into(),
            parent: parent.clone(),
            head: Head {
                sequence: 1,
                version: 1,
                state_root: "next".into(),
                ..parent.clone()
            },
            batch_digest: wire::batch_digest(&batch),
            outputs_digest: wire::batch_digest(&outputs),
            outputs_bcs: outputs,
        };
        let witness = CapturedWitness {
            parent_version: parent.version,
            parent_root: parent.state_root.clone(),
            batch_digest: receipt.batch_digest.clone(),
            execution_spec_id: "spec".into(),
            bytes: b"witness".to_vec(),
        };
        let prepared = || Prepared {
            anchor: anchor.clone(),
            receipt: receipt.clone(),
            batch: batch.clone(),
            changes: BTreeMap::new(),
            execution_us: 0,
            witness: Some(witness.clone()),
        };
        c.execute_batch("CREATE TRIGGER reject_head BEFORE UPDATE OF head ON ledger BEGIN SELECT RAISE(ABORT,'reject'); END")?;
        assert!(ledger.commit(prepared()).is_err());
        assert_eq!(
            ledger.lookup_witness("one", &parent, &batch)?,
            WitnessLookup::NotFound
        );
        assert!(!witness_storage_ready(&c)?);
        c.execute_batch("DROP TRIGGER reject_head")?;
        ledger.commit(prepared())?;
        assert_eq!(
            ledger.lookup_witness("one", &parent, &batch)?,
            WitnessLookup::Captured(witness)
        );
        let next_parent = receipt.head.clone();
        let next_batch = b"uncaptured".to_vec();
        let next_receipt = Receipt {
            key: "two".into(),
            parent: next_parent.clone(),
            head: Head {
                sequence: 2,
                ..next_parent.clone()
            },
            batch_digest: wire::batch_digest(&next_batch),
            outputs_digest: wire::batch_digest(b"output"),
            outputs_bcs: b"output".to_vec(),
        };
        ledger.commit(Prepared {
            anchor: anchor.clone(),
            receipt: next_receipt,
            batch: next_batch.clone(),
            changes: BTreeMap::new(),
            execution_us: 0,
            witness: None,
        })?;
        let reopened = Ledger::open(&path, &anchor)?;
        assert_eq!(
            reopened.lookup_witness("two", &next_parent, &next_batch)?,
            WitnessLookup::Unavailable
        );
        c.execute(
            "UPDATE window_witnesses SET spec_id='other' WHERE sequence=1",
            [],
        )?;
        assert!(ledger.lookup_witness("one", &parent, &batch).is_err());
        c.execute(
            "UPDATE window_witnesses SET spec_id='spec' WHERE sequence=1",
            [],
        )?;
        c.execute("DELETE FROM window_witness_markers WHERE sequence=1", [])?;
        assert!(ledger.lookup_witness("one", &parent, &batch).is_err());
        c.execute("INSERT INTO window_witness_markers VALUES (1)", [])?;
        let mut bad_receipt = receipt.clone();
        bad_receipt.head.state_root = "different successor".into();
        c.execute(
            "UPDATE windows SET receipt=? WHERE sequence=1",
            [bcs::to_bytes(&bad_receipt)?],
        )?;
        assert!(ledger.lookup_witness("one", &parent, &batch).is_err());
        bad_receipt.head.sequence = 2;
        c.execute(
            "UPDATE windows SET receipt=? WHERE sequence=1",
            [bcs::to_bytes(&bad_receipt)?],
        )?;
        assert!(ledger.lookup_witness("one", &parent, &batch).is_err());
        c.execute(
            "UPDATE windows SET receipt=? WHERE sequence=1",
            [bcs::to_bytes(&receipt)?],
        )?;
        c.execute(
            "UPDATE window_witnesses SET witness=? WHERE sequence=1",
            [b"bad".as_slice()],
        )?;
        assert!(ledger.lookup_witness("one", &parent, &batch).is_err());
        c.execute("DELETE FROM window_witnesses WHERE sequence=1", [])?;
        assert!(ledger.lookup_witness("one", &parent, &batch).is_err());
        c.execute("DELETE FROM window_witness_markers WHERE sequence=1", [])?;
        assert_eq!(
            ledger.lookup_witness("one", &parent, &batch)?,
            WitnessLookup::Unavailable
        );
        assert!(ledger.lookup_witness("one", &parent, b"other").is_err());
        Ok(())
    }
}
