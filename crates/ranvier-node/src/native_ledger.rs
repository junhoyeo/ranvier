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

/// Execute one batch the way this anchor's profile admits it. The anchor
/// domain is the profile choice for the coordinator, miner and validator: a
/// `chain184_wallet::ledger_domain` anchor runs the chain-184 wallet admission
/// for the instance it names, any other domain runs the existing native path
/// with the existing domain check.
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
            p == build_id(&self.anchor.domain)?
                && a == bcs::to_bytes(&self.anchor)?,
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
        let out = match chain184_wallet::ledger_instance(&self.anchor.domain)? {
            Some(instance) => chain184_wallet::execute_native(
                snapshot.parent.bytes(),
                batch,
                &instance,
                mode,
                workers,
            )?,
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
        Ok(Prepared {
            anchor: self.anchor.clone(),
            receipt,
            batch: batch.into(),
            changes: out.changes,
            execution_us: out.execution_us,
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
            "INSERT INTO windows VALUES (?,?,?,?,?)",
            params![
                receipt.head.sequence,
                receipt.key,
                receipt.batch_digest,
                prepared.batch,
                bcs::to_bytes(&receipt)?
            ],
        )?;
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
    let row: Option<(Vec<u8>, Vec<u8>)> = c
        .query_row(
            "SELECT batch,receipt FROM windows WHERE request_key=? OR batch_digest=? LIMIT 1",
            params![key, digest],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((original, bytes)) = row {
        let receipt: Receipt = bcs::from_bytes(&bytes)?;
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
