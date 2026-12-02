#![cfg(feature = "aptos-backend")]
//! Run with RANVIER_TEST_LEDGER_FIXTURES pointing at a real vault_smoke export.
use anyhow::{ensure, Context, Result};
use ranvier_core::Mode;
use ranvier_node::native_ledger::{Anchor, Head, Ledger};
use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
    time::Instant,
};
use tempfile::tempdir;

fn read(dir: &Path, name: &str) -> Result<Vec<u8>> {
    Ok(fs::read(dir.join(name))?)
}
fn head(dir: &Path, name: &str) -> Result<Head> {
    Ok(serde_json::from_slice(&read(dir, name)?)?)
}

// This is the real writer process, paused by the test harness at API boundaries.
// EOF prevents an abandoned child from ever committing its prepared work.
fn writer(db: &Path, dir: &Path, anchor: &Anchor) -> Result<()> {
    let l = Ledger::open(db, anchor)?;
    let item = env::var("RANVIER_TEST_WINDOW")?;
    let expected = head(
        dir,
        if item == "a" {
            "genesis-head.json"
        } else {
            "a-head.json"
        },
    )?;
    let prepared = l.prepare(
        &item,
        &expected,
        &read(dir, &format!("{item}.bcs"))?,
        Mode::ParallelOnly,
        2,
    )?;
    println!("WRITER:prepared");
    std::io::stdout().flush()?;
    let mut go = [0u8];
    std::io::stdin().read_exact(&mut go)?;
    match l.commit(prepared) {
        Ok(_) => {
            println!("WRITER:committed");
            std::io::stdout().flush()?;
            let _ = std::io::stdin().read(&mut go)?;
        }
        Err(e) if e.to_string().contains("stale native parent") => println!("WRITER:stale"),
        Err(e) => return Err(e),
    }
    Ok(())
}

struct Writer(Child, BufReader<ChildStdout>);
impl Writer {
    fn start(db: &Path, window: &str) -> Result<Self> {
        let mut c = Command::new(env::current_exe()?)
            .args([
                "--ignored",
                "--exact",
                "real_native_ledger_lifecycle",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("RANVIER_TEST_WRITER_DB", db)
            .env("RANVIER_TEST_WINDOW", window)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let out = BufReader::new(c.stdout.take().context("missing stdout")?);
        let mut writer = Self(c, out);
        ensure!(writer.phase()? == "prepared", "writer did not prepare");
        Ok(writer)
    }
    fn phase(&mut self) -> Result<String> {
        let mut line = String::new();
        loop {
            line.clear();
            ensure!(
                self.1.read_line(&mut line)? > 0,
                "writer exited before reporting expected phase"
            );
            if let Some((_, p)) = line.split_once("WRITER:") {
                return Ok(p.trim().into());
            }
        }
    }
    fn commit(&mut self) -> Result<()> {
        self.0.stdin.as_mut().unwrap().write_all(b"c")?;
        Ok(())
    }
    fn kill(&mut self) -> Result<()> {
        self.0.kill()?;
        self.0.wait()?;
        Ok(())
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "requires a real, locally compiled payment_vault / agent_pay export; see NATIVE_LEDGER.md"]
fn real_native_ledger_lifecycle() -> Result<()> {
    let dir = PathBuf::from(
        env::var_os("RANVIER_TEST_LEDGER_FIXTURES")
            .context("supply the real vault_smoke --export directory")?,
    );
    let anchor: Anchor = serde_json::from_slice(&read(&dir, "anchor.json")?)?;
    if let Some(db) = env::var_os("RANVIER_TEST_WRITER_DB") {
        return writer(Path::new(&db), &dir, &anchor);
    }
    let temp = tempdir()?;
    let db = temp.path().join("ledger.sqlite");
    let original = read(&dir, "parent.bcs")?;
    let l = Ledger::initialize(&db, &anchor, &original)?;
    let g = head(&dir, "genesis-head.json")?;
    let a = head(&dir, "a-head.json")?;
    let b = head(&dir, "b-head.json")?;
    assert_eq!(l.snapshot()?, (g.clone(), original.clone()));
    assert!(Ledger::initialize(&db, &anchor, &original).is_err());
    let mut wrong = anchor.clone();
    wrong.domain.push('!');
    assert!(Ledger::open(&db, &wrong).is_err());
    // Identical state roots alone do not authorize reuse across domains.
    let other = Ledger::initialize(&temp.path().join("other.sqlite"), &wrong, &original)?;
    let pinned = l.pinned_snapshot()?;
    assert_eq!(pinned.head(), &g);
    assert_eq!(pinned.bytes(), &original);
    assert!(other
        .prepare_from_snapshot(
            "a",
            &g,
            pinned,
            &read(&dir, "a.bcs")?,
            Mode::SequentialOnly,
            1
        )
        .is_err());
    let a_batch = read(&dir, "a.bcs")?;
    let b_batch = read(&dir, "b.bcs")?;

    // Kill after real execution but before durable publication. Reopening must
    // observe neither a response nor a head/state change.
    let mut before_commit = Writer::start(&db, "a")?;
    before_commit.kill()?;
    let l = Ledger::open(&db, &anchor)?;
    assert!(l.lookup("a", &g, &a_batch)?.is_none());
    assert_eq!(l.snapshot()?, (g.clone(), original.clone()));

    // Abort the *last* SQLite statement after native writes and window insert.
    // SQLite must roll all three back as one transaction. No mock backend.
    let sqlite = rusqlite::Connection::open(&db)?;
    sqlite.execute_batch("CREATE TRIGGER reject_test_head BEFORE UPDATE OF head ON ledger BEGIN SELECT RAISE(ABORT,'test head write failure'); END")?;
    let failed = l.prepare("a", &g, &a_batch, Mode::SequentialOnly, 1)?;
    assert!(l
        .commit(failed)
        .unwrap_err()
        .to_string()
        .contains("test head write failure"));
    assert_eq!(l.snapshot()?, (g.clone(), original.clone()));
    assert!(l.lookup("a", &g, &a_batch)?.is_none());
    sqlite.execute_batch("DROP TRIGGER reject_test_head")?;
    drop(sqlite);

    // Kill after SQLite commit but before the client receives a receipt. The
    // next process can recover the exact original native bytes by key.
    let mut after_commit = Writer::start(&db, "a")?;
    after_commit.commit()?;
    assert_eq!(after_commit.phase()?, "committed");
    after_commit.kill()?;
    let l = Ledger::open(&db, &anchor)?;
    let ar = l.lookup("a", &g, &a_batch)?.unwrap();
    assert_eq!(ar.head, a);
    assert_eq!(ar.outputs_bcs, read(&dir, "a.out.bcs")?);
    assert!(l.lookup("other", &g, &a_batch).is_err());
    assert!(l.lookup("a", &a, &a_batch).is_err());
    assert!(l.lookup("a", &g, &b_batch).is_err());

    // Both OS processes finish execution against the same parent before
    // either can commit. Commit B first to compare to our serial oracle.
    let mut first = Writer::start(&db, "b")?;
    let mut contender = Writer::start(&db, "b-alt")?;
    let start = Instant::now();
    first.commit()?;
    assert_eq!(first.phase()?, "committed");
    contender.commit()?;
    assert_eq!(contender.phase()?, "stale");
    first.kill()?;
    let l = Ledger::open(&db, &anchor)?;
    let br = l.lookup("b", &a, &b_batch)?.unwrap();
    assert_eq!(br.head, b);
    assert_eq!(br.outputs_bcs, read(&dir, "b.out.bcs")?);
    assert_eq!(l.lookup("a", &g, &a_batch)?.unwrap(), ar);
    assert!(l.lookup("b-alt", &a, &read(&dir, "b-alt.bcs")?)?.is_none());
    assert_eq!(l.snapshot()?, (b.clone(), read(&dir, "final.bcs")?));
    let dbcon = rusqlite::Connection::open(&db)?;
    assert_eq!(
        dbcon.query_row("SELECT count(*) FROM windows", [], |r| r.get::<_, usize>(0))?,
        2
    );
    let discard = l.prepare(
        "discard",
        &b,
        &read(&dir, "discard.bcs")?,
        Mode::BothComparison,
        2,
    )?;
    let c = l.commit(discard)?.head;
    assert_eq!(c.sequence, b.sequence + 1);
    assert_eq!(c.version, b.version);
    assert_eq!(c.state_root, b.state_root);
    assert_eq!(l.snapshot()?.1, read(&dir, "final.bcs")?);
    assert!(l
        .prepare(
            "stale",
            &b,
            &read(&dir, "discard.bcs")?,
            Mode::SequentialOnly,
            1
        )
        .is_err());
    println!("A and B match uninterrupted native outputs and complete state; sequence={}, version={}, root={}, commit+reread verification {} ms",b.sequence,b.version,b.state_root,start.elapsed().as_millis());
    Ok(())
}
