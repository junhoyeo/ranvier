#![cfg(feature = "aptos-backend")]
//! A wallet-signed EIP-712 TaoCoin transfer through the node's native flow:
//! submitter -> coordinator -> miner and validator -> SQLite ledger.
//!
//! Inputs are the committed files under
//! `ranvier-aptos-executor/fixtures/chain184-ethereum-wallet/`. The expected
//! outputs and heads in `node-flow/` were computed by direct admission in
//! `ranvier-aptos-executor/tests/chain184_wallet.rs`, which also checks that
//! the committed files are current. Local experiment: no proof, no L1.
use anyhow::{ensure, Context, Result};
use ranvier_aptos_executor::{wire, StateSnapshot};
use ranvier_core::Mode;
use ranvier_node::native_ledger::{
    execute_for_anchor, execute_for_head, Anchor, Head, Ledger, NativeExecutionWitnessV1, Receipt,
    WitnessLookup,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
};
use tempfile::tempdir;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../ranvier-aptos-executor/fixtures/chain184-ethereum-wallet"
);

#[derive(Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

#[derive(Deserialize)]
struct Flow {
    anchor: Anchor,
    genesis_head: Head,
    a_head: Head,
    b_head: Head,
}

struct Fixture {
    flow: Flow,
    /// Profile genesis plus the three funding deposits, at version 3.
    parent: Vec<u8>,
}

fn file(name: &str) -> Result<Vec<u8>> {
    fs::read(Path::new(FIXTURE).join("node-flow").join(name)).with_context(|| name.to_string())
}

fn fixture() -> Result<Fixture> {
    let flow: Flow = serde_json::from_slice(&file("flow.json")?)?;
    let genesis: Parent = bcs::from_bytes(&fs::read(Path::new(FIXTURE).join("genesis.bcs"))?)?;
    ensure!(genesis.version == 0, "unexpected genesis version");
    let mut values = genesis.values;
    let funding: BTreeMap<Vec<u8>, Option<Vec<u8>>> = bcs::from_bytes(&file("funding.bcs")?)?;
    for (key, value) in funding {
        let value = value.context("a funding deposit deleted a key")?;
        values.insert(bcs::from_bytes(&key)?, bcs::from_bytes(&value)?);
    }
    let parent = wire::encode_parent(flow.anchor.genesis_version, values)?;
    Ok(Fixture { flow, parent })
}

/// What the coordinator requires of the two workers before it commits:
/// `Evidence` equality in `bin/native_http.rs`.
fn evidence(out: &wire::NativeOutput) -> (&str, &str, &str, &[u8]) {
    (
        &out.batch_digest,
        &out.final_root,
        &out.outputs_digest,
        &out.outputs_bcs,
    )
}

#[test]
fn miner_and_validator_agree_and_the_ledger_commits_a_wallet_transfer() -> Result<()> {
    let Fixture { flow, parent } = fixture()?;
    let temp = tempdir()?;
    let db = temp.path().join("ledger.sqlite");
    let ledger = Ledger::initialize(&db, &flow.anchor, &parent)?;
    assert_eq!(ledger.head()?, flow.genesis_head);
    let a = file("a.bcs")?;

    // The same calls, modes and worker counts the miner and validator roles make.
    let snapshot = ledger.pinned_snapshot()?;
    let miner = execute_for_head(
        &flow.anchor,
        &flow.genesis_head,
        snapshot.bytes(),
        &a,
        Mode::ParallelOnly,
        2,
    )?;
    let validator = execute_for_head(
        &flow.anchor,
        &flow.genesis_head,
        snapshot.bytes(),
        &a,
        Mode::SequentialOnly,
        1,
    )?;
    assert!(evidence(&miner) == evidence(&validator));
    assert!(miner.outputs_bcs == file("a.out.bcs")?);
    // A is a valid batch, but the next recorded head is not its parent.
    assert!(execute_for_head(
        &flow.anchor,
        &flow.a_head,
        snapshot.bytes(),
        &a,
        Mode::SequentialOnly,
        1,
    )
    .is_err());

    // The coordinator's own transition from the same snapshot, then the
    // comparison it makes against the attested result, then the commit.
    let prepared = ledger.prepare_from_snapshot(
        "wallet-a",
        &flow.genesis_head,
        snapshot,
        &a,
        Mode::SequentialOnly,
        1,
    )?;
    let local = prepared.receipt();
    assert!(
        local.head.state_root == miner.final_root
            && local.batch_digest == miner.batch_digest
            && local.outputs_digest == miner.outputs_digest
            && local.outputs_bcs == miner.outputs_bcs
    );
    let receipt = ledger.commit(prepared)?;
    assert_eq!(receipt.head, flow.a_head);
    assert_eq!(ledger.head()?, flow.a_head);

    // Reopen: the committed state is the parent of the wallet's next transfer.
    let ledger = Ledger::open(&db, &flow.anchor)?;
    let b = file("b.bcs")?;
    let prepared = ledger.prepare("wallet-b", &flow.a_head, &b, Mode::ParallelOnly, 2)?;
    assert!(prepared.receipt().outputs_bcs == file("b.out.bcs")?);
    assert_eq!(ledger.commit(prepared)?.head, flow.b_head);
    // An exact retry of A returns its original receipt after the head moved.
    assert_eq!(
        ledger.lookup("wallet-a", &flow.genesis_head, &a)?,
        Some(receipt.clone())
    );
    let WitnessLookup::Captured(captured) =
        ledger.lookup_witness("wallet-a", &flow.genesis_head, &a)?
    else {
        panic!("normal native execution must retain canonical witness");
    };
    let witness = NativeExecutionWitnessV1::decode(&captured.bytes)?;
    assert_eq!(witness.parent_bcs, parent);
    assert_eq!(witness.batch_bcs, a);
    assert_eq!(witness.outputs_bcs, receipt.outputs_bcs);
    assert_eq!(captured.parent_version, flow.genesis_head.version);
    assert_eq!(captured.parent_root, flow.genesis_head.state_root);
    assert_eq!(captured.batch_digest, receipt.batch_digest);
    let tampered = NativeExecutionWitnessV1::decode(&captured.bytes)?;
    let mut tampered = bcs::to_bytes(&tampered)?;
    *tampered.last_mut().unwrap() ^= 1;
    rusqlite::Connection::open(&db)?.execute(
        "UPDATE window_witnesses SET witness=? WHERE sequence=1",
        [tampered],
    )?;
    assert!(ledger
        .lookup_witness("wallet-a", &flow.genesis_head, &a)
        .is_err());
    let witness_tables: u64 = rusqlite::Connection::open(&db)?.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE name IN ('window_witnesses','window_witness_markers')",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(witness_tables, 2);
    // Replaying A on the new head is refused before execution and by admission.
    assert!(ledger
        .prepare("replay", &flow.b_head, &a, Mode::SequentialOnly, 1)
        .is_err());
    Ok(())
}

#[test]
fn wallet_ledger_refuses_other_profiles_and_bad_signatures() -> Result<()> {
    let Fixture { flow, parent } = fixture()?;
    let temp = tempdir()?;
    let a = file("a.bcs")?;

    // The wallet parent under a legacy or test-TaoCoin domain is not a ledger.
    for domain in [
        "ranvier-local-ledger-v1",
        "ranvier/test-taocoin/v1/unpinned",
    ] {
        let mut anchor = flow.anchor.clone();
        anchor.domain = domain.into();
        assert!(Ledger::initialize(&temp.path().join("other.sqlite"), &anchor, &parent).is_err());
        assert!(execute_for_anchor(&anchor, &parent, &a, Mode::SequentialOnly, 1).is_err());
    }
    // Another instance in the anchor domain, and a malformed one.
    let mut other = flow.anchor.clone();
    let flipped = if other.domain.ends_with('0') {
        "1"
    } else {
        "0"
    };
    other
        .domain
        .replace_range(other.domain.len() - 1.., flipped);
    assert!(Ledger::initialize(&temp.path().join("instance.sqlite"), &other, &parent).is_err());
    let mut short = flow.anchor.clone();
    short.domain.truncate(short.domain.len() - 2);
    assert!(Ledger::initialize(&temp.path().join("short.sqlite"), &short, &parent).is_err());

    let db = temp.path().join("ledger.sqlite");
    let ledger = Ledger::initialize(&db, &flow.anchor, &parent)?;
    // A ledger opened under another domain does not reuse this database.
    assert!(Ledger::open(&db, &other).is_err());
    // A transfer signed by another key: the Move authenticator discards it and
    // the batch fails, in both roles and in the coordinator's own transition.
    let stolen = file("stolen.bcs")?;
    for (mode, workers) in [(Mode::ParallelOnly, 2), (Mode::SequentialOnly, 1)] {
        assert!(execute_for_anchor(&flow.anchor, &parent, &stolen, mode, workers).is_err());
    }
    assert!(ledger
        .prepare(
            "stolen",
            &flow.genesis_head,
            &stolen,
            Mode::SequentialOnly,
            1
        )
        .is_err());
    // The wallet batch relabeled as either existing profile.
    for tag in [b"RVABAT01", b"RVRBAT01"] {
        let mut relabeled = a.clone();
        relabeled[..8].copy_from_slice(tag);
        assert!(ledger
            .prepare(
                "relabeled",
                &flow.genesis_head,
                &relabeled,
                Mode::SequentialOnly,
                1
            )
            .is_err());
    }
    assert_eq!(ledger.head()?, flow.genesis_head);
    assert_eq!(ledger.snapshot()?.1, parent);
    Ok(())
}

// ---- The three real processes over loopback HTTP ---------------------------

struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run(binary: &str, args: &[&Path]) -> Result<Output> {
    Ok(Command::new(binary).args(args).output()?)
}

fn serve(role: &str, config: &Path, key: &Path, db: Option<&Path>) -> Result<Service> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ranvier-native-http"));
    command.args(["serve", role]).arg(config).arg(key);
    if let Some(db) = db {
        command.arg(db);
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let stdout = child.stdout.take().context("no stdout")?;
    let service = Service(child);
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line)?;
    ensure!(
        line.starts_with("listening "),
        "{role} did not bind: {line:?}"
    );
    Ok(service)
}

#[test]
fn coordinator_miner_and_validator_processes_commit_a_wallet_transfer() -> Result<()> {
    let Fixture { flow, parent } = fixture()?;
    let temp = tempdir()?;
    let dir = temp.path();
    let http = env!("CARGO_BIN_EXE_ranvier-native-http");
    let admin = env!("CARGO_BIN_EXE_ranvier-native-ledger");
    let path = |name: &str| -> PathBuf { dir.join(name) };
    fs::write(path("parent.bcs"), &parent)?;
    fs::write(path("anchor.json"), serde_json::to_vec(&flow.anchor)?)?;
    for (name, head) in [
        ("genesis-head.json", &flow.genesis_head),
        ("a-head.json", &flow.a_head),
    ] {
        fs::write(path(name), serde_json::to_vec(head)?)?;
    }
    for name in ["a.bcs", "b.bcs", "stolen.bcs"] {
        fs::write(path(name), file(name)?)?;
    }

    let roles = ["coordinator", "miner", "validator"];
    let mut config = serde_json::json!({"anchor": flow.anchor, "workers": 2});
    for name in ["coordinator", "miner", "validator", "client"] {
        let out = run(http, &[Path::new("keygen"), &path(&format!("{name}.key"))])?;
        ensure!(out.status.success(), "keygen failed");
        let public = String::from_utf8(out.stdout)?.trim().to_string();
        if name == "client" {
            config["client_key"] = public.into();
        } else {
            // Ask the OS for a free loopback port; the service binds it next.
            let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
            config[name] =
                serde_json::json!({"address": format!("127.0.0.1:{port}"), "public_key": public});
        }
    }
    fs::write(path("config.json"), serde_json::to_vec(&config)?)?;

    let init = run(
        admin,
        &[
            Path::new("init"),
            &path("ledger.sqlite"),
            &path("anchor.json"),
            &path("parent.bcs"),
        ],
    )?;
    ensure!(
        init.status.success(),
        "init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Head>(&init.stdout)?,
        flow.genesis_head
    );

    let submit = |label: &str, head: &str, batch: &str| -> Result<Output> {
        run(
            http,
            &[
                Path::new("submit"),
                &path("config.json"),
                &path("client.key"),
                Path::new(label),
                &path(head),
                &path(batch),
            ],
        )
    };
    let head = || -> Result<Head> {
        let out = run(
            admin,
            &[
                Path::new("head"),
                &path("ledger.sqlite"),
                &path("anchor.json"),
            ],
        )?;
        ensure!(out.status.success(), "head failed");
        Ok(serde_json::from_slice(&out.stdout)?)
    };
    let services = roles
        .iter()
        .map(|role| {
            let db = path("ledger.sqlite");
            serve(
                role,
                &path("config.json"),
                &path(&format!("{role}.key")),
                (*role == "coordinator").then_some(db.as_path()),
            )
        })
        .collect::<Result<Vec<_>>>()?;

    // A transfer signed by another key is refused and commits nothing.
    let stolen = submit("stolen", "genesis-head.json", "stolen.bcs")?;
    assert!(!stolen.status.success());
    assert_eq!(head()?, flow.genesis_head);

    // The wallet transfer: both workers answer, the coordinator compares their
    // results with each other and with its own transition, then commits.
    let committed = submit("wallet-a", "genesis-head.json", "a.bcs")?;
    ensure!(
        committed.status.success(),
        "submit: {}",
        String::from_utf8_lossy(&committed.stderr)
    );
    let receipt: Receipt = serde_json::from_slice(&committed.stdout)?;
    assert_eq!(receipt.key, "wallet-a");
    assert_eq!(receipt.parent, flow.genesis_head);
    assert_eq!(receipt.head, flow.a_head);
    assert!(receipt.outputs_bcs == file("a.out.bcs")?);
    assert_eq!(receipt.batch_digest, wire::batch_digest(&file("a.bcs")?));
    assert_eq!(
        receipt.outputs_digest,
        wire::batch_digest(&receipt.outputs_bcs)
    );
    assert_eq!(head()?, flow.a_head);

    // The same signed transfer cannot be committed again on the new head.
    assert!(!submit("wallet-a-again", "a-head.json", "a.bcs")?
        .status
        .success());
    // The wallet's next sequence extends the committed head.
    let next = submit("wallet-b", "a-head.json", "b.bcs")?;
    ensure!(
        next.status.success(),
        "submit b: {}",
        String::from_utf8_lossy(&next.stderr)
    );
    let next: Receipt = serde_json::from_slice(&next.stdout)?;
    assert_eq!(next.head, flow.b_head);
    assert!(next.outputs_bcs == file("b.out.bcs")?);
    drop(services);

    // With every service stopped, the ledger on disk holds the committed head.
    assert_eq!(head()?, flow.b_head);
    let ledger = Ledger::open(&path("ledger.sqlite"), &flow.anchor)?;
    assert_eq!(
        ledger.lookup("wallet-a", &flow.genesis_head, &file("a.bcs")?)?,
        Some(receipt)
    );
    Ok(())
}
