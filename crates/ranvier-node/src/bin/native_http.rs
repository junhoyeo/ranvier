//! Local native execution services. Each process loads exactly one private key.
#[path = "../native_http/auth.rs"]
mod auth;

use anyhow::{anyhow, bail, ensure, Context, Result};
use auth::Purpose;
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use ranvier_aptos_executor::{wire, APTOS_PIN};
use ranvier_core::{
    sha256::{hex, hex_decode, sha256},
    Mode,
};
use ranvier_node::native_ledger::{Anchor, Head, Ledger, PinnedSnapshot, Receipt};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};

const MAX_MESSAGE: usize = 64 * 1024 * 1024;
const HEADER: &str = "x-ranvier-native-signature";

#[derive(Deserialize)]
struct Peer {
    address: SocketAddr,
    public_key: String,
}
#[derive(Deserialize)]
struct Config {
    anchor: Anchor,
    coordinator: Peer,
    miner: Peer,
    validator: Peer,
    client_key: String,
    workers: usize,
}
impl Peer {
    fn key(&self) -> Result<VerifyingKey> {
        public(&self.public_key)
    }
}
fn public(s: &str) -> Result<VerifyingKey> {
    let b = hex_decode(s).map_err(|e| anyhow!(e))?;
    Ok(VerifyingKey::from_bytes(
        &b.try_into()
            .map_err(|_| anyhow!("expected 32-byte public key"))?,
    )?)
}
impl Config {
    fn load(p: &str) -> Result<Self> {
        let c: Self = serde_json::from_slice(&fs::read(p)?)?;
        for p in [&c.coordinator, &c.miner, &c.validator] {
            ensure!(
                p.address.ip().is_loopback(),
                "plaintext native HTTP requires a loopback address"
            );
        }
        let keys = [
            c.coordinator.key()?,
            c.miner.key()?,
            c.validator.key()?,
            public(&c.client_key)?,
        ];
        ensure!(
            keys.iter()
                .map(|k| k.to_bytes())
                .collect::<HashSet<_>>()
                .len()
                == 4,
            "service and submitter public keys must be distinct"
        );
        ensure!(
            (2..=std::thread::available_parallelism()?.get()).contains(&c.workers),
            "invalid Block-STM worker count"
        );
        Ok(c)
    }
    fn domain(&self) -> Result<[u8; 32]> {
        Ok(sha256(&bcs::to_bytes(&(APTOS_PIN, &self.anchor))?))
    }
}
#[derive(Serialize, Deserialize)]
struct Submit {
    key: String,
    parent: Head,
    batch: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
struct Work<S = Submit, P = Vec<u8>> {
    submission: S,
    snapshot: P,
}
#[derive(Serialize, Deserialize, PartialEq)]
struct Evidence {
    batch_digest: String,
    final_root: String,
    outputs_digest: String,
    outputs_bcs: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
struct Timed<T> {
    issued: u64,
    data: T,
}
#[derive(Serialize, Deserialize)]
struct Answer<T> {
    request: [u8; 32],
    data: T,
}
fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn fresh(issued: u64) -> Result<()> {
    ensure!(now()?.abs_diff(issued) <= 90, "native request expired");
    Ok(())
}
fn signature(headers: &HeaderMap) -> Result<Vec<u8>> {
    hex_decode(
        headers
            .get(HEADER)
            .context("missing native signature")?
            .to_str()?,
    )
    .map_err(|e| anyhow!(e))
}
fn check(
    signer: &VerifyingKey,
    recipient: &SigningKey,
    purpose: Purpose,
    domain: &[u8; 32],
    h: &HeaderMap,
    b: &[u8],
) -> Result<()> {
    Ok(auth::verify(
        signer,
        purpose,
        domain,
        &recipient.verifying_key(),
        b,
        &signature(h)?,
    )?)
}
async fn timed<F: std::future::Future>(f: F) -> (F::Output, u128) {
    let start = Instant::now();
    let result = f.await;
    (result, start.elapsed().as_micros())
}

async fn call<T: serde::de::DeserializeOwned>(
    local: &SigningKey,
    peer: &Peer,
    domain: &[u8; 32],
    purpose: Purpose,
    answer: Purpose,
    body: Bytes,
) -> Result<T> {
    ensure!(body.len() <= MAX_MESSAGE, "native request too large");
    let sk = peer.key()?;
    let sig = auth::sign(local, purpose, domain, &sk, &body);
    let digest = sha256(&body);
    let exchange = async {
        let stream = TcpStream::connect(peer.address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let req = hyper::Request::post("/v1/native")
            .header("host", peer.address.to_string())
            .header(HEADER, hex(&sig))
            .body(Full::new(body))?;
        let response = sender.send_request(req).await?;
        let (parts, body) = response.into_parts();
        let received = to_bytes(Body::new(body), MAX_MESSAGE).await?;
        ensure!(
            parts.status == StatusCode::OK,
            "native peer {} returned {}: {}",
            peer.address,
            parts.status,
            String::from_utf8_lossy(&received[..received.len().min(500)])
        );
        check(&sk, local, answer, domain, &parts.headers, &received)?;
        let a: Answer<T> = bcs::from_bytes(&received)?;
        ensure!(
            a.request == digest,
            "native response is for another request"
        );
        Ok(a.data)
    };
    tokio::time::timeout(Duration::from_secs(90), exchange).await?
}

#[derive(Debug)]
enum ServiceFailure {
    ParentUnavailable,
    PeersUnavailable,
    StaleParent,
}
impl std::fmt::Display for ServiceFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ParentUnavailable => "authenticated native parent unavailable",
            Self::PeersUnavailable => "native execution peers unavailable or rejected work",
            Self::StaleParent => "fixed parent is not the canonical head",
        })
    }
}
impl std::error::Error for ServiceFailure {}

#[derive(Clone, Copy)]
enum Role {
    Coordinator,
    Miner,
    Validator,
}
struct DispatchTimings {
    lookup_us: u128,
    snapshot_us: u128,
}

enum Dispatch {
    Committed(Receipt),
    Work(Submit, PinnedSnapshot, Bytes, DispatchTimings),
}

struct Service {
    config: Config,
    role: Role,
    key: SigningKey,
    domain: [u8; 32],
    database: Option<PathBuf>,
    timings: bool,
    slots: Arc<Semaphore>,
}
impl Service {
    fn ledger(&self) -> Result<Ledger> {
        Ledger::open(
            self.database.as_deref().context("role has no ledger")?,
            &self.config.anchor,
        )
    }
    fn identities(&self) -> Result<(VerifyingKey, Purpose, Purpose)> {
        Ok(match self.role {
            Role::Coordinator => (
                public(&self.config.client_key)?,
                Purpose::Submit,
                Purpose::Committed,
            ),
            Role::Miner => (
                self.config.coordinator.key()?,
                Purpose::Mine,
                Purpose::MinerReceipt,
            ),
            Role::Validator => (
                self.config.coordinator.key()?,
                Purpose::Validate,
                Purpose::ValidatorReceipt,
            ),
        })
    }
    async fn handle(
        self: Arc<Self>,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<Response, (StatusCode, String)> {
        let error = |e: anyhow::Error| {
            let status = match e.downcast_ref::<ServiceFailure>() {
                Some(ServiceFailure::StaleParent) => StatusCode::CONFLICT,
                Some(_) => StatusCode::SERVICE_UNAVAILABLE,
                None => StatusCode::UNPROCESSABLE_ENTITY,
            };
            (status, format!("{e:#}"))
        };
        let (caller, purpose, answer) = self.identities().map_err(error)?;
        check(&caller, &self.key, purpose, &self.domain, &headers, &body)
            .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid native signature".into()))?;
        let request = sha256(&body);
        let response = match self.role {
            Role::Coordinator => {
                let submission: Timed<Submit> =
                    bcs::from_bytes(&body).map_err(|e| error(e.into()))?;
                fresh(submission.issued).map_err(error)?;
                let receipt = self.submit(submission.data).await.map_err(error)?;
                bcs::to_bytes(&Answer {
                    request,
                    data: receipt,
                })
            }
            _ => {
                let work: Timed<Work> = bcs::from_bytes(&body).map_err(|e| error(e.into()))?;
                fresh(work.issued).map_err(error)?;
                let w = work.data;
                let c = self.clone();
                let output = tokio::task::spawn_blocking(move || -> Result<Evidence> {
                    let (mode, threads) = match c.role {
                        Role::Miner => (Mode::ParallelOnly, c.config.workers),
                        Role::Validator => (Mode::SequentialOnly, 1),
                        _ => unreachable!(),
                    };
                    ensure!(
                        w.submission.parent.epoch == c.config.anchor.epoch,
                        "ledger epoch mismatch"
                    );
                    let out =
                        wire::execute_native(&w.snapshot, &w.submission.batch, mode, threads)?;
                    ranvier_aptos_executor::profile::validate_ledger_domain(
                        &c.config.anchor.domain, out.test_tao.as_ref(),
                    )?;
                    ensure!(
                        out.parent_version == w.submission.parent.version
                            && out.parent_root == w.submission.parent.state_root
                            && out.chain_id == c.config.anchor.chain_id,
                        "VM input did not match signed parent"
                    );
                    Ok(Evidence {
                        batch_digest: out.batch_digest,
                        final_root: out.final_root,
                        outputs_digest: out.outputs_digest,
                        outputs_bcs: out.outputs_bcs,
                    })
                })
                .await
                .map_err(|e| error(e.into()))?
                .map_err(error)?;
                bcs::to_bytes(&Answer {
                    request,
                    data: output,
                })
            }
        }
        .map_err(|e| error(e.into()))?;
        if response.len() > MAX_MESSAGE {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "native response too large".into(),
            ));
        }
        let sig = auth::sign(&self.key, answer, &self.domain, &caller, &response);
        Ok((
            [
                (HEADER, hex(&sig)),
                ("content-type", "application/octet-stream".into()),
            ],
            response,
        )
            .into_response())
    }
    fn dispatch(&self, submission: Submit) -> Result<Dispatch> {
        ensure!(
            !submission.key.is_empty() && submission.key.len() <= 128,
            "native request key must be 1 to 128 bytes"
        );
        ensure!(
            submission.batch.len() <= 4 * 1024 * 1024,
            "native batch exceeds 4 MiB"
        );
        let started = Instant::now();
        let db = self.ledger()?;
        if let Some(r) = db.lookup(&submission.key, &submission.parent, &submission.batch)? {
            return Ok(Dispatch::Committed(r));
        }
        let lookup_us = started.elapsed().as_micros();
        let t = Instant::now();
        let snapshot = db
            .pinned_snapshot()
            .context(ServiceFailure::ParentUnavailable)?;
        ensure!(
            snapshot.head() == &submission.parent,
            ServiceFailure::StaleParent
        );
        let snapshot_us = t.elapsed().as_micros();
        let work = Work {
            submission: &submission,
            snapshot: snapshot.bytes(),
        };
        let request = Bytes::from(bcs::to_bytes(&Timed {
            issued: now()?,
            data: &work,
        })?);
        Ok(Dispatch::Work(
            submission,
            snapshot,
            request,
            DispatchTimings {
                lookup_us,
                snapshot_us,
            },
        ))
    }
    async fn submit(self: &Arc<Self>, submission: Submit) -> Result<Receipt> {
        let started = Instant::now();
        let coordinator = self.clone();
        // Snapshot reconstruction and BCS encoding can take substantially longer than HTTP I/O.
        let (
            submission,
            snapshot,
            request,
            DispatchTimings {
                lookup_us,
                snapshot_us,
            },
        ) = match tokio::task::spawn_blocking(move || coordinator.dispatch(submission)).await?? {
            Dispatch::Committed(receipt) => return Ok(receipt),
            Dispatch::Work(s, parent, body, timings) => (s, parent, body, timings),
        };
        let snapshot_bytes = snapshot.bytes().len();
        let work_bytes = request.len();
        let c = self.clone();
        // This task only prepares a transition from the authenticated immutable
        // parent. It cannot advance the head while the peers are still executing.
        let local = tokio::task::spawn_blocking(move || -> Result<_> {
            let start = Instant::now();
            let db = c.ledger()?;
            let prepared = db.prepare_from_snapshot(
                &submission.key,
                &submission.parent,
                snapshot,
                &submission.batch,
                Mode::SequentialOnly,
                1,
            )?;
            Ok((db, prepared, start.elapsed().as_micros()))
        });
        let peers_start = Instant::now();
        let ((miner, miner_rtt_us), (validator, validator_rtt_us)) = tokio::join!(
            timed(call::<Evidence>(
                &self.key,
                &self.config.miner,
                &self.domain,
                Purpose::Mine,
                Purpose::MinerReceipt,
                request.clone()
            )),
            timed(call::<Evidence>(
                &self.key,
                &self.config.validator,
                &self.domain,
                Purpose::Validate,
                Purpose::ValidatorReceipt,
                request
            ))
        );
        let peers_wall_us = peers_start.elapsed().as_micros();
        // Join the local task even if a peer failed. Do not release this request's
        // admission slot while its blocking VM execution is still running.
        let local = local.await?;
        if self.timings && (miner.is_err() || validator.is_err()) {
            if let Ok((_, prepared, prepare_us)) = &local {
                use std::io::Write;
                let record = serde_json::json!({
                    "kind": "native_uncommitted_prepare", "prepare_us": prepare_us,
                    "vm_us": prepared.execution_us, "peers_wall_us": peers_wall_us,
                });
                let _ = writeln!(std::io::stderr().lock(), "{record}");
            }
        }
        let miner = miner.context(ServiceFailure::PeersUnavailable)?;
        let validator = validator.context(ServiceFailure::PeersUnavailable)?;
        ensure!(
            miner == validator,
            "independent validator did not reproduce native result"
        );
        let (db, prepared, prepare_us) = local?;
        let c = self.clone();
        tokio::task::spawn_blocking(move || {
            let vm_us = prepared.execution_us;
            let r = prepared.receipt();
            ensure!(
                r.head.state_root == miner.final_root
                    && r.batch_digest == miner.batch_digest
                    && r.outputs_digest == miner.outputs_digest
                    && r.outputs_bcs == miner.outputs_bcs,
                "attested result differs from local transition"
            );
            ensure!(
                bcs::to_bytes(&Answer {
                    request: [0; 32],
                    data: r
                })?
                .len()
                    <= MAX_MESSAGE,
                "commit receipt exceeds HTTP limit"
            );
            let t = Instant::now();
            let receipt = db.commit(prepared)?;
            if c.timings {
                use std::io::Write;
                let record = serde_json::json!({
                    "kind": "native_commit_timings", "sequence": receipt.head.sequence,
                    "commit_us": t.elapsed().as_micros(), "submit_us": started.elapsed().as_micros(),
                    "snapshot_bytes": snapshot_bytes, "work_bytes": work_bytes, "lookup_us": lookup_us,
                    "snapshot_us": snapshot_us, "miner_rtt_us": miner_rtt_us, "validator_rtt_us": validator_rtt_us,
                    "peers_wall_us": peers_wall_us, "prepare_us": prepare_us, "vm_us": vm_us,
                });
                // Diagnostics cannot change the acknowledgement of a durable commit.
                let _ = writeln!(std::io::stderr().lock(), "{record}");
            }
            Ok(receipt)
        })
        .await?
    }
}

async fn receive(State(s): State<Arc<Service>>, req: Request) -> Response {
    // The spawned task owns the slot even if an HTTP caller disconnects while the VM runs.
    let Ok(slot) = s.slots.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "native role busy; retry the same request",
        )
            .into_response();
    };
    let (parts, body) = req.into_parts();
    if !parts.headers.contains_key(HEADER) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match tokio::time::timeout(Duration::from_secs(10), to_bytes(body, MAX_MESSAGE)).await {
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
        Ok(Err(_)) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid or oversized native body",
        )
            .into_response(),
        Ok(Ok(bytes)) => tokio::spawn(async move {
            let _slot = slot;
            s.handle(parts.headers, bytes).await.into_response()
        })
        .await
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    }
}

fn secret(path: &str) -> Result<SigningKey> {
    let bytes = fs::read(path)?;
    Ok(SigningKey::from_bytes(&bytes.try_into().map_err(|_| {
        anyhow!("expected a 32-byte native role key file")
    })?))
}
fn generate(path: &str) -> Result<()> {
    use std::{fs::OpenOptions, io::Write};
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    file.write_all(&key.to_bytes())?;
    file.sync_all()?;
    println!("{}", hex(key.verifying_key().as_bytes()));
    Ok(())
}
async fn serve(
    cfg: Config,
    role: Role,
    key: SigningKey,
    db: Option<PathBuf>,
    timings: bool,
) -> Result<()> {
    let peer = match role {
        Role::Miner => &cfg.miner,
        Role::Validator => &cfg.validator,
        Role::Coordinator => &cfg.coordinator,
    };
    ensure!(
        peer.key()? == key.verifying_key(),
        "key does not belong to configured service"
    );
    let address = peer.address;
    let service = Service {
        domain: cfg.domain()?,
        config: cfg,
        key,
        role,
        database: db,
        timings,
        slots: Arc::new(Semaphore::new(1)),
    };
    if matches!(role, Role::Coordinator) {
        service.ledger()?;
    }
    let app = Router::new()
        .route("/v1/native", post(receive))
        .with_state(Arc::new(service));
    let listener = TcpListener::bind(address).await?;
    println!("listening {}", listener.local_addr()?);
    Ok(axum::serve(listener, app).await?)
}
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["keygen", path] => generate(path),
        ["serve", "coordinator", config, key, db, opts @ ..] if opts.is_empty() || *opts == ["--timings"] => {
            serve(Config::load(config)?, Role::Coordinator, secret(key)?, Some(PathBuf::from(db)), !opts.is_empty()).await
        }
        ["serve", "miner", config, key] => {
            serve(Config::load(config)?, Role::Miner, secret(key)?, None, false).await
        }
        ["serve", "validator", config, key] => {
            serve(Config::load(config)?, Role::Validator, secret(key)?, None, false).await
        }
        ["submit", config, key, request_key, expected_head, batch] => {
            let cfg = Config::load(config)?;
            let key = secret(key)?;
            ensure!(key.verifying_key() == public(&cfg.client_key)?, "key is not the submitter identity");
            let submission = Submit {
                key: request_key.to_string(),
                parent: serde_json::from_slice(&fs::read(expected_head)?)?,
                batch: fs::read(batch)?,
            };
            let body = Bytes::from(bcs::to_bytes(&Timed { issued: now()?, data: submission })?);
            let receipt: Receipt = call(&key, &cfg.coordinator, &cfg.domain()?, Purpose::Submit, Purpose::Committed, body).await?;
            println!("{}", serde_json::to_string(&receipt)?);
            Ok(())
        }
        _ => bail!(concat!(
            "usage: ranvier-native-http keygen FILE | serve coordinator CONFIG KEY DB [--timings] | ",
            "serve miner|validator CONFIG KEY | submit CONFIG CLIENT_KEY REQUEST_KEY HEAD.json BATCH.bcs"
        )),
    }
}
