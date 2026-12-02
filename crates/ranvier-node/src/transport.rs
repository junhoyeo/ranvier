//! Signed HTTP transport.
//!
//! The roles talk over plain HTTP with the attestation in headers, which is the
//! same shape the Bittensor v11 wallet model uses and the same shape the Python
//! reference layer already speaks:
//!
//! ```text
//! X-Ranvier-Hotkey        signer public key, hex
//! X-Ranvier-Scheme        ed25519 or sr25519
//! X-Ranvier-Input-Digest  manifest digest, hex
//! X-Ranvier-Output-Digest receipt commitment, hex
//! X-Ranvier-Signature     signature over (input_digest, output_digest)
//! ```
//!
//! Three properties are enforced on every exchange:
//!
//! * A header that disagrees with the body is a tamper failure. The server
//!   recomputes the manifest digest from the body before it executes anything, and
//!   the client recomputes the receipt digest before it trusts the answer.
//! * A retry is safe. The request key travels in a header, so the server can
//!   return the stored signed receipt instead of executing twice.
//! * A conflict is refused. Reusing a request key with a different manifest is a
//!   409, because silently returning an old receipt for new work would be worse
//!   than failing.
//!
//! When a caller hotkey is configured, the request itself is signed over
//! `(request_key, input_digest)` and the server only accepts callers it knows.

use crate::coordinator::{Coordinator, IdempotencyKey, TransactionSpec};
use crate::error::{Error, ErrorKind, Result};
use crate::keys::{fresh_nonce, request_message, verify_hotkey_signature, Hotkey};
use crate::miner::{Miner, SignedReceipt};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use ranvier_core::executor::Mode;
use ranvier_core::json::{self, Json};
use ranvier_core::models::InputManifest;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

pub const HEADER_HOTKEY: &str = "x-ranvier-hotkey";
pub const HEADER_SCHEME: &str = "x-ranvier-scheme";
pub const HEADER_INPUT: &str = "x-ranvier-input-digest";
pub const HEADER_OUTPUT: &str = "x-ranvier-output-digest";
pub const HEADER_SIGNATURE: &str = "x-ranvier-signature";
pub const HEADER_REQUEST_KEY: &str = "x-ranvier-request-key";
pub const HEADER_REPLAYED: &str = "x-ranvier-replayed";
pub const HEADER_CALLER: &str = "x-ranvier-caller";
pub const HEADER_CALLER_SCHEME: &str = "x-ranvier-caller-scheme";
pub const HEADER_REQUEST_SIGNATURE: &str = "x-ranvier-request-signature";
pub const HEADER_REQUEST_TIME: &str = "x-ranvier-request-time";
pub const HEADER_REQUEST_NONCE: &str = "x-ranvier-request-nonce";
/// How far a request timestamp may sit from the receiver clock.
pub const DEFAULT_FRESHNESS_SECONDS: i64 = 60;

fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn header_name(value: &str) -> HeaderName {
    HeaderName::from_bytes(value.as_bytes()).expect("a static header name is valid")
}

fn header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn error_response(error: &Error) -> Response {
    let mut map = BTreeMap::new();
    map.insert("error".to_string(), Json::Str(error.kind.as_str().to_string()));
    map.insert("message".to_string(), Json::Str(error.message.clone()));
    let status = StatusCode::from_u16(error.kind.http_status()).unwrap_or(StatusCode::BAD_REQUEST);
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/json"),
    );
    (status, headers, Json::Object(map).encode()).into_response()
}

// -- miner service ----------------------------------------------------------

#[derive(Debug, Clone)]
struct StoredExecution {
    input_digest: String,
    receipt: SignedReceipt,
}

/// What a miner endpoint serves. The idempotency store is in memory because the
/// archive already holds the receipt bodies; a restart loses only the header
/// mapping, which the caller rebuilds by re-submitting the same manifest.
#[derive(Debug)]
pub struct MinerService {
    miner: Arc<Miner>,
    stored: Mutex<BTreeMap<String, StoredExecution>>,
    accepted_callers: Vec<String>,
    /// Accepted request nonces keyed by caller, so one request cannot be replayed
    /// inside the freshness window.
    seen_nonces: Mutex<BTreeMap<String, i64>>,
    /// How far a request timestamp may sit from the receiver clock, in seconds.
    freshness_seconds: i64,
}

impl MinerService {
    pub fn new(miner: Arc<Miner>) -> Self {
        Self {
            miner,
            stored: Mutex::new(BTreeMap::new()),
            accepted_callers: Vec::new(),
            seen_nonces: Mutex::new(BTreeMap::new()),
            freshness_seconds: DEFAULT_FRESHNESS_SECONDS,
        }
    }

    pub fn with_freshness_seconds(mut self, seconds: i64) -> Self {
        self.freshness_seconds = seconds.max(1);
        self
    }

    /// Record a nonce for a caller, refusing a repeat. Nonces older than twice the
    /// freshness window are pruned, so the table stays bounded by the request rate
    /// of one window.
    fn accept_nonce(&self, caller: &str, nonce: &str, timestamp: i64) -> Result<()> {
        let mut seen = self
            .seen_nonces
            .lock()
            .map_err(|_| Error::io("transport: the nonce table was poisoned"))?;
        let cutoff = timestamp - self.freshness_seconds * 2;
        seen.retain(|_, recorded| *recorded >= cutoff);
        let key = format!("{}:{}", caller, nonce);
        if seen.contains_key(&key) {
            return Err(Error::key(format!(
                "transport: request nonce {} from {} was already used",
                nonce, caller
            )));
        }
        seen.insert(key, timestamp);
        Ok(())
    }

    /// Require signed requests from exactly these caller public keys.
    pub fn with_callers(mut self, callers: Vec<String>) -> Self {
        self.accepted_callers = callers;
        self
    }

    pub fn miner(&self) -> &Arc<Miner> {
        &self.miner
    }

    pub fn stored_count(&self) -> usize {
        self.stored.lock().map(|map| map.len()).unwrap_or(0)
    }

    fn execute(
        &self,
        manifest: &InputManifest,
        snapshot: Option<&Json>,
        request_key: &str,
    ) -> Result<(SignedReceipt, bool)> {
        let input_digest = manifest.digest();
        let mut stored = self
            .stored
            .lock()
            .map_err(|_| Error::io("transport: the idempotency store was poisoned"))?;
        if let Some(entry) = stored.get(request_key) {
            if entry.input_digest != input_digest {
                return Err(Error::conflict(format!(
                    "transport: request key {} was used for input {}, which differs from {}",
                    request_key, entry.input_digest, input_digest
                )));
            }
            return Ok((entry.receipt.clone(), true));
        }

        let state = match snapshot {
            Some(value) => value.clone(),
            None => self.miner.parent_state(manifest)?,
        };
        let signed = self.miner.execute_batch(manifest, &state)?;
        stored.insert(
            request_key.to_string(),
            StoredExecution {
                input_digest: input_digest.clone(),
                receipt: signed.clone(),
            },
        );
        Ok((signed, false))
    }
}

// The caller fields travel together; this indirection keeps the tuple readable.
fn signed_response(signed: &SignedReceipt, replayed: bool) -> Response {
    let mut map = BTreeMap::new();
    map.insert("signed_receipt".to_string(), signed.to_json());
    map.insert("replayed".to_string(), Json::Bool(replayed));
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/json"),
    );
    let pairs = [
        (HEADER_HOTKEY, signed.hotkey.clone()),
        (HEADER_SCHEME, signed.scheme.clone()),
        (HEADER_INPUT, signed.input_digest.clone()),
        (HEADER_OUTPUT, signed.output_digest.clone()),
        (HEADER_SIGNATURE, signed.signature.clone()),
        (
            HEADER_REPLAYED,
            if replayed { "true" } else { "false" }.to_string(),
        ),
    ];
    for (name, value) in pairs {
        if let Ok(value) = HeaderValue::from_str(&value) {
            headers.insert(header_name(name), value);
        }
    }
    (
        StatusCode::OK,
        headers,
        Json::Object(map).encode(),
    )
        .into_response()
}

async fn health_handler(State(service): State<Arc<MinerService>>) -> Response {
    let mut map = BTreeMap::new();
    map.insert("status".to_string(), Json::Str("ok".to_string()));
    map.insert(
        "role".to_string(),
        Json::Str("miner".to_string()),
    );
    map.insert(
        "hotkey".to_string(),
        Json::Str(service.miner.hotkey_address()),
    );
    map.insert(
        "ss58".to_string(),
        Json::Str(service.miner.hotkey().ss58_address()),
    );
    map.insert(
        "scheme".to_string(),
        Json::Str(service.miner.hotkey().scheme_name().to_string()),
    );
    map.insert(
        "backend".to_string(),
        Json::Str(service.miner.backend().name().to_string()),
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/json"),
    );
    (StatusCode::OK, headers, Json::Object(map).encode()).into_response()
}

async fn execute_handler(
    State(service): State<Arc<MinerService>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let text = match std::str::from_utf8(&body) {
        Ok(text) => text,
        Err(error) => {
            return error_response(&Error::validation(format!(
                "transport: the body is not utf8: {}",
                error
            )))
        }
    };
    let value = match json::parse(text) {
        Ok(value) => value,
        Err(error) => {
            return error_response(&Error::validation(format!("transport: {}", error)));
        }
    };
    let manifest_value = match value.get("manifest") {
        Some(manifest) => manifest,
        None => return error_response(&Error::validation("transport: missing manifest")),
    };
    let manifest = match InputManifest::from_json(manifest_value) {
        Ok(manifest) => manifest,
        Err(error) => return error_response(&Error::from(error)),
    };
    let snapshot = match value.get("state") {
        Some(Json::Null) | None => None,
        Some(state) => Some(state.clone()),
    };

    // Header tamper detection: the declared input digest must be the one the body
    // produces.
    let computed = manifest.digest();
    if let Some(declared) = header_text(&headers, HEADER_INPUT) {
        if declared != computed {
            return error_response(&Error::integrity(format!(
                "transport: header input digest {} does not match the body digest {}",
                declared, computed
            )));
        }
    }

    if !service.accepted_callers.is_empty() && header_text(&headers, HEADER_INPUT).is_none() {
        return error_response(&Error::validation(
            "transport: a signed request must declare its input digest",
        ));
    }

    let request_key = header_text(&headers, HEADER_REQUEST_KEY)
        .unwrap_or_else(|| IdempotencyKey::from_manifest(&manifest).key);
    if request_key.len() != 64 || !request_key.chars().all(|c| c.is_ascii_hexdigit()) {
        return error_response(&Error::validation(
            "transport: the request key must be 64 hex characters",
        ));
    }

    let caller = header_text(&headers, HEADER_CALLER);
    let caller_scheme = header_text(&headers, HEADER_CALLER_SCHEME);
    let request_signature = header_text(&headers, HEADER_REQUEST_SIGNATURE);
    let auth = match (
        caller.as_deref(),
        caller_scheme.as_deref(),
        request_signature.as_deref(),
    ) {
        (Some(caller), Some(scheme), Some(signature)) if !service.accepted_callers.is_empty() => {
            Some((caller, scheme, signature))
        }
        (_, _, _) if service.accepted_callers.is_empty() => None,
        _ => {
            return error_response(&Error::key(
                "transport: this miner requires a signed request",
            ))
        }
    };

    if let Some((caller, scheme, signature)) = auth {
        let Some(timestamp_text) = header_text(&headers, HEADER_REQUEST_TIME) else {
            return error_response(&Error::key(
                "transport: a signed request must carry its timestamp",
            ));
        };
        let Some(nonce) = header_text(&headers, HEADER_REQUEST_NONCE) else {
            return error_response(&Error::key(
                "transport: a signed request must carry a nonce",
            ));
        };
        let Ok(timestamp) = timestamp_text.parse::<i64>() else {
            return error_response(&Error::key(
                "transport: the request timestamp is not an integer",
            ));
        };
        let now = unix_seconds();
        if (now - timestamp).abs() > service.freshness_seconds {
            return error_response(&Error::key(format!(
                "transport: the request timestamp {} is outside the {} second freshness window",
                timestamp, service.freshness_seconds
            )));
        }
        if !service.accepted_callers.iter().any(|item| item == caller) {
            return error_response(&Error::key(format!(
                "transport: caller {} is not on this miner allowlist",
                caller
            )));
        }
        let message = match request_message(
            &service.miner.hotkey_address(),
            &request_key,
            &computed,
            timestamp,
            &nonce,
        ) {
            Ok(message) => message,
            Err(error) => return error_response(&Error::from(error)),
        };
        if !verify_hotkey_signature(scheme, caller, &message, signature) {
            return error_response(&Error::key(
                "transport: the request signature does not verify over the receiver, the request key, the input digest, the timestamp, and the nonce",
            ));
        }
        if let Err(error) = service.accept_nonce(caller, &nonce, timestamp) {
            return error_response(&error);
        }
    }

    match service.execute(&manifest, snapshot.as_ref(), &request_key) {
        Ok((signed, replayed)) => signed_response(&signed, replayed),
        Err(error) => error_response(&error),
    }
}

/// A running miner endpoint.
pub struct SignedHttpServer {
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

impl SignedHttpServer {
    pub async fn start(service: Arc<MinerService>, addr: SocketAddr) -> Result<Self> {
        let app = Router::new()
            .route("/health", get(health_handler))
            .route("/v1/execute", post(execute_handler))
            .with_state(service);
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|error| Error::transport(format!("server: cannot bind {}: {}", addr, error)))?;
        let addr = listener
            .local_addr()
            .map_err(|error| Error::transport(format!("server: cannot read the local address: {}", error)))?;
        let (sender, receiver) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let server = axum::serve(listener, app).with_graceful_shutdown(async move {
                let _ = receiver.await;
            });
            if let Err(error) = server.await {
                eprintln!("ranvier-node: miner server stopped: {}", error);
            }
        });
        Ok(Self {
            addr,
            shutdown: Some(sender),
            handle,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub async fn shutdown(mut self) {
        if let Some(sender) = self.shutdown.take() {
            let _ = sender.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut self.handle).await;
    }
}

// -- coordinator service ----------------------------------------------------

/// The coordinator endpoint: submit a batch and read the head.
#[derive(Debug)]
pub struct CoordinatorService {
    coordinator: Arc<Coordinator>,
    miner_url: Option<String>,
    caller: Option<Arc<Hotkey>>,
}

impl CoordinatorService {
    pub fn new(coordinator: Arc<Coordinator>) -> Self {
        Self {
            coordinator,
            miner_url: None,
            caller: None,
        }
    }

    pub fn with_miner(mut self, url: impl Into<String>) -> Self {
        self.miner_url = Some(url.into());
        self
    }

    pub fn with_caller(mut self, caller: Arc<Hotkey>) -> Self {
        self.caller = Some(caller);
        self
    }

    pub fn coordinator(&self) -> &Arc<Coordinator> {
        &self.coordinator
    }
}

async fn coordinator_health(State(service): State<Arc<CoordinatorService>>) -> Response {
    let mut map = BTreeMap::new();
    map.insert("status".to_string(), Json::Str("ok".to_string()));
    map.insert("role".to_string(), Json::Str("coordinator".to_string()));
    map.insert(
        "miner".to_string(),
        match &service.miner_url {
            Some(url) => Json::Str(url.clone()),
            None => Json::Null,
        },
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/json"),
    );
    (StatusCode::OK, headers, Json::Object(map).encode()).into_response()
}

async fn coordinator_head(State(service): State<Arc<CoordinatorService>>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/json"),
    );
    match service.coordinator.head() {
        Ok(head) => (StatusCode::OK, headers, head.to_json().encode()).into_response(),
        Err(error) => error_response(&error),
    }
}

async fn coordinator_state(State(service): State<Arc<CoordinatorService>>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/json"),
    );
    match service.coordinator.state() {
        Ok(state) => (StatusCode::OK, headers, state.encode()).into_response(),
        Err(error) => error_response(&error),
    }
}

async fn submit_handler(
    State(service): State<Arc<CoordinatorService>>,
    body: Bytes,
) -> Response {
    let text = match std::str::from_utf8(&body) {
        Ok(text) => text,
        Err(error) => {
            return error_response(&Error::validation(format!(
                "transport: the body is not utf8: {}",
                error
            )))
        }
    };
    let value = match json::parse(text) {
        Ok(value) => value,
        Err(error) => return error_response(&Error::validation(format!("transport: {}", error))),
    };
    let transactions_value = match value.get("transactions").and_then(Json::as_array) {
        Some(items) => items.clone(),
        None => {
            return error_response(&Error::validation(
                "submit: transactions must be an array",
            ))
        }
    };
    let transactions = match transactions_value
        .iter()
        .enumerate()
        .map(|(position, item)| TransactionSpec::from_json(item, position))
        .collect::<Result<Vec<_>>>()
    {
        Ok(transactions) => transactions,
        Err(error) => return error_response(&error),
    };
    let height = value.get("height").and_then(Json::as_i64).unwrap_or(0);
    let round = value.get("round").and_then(Json::as_i64).unwrap_or(0);
    let timestamp_secs = value
        .get("timestamp_secs")
        .and_then(Json::as_i64)
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs() as i64)
                .unwrap_or(0)
        });
    let block_hash = value
        .get("block_hash")
        .and_then(Json::as_str)
        .map(|value| value.to_string())
        .unwrap_or_else(|| "00".repeat(32));
    let mode = value
        .get("mode")
        .and_then(Json::as_str)
        .and_then(Mode::parse)
        .unwrap_or(Mode::SequentialOnly);

    let mut map = BTreeMap::new();
    let manifest = match service.coordinator.compile_manifest(
        &transactions,
        height,
        &block_hash,
        timestamp_secs,
        round,
        None,
    ) {
        Ok(manifest) => manifest,
        Err(error) => return error_response(&error),
    };
    map.insert("manifest_digest".to_string(), Json::Str(manifest.digest()));

    // With a miner configured the coordinator hands the manifest to the miner over
    // the signed transport and then commits the returned receipt. Without one it
    // executes in process.
    if let Some(url) = service.miner_url.clone() {
        let client = match &service.caller {
            Some(caller) => SignedHttpClient::new(url).with_caller(caller.clone()),
            None => SignedHttpClient::new(url),
        };
        match client.execute(&manifest, None).await {
            Ok(signed) => {
                map.insert("signed_receipt".to_string(), signed.to_json());
                map.insert(
                    "transport".to_string(),
                    Json::Str("signed-http".to_string()),
                );
                map.insert("replayed".to_string(), Json::Bool(false));
            }
            Err(error) => return error_response(&error),
        }
    } else {
        match service.coordinator.submit(&manifest, mode) {
            Ok(submission) => {
                map.insert("submission".to_string(), submission.to_json());
                map.insert(
                    "transport".to_string(),
                    Json::Str("in-process".to_string()),
                );
            }
            Err(error) => return error_response(&error),
        }
    }

    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("application/json"),
    );
    (StatusCode::OK, headers, Json::Object(map).encode()).into_response()
}

/// A running coordinator endpoint.
pub struct CoordinatorHttpServer {
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

impl CoordinatorHttpServer {
    pub async fn start(service: Arc<CoordinatorService>, addr: SocketAddr) -> Result<Self> {
        let app = Router::new()
            .route("/health", get(coordinator_health))
            .route("/v1/head", get(coordinator_head))
            .route("/v1/state", get(coordinator_state))
            .route("/v1/submit", post(submit_handler))
            .with_state(service);
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|error| Error::transport(format!("server: cannot bind {}: {}", addr, error)))?;
        let addr = listener
            .local_addr()
            .map_err(|error| Error::transport(format!("server: cannot read the local address: {}", error)))?;
        let (sender, receiver) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let server = axum::serve(listener, app).with_graceful_shutdown(async move {
                let _ = receiver.await;
            });
            if let Err(error) = server.await {
                eprintln!("ranvier-node: coordinator server stopped: {}", error);
            }
        });
        Ok(Self {
            addr,
            shutdown: Some(sender),
            handle,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub async fn shutdown(mut self) {
        if let Some(sender) = self.shutdown.take() {
            let _ = sender.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut self.handle).await;
    }
}

// -- client -----------------------------------------------------------------

/// The client a validator or a coordinator uses to reach a miner.
#[derive(Debug, Clone)]
pub struct SignedHttpClient {
    base: String,
    caller: Option<Arc<Hotkey>>,
    receiver: Arc<Mutex<Option<String>>>,
    nonce: Arc<Mutex<Option<String>>>,
    timeout: Duration,
}

impl SignedHttpClient {
    pub fn new(base: impl Into<String>) -> Self {
        Self {
            base: base.into().trim_end_matches('/').to_string(),
            caller: None,
            receiver: Arc::new(Mutex::new(None)),
            nonce: Arc::new(Mutex::new(None)),
            timeout: Duration::from_secs(30),
        }
    }

    /// Pin the receiving hotkey. Without it the client reads `/health` once and
    /// remembers the answer, so the signature still binds the right receiver.
    pub fn with_receiver(mut self, hotkey_hex: impl Into<String>) -> Self {
        self.receiver = Arc::new(Mutex::new(Some(hotkey_hex.into())));
        self
    }

    /// Reuse one nonce across the retries of a single request, which keeps a retry
    /// idempotent on the wire as well as in the store.
    pub fn with_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = Arc::new(Mutex::new(Some(nonce.into())));
        self
    }

    async fn receiver_hotkey(&self) -> Result<String> {
        if let Some(value) = self.receiver.lock().ok().and_then(|value| value.clone()) {
            return Ok(value);
        }
        let health = self.health().await?;
        let hotkey = health
            .get("hotkey")
            .and_then(Json::as_str)
            .ok_or_else(|| Error::transport("client: the miner health response has no hotkey"))?
            .to_string();
        if let Ok(mut cache) = self.receiver.lock() {
            *cache = Some(hotkey.clone());
        }
        Ok(hotkey)
    }

    pub fn with_caller(mut self, caller: Arc<Hotkey>) -> Self {
        self.caller = Some(caller);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn split_url(url: &str) -> Result<(String, u16, String)> {
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| Error::transport(format!("client: expected an http url, received {}", url)))?;
        let (authority, path) = match rest.find('/') {
            Some(position) => (&rest[..position], &rest[position..]),
            None => (rest, "/"),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| Error::transport(format!("client: bad port in {}", url)))?,
            ),
            None => (authority.to_string(), 80),
        };
        Ok((host, port, path.to_string()))
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<String>,
        extra: Vec<(String, String)>,
    ) -> Result<(u16, HeaderMap, String)> {
        let (host, port, base_path) = Self::split_url(&self.base)?;
        let mut stream = tokio::time::timeout(
            self.timeout,
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        .map_err(|_| Error::transport(format!("client: connecting to {}:{} timed out", host, port)))?
        .map_err(|error| Error::transport(format!("client: cannot connect to {}:{}: {}", host, port, error)))?;

        let target = format!("{}{}", base_path.trim_end_matches('/'), path);
        let payload = body.unwrap_or_default();
        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            method,
            if target.is_empty() { "/" } else { &target },
            host,
            port,
            payload.len()
        );
        for (name, value) in &extra {
            request.push_str(&format!("{}: {}\r\n", name, value));
        }
        request.push_str("\r\n");
        request.push_str(&payload);

        tokio::time::timeout(self.timeout, async {
            stream.write_all(request.as_bytes()).await?;
            stream.flush().await?;
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await?;
            Ok::<Vec<u8>, std::io::Error>(response)
        })
        .await
        .map_err(|_| Error::transport("client: the request timed out"))?
        .map_err(|error| Error::transport(format!("client: transport error: {}", error)))
        .and_then(|response| parse_response(&response))
    }

    pub async fn health(&self) -> Result<Json> {
        let (status, _, body) = self.call("GET", "/health", None, Vec::new()).await?;
        let value = json::parse(body.trim())?;
        if status != 200 {
            return Err(Error::transport(format!(
                "client: health returned HTTP {}: {}",
                status,
                value.encode()
            )));
        }
        Ok(value)
    }

    /// Submit a manifest and verify the signed receipt before returning it.
    pub async fn execute(
        &self,
        manifest: &InputManifest,
        snapshot: Option<&Json>,
    ) -> Result<SignedReceipt> {
        let mut body = BTreeMap::new();
        body.insert("manifest".to_string(), manifest.to_json());
        body.insert(
            "state".to_string(),
            match snapshot {
                Some(state) => state.clone(),
                None => Json::Null,
            },
        );
        let encoded = Json::Object(body).encode();
        let request_key = IdempotencyKey::from_manifest(manifest).key;
        let input_digest = manifest.digest();
        let mut headers = vec![
            (HEADER_INPUT.to_ascii_lowercase(), input_digest.clone()),
            (HEADER_REQUEST_KEY.to_string(), request_key.clone()),
        ];
        if let Some(caller) = &self.caller {
            let receiver = self.receiver_hotkey().await?;
            let nonce = match self.nonce.lock().ok().and_then(|value| value.clone()) {
                Some(nonce) => nonce,
                None => fresh_nonce(),
            };
            let timestamp = unix_seconds();
            let message =
                request_message(&receiver, &request_key, &input_digest, timestamp, &nonce)?;
            headers.push((HEADER_CALLER.to_string(), caller.public_key_hex()));
            headers.push((
                HEADER_CALLER_SCHEME.to_string(),
                caller.scheme_name().to_string(),
            ));
            headers.push((HEADER_REQUEST_TIME.to_string(), timestamp.to_string()));
            headers.push((HEADER_REQUEST_NONCE.to_string(), nonce));
            headers.push((
                HEADER_REQUEST_SIGNATURE.to_string(),
                caller.sign_hex(&message),
            ));
        }
        let (status, headers_in, text) = self
            .call("POST", "/v1/execute", Some(encoded), headers)
            .await?;
        let value = json::parse(text.trim())?;
        if status != 200 {
            let message = value
                .get("message")
                .and_then(Json::as_str)
                .unwrap_or("unknown failure");
            let kind = value
                .get("error")
                .and_then(Json::as_str)
                .unwrap_or("transport");
            return Err(Error::new(
                match kind {
                    "conflict" => ErrorKind::Conflict,
                    "integrity" => ErrorKind::Integrity,
                    "validation" => ErrorKind::Validation,
                    "key" => ErrorKind::Key,
                    _ => ErrorKind::Transport,
                },
                format!("client: miner returned HTTP {}: {}", status, message),
            ));
        }
        let signed_value = value
            .get("signed_receipt")
            .ok_or_else(|| Error::transport("client: the response carries no signed receipt"))?;
        let signed = SignedReceipt::from_json(signed_value)?;

        // Header binding: any header that disagrees with the body is tampering.
        for (name, expected) in [
            (HEADER_HOTKEY, signed.hotkey.clone()),
            (HEADER_SCHEME, signed.scheme.clone()),
            (HEADER_INPUT, signed.input_digest.clone()),
            (HEADER_OUTPUT, signed.output_digest.clone()),
            (HEADER_SIGNATURE, signed.signature.clone()),
        ] {
            match headers_in.get(name).and_then(|value| value.to_str().ok()) {
                Some(value) if value.trim() == expected => {}
                Some(value) => {
                    return Err(Error::integrity(format!(
                        "client: header {} is {} while the body says {}",
                        name, value, expected
                    )))
                }
                None => {
                    return Err(Error::integrity(format!(
                        "client: the response is missing header {}",
                        name
                    )))
                }
            }
        }
        if signed.input_digest != manifest.digest() {
            return Err(Error::integrity(
                "client: the receipt is bound to a different manifest",
            ));
        }
        if !signed.verify(Some(&manifest.digest())) {
            return Err(Error::integrity(
                "client: the receipt signature does not verify against the advertised hotkey",
            ));
        }
        Ok(signed)
    }

    /// Retry the same manifest up to `attempts` times. Because the request key is
    /// stable, a retry that reached the miner after a lost response returns the
    /// stored receipt instead of executing twice.
    pub async fn execute_with_retry(
        &self,
        manifest: &InputManifest,
        snapshot: Option<&Json>,
        attempts: usize,
    ) -> Result<SignedReceipt> {
        let mut last = None;
        for attempt in 0..attempts.max(1) {
            match self.execute(manifest, snapshot).await {
                Ok(signed) => return Ok(signed),
                Err(error) => {
                    last = Some(error);
                    if attempt + 1 < attempts {
                        tokio::time::sleep(Duration::from_millis(25 * (attempt as u64 + 1))).await;
                    }
                }
            }
        }
        Err(last.unwrap_or_else(|| Error::transport("client: no attempt was made")))
    }
}

fn parse_response(response: &[u8]) -> Result<(u16, HeaderMap, String)> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| Error::transport("client: the response has no header terminator"))?;
    let header_text = String::from_utf8_lossy(&response[..split]).to_string();
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| Error::transport(format!("client: bad status line {}", status_line)))?;
    let mut headers = HeaderMap::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            content_length = value.parse::<usize>().ok();
        } else if name == "transfer-encoding" && value.eq_ignore_ascii_case("chunked") {
            chunked = true;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            headers.insert(name, value);
        }
    }
    let raw = &response[split + 4..];
    let body = if chunked {
        decode_chunked(raw)?
    } else {
        match content_length {
            Some(length) if raw.len() >= length => raw[..length].to_vec(),
            _ => raw.to_vec(),
        }
    };
    let text = String::from_utf8(body)
        .map_err(|error| Error::transport(format!("client: the response is not utf8: {}", error)))?;
    Ok((status, headers, text))
}

fn decode_chunked(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut position = 0usize;
    loop {
        let Some(offset) = input[position..]
            .windows(2)
            .position(|window| window == b"\r\n")
        else {
            return Err(Error::transport("client: truncated chunked body"));
        };
        let end = position + offset;
        let header = String::from_utf8_lossy(&input[position..end]).to_string();
        let size = usize::from_str_radix(header.split(';').next().unwrap_or("0").trim(), 16)
            .map_err(|_| Error::transport(format!("client: bad chunk size {}", header)))?;
        position = end + 2;
        if size == 0 {
            return Ok(out);
        }
        if input.len() < position + size {
            return Err(Error::transport("client: truncated chunk"));
        }
        out.extend_from_slice(&input[position..position + size]);
        position += size + 2;
    }
}

/// Hex helper re-exported for callers that log a request key.
pub fn request_key_hex(manifest: &InputManifest) -> String {
    IdempotencyKey::from_manifest(manifest).key
}
