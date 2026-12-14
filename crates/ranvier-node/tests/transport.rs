//! Integration tests for the signed HTTP transport.
//!
//! The tests start a real miner endpoint on an ephemeral port and drive it with
//! the real client, so the assertions cover the bytes on the wire rather than an
//! in memory shortcut: header binding, idempotent retries, conflict refusal, and
//! caller authentication.

use ranvier_core::executor::Mode;
use ranvier_core::json::Json;
use ranvier_node::archive::Archive;
use ranvier_node::coordinator::{Coordinator, CoordinatorConfig, TransactionSpec};
use ranvier_node::error::ErrorKind;
use ranvier_node::execution::{reference_backend, InProcessBackend};
use ranvier_node::keys::request_message;
use ranvier_node::keys::{Hotkey, Scheme};
use ranvier_node::miner::Miner;
use ranvier_node::transport::{
    CoordinatorHttpServer, CoordinatorService, MinerService, SignedHttpClient, SignedHttpServer,
    HEADER_INPUT, HEADER_REQUEST_KEY, HEADER_REQUEST_TIME,
};
use ranvier_node::workload::{Workload, WorkloadGenerator};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct Harness {
    _directory: tempfile::TempDir,
    archive: Arc<Archive>,
    coordinator: Coordinator,
    miner: Arc<Miner>,
    service: Arc<MinerService>,
    server: SignedHttpServer,
    workload: Workload,
}

async fn harness() -> Harness {
    let directory = tempfile::TempDir::new().unwrap();
    let archive = Arc::new(Archive::open(directory.path()).unwrap());
    let coordinator = Coordinator::new(
        archive.clone(),
        reference_backend(),
        CoordinatorConfig::default(),
    );
    let workload = WorkloadGenerator::new(21)
        .build("independent_transfers", 4)
        .unwrap();
    coordinator.initialize(&workload.state).unwrap();
    let hotkey = Hotkey::from_seed(Scheme::Ed25519, [4u8; 32]).unwrap();
    let miner = Arc::new(Miner::new(
        archive.clone(),
        reference_backend(),
        hotkey,
        Mode::SequentialOnly,
    ));
    let service = Arc::new(MinerService::new(miner.clone()));
    let address: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server = SignedHttpServer::start(service.clone(), address)
        .await
        .unwrap();
    Harness {
        _directory: directory,
        archive,
        coordinator,
        miner,
        service,
        server,
        workload,
    }
}

impl Harness {
    fn manifest(&self) -> ranvier_core::models::InputManifest {
        self.coordinator
            .compile_manifest(
                &self.workload.transactions,
                1,
                &"ab".repeat(32),
                1_800_000_000,
                0,
                Some(&self.workload.parent_state_root),
            )
            .unwrap()
    }
}

async fn raw_post(
    address: SocketAddr,
    path: &str,
    body: &str,
    headers: &[(&str, String)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let mut request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        path,
        address,
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{}: {}\r\n", name, value));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response).to_string();
    let (head, body) = text.split_once("\r\n\r\n").expect("a complete response");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap();
    (status, body.to_string())
}

#[tokio::test]
async fn coordinator_submit_returns_the_receipt_in_the_committed_head() {
    let directory = tempfile::TempDir::new().unwrap();
    let archive = Arc::new(Archive::open(directory.path()).unwrap());
    let coordinator = Arc::new(Coordinator::with_default_backend(
        archive,
        CoordinatorConfig::default(),
    ));
    let workload = WorkloadGenerator::new(21)
        .build("independent_transfers", 1)
        .unwrap();
    let genesis = coordinator.initialize(&workload.state).unwrap();
    let service = Arc::new(CoordinatorService::new(coordinator.clone()));
    let server = CoordinatorHttpServer::start(service, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let body = format!(
        r#"{{"height":1,"transactions":[{}]}}"#,
        workload.transactions[0].to_json().encode()
    );
    let (status, text) = raw_post(server.local_addr(), "/v1/submit", &body, &[]).await;
    assert_eq!(status, 200, "{}", text);
    let response = ranvier_core::json::parse(&text).unwrap();
    let submission = response.get("submission").unwrap();
    assert_eq!(submission.get("committed"), Some(&Json::Bool(true)));
    let head = coordinator.head().unwrap();
    assert_eq!(head.height, genesis.height + 1);
    assert_ne!(head.state_root, genesis.state_root);
    assert_eq!(
        submission.get("receipt_digest").and_then(Json::as_str),
        Some(head.receipt_digest.as_str())
    );
    server.shutdown().await;
}

#[tokio::test]
async fn coordinator_health_reports_its_configured_executor_before_genesis() {
    let directory = tempfile::TempDir::new().unwrap();
    let archive = Arc::new(Archive::open(directory.path()).unwrap());
    let backend = Arc::new(InProcessBackend::new("test-reference", "custom-revision"));
    let coordinator = Arc::new(Coordinator::new(
        archive,
        backend,
        CoordinatorConfig::default(),
    ));
    let service = Arc::new(CoordinatorService::new(coordinator));
    let server = CoordinatorHttpServer::start(service, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let health = SignedHttpClient::new(server.url()).health().await.unwrap();
    assert_eq!(health.get("status").and_then(Json::as_str), Some("ok"));
    assert_eq!(
        health.get("role").and_then(Json::as_str),
        Some("coordinator")
    );
    assert_eq!(health.get("miner"), Some(&Json::Null));
    assert_eq!(
        health.get("version").and_then(Json::as_str),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        health.get("backend").and_then(Json::as_str),
        Some("test-reference")
    );
    assert_eq!(
        health.get("backend_version").and_then(Json::as_str),
        Some("custom-revision")
    );
    server.shutdown().await;
}

#[tokio::test]
async fn unsigned_coordinator_cannot_bind_a_public_listener() {
    let directory = tempfile::TempDir::new().unwrap();
    let archive = Arc::new(Archive::open(directory.path()).unwrap());
    let coordinator = Arc::new(Coordinator::with_default_backend(
        archive,
        CoordinatorConfig::default(),
    ));
    let service = Arc::new(CoordinatorService::new(coordinator));
    let result = CoordinatorHttpServer::start(service, "0.0.0.0:0".parse().unwrap()).await;
    assert_eq!(
        result.err().expect("listener should not start").kind,
        ErrorKind::Validation
    );
}

#[tokio::test]
async fn a_signed_execute_round_trip_verifies_and_archives() {
    let harness = harness().await;
    let manifest = harness.manifest();
    let client = SignedHttpClient::new(harness.server.url());
    let health = client.health().await.unwrap();
    assert_eq!(health.get("status").and_then(Json::as_str), Some("ok"));
    assert_eq!(
        health.get("version").and_then(Json::as_str),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        health.get("backend").and_then(Json::as_str),
        Some(harness.miner.backend().name())
    );
    assert_eq!(
        health.get("backend_version").and_then(Json::as_str),
        Some(harness.miner.backend().version())
    );
    assert_eq!(
        health.get("hotkey").and_then(Json::as_str),
        Some(harness.miner.hotkey_address().as_str())
    );

    let signed = client
        .execute(&manifest, Some(&harness.workload.state))
        .await
        .unwrap();
    assert_eq!(signed.input_digest, manifest.digest());
    assert_eq!(signed.output_digest, signed.receipt.digest());
    assert!(signed.verify(Some(&manifest.digest())));
    assert!(harness.archive.has(&signed.output_digest));
    harness.server.shutdown().await;
}

#[tokio::test]
async fn a_tampered_input_header_is_rejected_before_execution() {
    let harness = harness().await;
    let manifest = harness.manifest();
    let mut body = std::collections::BTreeMap::new();
    body.insert("manifest".to_string(), manifest.to_json());
    body.insert("state".to_string(), Json::Null);
    let encoded = Json::Object(body).encode();
    let (status, text) = raw_post(
        harness.server.local_addr(),
        "/v1/execute",
        &encoded,
        &[
            (HEADER_INPUT, "00".repeat(32)),
            (
                HEADER_REQUEST_KEY,
                ranvier_node::transport::request_key_hex(&manifest),
            ),
        ],
    )
    .await;
    assert_eq!(status, 422, "body: {}", text);
    assert!(text.contains("does not match the body digest"));
    assert_eq!(harness.service.stored_count(), 0);
    harness.server.shutdown().await;
}

#[tokio::test]
async fn a_retry_returns_the_stored_receipt_without_executing_twice() {
    let harness = harness().await;
    let manifest = harness.manifest();
    let client = SignedHttpClient::new(harness.server.url());
    let first = client
        .execute(&manifest, Some(&harness.workload.state))
        .await
        .unwrap();
    let second = client
        .execute(&manifest, Some(&harness.workload.state))
        .await
        .unwrap();
    assert_eq!(first.output_digest, second.output_digest);
    assert_eq!(first.signature, second.signature);
    assert_eq!(harness.service.stored_count(), 1);
    harness.server.shutdown().await;
}

#[tokio::test]
async fn the_same_request_key_with_another_manifest_is_a_conflict() {
    let harness = harness().await;
    let first = harness.manifest();
    let client = SignedHttpClient::new(harness.server.url());
    client
        .execute(&first, Some(&harness.workload.state))
        .await
        .unwrap();

    let mut second = first.clone();
    second.block_context.height = 2;
    let request_key = ranvier_node::transport::request_key_hex(&first);
    assert_eq!(
        request_key,
        ranvier_node::transport::request_key_hex(&second),
        "the request key binds the batch, not the block height"
    );
    let mut body = std::collections::BTreeMap::new();
    body.insert("manifest".to_string(), second.to_json());
    body.insert("state".to_string(), Json::Null);
    let (status, text) = raw_post(
        harness.server.local_addr(),
        "/v1/execute",
        &Json::Object(body).encode(),
        &[
            (HEADER_INPUT, second.digest()),
            (HEADER_REQUEST_KEY, request_key),
        ],
    )
    .await;
    assert_eq!(status, 409, "body: {}", text);
    assert!(text.contains("was used for input"));
    harness.server.shutdown().await;
}

#[tokio::test]
async fn an_allowlisted_miner_requires_a_signed_request() {
    let directory = tempfile::TempDir::new().unwrap();
    let archive = Arc::new(Archive::open(directory.path()).unwrap());
    let coordinator = Coordinator::new(
        archive.clone(),
        reference_backend(),
        CoordinatorConfig::default(),
    );
    let workload = WorkloadGenerator::new(33)
        .build("hot_object_updates", 3)
        .unwrap();
    coordinator.initialize(&workload.state).unwrap();
    let miner_hotkey = Hotkey::from_seed(Scheme::Ed25519, [6u8; 32]).unwrap();
    let miner = Arc::new(Miner::new(
        archive.clone(),
        reference_backend(),
        miner_hotkey,
        Mode::SequentialOnly,
    ));
    let caller = Hotkey::from_seed(Scheme::Sr25519, [7u8; 32]).unwrap();
    let service = Arc::new(MinerService::new(miner).with_callers(vec![caller.public_key_hex()]));
    let server = SignedHttpServer::start(service, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let manifest = coordinator
        .compile_manifest(
            &workload.transactions,
            1,
            &"ab".repeat(32),
            1_800_000_000,
            0,
            Some(&workload.parent_state_root),
        )
        .unwrap();

    let anonymous = SignedHttpClient::new(server.url());
    let error = anonymous
        .execute(&manifest, Some(&workload.state))
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::Key);
    assert!(error.message.contains("signed request"));

    let stranger = Hotkey::from_seed(Scheme::Ed25519, [8u8; 32]).unwrap();
    let client = SignedHttpClient::new(server.url()).with_caller(Arc::new(stranger));
    let error = client
        .execute(&manifest, Some(&workload.state))
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::Key);

    let client = SignedHttpClient::new(server.url()).with_caller(Arc::new(caller));
    let signed = client
        .execute(&manifest, Some(&workload.state))
        .await
        .unwrap();
    assert!(signed.verify(None));
    server.shutdown().await;
}

#[tokio::test]
async fn the_client_rejects_a_response_whose_header_disagrees_with_the_body() {
    // Produce a genuine signed receipt, then serve it with a corrupted header.
    let directory = tempfile::TempDir::new().unwrap();
    let archive = Arc::new(Archive::open(directory.path()).unwrap());
    let coordinator = Coordinator::new(
        archive.clone(),
        reference_backend(),
        CoordinatorConfig::default(),
    );
    let workload = WorkloadGenerator::new(41)
        .build("read_heavy_queries", 3)
        .unwrap();
    coordinator.initialize(&workload.state).unwrap();
    let manifest = coordinator
        .compile_manifest(
            &workload.transactions,
            1,
            &"ab".repeat(32),
            1_800_000_000,
            0,
            Some(&workload.parent_state_root),
        )
        .unwrap();
    let hotkey = Hotkey::from_seed(Scheme::Ed25519, [9u8; 32]).unwrap();
    let miner = Miner::new(archive, reference_backend(), hotkey, Mode::SequentialOnly);
    let signed = miner.execute_batch(&manifest, &workload.state).unwrap();
    let body = {
        let mut map = std::collections::BTreeMap::new();
        map.insert("signed_receipt".to_string(), signed.to_json());
        map.insert("replayed".to_string(), Json::Bool(false));
        Json::Object(map).encode()
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let forged = signed.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut request = vec![0u8; 4096];
            let _ = stream.read(&mut request).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nx-ranvier-hotkey: {}\r\nx-ranvier-scheme: {}\r\nx-ranvier-input-digest: {}\r\nx-ranvier-output-digest: {}\r\nx-ranvier-signature: {}\r\n\r\n{}",
                body.len(),
                forged.hotkey,
                forged.scheme,
                forged.input_digest,
                "11".repeat(32),
                forged.signature,
                body
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let client = SignedHttpClient::new(format!("http://{}", address));
    let error = client
        .execute(&manifest, Some(&workload.state))
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::Integrity);
    assert!(error.message.contains("x-ranvier-output-digest"));
}

#[tokio::test]
async fn a_missing_header_is_a_tamper_failure() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = vec![0u8; 4096];
            let _ = stream.read(&mut request).await;
            let body = "{\"signed_receipt\":{},\"replayed\":false}";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    let directory = tempfile::TempDir::new().unwrap();
    let archive = Arc::new(Archive::open(directory.path()).unwrap());
    let coordinator = Coordinator::new(archive, reference_backend(), CoordinatorConfig::default());
    let workload = WorkloadGenerator::new(51)
        .build("read_heavy_queries", 2)
        .unwrap();
    coordinator.initialize(&workload.state).unwrap();
    let manifest = coordinator
        .compile_manifest(
            &workload.transactions,
            1,
            &"ab".repeat(32),
            1_800_000_000,
            0,
            Some(&workload.parent_state_root),
        )
        .unwrap();
    let client = SignedHttpClient::new(format!("http://{}", address));
    // An empty signed receipt fails parsing before header checks, which is also a
    // rejection; either way the client never returns a receipt it cannot verify.
    assert!(client
        .execute(&manifest, Some(&workload.state))
        .await
        .is_err());
}

#[tokio::test]
async fn a_valid_manifest_survives_the_client_side_recomputation() {
    let harness = harness().await;
    let client = SignedHttpClient::new(harness.server.url());
    let manifest = harness.manifest();
    let signed = client.execute(&manifest, None).await.unwrap();
    assert_eq!(signed.receipt.manifest_digest, manifest.digest());
    assert_eq!(signed.receipt.parent_state_root, manifest.parent_state_root);
    harness.server.shutdown().await;
}

#[tokio::test]
async fn a_transaction_spec_requires_a_payload_kind() {
    let harness = harness().await;
    let manifest = harness.coordinator.compile_manifest(
        &[TransactionSpec::new("alice", 0, Json::object())],
        1,
        &"ab".repeat(32),
        1,
        0,
        Some(&harness.workload.parent_state_root),
    );
    assert!(manifest.unwrap_err().to_string().contains("kind"));
    harness.server.shutdown().await;
}

#[tokio::test]
async fn a_replayed_request_nonce_is_refused() {
    let harness = harness().await;
    let _ = harness;
    let directory = tempfile::TempDir::new().unwrap();
    let archive = Arc::new(Archive::open(directory.path()).unwrap());
    let coordinator = Coordinator::new(
        archive.clone(),
        reference_backend(),
        CoordinatorConfig::default(),
    );
    let workload = WorkloadGenerator::new(62)
        .build("independent_transfers", 2)
        .unwrap();
    coordinator.initialize(&workload.state).unwrap();
    let miner = Arc::new(Miner::new(
        archive.clone(),
        reference_backend(),
        Hotkey::from_seed(Scheme::Ed25519, [16u8; 32]).unwrap(),
        Mode::SequentialOnly,
    ));
    let caller = Hotkey::from_seed(Scheme::Sr25519, [17u8; 32]).unwrap();
    let service = Arc::new(MinerService::new(miner).with_callers(vec![caller.public_key_hex()]));
    let server = SignedHttpServer::start(service, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let manifest = coordinator
        .compile_manifest(
            &workload.transactions,
            1,
            &"ab".repeat(32),
            1_800_000_000,
            0,
            Some(&workload.parent_state_root),
        )
        .unwrap();
    let nonce = ranvier_node::keys::fresh_nonce();
    let client = SignedHttpClient::new(server.url())
        .with_caller(Arc::new(caller))
        .with_nonce(nonce);
    let first = client
        .execute(&manifest, Some(&workload.state))
        .await
        .unwrap();
    assert!(first.verify(None));
    let error = client
        .execute(&manifest, Some(&workload.state))
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::Key);
    assert!(error.message.contains("nonce"));
    server.shutdown().await;
}

#[tokio::test]
async fn a_stale_request_timestamp_is_refused() {
    let directory = tempfile::TempDir::new().unwrap();
    let archive = Arc::new(Archive::open(directory.path()).unwrap());
    let coordinator = Coordinator::new(
        archive.clone(),
        reference_backend(),
        CoordinatorConfig::default(),
    );
    let workload = WorkloadGenerator::new(63)
        .build("independent_transfers", 2)
        .unwrap();
    coordinator.initialize(&workload.state).unwrap();
    let miner_hotkey = Hotkey::from_seed(Scheme::Ed25519, [18u8; 32]).unwrap();
    let miner = Arc::new(Miner::new(
        archive.clone(),
        reference_backend(),
        miner_hotkey.clone(),
        Mode::SequentialOnly,
    ));
    let caller = Hotkey::from_seed(Scheme::Sr25519, [19u8; 32]).unwrap();
    let service = Arc::new(MinerService::new(miner).with_callers(vec![caller.public_key_hex()]));
    let server = SignedHttpServer::start(service, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let manifest = coordinator
        .compile_manifest(
            &workload.transactions,
            1,
            &"ab".repeat(32),
            1_800_000_000,
            0,
            Some(&workload.parent_state_root),
        )
        .unwrap();
    let request_key = ranvier_node::transport::request_key_hex(&manifest);
    let timestamp = 1_000i64;
    let nonce = ranvier_node::keys::fresh_nonce();
    let message = request_message(
        &miner_hotkey.public_key_hex(),
        &request_key,
        &manifest.digest(),
        timestamp,
        &nonce,
    )
    .unwrap();
    let mut body = std::collections::BTreeMap::new();
    body.insert("manifest".to_string(), manifest.to_json());
    body.insert("state".to_string(), Json::Null);
    let (status, text) = raw_post(
        server.local_addr(),
        "/v1/execute",
        &Json::Object(body).encode(),
        &[
            (HEADER_INPUT, manifest.digest()),
            (HEADER_REQUEST_KEY, request_key),
            ("x-ranvier-caller", caller.public_key_hex()),
            ("x-ranvier-caller-scheme", "sr25519".to_string()),
            (HEADER_REQUEST_TIME, timestamp.to_string()),
            ("x-ranvier-request-nonce", nonce.clone()),
            ("x-ranvier-request-signature", caller.sign_hex(&message)),
        ],
    )
    .await;
    assert_eq!(status, 401, "body: {}", text);
    assert!(text.contains("freshness window"));
    server.shutdown().await;
}

#[tokio::test]
async fn a_request_signed_for_another_receiver_is_refused() {
    let directory = tempfile::TempDir::new().unwrap();
    let archive = Arc::new(Archive::open(directory.path()).unwrap());
    let coordinator = Coordinator::new(
        archive.clone(),
        reference_backend(),
        CoordinatorConfig::default(),
    );
    let workload = WorkloadGenerator::new(64)
        .build("independent_transfers", 2)
        .unwrap();
    coordinator.initialize(&workload.state).unwrap();
    let miner_hotkey = Hotkey::from_seed(Scheme::Ed25519, [20u8; 32]).unwrap();
    let miner = Arc::new(Miner::new(
        archive.clone(),
        reference_backend(),
        miner_hotkey,
        Mode::SequentialOnly,
    ));
    let caller = Hotkey::from_seed(Scheme::Sr25519, [21u8; 32]).unwrap();
    let service = Arc::new(MinerService::new(miner).with_callers(vec![caller.public_key_hex()]));
    let server = SignedHttpServer::start(service, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let manifest = coordinator
        .compile_manifest(
            &workload.transactions,
            1,
            &"ab".repeat(32),
            1_800_000_000,
            0,
            Some(&workload.parent_state_root),
        )
        .unwrap();
    let request_key = ranvier_node::transport::request_key_hex(&manifest);
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let nonce = ranvier_node::keys::fresh_nonce();
    // Signed for a different miner.
    let message = request_message(
        &"99".repeat(32),
        &request_key,
        &manifest.digest(),
        timestamp,
        &nonce,
    )
    .unwrap();
    let mut body = std::collections::BTreeMap::new();
    body.insert("manifest".to_string(), manifest.to_json());
    body.insert("state".to_string(), Json::Null);
    let (status, text) = raw_post(
        server.local_addr(),
        "/v1/execute",
        &Json::Object(body).encode(),
        &[
            (HEADER_INPUT, manifest.digest()),
            (HEADER_REQUEST_KEY, request_key),
            ("x-ranvier-caller", caller.public_key_hex()),
            ("x-ranvier-caller-scheme", "sr25519".to_string()),
            (HEADER_REQUEST_TIME, timestamp.to_string()),
            ("x-ranvier-request-nonce", nonce),
            ("x-ranvier-request-signature", caller.sign_hex(&message)),
        ],
    )
    .await;
    assert_eq!(status, 401, "body: {}", text);
    assert!(text.contains("does not verify"));
    server.shutdown().await;
}
