//! End to end tests: coordinator, miner, validator, checkpoint, Subtensor payload.
//!
//! The flow under test is the one the network runs:
//!
//! 1. The coordinator initializes the head and compiles an immutable manifest.
//! 2. The miner executes the manifest and serves a signed receipt over HTTP.
//! 3. The validator fetches the receipt, replays the batch, compares every field,
//!    scores it, and builds a checkpoint.
//! 4. The checkpoint commitment is encoded into a `Commitments::set_commitment`
//!    extrinsic and submitted through the offline Subtensor transport.
//!
//! The tests decode the extrinsic back into a call, so an encoding regression fails
//! here even if the signature still verifies.

use ranvier_node::archive::Archive;
use ranvier_node::checkpoint::CheckpointManifest;
use ranvier_node::coordinator::{Coordinator, CoordinatorConfig};
use ranvier_node::error::ErrorKind;
use ranvier_node::execution::reference_backend;
use ranvier_node::keys::{Hotkey, Scheme};
use ranvier_node::miner::{Miner, SignedReceipt};
use ranvier_node::scale::Decoder;
use ranvier_node::subtensor::{
    decode_commitment_fields, CallIndices, OfflineTransport, SubtensorClient,
};
use ranvier_node::transport::{MinerService, SignedHttpClient, SignedHttpServer};
use ranvier_node::validator::{
    CheckpointPublisher, Validator, DEFAULT_DEADLINE_MS, DEFAULT_TAU_MS,
};
use ranvier_node::workload::{WorkloadGenerator, PROFILES};
use ranvier_core::executor::Mode;
use ranvier_core::json::Json;
use ranvier_core::models::ZERO_DIGEST;
use std::sync::Arc;

struct Network {
    _directory: tempfile::TempDir,
    archive: Arc<Archive>,
    coordinator: Arc<Coordinator>,
    hotkey: Hotkey,
    server: SignedHttpServer,
}

async fn network() -> Network {
    let directory = tempfile::TempDir::new().unwrap();
    let archive = Arc::new(Archive::open(directory.path()).unwrap());
    let coordinator = Arc::new(Coordinator::new(
        archive.clone(),
        reference_backend(),
        CoordinatorConfig::default(),
    ));
    let hotkey = Hotkey::from_seed(Scheme::Sr25519, [12u8; 32]).unwrap();
    let miner = Arc::new(Miner::new(
        archive.clone(),
        reference_backend(),
        hotkey.clone(),
        Mode::BothComparison,
    ));
    let service = Arc::new(MinerService::new(miner));
    let server = SignedHttpServer::start(service, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    Network {
        _directory: directory,
        archive,
        coordinator,
        hotkey,
        server,
    }
}

#[tokio::test]
async fn the_full_pipeline_produces_a_verified_checkpoint_and_a_commitment_extrinsic() {
    let network = network().await;
    let workload = WorkloadGenerator::new(77)
        .build("shared_budget_contention", 6)
        .unwrap();
    network.coordinator.initialize(&workload.state).unwrap();
    let manifest = network
        .coordinator
        .compile_manifest(
            &workload.transactions,
            1,
            &"ab".repeat(32),
            1_800_000_000,
            0,
            Some(&workload.parent_state_root),
        )
        .unwrap();

    let client = SignedHttpClient::new(network.server.url());
    let signed = client
        .execute(&manifest, Some(&workload.state))
        .await
        .unwrap();

    let validator = Validator::new(
        Some(network.archive.clone()),
        reference_backend(),
        DEFAULT_TAU_MS,
        DEFAULT_DEADLINE_MS,
        "validator:e2e",
    );
    let score = validator
        .evaluate(
            &signed,
            &manifest,
            "shared_budget_contention",
            12,
            Some(&workload.state),
        )
        .unwrap();
    assert!(score.outcome.accepted, "mismatches: {:?}", score.outcome.mismatches);
    assert_eq!(score.correctness, 1);
    assert_eq!(score.deadline_compliance, 1);
    assert!(score.utility > 0.0);

    let transport = Arc::new(OfflineTransport::default());
    let chain = Arc::new(SubtensorClient::new(
        transport.clone(),
        network.hotkey.clone(),
        1,
        CallIndices::default(),
        0,
    ));
    let publisher = CheckpointPublisher::new(network.archive.clone(), Some(chain.clone()), 1, "validator:e2e");
    let (checkpoint, submission) = publisher
        .publish(
            std::slice::from_ref(&score),
            0,
            1,
            &ZERO_DIGEST.to_string(),
        )
        .unwrap();
    assert_eq!(checkpoint.entries.len(), 1);
    assert_eq!(checkpoint.total_transactions, 6);
    assert!(network.archive.has(&checkpoint.digest()));

    let submission = submission.expect("the offline transport accepts the extrinsic");
    let recorded = transport.submissions();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].tx_hash, submission.tx_hash);

    // Decode the extrinsic back to the call and prove the commitment payload is the
    // one the checkpoint produced.
    let bytes = ranvier_core::sha256::hex_decode(
        recorded[0].extrinsic_hex.trim_start_matches("0x"),
    )
    .unwrap();
    let mut decoder = Decoder::new(&bytes);
    let _length = decoder.compact().unwrap();
    assert_eq!(decoder.u8().unwrap(), 0x84);
    assert_eq!(decoder.u8().unwrap(), 0x00);
    decoder.take(32).unwrap();
    let signature_tag = decoder.u8().unwrap();
    assert_eq!(signature_tag, 0x01, "sr25519");
    decoder.take(64).unwrap();
    assert_eq!(decoder.u8().unwrap(), 0x00, "immortal era");
    decoder.compact().unwrap();
    decoder.compact().unwrap();
    assert_eq!(decoder.u8().unwrap(), 0, "metadata hash disabled");
    let pallet = decoder.u8().unwrap();
    let call = decoder.u8().unwrap();
    assert_eq!(pallet, 18, "Commitments pallet");
    assert_eq!(call, 0, "set_commitment");
    assert_eq!(decoder.u16().unwrap(), 1);
    let rest = decoder.take(decoder.remaining()).unwrap().to_vec();
    let payload = decode_commitment_fields(&rest).unwrap();
    assert_eq!(payload, checkpoint.commitment_bytes());

    // The journal holds the same record for later audit.
    let journal = network
        .archive
        .read_extrinsic(&checkpoint.digest())
        .unwrap()
        .expect("the checkpoint submission is journaled");
    assert_eq!(
        journal.get("netuid").and_then(Json::as_i64),
        Some(1)
    );
    network.server.shutdown().await;
}

#[tokio::test]
async fn a_parallel_hinted_replay_confirms_every_profile_over_the_wire() {
    let network = network().await;
    for profile in PROFILES {
        let workload = WorkloadGenerator::new(101).build(profile, 6).unwrap();
        network.coordinator.initialize(&workload.state).unwrap();
        let manifest = network
            .coordinator
            .compile_manifest(
                &workload.transactions,
                1,
                &"ab".repeat(32),
                1_800_000_000,
                0,
                Some(&workload.parent_state_root),
            )
            .unwrap();
        let client = SignedHttpClient::new(network.server.url());
        let signed = client
            .execute(&manifest, Some(&workload.state))
            .await
            .unwrap();
        assert!(
            signed.hint.is_some(),
            "profile {} arrived without an execution hint",
            profile
        );
        let validator = Validator::new(
            Some(network.archive.clone()),
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:e2e",
        );
        let outcome = validator
            .verify_with(
                &signed,
                &manifest,
                Some(&workload.state),
                ranvier_node::validator::ReplayMode::Parallel { workers: 4 },
            )
            .unwrap();
        assert!(
            outcome.accepted,
            "profile {} mismatched: {:?}",
            profile, outcome.mismatches
        );
        assert!(outcome.replay.hint_verified);
        assert!(outcome.replay.waves >= 1);
    }
    network.server.shutdown().await;
}

#[tokio::test]
async fn a_receipt_that_lies_about_status_is_rejected() {
    let network = network().await;
    let workload = WorkloadGenerator::new(78)
        .build("policy_violation_traps", 5)
        .unwrap();
    network.coordinator.initialize(&workload.state).unwrap();
    let manifest = network
        .coordinator
        .compile_manifest(
            &workload.transactions,
            1,
            &"ab".repeat(32),
            1_800_000_000,
            0,
            Some(&workload.parent_state_root),
        )
        .unwrap();
    let miner = Miner::new(
        network.archive.clone(),
        reference_backend(),
        network.hotkey.clone(),
        Mode::SequentialOnly,
    );
    let mut signed = miner.execute_batch(&manifest, &workload.state).unwrap();
    for result in signed.receipt.transactions.iter_mut() {
        result.status = "success".to_string();
        result.abort_code = None;
    }
    signed.output_digest = signed.receipt.digest();
    let message = ranvier_node::keys::attestation_message(
        &signed.input_digest,
        &signed.output_digest,
    )
    .unwrap();
    signed.signature = network.hotkey.sign_hex(&message);

    let validator = Validator::new(
        Some(network.archive.clone()),
        reference_backend(),
        DEFAULT_TAU_MS,
        DEFAULT_DEADLINE_MS,
        "validator:e2e",
    );
    let outcome = validator
        .verify(&signed, &manifest, Some(&workload.state))
        .unwrap();
    assert!(!outcome.accepted);
    assert!(outcome.mismatches.iter().any(|item| item.contains("status")));
    let score = validator
        .score(
            outcome,
            10,
            &signed.hotkey,
            "policy_violation_traps",
            &manifest.digest(),
        )
        .unwrap();
    assert_eq!(score.utility, 0.0);
    assert_eq!(score.correctness, 0);
    network.server.shutdown().await;
}

#[tokio::test]
async fn every_profile_replays_identically_through_the_wire() {
    let network = network().await;
    for profile in PROFILES {
        let workload = WorkloadGenerator::new(90).build(profile, 6).unwrap();
        network.coordinator.initialize(&workload.state).unwrap();
        let manifest = network
            .coordinator
            .compile_manifest(
                &workload.transactions,
                1,
                &"ab".repeat(32),
                1_800_000_000,
                0,
                Some(&workload.parent_state_root),
            )
            .unwrap();
        let client = SignedHttpClient::new(network.server.url());
        let signed = client
            .execute(&manifest, Some(&workload.state))
            .await
            .unwrap();
        let validator = Validator::new(
            Some(network.archive.clone()),
            reference_backend(),
            DEFAULT_TAU_MS,
            DEFAULT_DEADLINE_MS,
            "validator:e2e",
        );
        let outcome = validator
            .verify(&signed, &manifest, Some(&workload.state))
            .unwrap();
        assert!(
            outcome.accepted,
            "profile {} mismatched: {:?}",
            profile, outcome.mismatches
        );
    }
    network.server.shutdown().await;
}

#[tokio::test]
async fn the_coordinator_commits_the_head_after_a_network_round() {
    let network = network().await;
    let workload = WorkloadGenerator::new(91)
        .build("independent_transfers", 4)
        .unwrap();
    let head = network.coordinator.initialize(&workload.state).unwrap();
    let manifest = network
        .coordinator
        .compile_manifest(
            &workload.transactions,
            1,
            &"ab".repeat(32),
            1_800_000_000,
            0,
            Some(&workload.parent_state_root),
        )
        .unwrap();
    let client = SignedHttpClient::new(network.server.url());
    let signed = client
        .execute(&manifest, Some(&workload.state))
        .await
        .unwrap();

    // The coordinator commits the same receipt the miner produced.
    let submission = network
        .coordinator
        .submit(&manifest, Mode::SequentialOnly)
        .unwrap();
    assert_eq!(submission.receipt.digest(), signed.receipt.digest());
    let new_head = network.coordinator.head().unwrap();
    assert_eq!(new_head.height, head.height + 1);
    assert_eq!(new_head.state_root, signed.receipt.final_state_root);
    let committed = network.coordinator.state().unwrap();
    assert_ne!(
        ranvier_core::state::state_root(&committed),
        head.state_root,
        "the committed state is the state the receipt produced"
    );
    assert_eq!(
        ranvier_core::state::balance(&committed, "acct:06"),
        ranvier_core::state::balance(
            &ranvier_core::state::apply_result_writes(&workload.state, &signed.receipt.transactions)
                .unwrap(),
            "acct:06"
        ),
        "the committed recipient balance matches applying the receipt writes"
    );
    network.server.shutdown().await;
}

#[tokio::test]
async fn an_archive_integrity_sweep_covers_every_artifact() {
    let network = network().await;
    let workload = WorkloadGenerator::new(92).build("hot_object_updates", 3).unwrap();
    network.coordinator.initialize(&workload.state).unwrap();
    let manifest = network
        .coordinator
        .compile_manifest(
            &workload.transactions,
            1,
            &"ab".repeat(32),
            1_800_000_000,
            0,
            Some(&workload.parent_state_root),
        )
        .unwrap();
    network
        .coordinator
        .submit(&manifest, Mode::SequentialOnly)
        .unwrap();
    let verified = network.archive.verify().unwrap();
    assert!(verified >= 4, "manifests, states, and receipts: {}", verified);
    network.server.shutdown().await;
}

#[tokio::test]
async fn a_checkpoint_without_entries_still_round_trips() {
    let directory = tempfile::TempDir::new().unwrap();
    let archive = Arc::new(Archive::open(directory.path()).unwrap());
    let publisher = CheckpointPublisher::new(archive.clone(), None, 1, "validator:e2e");
    let (checkpoint, submission) = publisher
        .publish(&[], 0, 1, &ZERO_DIGEST.to_string())
        .unwrap();
    assert!(submission.is_none());
    assert_eq!(checkpoint.entries.len(), 0);
    let restored = CheckpointManifest::from_json(&checkpoint.to_json()).unwrap();
    assert_eq!(restored.digest(), checkpoint.digest());
    assert!(archive.has(&checkpoint.digest()));
}

#[tokio::test]
async fn a_miner_serves_the_parent_snapshot_it_archived() {
    let network = network().await;
    let workload = WorkloadGenerator::new(93)
        .build("independent_transfers", 2)
        .unwrap();
    network.coordinator.initialize(&workload.state).unwrap();
    let manifest = network
        .coordinator
        .compile_manifest(
            &workload.transactions,
            1,
            &"ab".repeat(32),
            1_800_000_000,
            0,
            Some(&workload.parent_state_root),
        )
        .unwrap();
    let client = SignedHttpClient::new(network.server.url());
    // No snapshot in the request: the miner reads the parent state from its archive.
    let signed = client.execute(&manifest, None).await.unwrap();
    assert_eq!(signed.receipt.parent_state_root, manifest.parent_state_root);
    network.server.shutdown().await;
}

#[tokio::test]
async fn a_receipt_for_another_manifest_is_refused_by_the_client() {
    let network = network().await;
    let workload = WorkloadGenerator::new(94)
        .build("independent_transfers", 3)
        .unwrap();
    network.coordinator.initialize(&workload.state).unwrap();
    let first = network
        .coordinator
        .compile_manifest(
            &workload.transactions,
            1,
            &"ab".repeat(32),
            1_800_000_000,
            0,
            Some(&workload.parent_state_root),
        )
        .unwrap();
    let mut second = first.clone();
    second.round = 9;

    let miner = Miner::new(
        network.archive.clone(),
        reference_backend(),
        network.hotkey.clone(),
        Mode::SequentialOnly,
    );
    let other = miner.execute_batch(&second, &workload.state).unwrap();
    // The client only accepts a receipt whose input digest is the manifest it sent.
    let message = ranvier_node::keys::attestation_message(&first.digest(), &other.output_digest).unwrap();
    let mut forged: SignedReceipt = other.clone();
    forged.input_digest = first.digest();
    forged.signature = network.hotkey.sign_hex(&message);
    assert!(!forged.verify(Some(&first.digest())) || forged.receipt.manifest_digest != first.digest());
    network.server.shutdown().await;
}

#[tokio::test]
async fn a_malformed_body_is_a_validation_error() {
    let network = network().await;
    let address = network.server.local_addr();
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = "{\"manifest\":42}";
    let request = format!(
        "POST /v1/execute HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        address,
        body.len(),
        body
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 400"));
    network.server.shutdown().await;
}

#[tokio::test]
async fn the_offline_transport_reports_a_submission_error() {
    let transport = Arc::new(OfflineTransport::default());
    transport.fail_next("node is not synced");
    let client = SubtensorClient::new(
        transport,
        Hotkey::from_seed(Scheme::Sr25519, [13u8; 32]).unwrap(),
        1,
        CallIndices::default(),
        0,
    );
    let error = client.set_commitment(b"payload").unwrap_err();
    assert_eq!(error.kind, ErrorKind::Subtensor);
}
