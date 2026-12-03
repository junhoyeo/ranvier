//! Offline chain-83 local envelope tests over committed fixtures only.
//!
//! Every input here is checked into the repository: the two window envelopes,
//! their vectors, the v9 withdrawal parent snapshot and the corpus signed
//! batches. No local run artifacts, keys, network or funded state are needed.
use anyhow::{ensure, Context, Result};
use aptos_types::{
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::SignedTransaction,
};
use ranvier_aptos_executor::{
    state_commitment,
    wire::{
        chain83_local::{
            chain83_local_spec, encode_chain83_local_batch, is_chain83_local_batch,
            verify_chain83_local, verify_chain83_local_batch, LocalBatchAnchor,
            CHAIN83_LOCAL_EXECUTION_SPEC_ID, CHAIN83_LOCAL_FEATURES_PREIMAGE_SHA3,
            CHAIN83_LOCAL_FEE_POLICY_ID, CHAIN83_LOCAL_FRAMEWORK_DIGEST,
            CHAIN83_LOCAL_GAS_PREIMAGE_SHA3, CHAIN83_LOCAL_MODULE_BYTECODE_DIGEST,
        },
        execute_native, is_test_tao_batch,
    },
    StateSnapshot,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

#[derive(Deserialize)]
struct Vectors {
    execution_spec_id: String,
    fee_policy_id: String,
    #[serde(default)]
    windows: Vec<Window>,
}

#[derive(Deserialize)]
struct Window {
    name: String,
    envelope: String,
    parent_version: u64,
    parent_root: String,
    #[serde(default)]
    parent: Option<String>,
    input_count: u64,
    ordered_inputs: String,
    transactions: String,
}

fn fixture(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(relative)
}

fn unhex(hex: &str) -> Result<[u8; 32]> {
    ensure!(hex.len() == 64, "bad hex digest length");
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).context("bad hex digest")?;
    }
    Ok(bytes)
}

fn anchor(vectors: &Vectors, window: &Window) -> LocalBatchAnchor {
    LocalBatchAnchor {
        execution_spec_id: vectors.execution_spec_id.clone(),
        chain_id: 83,
        parent_version: window.parent_version,
        parent_root: unhex(&window.parent_root).unwrap(),
        input_count: window.input_count,
        ordered_inputs: unhex(&window.ordered_inputs).unwrap(),
    }
}

fn read_u64_le(bytes: &[u8]) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(raw)
}

fn put_u64_le(value: u64) -> [u8; 8] {
    value.to_le_bytes()
}

/// Read one ULEB128 value, returning (value, consumed length).
fn read_uleb(bytes: &[u8]) -> (usize, usize) {
    let mut value = 0usize;
    let mut shift = 0;
    for (i, b) in bytes.iter().enumerate() {
        value |= usize::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return (value, i + 1);
        }
        shift += 7;
    }
    panic!("truncated ULEB128");
}

fn put_uleb(mut value: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while value >= 128 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

/// Fixed prefix before the transaction vector: tag, 64-char identity, chain,
/// version, root. Documented in the module and mirrored by the Python vectors.
const TX_VECTOR_OFFSET: usize = 8 + 1 + 64 + 1 + 8 + 32;

fn swap_transaction_order(envelope: &[u8]) -> Vec<u8> {
    let (count, header) = read_uleb(&envelope[TX_VECTOR_OFFSET..]);
    assert_eq!(count, 2, "expected a two-transaction window");
    let mut rest = &envelope[TX_VECTOR_OFFSET + header..];
    let mut blobs = Vec::new();
    for _ in 0..count {
        let (len, prefix) = read_uleb(rest);
        blobs.push(rest[prefix..prefix + len].to_vec());
        rest = &rest[prefix + len..];
    }
    assert!(rest.is_empty());
    let mut out = envelope[..TX_VECTOR_OFFSET].to_vec();
    out.extend(put_uleb(count));
    for blob in blobs.iter().rev() {
        out.extend(put_uleb(blob.len()));
        out.extend_from_slice(blob);
    }
    out
}

fn load_vectors() -> Vectors {
    serde_json::from_str(
        &std::fs::read_to_string(fixture("chain83-local-envelope/vectors.json")).unwrap(),
    )
    .unwrap()
}

#[test]
fn committed_windows_verify_and_bind_the_corpus() -> Result<()> {
    let vectors = load_vectors();
    ensure!(vectors.execution_spec_id == CHAIN83_LOCAL_EXECUTION_SPEC_ID);
    ensure!(vectors.fee_policy_id == CHAIN83_LOCAL_FEE_POLICY_ID);
    ensure!(vectors.windows.len() == 2);
    ensure!(vectors.windows[0].name == "payment-v7-9");
    ensure!(vectors.windows[1].name == "withdrawal-v9-10");
    for window in &vectors.windows {
        let envelope = std::fs::read(fixture(&format!(
            "chain83-local-envelope/{}",
            window.envelope
        )))?;
        ensure!(is_chain83_local_batch(&envelope));
        ensure!(!is_test_tao_batch(&envelope));
        let verified = verify_chain83_local_batch(&envelope, &anchor(&vectors, window))?;
        ensure!(
            format!("{:x}", verified.digest()) == window.ordered_inputs,
            "envelope digest mismatch"
        );
        ensure!(verified.parent_version() == window.parent_version);
        ensure!(format!("{:x}", verified.parent_root()) == window.parent_root);
        ensure!(
            u64::try_from(verified.transactions().len())? == window.input_count,
            "input count mismatch"
        );
        ensure!(
            &envelope[9..9 + 64] == CHAIN83_LOCAL_EXECUTION_SPEC_ID.as_bytes(),
            "build identity is not the pinned qualification"
        );
        let corpus = std::fs::read(fixture(&format!(
            "chain83-local-envelope/{}",
            window.transactions
        )))?;
        ensure!(
            bcs::to_bytes(&verified.signed_batch_bcs()?)? == corpus,
            "envelope transactions differ from the committed corpus batch"
        );
        if let Some(parent) = &window.parent {
            let parent_bytes = std::fs::read(fixture(&format!("chain83-local-envelope/{parent}")))?;
            let state_bound = verify_chain83_local(&parent_bytes, &envelope)?;
            ensure!(state_bound.digest() == verified.digest());
        }
    }
    Ok(())
}

#[test]
fn encoding_reproduces_the_committed_withdrawal_envelope() -> Result<()> {
    let parent_bytes = std::fs::read(fixture("tao-withdraw-linear/parent.bcs"))?;
    let parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(parent.tag == *b"RVAPAR01" && parent.version == 9);
    let root = state_commitment(&parent.values)?;
    ensure!(
        format!("{root:x}") == "4f55acbfa2b1dd186832341099cc6fd947d4b884847402dba3b935deac66aac9"
    );
    let spec = chain83_local_spec(&parent.values)?;
    ensure!(spec.framework_digest == CHAIN83_LOCAL_FRAMEWORK_DIGEST);
    ensure!(spec.module_bytecode_digest == CHAIN83_LOCAL_MODULE_BYTECODE_DIGEST);
    ensure!(spec.gas_preimage_sha3 == CHAIN83_LOCAL_GAS_PREIMAGE_SHA3);
    ensure!(spec.features_preimage_sha3 == CHAIN83_LOCAL_FEATURES_PREIMAGE_SHA3);
    ensure!(spec.asset_status == "local-only; unbacked; not redeemable");
    let tx: SignedTransaction = bcs::from_bytes(&std::fs::read(fixture(
        "tao-withdraw-linear/transaction.bcs",
    ))?)?;
    ensure!(tx.chain_id().id() == 83);
    let encoded =
        encode_chain83_local_batch(&spec, parent.version, root, std::slice::from_ref(&tx))?;
    let committed = std::fs::read(fixture("chain83-local-envelope/withdrawal-envelope.bcs"))?;
    ensure!(
        encoded == committed,
        "re-encoding differs from the committed envelope"
    );
    Ok(())
}

#[test]
fn envelope_mutations_fail_closed() -> Result<()> {
    let vectors = load_vectors();
    let window = &vectors.windows[0];
    let good = &anchor(&vectors, window);
    let envelope = std::fs::read(fixture(&format!(
        "chain83-local-envelope/{}",
        window.envelope
    )))?;
    // Tag swaps into other domains, including the chain-79 RVRBAT01 frame.
    for tag in [&b"RVRBAT01"[..], &b"RVABAT01"[..], &b"RVQBAT02"[..]] {
        let mut wrong = envelope.clone();
        wrong[..8].copy_from_slice(tag);
        ensure!(
            verify_chain83_local_batch(&wrong, good).is_err(),
            "tag {tag:?} accepted"
        );
    }
    // Domain swap: the chain-79 test-Tao identity must not verify as chain83.
    let mut wrong = envelope.clone();
    wrong[9..9 + 64]
        .copy_from_slice(b"0379c8c3142fb974a4eceb7310059b6150fc6b7035353e318868d198e2e057ec");
    ensure!(
        verify_chain83_local_batch(&wrong, good).is_err(),
        "chain-79 execution spec accepted"
    );
    let mut wrong = envelope.clone();
    wrong[73] = 79;
    ensure!(
        verify_chain83_local_batch(&wrong, good).is_err(),
        "chain-79 field accepted"
    );
    let mut wrong = envelope.clone();
    wrong[74..82].copy_from_slice(&put_u64_le(read_u64_le(&envelope[74..82]) + 1));
    ensure!(
        verify_chain83_local_batch(&wrong, good).is_err(),
        "wrong parent version accepted"
    );
    let mut wrong = envelope.clone();
    wrong[82] ^= 1;
    ensure!(
        verify_chain83_local_batch(&wrong, good).is_err(),
        "wrong parent root accepted"
    );
    let mut wrong = envelope.clone();
    wrong.push(0);
    ensure!(
        verify_chain83_local_batch(&wrong, good).is_err(),
        "trailing bytes accepted"
    );
    let swapped = swap_transaction_order(&envelope);
    ensure!(swapped != envelope);
    ensure!(
        verify_chain83_local_batch(&swapped, good).is_err(),
        "reordered transactions accepted"
    );
    // Anchor-side mutations must also reject, including a self-selected identity.
    for mutate in [
        |a: &mut LocalBatchAnchor| a.execution_spec_id = "0".repeat(64),
        |a: &mut LocalBatchAnchor| a.execution_spec_id.push('0'),
        |a: &mut LocalBatchAnchor| a.chain_id = 79,
        |a: &mut LocalBatchAnchor| a.parent_version += 1,
        |a: &mut LocalBatchAnchor| a.parent_root[0] ^= 1,
        |a: &mut LocalBatchAnchor| a.input_count = 1,
        |a: &mut LocalBatchAnchor| a.ordered_inputs[0] ^= 1,
    ] {
        let mut wrong = good.clone();
        mutate(&mut wrong);
        ensure!(
            verify_chain83_local_batch(&envelope, &wrong).is_err(),
            "mutated anchor accepted"
        );
    }
    Ok(())
}

#[test]
fn state_derived_qualification_fails_closed() -> Result<()> {
    let parent: Parent =
        bcs::from_bytes(&std::fs::read(fixture("tao-withdraw-linear/parent.bcs"))?)?;
    let values = &parent.values;
    let flip = |state: &StateSnapshot, key: &StateKey| -> StateValue {
        let mut bytes = state.get(key).unwrap().bytes().as_ref().to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        StateValue::new_legacy(bytes.into())
    };
    let gas = StateKey::on_chain_config::<aptos_types::on_chain_config::GasScheduleV2>()?;
    let features = StateKey::on_chain_config::<aptos_types::on_chain_config::Features>()?;
    let mut wrong = values.clone();
    wrong.insert(gas.clone(), flip(values, &gas));
    ensure!(
        chain83_local_spec(&wrong).is_err(),
        "mutated gas schedule accepted"
    );
    let mut wrong = values.clone();
    wrong.insert(features.clone(), flip(values, &features));
    ensure!(
        chain83_local_spec(&wrong).is_err(),
        "mutated features accepted"
    );
    let mut wrong = values.clone();
    wrong.remove(&StateKey::module(
        &move_core_types::account_address::AccountAddress::ONE,
        move_core_types::ident_str!("coin"),
    ));
    ensure!(
        chain83_local_spec(&wrong).is_err(),
        "removed framework module accepted"
    );
    let mut wrong = values.clone();
    wrong.insert(
        StateKey::on_chain_config::<aptos_types::chain_id::ChainId>()?,
        StateValue::new_legacy(bcs::to_bytes(&aptos_types::chain_id::ChainId::new(79))?.into()),
    );
    ensure!(
        chain83_local_spec(&wrong).is_err(),
        "chain-79 state accepted"
    );
    // A chain79-shaped RVRBAT01 batch carrying the chain-79 identity is not
    // this domain either: crosswise rejection in both directions.
    let vectors = load_vectors();
    let envelope = std::fs::read(fixture(&format!(
        "chain83-local-envelope/{}",
        vectors.windows[0].envelope
    )))?;
    let mut legacy = envelope.clone();
    legacy[..8].copy_from_slice(b"RVRBAT01");
    legacy[9..9 + 64]
        .copy_from_slice(b"0379c8c3142fb974a4eceb7310059b6150fc6b7035353e318868d198e2e057ec");
    legacy[73] = 79;
    ensure!(!is_chain83_local_batch(&legacy));
    ensure!(is_test_tao_batch(&legacy));
    ensure!(
        verify_chain83_local_batch(&legacy, &anchor(&vectors, &vectors.windows[0])).is_err(),
        "chain-79 RVRBAT01 batch accepted as chain83 local"
    );
    Ok(())
}

#[test]
fn generic_ledger_paths_reject_the_local_envelope() -> Result<()> {
    let parent = std::fs::read(fixture("tao-withdraw-linear/parent.bcs"))?;
    let vectors = load_vectors();
    let envelope = std::fs::read(fixture(&format!(
        "chain83-local-envelope/{}",
        vectors.windows[1].envelope
    )))?;
    ensure!(
        execute_native(&parent, &envelope, ranvier_core::Mode::SequentialOnly, 1).is_err(),
        "generic native ledger admitted the chain83 local envelope"
    );
    // An RVRBAT01-tagged batch with the chain-79 field is rejected by the
    // existing decode path; with a chain-83 field it is rejected crosswise.
    let mut legacy = envelope.clone();
    legacy[..8].copy_from_slice(b"RVRBAT01");
    legacy[9..9 + 64]
        .copy_from_slice(b"0379c8c3142fb974a4eceb7310059b6150fc6b7035353e318868d198e2e057ec");
    legacy[73] = 79;
    ensure!(
        execute_native(&parent, &legacy, ranvier_core::Mode::SequentialOnly, 1).is_err(),
        "chain-79 batch accepted against a chain-83 parent"
    );
    legacy[73] = 83;
    ensure!(
        execute_native(&parent, &legacy, ranvier_core::Mode::SequentialOnly, 1).is_err(),
        "RVRBAT01 with a chain-83 field accepted"
    );
    Ok(())
}
