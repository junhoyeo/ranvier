// SPDX-License-Identifier: AGPL-3.0-or-later
//! Regression coverage for authenticated forced-discard paths in the generic v3 executor.
//!
//! Every mandatory case is first executed against the complete parent, then replayed from
//! the exact sparse openings recorded during that execution. This catches a queue item that
//! advances neither the authenticated cursor nor the sparse/native result consistently.
use anyhow::{ensure, Context, Result};
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    HashValue,
};
use aptos_types::{
    account_config::AccountResource,
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{
        authenticator::{AuthenticationKey, TransactionAuthenticator},
        RawTransaction, SignedTransaction, TransactionStatus,
    },
};
use move_core_types::account_address::AccountAddress;
use ranvier_aptos_executor::{
    sparse_openings::{self, CaptureLimits, RecordingView},
    state_commitment,
    wire::{
        v3_forced::{self, ForcedRecord},
        v3_general::{self, ContextV3, Envelope, Request, TrustedProfile},
    },
    StateSnapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
};

const PARENT_TAG: [u8; 8] = *b"RVAPAR01";
const CAPTURE_LIMITS: CaptureLimits = CaptureLimits {
    max_rows: 4096,
    max_bytes: 2_097_152,
};

#[derive(Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

impl TStateView for Parent {
    type Key = StateKey;

    fn next_version(&self) -> u64 {
        self.version + 1
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }

    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.values
                .get(key)
                .cloned()
                .map(|value| (self.version, value)),
        ))
    }
}

struct CapturedCase {
    full: v3_general::Execution,
    sparse: v3_general::Execution,
    witness_bytes: usize,
}

fn sha3(bytes: &[u8]) -> [u8; 32] {
    *HashValue::sha3_256_of(bytes).as_ref()
}

fn hex(bytes: &[u8]) -> String {
    ranvier_core::sha256::hex(bytes)
}

fn load_parent(path: &Path) -> Result<Parent> {
    let bytes = fs::read(path).with_context(|| format!("read parent {}", path.display()))?;
    let parent: Parent = bcs::from_bytes(&bytes).context("decode parent")?;
    ensure!(
        parent.tag == PARENT_TAG && bcs::to_bytes(&parent)? == bytes,
        "noncanonical parent"
    );
    Ok(parent)
}

fn load_profile(path: &Path) -> Result<TrustedProfile> {
    let bytes = fs::read(path).with_context(|| format!("read profile {}", path.display()))?;
    TrustedProfile::from_bytes_owned(&bytes, &sha3(&bytes))
}

fn configured(
    value: &ranvier_aptos_executor::proving_work_spec::Calibrated<u64>,
    name: &str,
) -> Result<u64> {
    match value {
        ranvier_aptos_executor::proving_work_spec::Calibrated::Value(value) => Ok(*value),
        ranvier_aptos_executor::proving_work_spec::Calibrated::Placeholder => {
            anyhow::bail!("missing configured {name}")
        }
    }
}

fn configured_chain_id(
    value: &ranvier_aptos_executor::proving_work_spec::Calibrated<u8>,
) -> Result<u8> {
    match value {
        ranvier_aptos_executor::proving_work_spec::Calibrated::Value(value) => Ok(*value),
        ranvier_aptos_executor::proving_work_spec::Calibrated::Placeholder => {
            anyhow::bail!("missing configured chain id")
        }
    }
}

fn forced_record(context: &ContextV3, tag: u8, signed_transaction: Vec<u8>) -> ForcedRecord {
    let mut enqueuer = [0u8; 20];
    enqueuer[19] = tag;
    ForcedRecord {
        index: context.forced_from,
        enqueuer,
        enqueue_block: context.anchor_block,
        signed_transaction,
    }
}

fn canonical_signed(bytes: &[u8], name: &str) -> Result<SignedTransaction> {
    let transaction: SignedTransaction = bcs::from_bytes(bytes)
        .with_context(|| format!("decode canonical signed transaction for {name}"))?;
    ensure!(
        bcs::to_bytes(&transaction)? == bytes,
        "noncanonical signed transaction for {name}"
    );
    Ok(transaction)
}

fn parent_sequence(parent: &Parent, address: &AccountAddress) -> Result<u64> {
    let key = StateKey::resource_typed::<AccountResource>(address)?;
    let value = parent
        .values
        .get(&key)
        .context("bounded gas probe requires an existing sender account resource")?;
    Ok(bcs::from_bytes::<AccountResource>(value.bytes())?.sequence_number())
}

fn record_case(
    parent: &Parent,
    context: &ContextV3,
    profile: &TrustedProfile,
    envelope: &Envelope,
) -> Result<CapturedCase> {
    let envelope_bcs = bcs::to_bytes(envelope)?;
    let recording = RecordingView::new(parent);
    let full = v3_general::execute_on_state(&recording, context, &envelope_bcs, 0, profile)?;
    let root = state_commitment(&parent.values)?;
    ensure!(
        *root.as_ref() == context.pre_root && parent.version == context.pre_version,
        "parent/context mismatch"
    );
    let witness_bcs = sparse_openings::export(
        &parent.values,
        root,
        recording.accessed_keys()?,
        &full.outputs,
        CAPTURE_LIMITS,
    )?;
    let request = Request {
        context: context.clone(),
        witness_bcs,
        envelope_bcs,
    };
    let sparse = v3_general::execute(&request, profile)?;
    ensure!(
        sparse.outputs == full.outputs,
        "sparse replay outputs differ from full execution"
    );
    Ok(CapturedCase {
        full,
        sparse,
        witness_bytes: request.witness_bcs.len(),
    })
}

fn check_policy_discard(
    name: &str,
    execution: &v3_general::Execution,
    context: &ContextV3,
    expected_to: [u8; 32],
    expected_accumulator: [u8; 32],
) -> Result<()> {
    let transition = &execution.transition;
    ensure!(
        execution.outputs.is_empty(),
        "{name}: forced discard produced a VM output"
    );
    ensure!(
        execution.obligations.is_empty() && transition.outbox_count == 0,
        "{name}: forced discard produced an outbox obligation"
    );
    ensure!(
        transition.pre_root == context.pre_root && transition.post_root == context.pre_root,
        "{name}: forced discard changed the state root"
    );
    ensure!(
        transition.pre_version == context.pre_version
            && transition.post_version == context.pre_version
            && transition.input_count == 0
            && transition.kept_count == 0,
        "{name}: forced discard advanced the VM version"
    );
    ensure!(
        transition.forced_from == context.forced_from
            && transition.forced_to == expected_to
            && transition.forced_acc_to == expected_accumulator,
        "{name}: forced discard did not advance the authenticated queue prefix"
    );
    ensure!(
        transition.old_boundary == transition.new_boundary
            && transition.new_boundary.supply == context.old_boundary.supply,
        "{name}: forced discard changed accounting or supply"
    );
    ensure!(
        transition.gas_used_total == 0,
        "{name}: forced discard charged VM gas"
    );
    Ok(())
}

fn run_policy_discard(
    name: &str,
    parent: &Parent,
    context: &ContextV3,
    profile: &TrustedProfile,
    tag: u8,
    signed_transaction: Vec<u8>,
    forced_count: usize,
) -> Result<serde_json::Value> {
    let record = forced_record(context, tag, signed_transaction);
    let (expected_to, expected_accumulator) = v3_forced::authenticate_prefix(
        context.chain_id,
        context.queue,
        context.forced_from,
        context.forced_start_accumulator,
        context.anchor_block,
        &[record.clone()],
        forced_count,
    )?;
    let captured = record_case(
        parent,
        context,
        profile,
        &Envelope::Execute {
            forced: vec![record.clone()],
            deposits: vec![],
            users: vec![],
        },
    )?;
    check_policy_discard(
        name,
        &captured.full,
        context,
        expected_to,
        expected_accumulator,
    )?;
    check_policy_discard(
        name,
        &captured.sparse,
        context,
        expected_to,
        expected_accumulator,
    )?;
    // The native full-view prepass intentionally uses zero witness bytes; sparse
    // replay is charged for the capture it just authenticated. All public
    // semantics must match, and the only permitted transition delta is that
    // exact witness-byte charge.
    let witness_cost = u128::from(configured(
        &profile.data().spec.proving_work.witness_byte,
        "witness byte cost",
    )?)
    .checked_mul(u128::try_from(captured.witness_bytes)?)
    .context("witness cost overflow")?;
    ensure!(
        captured.sparse.transition.proving_cost_total
            == captured
                .full
                .transition
                .proving_cost_total
                .checked_add(witness_cost)
                .context("proving cost overflow")?,
        "{name}: sparse replay has an unexpected witness charge"
    );
    let mut full_transition = captured.full.transition.clone();
    full_transition.proving_cost_total = captured.sparse.transition.proving_cost_total;
    ensure!(
        full_transition == captured.sparse.transition,
        "{name}: full and sparse discard semantics differ"
    );
    Ok(json!({
        "case": name,
        "signed_bytes": record.signed_transaction.len(),
        "forced_to": hex(&expected_to),
        "forced_accumulator": hex(&expected_accumulator),
        "witness_bytes": captured.witness_bytes,
        "outputs": 0,
        "gas_used_total": 0,
        "supply": captured.sparse.transition.new_boundary.supply,
    }))
}

fn bounded_keep_probe(
    parent: &Parent,
    context: &ContextV3,
    profile: &TrustedProfile,
    transfer: &SignedTransaction,
    max_gas: u64,
    _forced_count: usize,
) -> Result<serde_json::Value> {
    let key = Ed25519PrivateKey::try_from(&[7u8; 32][..])?;
    let public = Ed25519PublicKey::from(&key);
    let sender = AuthenticationKey::ed25519(&public).account_address();
    ensure!(
        sender == transfer.sender(),
        "transfer fixture uses unexpected signer"
    );
    let sequence = parent_sequence(parent, &sender)?;
    let raw = RawTransaction::new(
        sender,
        sequence,
        transfer.payload().clone(),
        max_gas,
        transfer.gas_unit_price(),
        transfer.expiration_timestamp_secs(),
        transfer.chain_id(),
    );
    let signed = raw.sign(&key, public)?.into_inner();
    signed.verify_signature()?;
    let bytes = bcs::to_bytes(&signed)?;
    let record = forced_record(context, 0x50, bytes);
    let captured = record_case(
        parent,
        context,
        profile,
        &Envelope::Execute {
            forced: vec![record],
            deposits: vec![],
            users: vec![],
        },
    )?;
    ensure!(
        captured.full.outputs == captured.sparse.outputs,
        "bounded gas probe sparse/full outputs differ"
    );
    let transition = &captured.sparse.transition;
    if captured.sparse.outputs.is_empty() {
        return Ok(json!({
            "attempted": true,
            "kept": false,
            "parent_sequence": sequence,
            "signed_max_gas": max_gas,
            "reason": "the current VM/profile did not admit a Keep at the forced cap",
            "witness_bytes": captured.witness_bytes,
            "forced_to": hex(&transition.forced_to),
        }));
    }
    ensure!(
        captured.sparse.outputs.len() == 1
            && matches!(
                captured.sparse.outputs[0].status(),
                TransactionStatus::Keep(_)
            ),
        "bounded gas probe produced an unexpected forced output"
    );
    ensure!(
        transition.gas_used_total <= u128::from(max_gas)
            && captured.sparse.outputs[0].gas_used() <= max_gas,
        "bounded gas Keep exceeded its signed maximum"
    );
    Ok(json!({
        "attempted": true,
        "kept": true,
        "parent_sequence": sequence,
        "signed_max_gas": max_gas,
        "gas_used_total": transition.gas_used_total,
        "witness_bytes": captured.witness_bytes,
        "forced_to": hex(&transition.forced_to),
    }))
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    ensure!(
        args.len() == 6 || args.len() == 7,
        "forced-cases PROFILE POST_PARENT CONTEXT_JSON TRANSFER_SIGNED SPONSORED_ENVELOPE OUT_JSON [--probe-low-gas]"
    );
    let probe_low_gas = match args.get(6) {
        None => false,
        Some(flag) if flag == Path::new("--probe-low-gas") => true,
        Some(_) => anyhow::bail!("unknown forced-cases option"),
    };
    let profile = load_profile(&args[0])?;
    let parent = load_parent(&args[1])?;
    let context: ContextV3 = serde_json::from_slice(&fs::read(&args[2])?)?;
    let transfer_bytes = fs::read(&args[3])?;
    let transfer = canonical_signed(&transfer_bytes, "transfer fixture")?;
    ensure!(
        transfer.chain_id().id() == configured_chain_id(&profile.data().spec.chain_id)?,
        "transfer fixture chain does not match profile"
    );
    let sponsored_envelope_bytes = fs::read(&args[4])?;
    let sponsored_envelope: Envelope = bcs::from_bytes(&sponsored_envelope_bytes)?;
    ensure!(
        bcs::to_bytes(&sponsored_envelope)? == sponsored_envelope_bytes,
        "noncanonical sponsored envelope"
    );
    let sponsored_bytes = match sponsored_envelope {
        Envelope::Execute { users, .. } if users.len() == 1 => users.into_iter().next().unwrap(),
        _ => anyhow::bail!("sponsored fixture must have exactly one user transaction"),
    };
    let sponsored = canonical_signed(&sponsored_bytes, "sponsored fixture")?;
    ensure!(
        matches!(
            sponsored.authenticator(),
            TransactionAuthenticator::FeePayer { .. }
        ),
        "sponsored fixture is not a fee-payer transaction"
    );

    let policy = &profile.data().spec.proving_work;
    let forced_count = usize::try_from(configured(&policy.forced_count, "forced count")?)?;
    let forced_bytes = configured(&policy.max_forced_tx_bytes, "forced bytes")?;
    let max_gas = configured(&policy.max_forced_execution_gas, "forced execution gas")?
        .min(configured(&policy.max_forced_io_gas, "forced I/O gas")?);
    ensure!(
        transfer_bytes.len() <= forced_bytes as usize
            && sponsored_bytes.len() <= forced_bytes as usize,
        "fixture exceeds the configured forced byte cap"
    );
    ensure!(
        transfer.max_gas_amount() > max_gas,
        "transfer fixture no longer exercises the forced maximum-gas discard"
    );

    let malformed = vec![0xff];
    let mut bad_signature = transfer_bytes.clone();
    let last = bad_signature.last_mut().context("empty transfer fixture")?;
    *last ^= 1;
    ensure!(
        canonical_signed(&bad_signature, "bad-signature fixture")?
            .verify_signature()
            .is_err(),
        "bad-signature fixture unexpectedly verifies"
    );

    let cases = vec![
        run_policy_discard(
            "malformed_bcs",
            &parent,
            &context,
            &profile,
            1,
            malformed,
            forced_count,
        )?,
        run_policy_discard(
            "bad_signature",
            &parent,
            &context,
            &profile,
            2,
            bad_signature,
            forced_count,
        )?,
        run_policy_discard(
            "unsupported_fee_payer",
            &parent,
            &context,
            &profile,
            3,
            sponsored_bytes,
            forced_count,
        )?,
        run_policy_discard(
            "signed_max_gas_over_forced_cap",
            &parent,
            &context,
            &profile,
            4,
            transfer_bytes,
            forced_count,
        )?,
    ];
    let low_gas_probe = if probe_low_gas {
        Some(bounded_keep_probe(
            &parent,
            &context,
            &profile,
            &transfer,
            max_gas,
            forced_count,
        )?)
    } else {
        None
    };
    let report = json!({
        "profile_sha3": hex(&sha3(&fs::read(&args[0])?)),
        "parent_version": parent.version,
        "context_height": context.height,
        "forced_cap": {
            "count": forced_count,
            "signed_bytes": forced_bytes,
            "signed_max_gas": max_gas,
        },
        "cases": cases,
        "bounded_keep_probe": low_gas_probe,
    });
    fs::write(&args[5], serde_json::to_vec_pretty(&report)?)?;
    println!("forced discard regressions passed: {}", args[5].display());
    Ok(())
}
