// SPDX-License-Identifier: AGPL-3.0-or-later
//! SOURCE-ONLY local batch replay over an authenticated sparse witness.
//! Captures the minimal witness for the N-payment batch, executes it through
//! the one-VM batch path, and requires byte-equal outputs and post root with
//! the independent full-state reference. A failing transaction is recorded
//! with its fee; the batch still completes. Negative controls reject a
//! reordered batch, a tampered signature, a missing opening, an extra opening
//! and a wrong root. Not a proof, an accepted head or L1 authority.
#[path = "support/batch_lineage.rs"]
mod batch_lineage;
#[path = "support/sparse_openings.rs"]
mod openings;
use anyhow::{bail, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    state_store::state_key::StateKey,
    transaction::{SignedTransaction, TransactionOutput, TransactionStatus},
};
use move_core_types::{identifier::Identifier, language_storage::ModuleId};
use ranvier_aptos_executor::{
    authenticated_state::{WitnessRow, WitnessState},
    state_commitment,
    wire::{chain184_batch, chain83_alpha::TrustedPins},
    StateSnapshot,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    time::Instant,
};

#[derive(Deserialize, Serialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

fn pins_from(parent: &Parent, txns: &[SignedTransaction], root: HashValue) -> Result<TrustedPins> {
    let first = txns.first().context("empty batch")?;
    let args = match first.payload() {
        aptos_types::transaction::TransactionPayload::EntryFunction(entry) => entry.clone(),
        _ => bail!("unsupported payload"),
    };
    let owner: move_core_types::account_address::AccountAddress = bcs::from_bytes(&args.args()[0])?;
    let provider: move_core_types::account_address::AccountAddress =
        bcs::from_bytes(&args.args()[2])?;
    let module =
        |name: &str| -> Result<ModuleId> { Ok(ModuleId::new(owner, Identifier::new(name)?)) };
    let module_hash = |name: &str| -> Result<HashValue> {
        let key = StateKey::module_id(&module(name)?);
        Ok(HashValue::sha3_256_of(
            parent
                .values
                .get(&key)
                .with_context(|| format!("module {name} absent"))?
                .bytes(),
        ))
    };
    Ok(TrustedPins {
        parent_version: parent.version,
        parent_root: root,
        framework_digest: ranvier_aptos_executor::profile::framework_digest(&parent.values)?,
        owner,
        agent: first.sender(),
        payer: first
            .authenticator_ref()
            .fee_payer_address()
            .context("missing payer")?,
        provider,
        fee_holding: aptos_types::account_address::create_resource_address(
            move_core_types::account_address::AccountAddress::ONE,
            b"ranvier fee holding",
        ),
        fixture_module_sha3: module_hash("fixture_alpha")?,
        vault_module_sha3: module_hash("payment_vault")?,
    })
}

/// True when the batch adapter rejected the attempt at its own witness-closure
/// boundary for `cause`. `execute_batch` runs `ensure_no_extra` before it
/// returns an observation and wraps a failure with the context
/// `witness closure at the adapter boundary`, so both strings belong to the
/// same rejection.
fn is_boundary_closure_rejection(err: &anyhow::Error, cause: &str) -> bool {
    let chain = format!("{err:#}");
    chain.contains("witness closure at the adapter boundary") && chain.contains(cause)
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [parent_path, transactions_path, outputs_path, poststate_path, new_witness] =
        args.as_slice()
    else {
        bail!(
            "usage: chain184_prepared_batch_replay PARENT TRANSACTIONS OUTPUTS POSTSTATE NEW_WITNESS"
        );
    };
    let parent_bytes = fs::read(parent_path)?;
    let parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && bcs::to_bytes(&parent)? == parent_bytes,
        "bad parent"
    );
    let root = state_commitment(&parent.values)?;
    let txns: Vec<SignedTransaction> = bcs::from_bytes(&fs::read(transactions_path)?)?;
    let expected_outputs = fs::read(outputs_path)?;
    let poststate: Parent = bcs::from_bytes(&fs::read(poststate_path)?)?;
    let expected_post_root = state_commitment(&poststate.values)?;
    let pins = pins_from(&parent, &txns, root)?;
    let signed_bcs = bcs::to_bytes(&txns)?;
    // Local-only statement context for the withdrawal obligation leaves.
    // A qualified guest binds these from contract-checked context instead.
    let context = chain184_batch::BatchContext {
        instance: [
            0x88, 0x8a, 0xae, 0x77, 0x82, 0xd1, 0xd3, 0x62, 0x49, 0x50, 0x64, 0xd9, 0xe3, 0x47,
            0xb6, 0x7e, 0xc1, 0x0d, 0x21, 0xcf, 0xfe, 0x8b, 0x5d, 0xef, 0xa8, 0x96, 0x28, 0x6a,
            0xb8, 0x5b, 0x9b, 0xdb,
        ],
        epoch: 7,
        height: 2,
    };
    let (fixture, vault) = if cfg!(feature = "local-batch-fixtures")
        && env::var("RANVIER_CHAIN184_TESTLINEAGE").as_deref() == Ok("1")
    {
        (
            "3119e11e10e825c793665a61d52027e8fea5d47962acaf2a6a5993746b2bcf7c",
            "8df07147869a0d3512f541c41fb0e05fb4b3ae1d51531194fa5f83aaf72e7e8d",
        )
    } else {
        (
            "636a4b6dc78035598db6a98826057fc1320d229d004c188377867ddd22f21a21",
            "5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb",
        )
    };
    ensure!(
        format!("{:x}", pins.fixture_module_sha3) == fixture
            && format!("{:x}", pins.vault_module_sha3) == vault,
        "wrong prepared TEST modules"
    );
    // Iterative capture: add openings for every recorded missing key, prune
    // unused rows when the adapter rejects them, converge to the minimal
    // witness. The seed carries the rows every batch reads first (modules,
    // chain, features, gas schedule) so the witness is never empty.
    let leaves = openings::leaves(&parent.values)?;
    let mut rows: BTreeMap<StateKey, WitnessRow> = BTreeMap::new();
    for key in [
        StateKey::module_id(&ModuleId::new(
            pins.owner,
            Identifier::new("fixture_alpha")?,
        )),
        StateKey::module_id(&ModuleId::new(
            pins.owner,
            Identifier::new("payment_vault")?,
        )),
        StateKey::on_chain_config::<aptos_types::chain_id::ChainId>()?,
        StateKey::on_chain_config::<aptos_types::on_chain_config::Features>()?,
        StateKey::on_chain_config::<aptos_types::on_chain_config::GasScheduleV2>()?,
        StateKey::on_chain_config::<aptos_types::on_chain_config::CurrentTimeMicroseconds>()?,
    ] {
        rows.insert(
            key.clone(),
            openings::opening(&parent.values, &leaves, root, key)?,
        );
    }
    let mut final_bytes = None;
    let start = Instant::now();
    let mut capture_rounds = 0usize;
    let mut capture_prunes = 0usize;
    let mut capture_pruned_rows = 0usize;
    for _ in 0..8192 {
        capture_rounds += 1;
        let bytes = bcs::to_bytes(&rows.values().cloned().collect::<Vec<_>>())?;
        let view = WitnessState::new(root, parent.version, &bytes)?;
        // The block executor panics on storage errors during delta
        // materialization; the witness has already recorded the missing key
        // by then, so catch the unwind and let the capture loop add openings.
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // Capture only reads made by the adapter. A capture-only cursor
            // read would leave an unused opening in the measured replay.
            batch_lineage::execute_batch(&view, &signed_bcs, &pins, &context)
        }));
        let missing = view.missing_keys()?;
        if !missing.is_empty() {
            let mut added = 0usize;
            for key in missing {
                if !rows.contains_key(&key) {
                    rows.insert(
                        key.clone(),
                        openings::opening(&parent.values, &leaves, root, key)?,
                    );
                    added += 1;
                }
            }
            ensure!(added > 0, "missing access did not advance capture");
            continue;
        }
        match attempt {
            // The adapter enforces witness closure before it returns an
            // observation, so success is only reachable for a minimal witness.
            // Re-check locally so the example states the property it relies on.
            Ok(Ok(_)) => {
                view.ensure_no_extra()
                    .context("adapter observation over an unclosed witness")?;
                final_bytes = Some(bytes);
                break;
            }
            // The boundary reports a surplus row as an error rather than
            // returning an observation, so this rejection is the pruning
            // trigger: drop the rows execution never read and retry.
            Ok(Err(err)) if is_boundary_closure_rejection(&err, "unused witness row") => {
                let used = view.accessed_keys()?;
                let old = rows.len();
                rows.retain(|k, _| used.contains(k));
                ensure!(
                    rows.len() < old && !rows.is_empty(),
                    "cannot prune unused openings"
                );
                capture_prunes += 1;
                capture_pruned_rows += old - rows.len();
            }
            Ok(Err(err)) => return Err(err.context("batch replay failure without missing key")),
            Err(_) => {
                bail!("batch replay panicked without a recorded missing key")
            }
        }
    }
    let capture_secs = start.elapsed().as_secs_f64();
    let witness_bytes = final_bytes.context("sparse capture did not converge")?;
    let witness = WitnessState::new(root, parent.version, &witness_bytes)?;
    // The measured replay: one witness, one VM/module cache, one execute call.
    let start = Instant::now();
    let observation = batch_lineage::execute_batch(&witness, &signed_bcs, &pins, &context)?;
    let replay_secs = start.elapsed().as_secs_f64();
    // Full-state equivalence, including the recorded kept abort.
    ensure!(
        observation.outputs_bcs == expected_outputs,
        "sparse batch outputs differ from the independent full-state reference"
    );
    ensure!(
        observation.final_root == expected_post_root,
        "sparse batch post root differs from the retained full-state post root"
    );
    ensure!(
        observation.final_version == poststate.version
            && observation.statuses.len() == txns.len()
            && observation.fees.len() == txns.len()
            && observation.payment_states.len() == txns.len() + 1
            && observation.tx_roots.len() == txns.len(),
        "batch observation shape mismatch"
    );
    // Negative controls: reordered batch, tampered signature, missing opening,
    // extra opening, wrong root.
    let mut reordered = txns.clone();
    if reordered.len() > 1 {
        reordered.swap(0, 1);
        ensure!(
            batch_lineage::execute_batch(&witness, &bcs::to_bytes(&reordered)?, &pins, &context)
                .is_err(),
            "reordered batch accepted"
        );
    }
    let mut tampered = signed_bcs.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    ensure!(
        batch_lineage::execute_batch(&witness, &tampered, &pins, &context).is_err(),
        "tampered signature accepted"
    );
    let rows_vec: Vec<WitnessRow> = bcs::from_bytes(&witness_bytes)?;
    // Explicit pruning/retry control. A converged capture only shows the loop
    // terminated; it does not show that the prune-and-retry branch ran. Seed
    // the converged witness with authenticated openings for parent slots the
    // batch never reads, require the adapter to reject them at its boundary,
    // then run the same prune-and-retry step and require convergence back to
    // exactly the minimal row set.
    let pruning_control;
    {
        let minimal: std::collections::BTreeSet<StateKey> =
            rows_vec.iter().map(|r| r.key.clone()).collect();
        let mut surplus: BTreeMap<StateKey, WitnessRow> = rows_vec
            .iter()
            .cloned()
            .map(|r| (r.key.clone(), r))
            .collect();
        let mut injected = 0usize;
        for key in parent.values.keys() {
            if injected == 3 {
                break;
            }
            if minimal.contains(key) {
                continue;
            }
            surplus.insert(
                key.clone(),
                openings::opening(&parent.values, &leaves, root, key.clone())?,
            );
            injected += 1;
        }
        ensure!(
            injected == 3,
            "not enough parent slots to build the pruning control"
        );
        let mut rounds = 0usize;
        let mut pruned_rows = 0usize;
        let mut converged = false;
        for _ in 0..64 {
            let bytes = bcs::to_bytes(&surplus.values().cloned().collect::<Vec<_>>())?;
            let view = WitnessState::new(root, parent.version, &bytes)?;
            match batch_lineage::execute_batch(&view, &signed_bcs, &pins, &context) {
                Ok(_) => {
                    view.ensure_no_extra()
                        .context("pruning control left an unclosed witness")?;
                    converged = true;
                    break;
                }
                Err(err) if is_boundary_closure_rejection(&err, "unused witness row") => {
                    let used = view.accessed_keys()?;
                    let old = surplus.len();
                    surplus.retain(|k, _| used.contains(k));
                    ensure!(surplus.len() < old, "pruning control did not remove a row");
                    rounds += 1;
                    pruned_rows += old - surplus.len();
                }
                Err(err) => {
                    return Err(err.context("pruning control failed for a non-closure reason"))
                }
            }
        }
        ensure!(converged, "pruning control did not converge");
        ensure!(
            surplus.len() == rows_vec.len() && surplus.keys().eq(minimal.iter()),
            "pruning control did not converge to the minimal witness"
        );
        ensure!(
            rounds >= 1 && pruned_rows == injected,
            "pruning control counters disagree"
        );
        pruning_control = serde_json::json!({
            "injected_surplus_rows": injected,
            "prune_rounds": rounds,
            "pruned_rows": pruned_rows,
            "converged_rows": surplus.len(),
        });
    }
    let mut missing = rows_vec.clone();
    let dropped = missing.remove(0);
    let missing_view = WitnessState::new(root, parent.version, &bcs::to_bytes(&missing)?)?;
    let missing_result = batch_lineage::execute_batch(&missing_view, &signed_bcs, &pins, &context);
    ensure!(
        missing_result.is_err() && missing_view.missing_keys()?.contains(&dropped.key),
        "missing opening accepted or wrong failure"
    );
    let extra_key = StateKey::module(
        &move_core_types::account_address::AccountAddress::ONE,
        move_core_types::ident_str!("irrelevant_184_batch_control"),
    );
    ensure!(
        !rows_vec.iter().any(|r| r.key == extra_key),
        "extra key exists"
    );
    let mut extra = rows_vec.clone();
    extra.push(openings::opening(&parent.values, &leaves, root, extra_key)?);
    let extra_view = WitnessState::new(root, parent.version, &bcs::to_bytes(&extra)?)?;
    // The adapter enforces closure itself: a surplus row must be rejected at
    // the boundary, not accepted and left to an external check.
    let extra_error = batch_lineage::execute_batch(&extra_view, &signed_bcs, &pins, &context)
        .err()
        .context("extra opening was accepted")?;
    ensure!(
        is_boundary_closure_rejection(&extra_error, "unused witness row"),
        "unexpected extra-opening rejection: {extra_error:#}"
    );
    ensure!(
        WitnessState::new(
            HashValue::sha3_256_of(b"wrong root"),
            parent.version,
            &witness_bytes
        )
        .is_err(),
        "wrong root accepted"
    );
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&observation.outputs_bcs)?;
    let aborts = observation
        .statuses
        .iter()
        .filter(|s| matches!(s, chain184_batch::BatchTxStatus::KeptAbort { .. }))
        .count();
    let successes = observation.statuses.len() - aborts;
    let statuses: Vec<String> = outputs
        .iter()
        .map(|o| match o.status() {
            TransactionStatus::Keep(aptos_types::transaction::ExecutionStatus::Success) => {
                "success".into()
            }
            TransactionStatus::Keep(aptos_types::transaction::ExecutionStatus::MoveAbort {
                code,
                ..
            }) => format!("kept_abort:{code}"),
            other => format!("{other:?}"),
        })
        .collect();
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(new_witness)?
        .write_all(&witness_bytes)?;
    // Guest-measurement pins for this local lineage, mirroring the draft
    // guest's BCS field order. Local-only measurement convenience.
    #[derive(serde::Serialize)]
    struct GuestPins {
        parent_root: [u8; 32],
        parent_version: u64,
        owner: [u8; 32],
        agent: [u8; 32],
        payer: [u8; 32],
        provider: [u8; 32],
        fee_holding: [u8; 32],
        fixture_module_sha3: [u8; 32],
        vault_module_sha3: [u8; 32],
        instance: [u8; 32],
        epoch: u64,
        height: u64,
    }
    let guest_pins = GuestPins {
        parent_root: *root.as_ref(),
        parent_version: parent.version,
        owner: pins.owner.into_bytes(),
        agent: pins.agent.into_bytes(),
        payer: pins.payer.into_bytes(),
        provider: pins.provider.into_bytes(),
        fee_holding: pins.fee_holding.into_bytes(),
        fixture_module_sha3: *pins.fixture_module_sha3.as_ref(),
        vault_module_sha3: *pins.vault_module_sha3.as_ref(),
        instance: context.instance,
        epoch: context.epoch,
        height: context.height,
    };
    let witness_path = Path::new(new_witness);
    let pins_path = witness_path.with_file_name("pins.bcs");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pins_path)?
        .write_all(&bcs::to_bytes(&guest_pins)?)?;
    let report = serde_json::json!({
        "diagnostic_only": true,
        "chain": 184,
        "parent_root": format!("{root:x}"),
        "post_root": format!("{:x}", observation.final_root),
        "final_version": observation.final_version,
        "transaction_count": txns.len(),
        "successes": successes,
        "kept_aborts": aborts,
        "withdrawn_rao": observation.withdrawn_rao.to_string(),
        "outbox_count": observation.outbox_count,
        "outbox_root": ranvier_core::sha256::hex(&observation.outbox_root),
        "withdrawal": observation.withdrawal.as_ref().map(|w| serde_json::json!({
            "index": w.index,
            "amount": w.amount,
            "request_digest": ranvier_core::sha256::hex(&w.request_digest),
            "intent": ranvier_core::sha256::hex(&w.intent),
        })),
        "statuses": statuses,
        "holding_inflow_rao": observation.holding_inflow_rao.to_string(),
        "new_refundable_principal_rao": observation.new_refundable_principal_rao.to_string(),
        "non_storage_remainder_rao": observation.non_storage_remainder_rao.to_string(),
        "witness_rows": rows_vec.len(),
        "witness_present": rows_vec.iter().filter(|r| r.value.is_some()).count(),
        "witness_absent": rows_vec.iter().filter(|r| r.value.is_none()).count(),
        "witness_bytes": witness_bytes.len(),
        "witness_sha3": format!("{:x}", HashValue::sha3_256_of(&witness_bytes)),
        "capture_rounds": capture_rounds,
        "capture_prunes": capture_prunes,
        "capture_pruned_rows": capture_pruned_rows,
        "pruning_control": pruning_control,
        "capture_seconds": capture_secs,
        "replay_seconds": replay_secs,
        "outputs_sha3": format!("{:x}", HashValue::sha3_256_of(&observation.outputs_bcs)),
        "fixture_module_sha3": format!("{:x}", pins.fixture_module_sha3),
        "vault_module_sha3": format!("{:x}", pins.vault_module_sha3),
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
