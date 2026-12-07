//! One fixed, non-authoritative post-payload charge probe. Not a proof or pin.
#[path = "support/sign_true_oog.rs"]
mod sign_true_oog;

use anyhow::{ensure, Context, Result};
use aptos_types::state_store::state_key::StateKey;
use move_core_types::account_address::AccountAddress;
use ranvier_aptos_executor::wire::{
    batch_digest,
    diagnostic_v3::{observe_principal, output_bcs, snapshot_value},
};
use ranvier_v3_native_diagnostic::RootCheckedDiagnostic;
use std::{env, fs, path::PathBuf};

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [genesis_file, publication_file, cases_dir, output_dir] = args.as_slice() else {
        anyhow::bail!("usage: capture_fixed_charge_probe GENESIS PUBLICATION_SIGNED AUDITED_CASE_DIR NEW_OUTPUT_DIR");
    };
    let genesis = fs::read(genesis_file)?;
    let publication = fs::read(publication_file)?;
    let cases = PathBuf::from(cases_dir);
    let out = PathBuf::from(output_dir);
    fs::create_dir(&out).context("output directory must be new")?;
    let mut runner = RootCheckedDiagnostic::open(&genesis)?;
    runner.issue_next_batch()?;
    runner.issue_next_batch()?;
    runner.step(&publication)?;
    for name in ["create", "delete", "recreate", "abort"] {
        runner.step(&fs::read(cases.join(format!("{name}.signed.bcs")))?)?;
    }
    let parent = runner.parent_bcs()?;
    let parent_root = runner.root().to_string();
    let signed = bcs::to_bytes(&sign_true_oog::signed_true_oog_candidate()?)?;
    fs::write(out.join("probe.parent.bcs"), &parent)?;
    fs::write(out.join("probe.signed.bcs"), &signed)?;
    let (trace, output, successor, root) = runner.capture_fixed_charge_probe(&signed)?;
    let trace_bytes = serde_json::to_vec_pretty(&trace)?;
    fs::write(out.join("probe.trace.json"), &trace_bytes)?;
    let bindings = serde_json::json!({
        "scope":"unqualified diagnostic raw evidence; not a proof or pin",
        "parent_sha3": batch_digest(&parent), "signed_sha3": batch_digest(&signed),
        "trace_sha3": batch_digest(&trace_bytes),
        "raw_output_sha3": trace.raw_output_bcs.as_ref().map(|bytes| batch_digest(bytes)),
        "successor_sha3": successor.as_ref().map(|bytes| batch_digest(bytes)),
    });
    fs::write(
        out.join("probe.bindings.json"),
        serde_json::to_vec_pretty(&bindings)?,
    )?;
    if let Some(raw) = &trace.raw_output_bcs {
        fs::write(out.join("probe.raw-output.bcs"), raw)?;
    }
    if let Some(output) = &output {
        fs::write(out.join("probe.output.bcs"), output_bcs(output)?)?;
    }
    if let Some(successor) = &successor {
        fs::write(out.join("probe.successor.bcs"), successor)?;
    }
    ensure!(
        runner.parent_bcs()? == parent && runner.root() == parent_root,
        "probe changed approved runner"
    );
    let slot = trace
        .speculative_slot_bcs
        .as_ref()
        .and_then(|bytes| bcs::from_bytes::<Vec<u8>>(bytes).ok());
    let mut expected = vec![0x5au8; 4096];
    expected.push(1);
    let append_observed = trace.payload_completed
        && slot.as_ref() == Some(&expected)
        && trace.speculative_slot_bcs.as_ref().map_or(false, |bytes| {
            bcs::to_bytes(&expected).ok().as_ref() == Some(bytes)
        });
    let creator: AccountAddress =
        "0xbc32ee337dfdad33665506717850c880865de9d97261bfbe0aea08c2b75c2718".parse()?;
    let slot_key = StateKey::resource(
        &creator,
        &"0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042::refund_slot::Slot"
            .parse()?,
    )?;
    let slot_key_bcs = bcs::to_bytes(&slot_key)?;
    let calls = &trace.charge_calls;
    let failures: Vec<_> = calls
        .iter()
        .enumerate()
        .filter(|(_, call)| call.status.is_some())
        .collect();
    let mut phase = 0u8;
    let ordered = calls
        .iter()
        .filter(|call| call.phase == "storage_outer")
        .count()
        <= 1
        && calls.iter().enumerate().all(|(index, call)| {
            let next_phase = match call.phase.as_str() {
                "transaction_io" => 0,
                "event_io" => 1,
                "write_io" => 2,
                "storage_outer" => 3,
                _ => return false,
            };
            if (index == 0 && next_phase != 0)
                || (index > 0 && next_phase == 0)
                || next_phase < phase
            {
                return false;
            }
            phase = next_phase;
            call.balance_after_internal <= call.balance_before_internal
                && (index == 0
                    || calls[index - 1].balance_after_internal == call.balance_before_internal)
        });
    let terminal = failures.len() == 1
        && failures[0].0 + 1 == calls.len()
        && failures[0].1.major_status
            == Some(move_core_types::vm_status::StatusCode::OUT_OF_GAS as u64);
    let failing = if terminal { Some(failures[0].1) } else { None };
    let slot_write = |call: &&aptos_vm::diagnostic_v3::ProbeChargeCall| {
        call.phase == "write_io"
            && call.key.as_deref() == Some(slot_key_bcs.as_slice())
            && call.write_kind.as_deref() == Some("modification")
            && call.write_len
                == trace
                    .speculative_slot_bcs
                    .as_ref()
                    .map(|bytes| bytes.len() as u64)
    };
    let failed_phase_valid = failing.map_or(false, |call| {
        if call.phase == "write_io" {
            slot_write(&call)
        } else if call.phase == "storage_outer" {
            calls
                .iter()
                .any(|prior| prior.status.is_none() && slot_write(&prior))
        } else {
            false
        }
    });
    // storage_outer proves only the outer call failed, not its inner debit.
    let (zero_principal, kept_oog, slot_unchanged, output_matches) =
        if let (Some(output), Some(successor)) = (&output, &successor) {
            let principal = observe_principal(&parent, output)?;
            let zero = principal.slot.added_rao == 0
                && principal.slot.removed_rao == 0
                && principal.bytes.added_rao == 0
                && principal.bytes.removed_rao == 0;
            let no_slot_write = output
                .write_set()
                .write_op_iter()
                .all(|(key, _)| key != &slot_key);
            let pre = snapshot_value(&parent, &slot_key)?;
            let post = snapshot_value(successor, &slot_key)?;
            let same_slot = no_slot_write && pre.is_some() && pre == post;
            let encoded = output_bcs(output)?;
            (
                zero,
                matches!(
                    output.status(),
                    aptos_types::transaction::TransactionStatus::Keep(
                        aptos_types::transaction::ExecutionStatus::OutOfGas
                    )
                ),
                same_slot,
                trace.raw_output_is_lossless == Some(true)
                    && trace.raw_output_bcs.as_deref() == Some(encoded.as_slice()),
            )
        } else {
            (false, false, false, false)
        };
    let bound = trace.post_abort_parent_sha3 == batch_digest(&parent)
        && trace.signed_sha3 == batch_digest(&signed);
    let conclusive = append_observed
        && ordered
        && terminal
        && failed_phase_valid
        && zero_principal
        && kept_oog
        && slot_unchanged
        && output_matches
        && bound
        && root.is_some()
        && trace.final_vm_status_code
            == Some(move_core_types::vm_status::StatusCode::OUT_OF_GAS as u64)
        && trace.observer_error.is_none()
        && trace.root_check_error.is_none();
    let report = serde_json::json!({"scope":"single synthetic non-authoritative diagnostic; not a proof or pin",
        "parent_sha3":batch_digest(&parent), "signed_sha3":batch_digest(&signed), "trace_sha3":batch_digest(&trace_bytes),
        "output_sha3":output.as_ref().map(output_bcs).transpose()?.map(|bytes| batch_digest(&bytes)),
        "successor_sha3":successor.as_ref().map(|bytes| batch_digest(bytes)),
        "parent_root":parent_root, "successor_root":root, "append_observed":append_observed,
        "ordered_charge_trace":ordered, "one_terminal_oog":terminal, "expected_failed_phase":failed_phase_valid,
        "post_payload_oog_call":failing, "zero_committed_principal":zero_principal,
        "slot_unchanged":slot_unchanged, "raw_output_matches":output_matches, "binding_matches":bound,
        "kept_oog":kept_oog, "conclusive":conclusive});
    fs::write(
        out.join("probe.summary.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if !conclusive {
        anyhow::bail!("probe inconclusive; retained available trace");
    }
    Ok(())
}
