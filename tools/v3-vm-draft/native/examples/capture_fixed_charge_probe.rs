//! One fixed, non-authoritative post-payload charge probe. Not a proof or pin.
#[path = "support/sign_true_oog.rs"]
mod sign_true_oog;

use anyhow::{ensure, Context, Result};
use ranvier_aptos_executor::wire::diagnostic_v3::{observe_principal, output_bcs};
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
    fs::write(
        out.join("probe.trace.json"),
        serde_json::to_vec_pretty(&trace)?,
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
    let append_observed = trace.payload_completed && slot.as_ref() == Some(&expected);
    // A storage_outer failure identifies only the outer call, not its inner debit.
    let failing = trace.charge_calls.iter().find(|call| {
        call.major_status == Some(move_core_types::vm_status::StatusCode::OUT_OF_GAS as u64)
    });
    let (zero_principal, kept_oog) = if let Some(output) = &output {
        let principal = observe_principal(&parent, output)?;
        let zero = principal.slot.added_rao == 0
            && principal.slot.removed_rao == 0
            && principal.bytes.added_rao == 0
            && principal.bytes.removed_rao == 0;
        (
            zero,
            matches!(
                output.status(),
                aptos_types::transaction::TransactionStatus::Keep(
                    aptos_types::transaction::ExecutionStatus::OutOfGas
                )
            ),
        )
    } else {
        (false, false)
    };
    let conclusive = append_observed
        && failing.is_some()
        && zero_principal
        && kept_oog
        && root.is_some()
        && trace.final_vm_status_code
            == Some(move_core_types::vm_status::StatusCode::OUT_OF_GAS as u64)
        && trace.observer_error.is_none()
        && trace.root_check_error.is_none();
    let report = serde_json::json!({"scope":"single synthetic non-authoritative diagnostic; not a proof or pin",
        "parent_root":parent_root, "successor_root":root, "append_observed":append_observed,
        "post_payload_oog_call":failing, "zero_committed_principal":zero_principal, "kept_oog":kept_oog, "conclusive":conclusive});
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
