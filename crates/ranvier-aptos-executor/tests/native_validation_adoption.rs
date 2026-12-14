// SPDX-License-Identifier: AGPL-3.0-or-later
//! Research check of the experimental native prologue/epilogue overlay
//! (`proofs/chain184-native-validation-experiment`). The test needs a retained
//! reference fixture and a research VM graph or the baseline VM of the same
//! stage; compare the reports of the builds with `compare_adoption.py`. It
//! never runs by default.
//!
//! The matrix changes only state (keys, balances, feature flags) of a copy of
//! the retained parent. It does not establish ordered-read parity,
//! per-transaction Block-STM read summaries, or production qualification.
use std::{env, fs, path::PathBuf};

#[path = "support/native_validation_cases.rs"]
mod cases;

#[test]
#[ignore = "requires a retained reference fixture and a new RANVIER_NATIVE_ADOPTION_OUT"]
fn synthetic_matrix_is_stable_under_block_stm() {
    let out = PathBuf::from(
        env::var_os("RANVIER_NATIVE_ADOPTION_OUT").expect("select a new report directory"),
    );
    fs::create_dir(&out).expect("the report directory must not exist yet");
    let fixture = cases::load_fixture();
    let mut problems = vec![];
    let mut skipped = vec![];
    let mut runs = 0;
    for case in cases::cases() {
        let report = cases::run_case(&case, &fixture);
        let name = format!("{}.json", report.case);
        fs::write(out.join(name), serde_json::to_vec_pretty(&report).unwrap()).unwrap();
        runs += 1;
        if report.skipped {
            skipped.push(report.case.clone());
        }
        if let Err(problem) = report.require_complete() {
            problems.push(problem.to_string());
        }
    }
    fs::write(
        out.join("summary.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "runs": runs,
            "skipped": skipped,
            "problems": problems,
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(runs > 0 && problems.is_empty(), "{problems:#?}");
}

#[test]
fn an_incomplete_case_cannot_count_toward_matrix_or_census_coverage() {
    let mut report = cases::Report {
        case: "sample".into(),
        txns: 1,
        statuses: vec!["Keep".into()],
        output_digests: vec!["sample digest".into()],
        reads: vec![vec![]],
        chain_equals_block: true,
        parallel_equals_serial: true,
        ..Default::default()
    };
    assert!(report.require_complete().is_ok());
    report.skipped = true;
    assert!(report.require_complete().is_err());
    report.skipped = false;
    report.error = Some("fixture interrupted".into());
    assert!(report.require_complete().is_err());
    report.error = None;
    report.parallel_equals_serial = false;
    assert!(report.require_complete().is_err());
}
