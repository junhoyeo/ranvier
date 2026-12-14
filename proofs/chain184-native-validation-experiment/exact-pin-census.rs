// SPDX-License-Identifier: AGPL-3.0-or-later
//! Stage-only host test. `prepare.py --exact-pin` copies it into the research
//! stage's executor tests, next to the shared case matrix, because it needs the
//! host-only counters that only the exact-pin overlay exports (they are
//! compiled out of zkVM builds, so the guest cannot show which path ran). Run
//! it with `--test-threads=1`: the counters are process-wide.
//!
//! It records aggregate host counters for each completed case and checks the
//! selected native/fallback expectations. It does not trace individual guest calls.
use aptos_vm::native_validation::diagnostics::{self, Counters};
use std::{collections::BTreeSet, env, fs, path::PathBuf};

#[path = "support/native_validation_cases.rs"]
mod cases;

/// What the counters of one case must show for the case to count as
/// exercising the path its name claims.
fn path_problem(case: &str, c: &Counters, txns: usize) -> Option<String> {
    let txns = txns as u64;
    let wrong = |what: &str| Some(format!("{case}: {what}: {c:?}"));
    match case {
        "base" | "base_full_batch" | "sender_materialized" => {
            if c.prologue_native < txns {
                return wrong("fewer native prologues than transactions");
            }
            if c.epilogue_native == 0 {
                return wrong("no native epilogue");
            }
            if case == "sender_materialized" && c.epilogue_unsupported != 0 {
                return wrong("a materialized sender must not fall back in the epilogue");
            }
            if case == "base_full_batch" && c.pin_identity_hit <= c.pin_hashed {
                return wrong("the identity memo should dominate the hashing");
            }
            None
        }
        "time_expired"
        | "chain_id_mismatch"
        | "sender_wrong_key"
        | "payer_wrong_key"
        | "payer_balance_zero"
        | "payer_balance_below_max_fee" => {
            if c.prologue_native != 0 || c.prologue_rejected == 0 {
                return wrong("the native prologue should reject and hand over to Move");
            }
            None
        }
        "payer_balance_exactly_max_fee" => {
            if c.prologue_native == 0 || c.prologue_rejected == 0 {
                return wrong("the boundary should accept one and reject a later transaction");
            }
            None
        }
        "feature_fa_store_off" => {
            if c.prologue_native != 0 || c.prologue_unsupported == 0 {
                return wrong("the coin path is not native");
            }
            None
        }
        "feature_payload_v2_off" | "feature_abstraction_off" => {
            if c.prologue_native != 0 || c.epilogue_native != 0 {
                return wrong("the unified dispatch is not selected, so nothing is native");
            }
            None
        }
        "holding_store_absent" => {
            if c.epilogue_unsupported == 0 {
                return wrong("a missing holding store must fall back");
            }
            None
        }
        _ => None,
    }
}

#[test]
#[ignore = "requires a retained reference fixture and a new RANVIER_NATIVE_ADOPTION_OUT"]
fn census_of_native_and_fallback_calls_per_case() {
    let out = PathBuf::from(
        env::var_os("RANVIER_NATIVE_ADOPTION_OUT").expect("select a new report directory"),
    );
    fs::create_dir(&out).expect("the report directory must not exist yet");
    let fixture = cases::load_fixture();
    let mut rows = vec![];
    let mut problems = vec![];
    let all_cases = cases::cases();
    let expected = all_cases.len();
    let mut covered = BTreeSet::new();
    for case in all_cases {
        diagnostics::reset();
        let report = cases::run_case(&case, &fixture);
        let counters = diagnostics::counters();
        if let Err(problem) = report.require_complete() {
            problems.push(problem.to_string());
            continue;
        }
        if !covered.insert(case.name) {
            problems.push(format!("duplicate census case: {}", case.name));
            continue;
        }
        if let Some(problem) = path_problem(case.name, &counters, report.txns) {
            problems.push(problem);
        }
        rows.push(serde_json::json!({
            "case": case.name,
            "txns": report.txns,
            "prologue_native": counters.prologue_native,
            "prologue_rejected": counters.prologue_rejected,
            "prologue_unsupported": counters.prologue_unsupported,
            "epilogue_native": counters.epilogue_native,
            "epilogue_unsupported": counters.epilogue_unsupported,
            "pin_identity_hit": counters.pin_identity_hit,
            "pin_hashed": counters.pin_hashed,
            "pin_unreadable": counters.pin_unreadable,
            "pin_rejected": counters.pin_rejected,
        }));
    }
    if expected == 0 || covered.len() != expected {
        problems.push(format!(
            "incomplete census: {} of {expected} cases",
            covered.len()
        ));
    }
    fs::write(
        out.join("census.json"),
        serde_json::to_vec_pretty(&serde_json::json!({ "expected_cases": expected, "completed_cases": covered.len(), "rows": rows, "problems": problems }))
            .unwrap(),
    )
    .unwrap();
    assert!(problems.is_empty(), "{problems:#?}");
}
