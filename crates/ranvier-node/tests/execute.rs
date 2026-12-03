//! CLI tests run the installed command surface against the cross-language parity fixture.

use ranvier_core::{json, state_root, Json};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use tempfile::tempdir;

fn node(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ranvier-node"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap()
}

fn failure(output: Output, expected: &str) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains(expected), "expected {expected:?} in {error}");
}

#[test]
fn reference_execute_matches_parity_and_checks_parent_state() {
    let fixture = json::parse(include_str!("../../../fixtures/parity_batch.json")).unwrap();
    let dir = tempdir().unwrap();
    let parent = dir.path().join("state");
    fs::write(&parent, fixture.get("state").unwrap().encode()).unwrap();
    fs::write(
        dir.path().join("input"),
        fixture.get("manifest").unwrap().encode(),
    )
    .unwrap();
    let args = [
        "execute",
        "--backend=reference",
        "--mode",
        "both_comparison",
        "--workers",
        "2",
        "--state",
        "state",
        "--input",
        "input",
    ];
    let output = node(dir.path(), &args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result = json::parse(std::str::from_utf8(&output.stdout).unwrap()).unwrap();
    assert_eq!(
        result.get("backend").and_then(Json::as_str),
        Some("Reference")
    );
    assert_eq!(
        result.get("receipt").unwrap(),
        fixture.get("receipt").unwrap()
    );
    assert_eq!(
        state_root(result.get("final_state").unwrap()),
        fixture
            .get("expected")
            .unwrap()
            .get("final_state_root")
            .unwrap()
            .as_str()
            .unwrap()
    );

    fs::write(&parent, ranvier_core::empty_state().encode()).unwrap();
    failure(node(dir.path(), &args), "parent state root");
    fs::write(&parent, "{}").unwrap();
    failure(node(dir.path(), &args), "--state");
}

#[test]
fn execute_rejects_missing_values_and_unknown_flags_before_io() {
    let dir = tempdir().unwrap();
    for (extra, expected) in [
        (vec![], "--backend"),
        (vec!["--backend"], "--backend"),
        (vec!["--backend="], "--backend"),
        (vec!["--backend=test"], "--backend"),
        (vec!["--backend=aptos", "--backend=reference"], "duplicate"),
        (vec!["--backend=reference", "--workers=0"], "--workers"),
        (vec!["--backend=reference", "--workers"], "--workers"),
        (vec!["--backend=reference", "--mode=fast"], "--mode"),
        (
            vec!["--backend=reference", "--data=elsewhere"],
            "unknown flag",
        ),
        (vec!["--backend=reference", "typo"], "unexpected argument"),
    ] {
        let mut args = vec!["execute", "--state", "missing", "--input", "missing"];
        args.extend(extra);
        failure(node(dir.path(), &args), expected);
    }
}

#[test]
fn network_roles_reject_native_profiles_before_setup() {
    let dir = tempdir().unwrap();
    for role in ["miner", "validator", "coordinator"] {
        for backend in ["--backend=aptos", "--backend=ranvier"] {
            failure(
                node(dir.path(), &[role, backend, "--listen=invalid"]),
                "supports only reference",
            );
        }
        failure(
            node(dir.path(), &[role, "--backend", "--listen=invalid"]),
            "--backend requires a value",
        );
    }
    assert!(!dir.path().join("data").exists());
}

#[test]
fn aptos_benchmark_validates_its_own_options_before_io() {
    let dir = tempdir().unwrap();
    for (extra, expected) in [
        (vec!["--rounds=0"], "--rounds"),
        (vec!["--workers=1"], "--workers"),
        (vec!["--warmup=-1"], "--warmup"),
        (vec!["--warmup"], "--warmup"),
        (vec!["--mode=parallel_only"], "unknown flag"),
        (vec!["--profiles=transfers"], "unknown flag"),
        (vec!["stray"], "unexpected argument"),
    ] {
        let mut args = vec![
            "benchmark",
            "--backend=aptos",
            "--state=missing",
            "--input=missing",
        ];
        if !extra.contains(&"--workers=1") {
            args.push("--workers=2");
        }
        args.extend(extra);
        failure(node(dir.path(), &args), expected);
    }
    failure(
        node(dir.path(), &["benchmark", "--backend", "--rounds=1"]),
        "--backend requires a value",
    );
}

#[cfg(not(feature = "aptos-backend"))]
#[test]
fn native_profiles_require_a_native_build() {
    let dir = tempdir().unwrap();
    for command in ["execute", "benchmark"] {
        for backend in ["--backend=aptos", "--backend=ranvier"] {
            failure(
                node(
                    dir.path(),
                    &[
                        command,
                        backend,
                        "--state=missing",
                        "--input=missing",
                        "--workers=2",
                    ],
                ),
                "aptos-backend feature",
            );
        }
    }
}

#[cfg(feature = "aptos-backend")]
#[test]
fn native_profiles_reject_each_others_batch_tags_before_execution() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("state"), []).unwrap();
    for command in ["execute", "benchmark"] {
        for (backend, other_tag) in [
            ("--backend=aptos", b"RVRBAT01"),
            ("--backend=ranvier", b"RVABAT01"),
        ] {
            fs::write(dir.path().join("batch"), other_tag).unwrap();
            failure(
                node(
                    dir.path(),
                    &[
                        command,
                        backend,
                        "--state=state",
                        "--input=batch",
                        "--workers=2",
                    ],
                ),
                "batch does not match requested",
            );
        }
    }
}
