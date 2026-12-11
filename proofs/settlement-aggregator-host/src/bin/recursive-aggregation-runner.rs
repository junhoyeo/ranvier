// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local-only proving runner for the source-pinned v3 recursive aggregate.
//!
//! The CLI intentionally has no RPC, wallet, network prover, Docker path, or
//! runtime program allowlist.  Its only proving backend is SP1 6.10.0's local
//! CPU prover.  The caller supplies bytes and output locations; source code
//! supplies the one child identity that may be recursively aggregated.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use anyhow::{bail, ensure, Context, Result};
use ranvier_core::{
    sha256::{hex, sha256},
    v3_aggregate::compose,
};
use ranvier_settlement_aggregator_host::{
    artifacts::{
        load_child_bundle, write_aggregate_bundle, write_child_bundle, write_setup_bundle,
        AggregateBundle, ChildBundle,
    },
    prepare_aggregation_input, qualified_child_identity, stdin_frames_sha256,
    validate_raw_transition, ChildProofBundle,
};
use sp1_sdk::{
    blocking::{prelude::*, LightProver, ProverClient},
    HashableKey, SP1Proof,
};

const USAGE: &str = r#"Usage:
  recursive-aggregation-runner --setup CHILD_ELF AGGREGATOR_ELF NEW_OUTPUT_DIR
  recursive-aggregation-runner --execute-only CHILD_ELF EXPECTED_NATIVE_PUBLIC_VALUES NEW_SDK_PUBLIC_VALUES INPUT...
  recursive-aggregation-runner --compressed-child CHILD_ELF EXPECTED_NATIVE_PUBLIC_VALUES NEW_CHILD_BUNDLE_DIR INPUT...
  recursive-aggregation-runner --aggregate-groth16 CHILD_ELF AGGREGATOR_ELF NEW_AGGREGATE_BUNDLE_DIR CHILD_BUNDLE_DIR...

Stages:
  --setup
      Derive the supplied ELF keys using the local light verifier, then write
      an unauthorised source-pin candidate for code review. It never changes
      child_identity.rs and cannot enable proving.
  --execute-only
      Execute the supplied child ELF locally and compare its exact public bytes
      to an independently generated native statement before writing a new file.
  --compressed-child
      Requires the immutable source pin. Executes the same native-byte check,
      then produces and verifies one real Compressed proof and a bound bundle.
  --aggregate-groth16
      Requires the immutable source pin. Revalidates and verifies all child
      bundles, checks canonical consecutive v3 transitions, and proves only
      their aggregate as Groth16. No per-child Groth16 proofs are produced.

All stages reject SP1_DUMP. Before proof stages, run under an external
network-denying, memory/disk/wall-time supervisor. The runner pins conservative
SP1 worker/buffer limits before it initializes the full CPU prover.
"#;

fn main() -> Result<()> {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    match args.first().and_then(|arg| arg.to_str()) {
        Some("--setup") => setup(&args[1..]),
        Some("--execute-only") => execute_only(&args[1..]),
        Some("--compressed-child") => {
            apply_bounded_worker_config();
            compressed_child(&args[1..])
        }
        Some("--aggregate-groth16") => {
            apply_bounded_worker_config();
            aggregate_groth16(&args[1..])
        }
        Some("--help") | Some("-h") | None => {
            print!("{USAGE}");
            Ok(())
        }
        Some(stage) => bail!("unknown stage {stage:?}\n\n{USAGE}"),
    }
}

fn setup(args: &[PathBuf]) -> Result<()> {
    ensure_exact_args(args, 3, "--setup CHILD_ELF AGGREGATOR_ELF NEW_OUTPUT_DIR")?;
    reject_sp1_dump()?;
    let child_elf = read_nonempty(&args[0], "child ELF")?;
    let aggregator_elf = read_nonempty(&args[1], "aggregator ELF")?;
    ensure_new_output_dir(&args[2])?;

    // LightProver derives the actual SP1 machine keys but has no proving API.
    let verifier = LightProver::new();
    let child_pk = verifier
        .setup(Elf::from(child_elf.clone()))
        .context("could not derive a machine verification key from child ELF")?;
    let aggregate_pk = verifier
        .setup(Elf::from(aggregator_elf.clone()))
        .context("could not derive a machine verification key from aggregator ELF")?;
    write_setup_bundle(
        &args[2],
        sha256(&child_elf),
        child_pk.verifying_key(),
        sha256(&aggregator_elf),
        Some(aggregate_pk.verifying_key()),
    )?;
    println!(
        "Wrote unauthorised source-pin candidate: child_elf_sha256={} child_machine_vk_hash_u32={} child_machine_vk_bytes32={} aggregator_machine_vk_bytes32={}",
        hex(&sha256(&child_elf)),
        vk_words(child_pk.verifying_key().hash_u32()),
        child_pk.verifying_key().bytes32(),
        aggregate_pk.verifying_key().bytes32(),
    );
    Ok(())
}

fn execute_only(args: &[PathBuf]) -> Result<()> {
    ensure_at_least_args(
        args,
        4,
        "--execute-only CHILD_ELF EXPECTED_NATIVE_PUBLIC_VALUES NEW_SDK_PUBLIC_VALUES INPUT...",
    )?;
    reject_sp1_dump()?;
    let child_elf = read_nonempty(&args[0], "child ELF")?;
    let expected = read_nonempty(&args[1], "expected native public values")?;
    ensure_new_output_file(&args[2])?;
    let frames = read_input_frames(&args[3..])?;
    let actual = execute_and_compare(&child_elf, &frames, &expected)?;
    write_new_file(&args[2], &actual)?;
    println!(
        "Native/SP1 execution matched: public_values_sha256={} public_bytes={} stdin_frames_sha256={}",
        hex(&sha256(&actual)),
        actual.len(),
        hex(&stdin_frames_sha256(&frames)),
    );
    Ok(())
}

fn compressed_child(args: &[PathBuf]) -> Result<()> {
    ensure_at_least_args(
        args,
        4,
        "--compressed-child CHILD_ELF EXPECTED_NATIVE_PUBLIC_VALUES NEW_CHILD_BUNDLE_DIR INPUT...",
    )?;
    reject_sp1_dump()?;
    let identity = qualified_identity()?;
    let child_elf = read_nonempty(&args[0], "child ELF")?;
    let child_elf_sha256 = sha256(&child_elf);
    ensure!(
        child_elf_sha256 == identity.elf_sha256,
        "supplied child ELF checksum {} does not match the source-pinned child ELF {}",
        hex(&child_elf_sha256),
        hex(&identity.elf_sha256)
    );
    let expected = read_nonempty(&args[1], "expected native public values")?;
    ensure_new_output_dir(&args[2])?;
    let frames = read_input_frames(&args[3..])?;
    let actual = execute_and_compare(&child_elf, &frames, &expected)?;
    // This also enforces the precise 906-byte canonical statement before any
    // expensive proving begins.
    validate_raw_transition(0, &actual).map_err(|error| {
        anyhow::anyhow!("child native public values are not a canonical v3 transition: {error}")
    })?;

    sp1_sdk::setup_logger();
    eprintln!("STAGE compressed-child: initializing bounded local CPU prover");
    let client = ProverClient::builder().cpu().build();
    let pk = client
        .setup(Elf::from(child_elf.clone()))
        .context("could not set up local CPU prover for child ELF")?;
    ensure!(
        pk.verifying_key().hash_u32() == identity.machine_vk_hash_u32,
        "derived child machine VK {} does not match the source-pinned key {}",
        vk_words(pk.verifying_key().hash_u32()),
        vk_words(identity.machine_vk_hash_u32),
    );
    let proof = client
        .prove(&pk, stdin_from_frames(&frames))
        .compressed()
        .run()
        .context("local CPU compressed child proving failed")?;
    ensure!(
        matches!(&proof.proof, SP1Proof::Compressed(_)),
        "local prover did not produce a Compressed child proof"
    );
    ensure!(
        proof.public_values.as_slice() == actual.as_slice(),
        "compressed child proof public values differ from the execution-checked native statement"
    );
    client
        .verify(&proof, pk.verifying_key(), None)
        .context("SDK rejected the newly generated compressed child proof")?;

    let bundle = ChildBundle::new(
        child_elf_sha256,
        pk.verifying_key().clone(),
        frames,
        actual,
        proof,
    )?;
    bundle.validate_against_source_pin(identity, child_elf_sha256, pk.verifying_key())?;
    write_child_bundle(&args[2], &bundle)?;
    println!(
        "Verified local Compressed child proof: machine_vk_hash_u32={} machine_vk_bytes32={} public_values_sha256={}",
        vk_words(bundle.machine_vk_hash_u32),
        bundle.machine_vk_bytes32,
        hex(&bundle.raw_public_values_sha256),
    );
    Ok(())
}

fn aggregate_groth16(args: &[PathBuf]) -> Result<()> {
    ensure_at_least_args(
        args,
        4,
        "--aggregate-groth16 CHILD_ELF AGGREGATOR_ELF NEW_AGGREGATE_BUNDLE_DIR CHILD_BUNDLE_DIR...",
    )?;
    reject_sp1_dump()?;
    let identity = qualified_identity()?;
    let child_elf = read_nonempty(&args[0], "child ELF")?;
    let aggregator_elf = read_nonempty(&args[1], "aggregator ELF")?;
    ensure_new_output_dir(&args[2])?;
    let child_elf_sha256 = sha256(&child_elf);
    ensure!(
        child_elf_sha256 == identity.elf_sha256,
        "supplied child ELF checksum {} does not match source pin {}",
        hex(&child_elf_sha256),
        hex(&identity.elf_sha256)
    );

    // This lightweight setup runs before expensive CPU-prover construction and
    // makes serialized child keys advisory only.
    let verifier = LightProver::new();
    let child_pk = verifier
        .setup(Elf::from(child_elf.clone()))
        .context("could not derive child machine key from supplied ELF")?;
    ensure!(
        child_pk.verifying_key().hash_u32() == identity.machine_vk_hash_u32,
        "supplied child ELF key does not match the source pin"
    );

    let mut child_bundles = Vec::with_capacity(args.len() - 3);
    for (index, child_dir) in args[3..].iter().enumerate() {
        let loaded = load_child_bundle(child_dir).with_context(|| {
            format!(
                "failed to load child bundle {index}: {}",
                child_dir.display()
            )
        })?;
        loaded
            .bundle
            .validate_against_source_pin(identity, child_elf_sha256, child_pk.verifying_key())
            .with_context(|| {
                format!("child bundle {index} does not bind the source-pinned child")
            })?;
        verifier
            .verify(&loaded.bundle.proof, child_pk.verifying_key(), None)
            .with_context(|| format!("SDK rejected compressed child bundle {index}"))?;
        child_bundles.push(loaded);
    }
    ensure!(
        !child_bundles.is_empty(),
        "aggregate proving requires at least one child bundle"
    );

    let transitions = child_bundles
        .iter()
        .enumerate()
        .map(|(index, loaded)| {
            validate_raw_transition(index, &loaded.bundle.raw_public_values).map_err(|error| {
                anyhow::anyhow!("child bundle {index} public values are invalid: {error}")
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let independently_composed = compose(identity.machine_vk_hash_u32, &transitions)
        .context("child bundles do not form a contiguous v3 aggregate in the supplied order")?;
    let expected_aggregate_public_values = independently_composed.bytes();

    let adapter_children = child_bundles
        .iter()
        .map(|loaded| ChildProofBundle {
            proof_with_public_values: loaded.bundle.proof.clone(),
            machine_vk: loaded.bundle.machine_vk.clone(),
            raw_public_values: loaded.bundle.raw_public_values.clone(),
        })
        .collect();
    let aggregation_stdin_frames = prepared_stdin_frames(&child_bundles);
    let prepared = prepare_aggregation_input(&aggregator_elf, adapter_children)
        .context("host adapter rejected source-pinned compressed child inputs")?;
    ensure!(
        prepared.metadata().stdin_frames_sha256 == stdin_frames_sha256(&aggregation_stdin_frames),
        "adapter constructed aggregation stdin frames that differ from the retained artifact frames"
    );

    sp1_sdk::setup_logger();
    eprintln!("STAGE aggregate-groth16: initializing bounded local CPU prover");
    let client = ProverClient::builder().cpu().build();
    let aggregate_pk = client
        .setup(Elf::from(aggregator_elf.clone()))
        .context("could not set up local CPU prover for aggregator ELF")?;
    // Do not call `deferred_proof_verification(false)`: recursive child proof
    // verification remains enabled by the SDK default.
    let proof = client
        .prove(&aggregate_pk, prepared.into_stdin())
        .groth16()
        .run()
        .context("local CPU aggregate Groth16 proving failed")?;
    ensure!(
        matches!(&proof.proof, SP1Proof::Groth16(groth16) if !groth16.encoded_proof.is_empty()),
        "local prover did not produce a nonempty Groth16 aggregate proof"
    );
    ensure!(
        proof.public_values.as_slice() == expected_aggregate_public_values.as_slice(),
        "aggregate proof public values differ from independent v3_aggregate::compose"
    );
    client
        .verify(&proof, aggregate_pk.verifying_key(), None)
        .context("SDK rejected the newly generated aggregate Groth16 proof")?;

    let bundle = AggregateBundle::new(
        sha256(&aggregator_elf),
        aggregate_pk.verifying_key().clone(),
        child_elf_sha256,
        identity.machine_vk_hash_u32,
        child_bundles
            .iter()
            .map(|loaded| loaded.bundle_sha256)
            .collect(),
        child_bundles
            .iter()
            .map(|loaded| loaded.bundle.raw_public_values_sha256)
            .collect(),
        aggregation_stdin_frames,
        expected_aggregate_public_values,
        proof,
    )?;
    write_aggregate_bundle(&args[2], &bundle)?;
    println!(
        "Verified local aggregate Groth16 proof: aggregate_machine_vk_bytes32={} child_count={} aggregate_public_values_sha256={}",
        bundle.aggregate_machine_vk_bytes32,
        bundle.child_count,
        hex(&bundle.raw_public_values_sha256),
    );
    Ok(())
}

fn execute_and_compare(child_elf: &[u8], frames: &[Vec<u8>], expected: &[u8]) -> Result<Vec<u8>> {
    let verifier = LightProver::new();
    let (actual, _) = verifier
        .execute(Elf::from(child_elf.to_vec()), stdin_from_frames(frames))
        .run()
        .context("local child execution failed")?;
    if actual.as_slice() != expected {
        let offsets: Vec<_> = expected
            .iter()
            .zip(actual.as_slice())
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .map(|(i, _)| i)
            .take(32)
            .collect();
        eprintln!("Native/SP1 differing public-value offsets: {offsets:?}");
        eprintln!("SP1 actual public values: {}", hex(actual.as_slice()));
    }
    ensure!(
        actual.as_slice() == expected,
        "SP1 execution public values differ byte-for-byte from independently generated native public values: expected_sha256={} actual_sha256={} expected_len={} actual_len={}",
        hex(&sha256(expected)),
        hex(&sha256(actual.as_slice())),
        expected.len(),
        actual.as_slice().len(),
    );
    Ok(actual.to_vec())
}

fn stdin_from_frames(frames: &[Vec<u8>]) -> SP1Stdin {
    let mut stdin = SP1Stdin::new();
    for frame in frames {
        stdin.write_vec(frame.clone());
    }
    stdin
}

fn prepared_stdin_frames(
    child_bundles: &[ranvier_settlement_aggregator_host::artifacts::LoadedChildBundle],
) -> Vec<Vec<u8>> {
    let mut frames = Vec::with_capacity(child_bundles.len() + 1);
    frames.push((child_bundles.len() as u32).to_be_bytes().to_vec());
    frames.extend(
        child_bundles
            .iter()
            .map(|loaded| loaded.bundle.raw_public_values.clone()),
    );
    frames
}

fn qualified_identity() -> Result<ranvier_settlement_aggregator_host::QualifiedChildIdentity> {
    qualified_child_identity().ok_or_else(|| {
        anyhow::anyhow!(
            "recursive proving is disabled: proofs/settlement-aggregator/child_identity.rs has no source-qualified generic child"
        )
    })
}

fn apply_bounded_worker_config() {
    // The SP1 worker configuration is read when CPU prover construction starts.
    // Pin it here rather than inheriting SP1's high-parallel defaults: proof
    // validity is unchanged, while the number of concurrent full-prover
    // buffers is bounded. An external supervisor still owns process-tree RAM,
    // disk, wall-time, and network containment.
    const BOUNDED: &[(&str, &str)] = &[
        ("RAYON_NUM_THREADS", "4"),
        ("TOKIO_WORKER_THREADS", "4"),
        ("GOMAXPROCS", "4"),
        ("GOPROXY", "off"),
        ("GOSUMDB", "off"),
        ("SP1_WORKER_NUM_CORE_WORKERS", "1"),
        ("SP1_WORKER_CORE_BUFFER_SIZE", "1"),
        ("SP1_WORKER_NUM_SETUP_WORKERS", "1"),
        ("SP1_WORKER_SETUP_BUFFER_SIZE", "1"),
        ("SP1_WORKER_NUM_SPLICING_WORKERS", "1"),
        ("SP1_WORKER_SPLICING_BUFFER_SIZE", "1"),
        ("SP1_WORKER_GLOBAL_MEMORY_BUFFER_SIZE", "1"),
        ("SP1_WORKER_NUMBER_OF_SEND_SPLICE_WORKERS_PER_SPLICE", "1"),
        ("SP1_WORKER_SEND_SPLICE_INPUT_BUFFER_SIZE_PER_SPLICE", "1"),
        ("SP1_WORKER_NORMALIZE_PROGRAM_CACHE_SIZE", "1"),
        ("SP1_WORKER_NUM_PREPARE_REDUCE_WORKERS", "1"),
        ("SP1_WORKER_PREPARE_REDUCE_BUFFER_SIZE", "1"),
        ("SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS", "1"),
        ("SP1_WORKER_RECURSION_EXECUTOR_BUFFER_SIZE", "1"),
        ("SP1_WORKER_NUM_RECURSION_PROVER_WORKERS", "1"),
        ("SP1_WORKER_RECURSION_PROVER_BUFFER_SIZE", "1"),
        ("SP1_WORKER_NUM_DEFERRED_WORKERS", "1"),
        ("SP1_WORKER_DEFERRED_BUFFER_SIZE", "1"),
        ("SP1_WORKER_NUMBER_OF_GAS_EXECUTORS", "1"),
        ("SP1_WORKER_GAS_EXECUTOR_BUFFER_SIZE", "1"),
        ("MINIMAL_TRACE_CHUNK_THRESHOLD", "1048576"),
        ("TRACE_CHUNK_SLOTS", "2"),
        ("GAS_TRACE_CHUNK_SLOTS", "1"),
    ];
    for (key, value) in BOUNDED {
        // Safe here: `main` calls this before it creates any prover or executor.
        // This binary never mutates process environment after stage dispatch.
        unsafe { env::set_var(key, value) };
    }
}

fn reject_sp1_dump() -> Result<()> {
    reject_sp1_dump_value(env::var_os("SP1_DUMP"))
}

fn reject_sp1_dump_value(value: Option<std::ffi::OsString>) -> Result<()> {
    ensure!(
        value.is_none(),
        "SP1_DUMP must be unset: it exits successfully after dumping inputs without producing a proof"
    );
    Ok(())
}

fn read_nonempty(path: &Path, label: &str) -> Result<Vec<u8>> {
    let bytes =
        fs::read(path).with_context(|| format!("failed to read {label}: {}", path.display()))?;
    ensure!(!bytes.is_empty(), "{label} is empty: {}", path.display());
    Ok(bytes)
}

fn read_input_frames(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    ensure!(!paths.is_empty(), "expected at least one child stdin file");
    paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            fs::read(path).with_context(|| {
                format!(
                    "failed to read child stdin file {index}: {}",
                    path.display()
                )
            })
        })
        .collect()
}

fn ensure_exact_args(args: &[PathBuf], count: usize, shape: &str) -> Result<()> {
    ensure!(
        args.len() == count,
        "usage: recursive-aggregation-runner {shape}"
    );
    Ok(())
}

fn ensure_at_least_args(args: &[PathBuf], minimum: usize, shape: &str) -> Result<()> {
    ensure!(
        args.len() >= minimum,
        "usage: recursive-aggregation-runner {shape}"
    );
    Ok(())
}

fn ensure_new_output_dir(path: &Path) -> Result<()> {
    ensure!(
        !path.exists(),
        "refusing to overwrite existing output path: {}",
        path.display()
    );
    Ok(())
}

fn ensure_new_output_file(path: &Path) -> Result<()> {
    ensure!(
        !path.exists(),
        "refusing to overwrite existing output file: {}",
        path.display()
    );
    Ok(())
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut file = fs::File::options()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("failed to create output file: {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write output file: {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to sync output file: {}", path.display()))?;
    Ok(())
}

fn vk_words(words: [u32; 8]) -> String {
    let words = words
        .iter()
        .map(|word| format!("0x{word:08x}"))
        .collect::<Vec<_>>()
        .join(",");
    format!("[{words}]")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_paths_are_fail_closed() {
        let path = std::env::temp_dir().join(format!(
            "ranvier-recursive-runner-output-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        write_new_file(&path, b"first").expect("new file writes");
        assert!(write_new_file(&path, b"second").is_err());
        assert_eq!(fs::read(&path).expect("first file remains"), b"first");
        fs::remove_file(path).expect("removes only test file");
    }

    #[test]
    fn dump_mode_value_is_rejected_even_when_nonempty() {
        assert!(reject_sp1_dump_value(Some("1".into())).is_err());
        assert!(reject_sp1_dump_value(None).is_ok());
    }
}
