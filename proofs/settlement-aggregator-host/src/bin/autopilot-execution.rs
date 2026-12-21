// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local CPU prover for the source-reviewed Ranvier full-execution guest.
//!
//! This runner has no RPC, wallet, cloud prover, or mock-proof path.  It feeds
//! the guest exactly the three canonical evidence frames, executes it with the
//! light verifier, compares its public statement with independently supplied
//! bytes, and only then initializes the local Groth16 prover.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use anyhow::{bail, ensure, Context, Result};
use ranvier_core::sha256::{hex, sha256};
use sp1_sdk::{
    blocking::{prelude::*, LightProver, ProverClient},
    SP1Proof, SP1ProofWithPublicValues,
};

const PUBLIC_BYTES: usize = 282;
const FRAME_COUNT: usize = 3;
const MAX_PARENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 1024 * 1024;
const MAX_SIGNED_TRANSACTION_BYTES: usize = 1024 * 1024;
const FRAME_NAMES: [&str; FRAME_COUNT] = ["parent.bcs", "batch.bcs", "signed-transaction.bcs"];
const FRAME_MAX_BYTES: [usize; FRAME_COUNT] = [
    MAX_PARENT_BYTES,
    MAX_BATCH_BYTES,
    MAX_SIGNED_TRANSACTION_BYTES,
];

const USAGE: &str = r#"Usage:
  autopilot-execution --execute-only EXECUTION_ELF EXPECTED_PUBLIC_282 NEW_PUBLIC_VALUES PARENT_BCS BATCH_BCS SIGNED_TRANSACTION_BCS
  autopilot-execution --prove EXECUTION_ELF EXPECTED_PUBLIC_282 NEW_OUTPUT_DIR PARENT_BCS BATCH_BCS SIGNED_TRANSACTION_BCS
  autopilot-execution --verify EXECUTION_ELF EXPECTED_PUBLIC_282 PROOF
  autopilot-execution --vkey EXECUTION_ELF

The execution guest consumes exactly three `read_vec()` frames, in order:
  1. canonical parent.bcs (nonempty, at most 4 MiB)
  2. canonical batch.bcs (nonempty, at most 1 MiB)
  3. canonical signed-transaction.bcs (nonempty, at most 1 MiB)

EXPECTED_PUBLIC_282 must be independently produced, exactly 282 bytes, and
have the RVAE magic/version expected from the full Move-VM execution guest.
`--prove` first performs the same local execution and byte-exact comparison;
it refuses to prove a caller-supplied or mismatched statement.  The resulting
bundle contains a genuine local SP1 Groth16 proof, its public values, and the
Solidity proof/VK export.  All proof paths reject SP1_DUMP.
"#;

fn main() -> Result<()> {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    match args.first().and_then(|arg| arg.to_str()) {
        Some("--execute-only") => execute_only(&args[1..]),
        Some("--prove") => prove(&args[1..]),
        Some("--verify") => verify(&args[1..]),
        Some("--vkey") => vkey(&args[1..]),
        Some("--help") | Some("-h") | None => {
            print!("{USAGE}");
            Ok(())
        }
        Some(stage) => bail!("unknown stage {stage:?}\n\n{USAGE}"),
    }
}

/// Prints only the program's computed machine verification key for a caller
/// that must preconfigure a settlement reserve before it accepts a proof.
fn vkey(args: &[PathBuf]) -> Result<()> {
    ensure_exact_args(args, 1, "--vkey EXECUTION_ELF")?;
    let elf = read_nonempty(&args[0], "execution ELF")?;
    println!("{}", machine_vk(&elf)?);
    Ok(())
}

fn execute_only(args: &[PathBuf]) -> Result<()> {
    ensure_exact_args(
        args,
        6,
        "--execute-only EXECUTION_ELF EXPECTED_PUBLIC_282 NEW_PUBLIC_VALUES PARENT_BCS BATCH_BCS SIGNED_TRANSACTION_BCS",
    )?;
    reject_sp1_dump()?;
    let elf = read_nonempty(&args[0], "execution ELF")?;
    let expected = read_expected_public(&args[1])?;
    ensure_new_path(&args[2])?;
    let frames = read_frames(&args[3..])?;
    let actual = execute_and_compare(&elf, &frames, &expected)?;
    write_new_file(&args[2], &actual)?;
    println!(
        "Executed full Move transition: vk={} public_values_sha256={} public_bytes={} stdin_frames_sha256={}",
        machine_vk(&elf)?,
        hex(&sha256(&actual)),
        actual.len(),
        hex(&frames_digest(&frames)),
    );
    Ok(())
}

fn prove(args: &[PathBuf]) -> Result<()> {
    ensure_exact_args(
        args,
        6,
        "--prove EXECUTION_ELF EXPECTED_PUBLIC_282 NEW_OUTPUT_DIR PARENT_BCS BATCH_BCS SIGNED_TRANSACTION_BCS",
    )?;
    reject_sp1_dump()?;
    let elf = read_nonempty(&args[0], "execution ELF")?;
    let expected = read_expected_public(&args[1])?;
    ensure_new_path(&args[2])?;
    let frames = read_frames(&args[3..])?;

    // This fail-closed execution check comes before full prover construction.
    let actual = execute_and_compare(&elf, &frames, &expected)?;
    apply_bounded_worker_config();
    sp1_sdk::setup_logger();
    eprintln!("STAGE autopilot-execution Groth16: initializing bounded local CPU prover");
    let client = ProverClient::builder().cpu().build();
    let pk = client
        .setup(Elf::from(elf.clone()))
        .context("could not set up full-execution ELF")?;
    let proof = client
        .prove(&pk, stdin_from_frames(&frames))
        .groth16()
        .run()
        .context("local CPU full-execution Groth16 proving failed")?;
    ensure!(
        matches!(&proof.proof, SP1Proof::Groth16(groth16) if !groth16.encoded_proof.is_empty()),
        "local prover did not produce a nonempty Groth16 proof"
    );
    ensure!(
        proof.public_values.as_slice() == actual.as_slice(),
        "proof public values differ from the independently execution-checked statement"
    );
    client
        .verify(&proof, pk.verifying_key(), None)
        .context("SDK rejected the local full-execution proof")?;

    fs::create_dir(&args[2])
        .with_context(|| format!("create output dir: {}", args[2].display()))?;
    proof
        .save(args[2].join("proof.bin"))
        .context("save proof")?;
    write_new_file(&args[2].join("public-values.bin"), &actual)?;
    write_new_file(&args[2].join("expected-public-values.bin"), &expected)?;
    write_new_file(&args[2].join("solidity-proof.bin"), &proof.bytes())?;
    write_new_file(
        &args[2].join("solidity-vk.txt"),
        pk.verifying_key().bytes32().as_bytes(),
    )?;
    println!(
        "Verified local full-execution Groth16 proof: vk={} public_values_sha256={} public_bytes={} solidity_proof_bytes={}",
        pk.verifying_key().bytes32(),
        hex(&sha256(&actual)),
        actual.len(),
        proof.bytes().len(),
    );
    Ok(())
}

fn verify(args: &[PathBuf]) -> Result<()> {
    ensure_exact_args(args, 3, "--verify EXECUTION_ELF EXPECTED_PUBLIC_282 PROOF")?;
    reject_sp1_dump()?;
    let elf = read_nonempty(&args[0], "execution ELF")?;
    let expected = read_expected_public(&args[1])?;
    let proof = SP1ProofWithPublicValues::load(&args[2]).context("load full-execution proof")?;
    ensure!(
        matches!(&proof.proof, SP1Proof::Groth16(groth16) if !groth16.encoded_proof.is_empty()),
        "expected a nonempty Groth16 full-execution proof"
    );
    ensure!(
        proof.public_values.as_slice() == expected.as_slice(),
        "proof public values differ from independently expected public statement"
    );
    let verifier = LightProver::new();
    let pk = verifier
        .setup(Elf::from(elf))
        .context("derive full-execution verifying key")?;
    verifier
        .verify(&proof, pk.verifying_key(), None)
        .context("SDK verification failed")?;
    println!(
        "Verified Groth16 full-execution proof: vk={} public_values_sha256={} public_bytes={}",
        pk.verifying_key().bytes32(),
        hex(&sha256(&expected)),
        expected.len(),
    );
    Ok(())
}

fn execute_and_compare(elf: &[u8], frames: &[Vec<u8>], expected: &[u8]) -> Result<Vec<u8>> {
    let verifier = LightProver::new();
    let (actual, _) = verifier
        .execute(Elf::from(elf.to_vec()), stdin_from_frames(frames))
        .run()
        .context("full Move execution guest failed")?;
    ensure!(
        actual.as_slice() == expected,
        "guest public values differ byte-for-byte from independently expected statement: expected_sha256={} actual_sha256={} expected_len={} actual_len={}",
        hex(&sha256(expected)),
        hex(&sha256(actual.as_slice())),
        expected.len(),
        actual.as_slice().len(),
    );
    Ok(actual.to_vec())
}

fn machine_vk(elf: &[u8]) -> Result<String> {
    let verifier = LightProver::new();
    Ok(verifier
        .setup(Elf::from(elf.to_vec()))
        .context("derive execution verifying key")?
        .verifying_key()
        .bytes32())
}

fn stdin_from_frames(frames: &[Vec<u8>]) -> SP1Stdin {
    let mut stdin = SP1Stdin::new();
    for frame in frames {
        stdin.write_vec(frame.clone());
    }
    stdin
}

fn read_expected_public(path: &Path) -> Result<Vec<u8>> {
    let statement = read_nonempty(path, "expected full-execution public statement")?;
    ensure!(
        statement.len() == PUBLIC_BYTES,
        "expected full-execution public statement must be exactly {PUBLIC_BYTES} bytes, found {}",
        statement.len()
    );
    ensure!(
        statement[..5] == [b'R', b'V', b'A', b'E', 1],
        "expected public statement must start with RVAE version 1"
    );
    Ok(statement)
}

fn read_frames(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    ensure!(
        paths.len() == FRAME_COUNT,
        "expected exactly {FRAME_COUNT} guest stdin frames"
    );
    paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            let bytes = read_nonempty(path, FRAME_NAMES[index])?;
            ensure!(
                bytes.len() <= FRAME_MAX_BYTES[index],
                "{} exceeds its {}-byte limit: {}",
                FRAME_NAMES[index],
                FRAME_MAX_BYTES[index],
                bytes.len(),
            );
            Ok(bytes)
        })
        .collect()
}

fn frames_digest(frames: &[Vec<u8>]) -> [u8; 32] {
    let mut encoded = Vec::new();
    for frame in frames {
        encoded.extend_from_slice(&(frame.len() as u64).to_be_bytes());
        encoded.extend_from_slice(frame);
    }
    sha256(&encoded)
}

fn read_nonempty(path: &Path, label: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(path).with_context(|| format!("read {label}: {}", path.display()))?;
    ensure!(!bytes.is_empty(), "{label} is empty: {}", path.display());
    Ok(bytes)
}

fn ensure_exact_args(args: &[PathBuf], expected: usize, usage: &str) -> Result<()> {
    ensure!(args.len() == expected, "usage: autopilot-execution {usage}");
    Ok(())
}

fn ensure_new_path(path: &Path) -> Result<()> {
    ensure!(
        !path.exists(),
        "refusing to overwrite existing path: {}",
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
        .with_context(|| format!("create output file: {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("write output file: {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("sync output file: {}", path.display()))?;
    Ok(())
}

fn reject_sp1_dump() -> Result<()> {
    ensure!(
        env::var_os("SP1_DUMP").is_none(),
        "SP1_DUMP must be unset: it skips proof production"
    );
    Ok(())
}

fn apply_bounded_worker_config() {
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
        // Called before the CPU prover is constructed.
        unsafe { env::set_var(key, value) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_statement_requires_exact_execution_header() {
        let mut valid = vec![0; PUBLIC_BYTES];
        valid[..5].copy_from_slice(b"RVAE\x01");
        let path =
            std::env::temp_dir().join(format!("ranvier-execution-public-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        fs::write(&path, &valid).unwrap();
        assert!(read_expected_public(&path).is_ok());
        fs::write(&path, &valid[..PUBLIC_BYTES - 1]).unwrap();
        assert!(read_expected_public(&path).is_err());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn frame_digest_is_framed() {
        assert_ne!(
            frames_digest(&[b"ab".to_vec(), b"c".to_vec()]),
            frames_digest(&[b"a".to_vec(), b"bc".to_vec()])
        );
    }
}
