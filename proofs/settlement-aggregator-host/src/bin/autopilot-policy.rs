// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local runner for the lab-only autopilot policy receipt guest.
//!
//! A successful receipt proves only that the 152 public bytes satisfy the
//! guest's integer policy checks. It is not a proof of Move VM execution,
//! transaction signature validity, or complete chain state history.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use anyhow::{bail, ensure, Context, Result};
use sp1_sdk::{
    blocking::{prelude::*, LightProver, ProverClient},
    SP1Proof, SP1ProofWithPublicValues,
};

const PUBLIC_BYTES: usize = 152;
const USAGE: &str = r#"Usage:
  autopilot-policy --execute-only POLICY_ELF RECEIPT_152 NEW_PUBLIC_VALUES
  autopilot-policy --execute-sample POLICY_ELF NEW_PUBLIC_VALUES
  autopilot-policy --prove POLICY_ELF RECEIPT_152 NEW_OUTPUT_DIR
  autopilot-policy --verify POLICY_ELF EXPECTED_PUBLIC_VALUES PROOF

The receipt is exactly 152 public bytes: evidence_digest[32] then fifteen
big-endian u64 values: pre_usdc, post_usdc, pre_btc, post_btc, pre_used,
post_used, budget, cap, slippage_bps, expires_at, executed_at,
pre_action_nonce, post_action_nonce, amount_in, amount_out.

This is a policy-compliance receipt only: it does not prove Move VM execution,
transaction signatures, or complete ledger history. The evidence digest must
be derived independently from canonical signed transaction, ledger pre/post
state, and execution-output evidence before this runner is invoked.
"#;

fn main() -> Result<()> {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    match args.first().and_then(|arg| arg.to_str()) {
        Some("--execute-only") => execute_only(&args[1..]),
        Some("--execute-sample") => execute_sample(&args[1..]),
        Some("--prove") => prove(&args[1..]),
        Some("--verify") => verify(&args[1..]),
        Some("--help") | Some("-h") | None => {
            print!("{USAGE}");
            Ok(())
        }
        Some(stage) => bail!("unknown stage {stage:?}\n\n{USAGE}"),
    }
}

/// A fixed, documented 100 tUSDC laboratory fill. This only exercises the
/// SP1 execution path; real callers must use `--execute-only` with canonical
/// binary evidence produced by the coordinator.
fn execute_sample(args: &[PathBuf]) -> Result<()> {
    ensure_args(args, 2, "--execute-sample POLICY_ELF NEW_PUBLIC_VALUES")?;
    reject_sp1_dump()?;
    let elf = read_nonempty(&args[0], "policy ELF")?;
    ensure_new(&args[1])?;
    let actual = execute(&elf, &documented_sample_receipt())?;
    write_new_file(&args[1], &actual)?;
    println!(
        "Executed documented policy sample: public_bytes={} vk={}",
        actual.len(),
        machine_vk(&elf)?
    );
    Ok(())
}

fn execute_only(args: &[PathBuf]) -> Result<()> {
    ensure_args(
        args,
        3,
        "--execute-only POLICY_ELF RECEIPT_152 NEW_PUBLIC_VALUES",
    )?;
    reject_sp1_dump()?;
    let elf = read_nonempty(&args[0], "policy ELF")?;
    let receipt = read_receipt(&args[1])?;
    ensure_new(&args[2])?;
    let actual = execute(&elf, &receipt)?;
    write_new_file(&args[2], &actual)?;
    println!(
        "Executed policy receipt: public_bytes={} vk={}",
        actual.len(),
        machine_vk(&elf)?
    );
    Ok(())
}

fn prove(args: &[PathBuf]) -> Result<()> {
    ensure_args(args, 3, "--prove POLICY_ELF RECEIPT_152 NEW_OUTPUT_DIR")?;
    reject_sp1_dump()?;
    let elf = read_nonempty(&args[0], "policy ELF")?;
    let receipt = read_receipt(&args[1])?;
    ensure_new(&args[2])?;

    // Fail before allocating a full prover if the statement does not execute.
    let expected = execute(&elf, &receipt)?;
    apply_bounded_worker_config();
    sp1_sdk::setup_logger();
    eprintln!("STAGE autopilot-policy Groth16: initializing bounded local CPU prover");
    let client = ProverClient::builder().cpu().build();
    let pk = client
        .setup(Elf::from(elf))
        .context("could not set up policy ELF")?;
    let proof = client
        .prove(&pk, stdin(&receipt))
        .groth16()
        .run()
        .context("local CPU policy Groth16 proving failed")?;
    ensure!(
        matches!(&proof.proof, SP1Proof::Groth16(groth16) if !groth16.encoded_proof.is_empty()),
        "local prover did not produce a nonempty Groth16 proof"
    );
    ensure!(
        proof.public_values.as_slice() == expected.as_slice(),
        "proof public values differ from execute-only policy receipt"
    );
    client
        .verify(&proof, pk.verifying_key(), None)
        .context("SDK rejected the local policy proof")?;

    fs::create_dir(&args[2])
        .with_context(|| format!("create output dir: {}", args[2].display()))?;
    proof
        .save(args[2].join("proof.bin"))
        .context("save proof")?;
    write_new_file(&args[2].join("public-values.bin"), &expected)?;
    write_new_file(&args[2].join("receipt.bin"), &receipt)?;
    write_new_file(&args[2].join("solidity-proof.bin"), &proof.bytes())?;
    write_new_file(
        &args[2].join("solidity-vk.txt"),
        pk.verifying_key().bytes32().as_bytes(),
    )?;
    println!(
        "Verified local Groth16 policy proof: vk={} public_bytes={} solidity_proof_bytes={}",
        pk.verifying_key().bytes32(),
        expected.len(),
        proof.bytes().len()
    );
    Ok(())
}

fn verify(args: &[PathBuf]) -> Result<()> {
    ensure_args(args, 3, "--verify POLICY_ELF EXPECTED_PUBLIC_VALUES PROOF")?;
    let elf = read_nonempty(&args[0], "policy ELF")?;
    let expected = read_receipt(&args[1])?;
    let proof = SP1ProofWithPublicValues::load(&args[2]).context("load policy proof")?;
    ensure!(
        matches!(&proof.proof, SP1Proof::Groth16(groth16) if !groth16.encoded_proof.is_empty()),
        "expected a nonempty Groth16 policy proof"
    );
    ensure!(
        proof.public_values.as_slice() == expected.as_slice(),
        "proof public values differ from expected policy receipt"
    );
    let verifier = LightProver::new();
    let pk = verifier
        .setup(Elf::from(elf))
        .context("derive policy verifying key")?;
    verifier
        .verify(&proof, pk.verifying_key(), None)
        .context("SDK verification failed")?;
    println!(
        "Verified Groth16 policy proof: vk={} public_bytes={}",
        pk.verifying_key().bytes32(),
        expected.len()
    );
    Ok(())
}

fn execute(elf: &[u8], receipt: &[u8]) -> Result<Vec<u8>> {
    let verifier = LightProver::new();
    let (actual, _) = verifier
        .execute(Elf::from(elf.to_vec()), stdin(receipt))
        .run()
        .context("policy guest execution failed")?;
    ensure!(
        actual.as_slice() == receipt,
        "policy guest public values must equal canonical receipt"
    );
    Ok(actual.to_vec())
}

fn machine_vk(elf: &[u8]) -> Result<String> {
    let verifier = LightProver::new();
    Ok(verifier
        .setup(Elf::from(elf.to_vec()))
        .context("derive policy verifying key")?
        .verifying_key()
        .bytes32())
}

fn stdin(receipt: &[u8]) -> SP1Stdin {
    let mut stdin = SP1Stdin::new();
    stdin.write_vec(receipt.to_vec());
    stdin
}

fn documented_sample_receipt() -> Vec<u8> {
    let mut receipt = vec![0x42; 32];
    for value in [
        200_000_000,
        100_000_000,
        0,
        124_375,
        0,
        100,
        1_000,
        100,
        50,
        2_000,
        1_000,
        8,
        9,
        100_000_000,
        124_375,
    ] as [u64; 15]
    {
        receipt.extend_from_slice(&value.to_be_bytes());
    }
    receipt
}

fn read_receipt(path: &Path) -> Result<Vec<u8>> {
    let receipt = read_nonempty(path, "policy receipt")?;
    ensure!(
        receipt.len() == PUBLIC_BYTES,
        "policy receipt must be exactly {PUBLIC_BYTES} bytes, found {}",
        receipt.len()
    );
    Ok(receipt)
}

fn read_nonempty(path: &Path, label: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(path).with_context(|| format!("read {label}: {}", path.display()))?;
    ensure!(!bytes.is_empty(), "{label} is empty: {}", path.display());
    Ok(bytes)
}

fn ensure_args(args: &[PathBuf], expected: usize, usage: &str) -> Result<()> {
    ensure!(args.len() == expected, "usage: autopilot-policy {usage}");
    Ok(())
}

fn ensure_new(path: &Path) -> Result<()> {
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
    for (key, value) in [
        ("RAYON_NUM_THREADS", "3"),
        ("TOKIO_WORKER_THREADS", "3"),
        ("GOMAXPROCS", "3"),
        ("GOPROXY", "off"),
        ("GOSUMDB", "off"),
        ("SP1_WORKER_NUM_CORE_WORKERS", "1"),
        ("SP1_WORKER_CORE_BUFFER_SIZE", "1"),
        ("SP1_WORKER_NUM_SETUP_WORKERS", "1"),
        ("SP1_WORKER_SETUP_BUFFER_SIZE", "1"),
        ("SP1_WORKER_NUM_SPLICING_WORKERS", "1"),
        ("SP1_WORKER_SPLICING_BUFFER_SIZE", "1"),
    ] {
        unsafe { env::set_var(key, value) };
    }
}
