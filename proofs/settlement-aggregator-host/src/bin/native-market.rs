// SPDX-License-Identifier: AGPL-3.0-or-later
//! CPU-only runner for the RVNM native market guest.

use anyhow::{bail, ensure, Context, Result};
use ranvier_core::sha256::{hex, sha256};
use sp1_sdk::{
    blocking::{prelude::*, LightProver, ProverClient},
    SP1Proof, SP1ProofWithPublicValues,
};
use std::{
    env, fs,
    path::{Path, PathBuf},
};

const HEADER: usize = 112;
const ROW: usize = 117;
const MAX_PARENT: usize = 4 * 1024 * 1024;
const MAX_BATCH: usize = 4 * 1024 * 1024;
const MAX_INSTANCE: usize = 32;
const USAGE: &str = "Usage:\n  native-market --execute-only ELF EXPECTED_PUBLIC NEW_PUBLIC_VALUES PARENT_BCS BATCH_BCS INSTANCE_BIN\n  native-market --prove ELF EXPECTED_PUBLIC NEW_OUTPUT_DIR PARENT_BCS BATCH_BCS INSTANCE_BIN\n  native-market --verify ELF EXPECTED_PUBLIC PROOF\n  native-market --vkey ELF\n";

fn main() -> Result<()> {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    match args.first().and_then(|v| v.to_str()) {
        Some("--execute-only") => execute_only(&args[1..]),
        Some("--prove") => prove(&args[1..]),
        Some("--verify") => verify(&args[1..]),
        Some("--vkey") => vkey(&args[1..]),
        Some("--help") | Some("-h") | None => {
            print!("{USAGE}");
            Ok(())
        }
        Some(v) => bail!("unknown stage {v:?}\n\n{USAGE}"),
    }
}
fn vkey(args: &[PathBuf]) -> Result<()> {
    exact(args, 1, "--vkey ELF")?;
    println!("{}", machine_vk(&nonempty(&args[0], "ELF")?)?);
    Ok(())
}
fn execute_only(args: &[PathBuf]) -> Result<()> {
    exact(
        args,
        6,
        "--execute-only ELF EXPECTED_PUBLIC NEW_PUBLIC_VALUES PARENT_BCS BATCH_BCS INSTANCE_BIN",
    )?;
    reject_dump()?;
    let elf = nonempty(&args[0], "ELF")?;
    let expected = expected(&args[1])?;
    new_path(&args[2])?;
    let frames = frames(&args[3..])?;
    let actual = execute(&elf, &frames, &expected)?;
    write_new(&args[2], &actual)?;
    println!(
        "Executed RVNM: vk={} public_values_sha256={} public_bytes={} stdin_frames_sha256={}",
        machine_vk(&elf)?,
        hex(&sha256(&actual)),
        actual.len(),
        hex(&digest(&frames))
    );
    Ok(())
}
fn prove(args: &[PathBuf]) -> Result<()> {
    exact(
        args,
        6,
        "--prove ELF EXPECTED_PUBLIC NEW_OUTPUT_DIR PARENT_BCS BATCH_BCS INSTANCE_BIN",
    )?;
    reject_dump()?;
    let elf = nonempty(&args[0], "ELF")?;
    let expected = expected(&args[1])?;
    new_path(&args[2])?;
    let frames = frames(&args[3..])?;
    let actual = execute(&elf, &frames, &expected)?;
    bounded();
    sp1_sdk::setup_logger();
    eprintln!("STAGE native-market Groth16: initializing bounded local CPU prover");
    let client = ProverClient::builder().cpu().build();
    let pk = client
        .setup(Elf::from(elf.clone()))
        .context("setup RVNM ELF")?;
    let proof = client
        .prove(&pk, stdin(&frames))
        .groth16()
        .run()
        .context("RVNM local Groth16 proving failed")?;
    ensure!(
        matches!(&proof.proof, SP1Proof::Groth16(g) if !g.encoded_proof.is_empty()),
        "no Groth16 proof"
    );
    ensure!(
        proof.public_values.as_slice() == actual.as_slice(),
        "proof public values differ from local execution"
    );
    client
        .verify(&proof, pk.verifying_key(), None)
        .context("SDK rejected RVNM proof")?;
    fs::create_dir(&args[2])
        .with_context(|| format!("create output dir: {}", args[2].display()))?;
    proof
        .save(args[2].join("proof.bin"))
        .context("save proof")?;
    write_new(&args[2].join("public-values.bin"), &actual)?;
    write_new(&args[2].join("expected-public-values.bin"), &expected)?;
    write_new(&args[2].join("solidity-proof.bin"), &proof.bytes())?;
    write_new(
        &args[2].join("solidity-vk.txt"),
        pk.verifying_key().bytes32().as_bytes(),
    )?;
    println!("Verified RVNM Groth16 proof: vk={} public_values_sha256={} public_bytes={} solidity_proof_bytes={}", pk.verifying_key().bytes32(), hex(&sha256(&actual)), actual.len(), proof.bytes().len());
    Ok(())
}
fn verify(args: &[PathBuf]) -> Result<()> {
    exact(args, 3, "--verify ELF EXPECTED_PUBLIC PROOF")?;
    reject_dump()?;
    let elf = nonempty(&args[0], "ELF")?;
    let public = expected(&args[1])?;
    let proof = SP1ProofWithPublicValues::load(&args[2]).context("load RVNM proof")?;
    ensure!(
        matches!(&proof.proof, SP1Proof::Groth16(g) if !g.encoded_proof.is_empty()),
        "expected Groth16 proof"
    );
    ensure!(
        proof.public_values.as_slice() == public.as_slice(),
        "proof public values differ from expected"
    );
    let light = LightProver::new();
    let pk = light
        .setup(Elf::from(elf))
        .context("derive RVNM verifying key")?;
    light
        .verify(&proof, pk.verifying_key(), None)
        .context("SDK verification failed")?;
    println!(
        "Verified RVNM Groth16 proof: vk={} public_values_sha256={} public_bytes={}",
        pk.verifying_key().bytes32(),
        hex(&sha256(&public)),
        public.len()
    );
    Ok(())
}
fn execute(elf: &[u8], frames: &[Vec<u8>], expected: &[u8]) -> Result<Vec<u8>> {
    let prover = LightProver::new();
    let (actual, _) = prover
        .execute(Elf::from(elf.to_vec()), stdin(frames))
        .run()
        .context("RVNM guest failed")?;
    ensure!(actual.as_slice()==expected, "guest public values differ: expected_sha256={} actual_sha256={} expected_len={} actual_len={}",hex(&sha256(expected)),hex(&sha256(actual.as_slice())),expected.len(),actual.as_slice().len());
    Ok(actual.to_vec())
}
fn machine_vk(elf: &[u8]) -> Result<String> {
    Ok(LightProver::new()
        .setup(Elf::from(elf.to_vec()))
        .context("derive RVNM key")?
        .verifying_key()
        .bytes32())
}
fn stdin(frames: &[Vec<u8>]) -> SP1Stdin {
    let mut input = SP1Stdin::new();
    for frame in frames {
        input.write_vec(frame.clone());
    }
    input
}
fn expected(path: &Path) -> Result<Vec<u8>> {
    let value = nonempty(path, "expected RVNM public statement")?;
    ensure!(
        value.len() >= HEADER + ROW
            && (value.len() - HEADER) % ROW == 0
            && (value.len() - HEADER) / ROW <= 16,
        "expected RVNM statement has invalid length: {}",
        value.len()
    );
    ensure!(
        value[..6] == [b'R', b'V', b'N', b'M', 1, 4],
        "expected RVNM statement must start RVNM version 1 chain 4"
    );
    Ok(value)
}
fn frames(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    ensure!(
        paths.len() == 3,
        "expected parent, batch and instance frames"
    );
    let limits = [MAX_PARENT, MAX_BATCH, MAX_INSTANCE];
    paths
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let value = nonempty(
                p,
                match i {
                    0 => "parent.bcs",
                    1 => "batch.bcs",
                    _ => "instance.bin",
                },
            )?;
            ensure!(value.len() <= limits[i], "frame {i} too large");
            if i == 2 {
                ensure!(value.len() == 32, "instance must be 32 bytes");
            }
            Ok(value)
        })
        .collect()
}
fn digest(frames: &[Vec<u8>]) -> [u8; 32] {
    let mut bytes = Vec::new();
    for value in frames {
        bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
        bytes.extend_from_slice(value);
    }
    sha256(&bytes)
}
fn nonempty(path: &Path, label: &str) -> Result<Vec<u8>> {
    let value = fs::read(path).with_context(|| format!("read {label}: {}", path.display()))?;
    ensure!(!value.is_empty(), "{label} is empty");
    Ok(value)
}
fn exact(args: &[PathBuf], count: usize, usage: &str) -> Result<()> {
    ensure!(args.len() == count, "usage: native-market {usage}");
    Ok(())
}
fn new_path(path: &Path) -> Result<()> {
    ensure!(
        !path.exists(),
        "refusing to overwrite existing path: {}",
        path.display()
    );
    Ok(())
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut f = fs::File::options()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn reject_dump() -> Result<()> {
    ensure!(env::var_os("SP1_DUMP").is_none(), "SP1_DUMP must be unset");
    Ok(())
}
fn bounded() {
    for (key, value) in [
        ("RAYON_NUM_THREADS", "4"),
        ("TOKIO_WORKER_THREADS", "4"),
        ("GOMAXPROCS", "4"),
        ("GOPROXY", "off"),
        ("GOSUMDB", "off"),
        ("SP1_WORKER_NUM_CORE_WORKERS", "1"),
        ("SP1_WORKER_NUM_SETUP_WORKERS", "1"),
        ("SP1_WORKER_NUM_SPLICING_WORKERS", "1"),
        ("SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS", "1"),
        ("SP1_WORKER_NUM_RECURSION_PROVER_WORKERS", "1"),
        ("MINIMAL_TRACE_CHUNK_THRESHOLD", "1048576"),
    ] {
        unsafe { env::set_var(key, value) }
    }
}
