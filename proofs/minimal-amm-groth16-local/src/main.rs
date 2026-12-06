// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local CPU Groth16 pipeline for the #255 minimal AMM lab guest.
use anyhow::{ensure, Result};
use sp1_sdk::{blocking::{prelude::*, ProverClient, SP1PublicValues}, SP1Proof};
use std::{env, fs, time::Instant};
use tracing_subscriber::{fmt::format::FmtSpan, EnvFilter};

// Set only after independent derivation and review against the frozen #255 ELF.
const EXPECTED_VKEY: Option<&str> = None;
const MAX_WITNESS_BYTES: u64 = 8 * 1024 * 1024;
const SIGNED_BYTES: u64 = 9359;
const PUBLIC_BYTES: u64 = 88230;

fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).with_span_events(FmtSpan::NEW | FmtSpan::CLOSE).with_ansi(false).init();
    let args: Vec<_> = env::args().collect();
    if args.len() == 3 && args[1] == "--derive-vkey" {
        let client = ProverClient::builder().cpu().build();
        let pk = client.setup(Elf::from(fs::read(&args[2])?))?;
        println!("vkey={}", pk.verifying_key().bytes32());
        return Ok(());
    }
    ensure!(args.len() == 6, "ELF EXPECTED OUTPUT WITNESS SIGNED");
    let expected_vkey = EXPECTED_VKEY.ok_or_else(|| anyhow::anyhow!("vkey not independently pinned"))?;
    ensure!(fs::metadata(&args[4])?.len() <= MAX_WITNESS_BYTES, "oversized witness");
    ensure!(fs::metadata(&args[5])?.len() == SIGNED_BYTES, "wrong signed input size");
    ensure!(fs::metadata(&args[2])?.len() == PUBLIC_BYTES, "wrong expected public size");
    ensure!(!std::path::Path::new(&args[3]).exists()
        && !std::path::Path::new(&format!("{}.solidity", &args[3])).exists(), "output exists");
    let elf = fs::read(&args[1])?;
    let expected = fs::read(&args[2])?;
    let mut stdin = SP1Stdin::new();
    let witness = fs::read(&args[4])?;
    let signed = fs::read(&args[5])?;
    ensure!(!witness.is_empty() && witness.len() as u64 <= MAX_WITNESS_BYTES, "invalid witness size");
    ensure!(signed.len() as u64 == SIGNED_BYTES, "wrong signed input size");
    ensure!(expected.len() as u64 == PUBLIC_BYTES, "wrong expected public size");
    stdin.write_vec(witness);
    stdin.write_vec(signed);
    let start = Instant::now();
    eprintln!("STAGE setup start");
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(Elf::from(elf))?;
    eprintln!("STAGE setup end {:.3} vk={}", start.elapsed().as_secs_f64(), pk.verifying_key().bytes32());
    ensure!(pk.verifying_key().bytes32() == expected_vkey, "unexpected vkey");
    eprintln!("STAGE full_pipeline start {:.3}", start.elapsed().as_secs_f64());
    let proof = client.prove(&pk, stdin).groth16().run()?;
    eprintln!("STAGE full_pipeline end {:.3}", start.elapsed().as_secs_f64());
    ensure!(matches!(proof.proof, SP1Proof::Groth16(_)), "wrong proof mode");
    ensure!(proof.public_values.as_slice() == expected, "unexpected public values");
    client.verify(&proof, pk.verifying_key(), None)?;
    let mut changed = proof.clone();
    let mut altered = expected.clone(); altered[0] ^= 1;
    changed.public_values = SP1PublicValues::from(&altered);
    ensure!(client.verify(&changed, pk.verifying_key(), None).is_err(), "altered public accepted");
    let mut bad_proof = proof.clone();
    if let SP1Proof::Groth16(ref mut groth) = bad_proof.proof {
        let i = groth.encoded_proof.len() - 1;
        let old = groth.encoded_proof.as_bytes()[i];
        groth.encoded_proof.replace_range(i..i + 1, if old == b'0' { "1" } else { "0" });
    }
    ensure!(client.verify(&bad_proof, pk.verifying_key(), None).is_err(), "altered proof accepted");
    proof.save(&args[3])?;
    fs::write(format!("{}.solidity", &args[3]), proof.bytes())?;
    eprintln!("SDK verify OK, altered public and proof rejected; solidity bytes {}", proof.bytes().len());
    Ok(())
}
