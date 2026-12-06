// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pinned local CPU Groth16 pipeline for the bb93b22 private TEST guest.
use anyhow::{ensure, Result};
use sp1_sdk::{blocking::{prelude::*, ProverClient, SP1PublicValues}, SP1Proof};
use std::{env, fs, time::Instant};
use tracing_subscriber::{fmt::format::FmtSpan, EnvFilter};

fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).with_span_events(FmtSpan::NEW | FmtSpan::CLOSE).with_ansi(false).init();
    let args: Vec<_> = env::args().collect();
    if args.len() == 3 && args[1] == "--check-vkey" {
        let client = ProverClient::builder().cpu().build();
        let pk = client.setup(Elf::from(fs::read(&args[2])?))?;
        ensure!(pk.verifying_key().bytes32() == "0x0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17", "unexpected vkey");
        println!("vkey={}", pk.verifying_key().bytes32());
        return Ok(());
    }
    ensure!(args.len() == 7, "ELF EXPECTED OUTPUT WITNESS ENVELOPE CONTEXT");
    ensure!(!std::path::Path::new(&args[3]).exists()
        && !std::path::Path::new(&format!("{}.solidity", &args[3])).exists(), "output exists");
    let elf = fs::read(&args[1])?;
    let expected = fs::read(&args[2])?;
    let mut stdin = SP1Stdin::new();
    for input in &args[4..] { stdin.write_vec(fs::read(input)?); }
    let start = Instant::now();
    eprintln!("STAGE setup start");
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(Elf::from(elf))?;
    eprintln!("STAGE setup end {:.3} vk={}", start.elapsed().as_secs_f64(), pk.verifying_key().bytes32());
    ensure!(pk.verifying_key().bytes32() == "0x0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17", "unexpected vkey");
    eprintln!("STAGE full_pipeline start {:.3}", start.elapsed().as_secs_f64());
    let proof = client.prove(&pk, stdin).groth16().run()?;
    eprintln!("STAGE full_pipeline end {:.3}", start.elapsed().as_secs_f64());
    ensure!(matches!(proof.proof, SP1Proof::Groth16(_)), "wrong proof mode");
    ensure!(proof.public_values.as_slice() == expected, "unexpected public values");
    proof.save(&args[3])?;
    fs::write(format!("{}.solidity", &args[3]), proof.bytes())?;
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
    eprintln!("SDK verify OK, altered public and proof rejected; solidity bytes {}", proof.bytes().len());
    Ok(())
}
