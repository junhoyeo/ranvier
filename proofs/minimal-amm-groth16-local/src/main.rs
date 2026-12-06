// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local CPU Groth16 pipeline for the #255 minimal AMM lab guest.
use anyhow::{ensure, Result};
use sha2::{Digest, Sha256};
use sp1_sdk::{blocking::{prelude::*, ProverClient, SP1PublicValues}, SP1Proof};
use std::{env, fs::{self, OpenOptions}, io::{Read, Write}, os::unix::fs::OpenOptionsExt, time::Instant};
use tracing_subscriber::{fmt::format::FmtSpan, EnvFilter};

const EXPECTED_VKEY: &str = "0x001319f86c7f1ab259c26e7fc7406c6f9476467c1541abd4ee1e24c1a5d01efd";
const ELF_SHA256: &str = "faf62b1fa22b897f2a2e5453064d0f1bb51d60b4deee622d92dbfd15cf70c837";
const MAX_WITNESS_BYTES: u64 = 8 * 1024 * 1024;
const SIGNED_BYTES: u64 = 9359;
const PUBLIC_BYTES: u64 = 88230;

fn checked_read(path: &str, size: u64, digest: &str) -> Result<Vec<u8>> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)?;
    ensure!(file.metadata()?.is_file() && file.metadata()?.len() == size, "unexpected input size: {path}");
    let mut bytes = Vec::new();
    file.take(size + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == size, "input changed size: {path}");
    ensure!(format!("{:x}", Sha256::digest(&bytes)) == digest, "input digest mismatch: {path}");
    Ok(bytes)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).with_span_events(FmtSpan::NEW | FmtSpan::CLOSE).with_ansi(false).init();
    let args: Vec<_> = env::args().collect();
    ensure!(args.len() == 11, "ELF EXPECTED OUTPUT WITNESS SIGNED ELF_SIZE WITNESS_SIZE EXPECTED_SHA WITNESS_SHA SIGNED_SHA");
    let elf_size: u64 = args[6].parse()?;
    let witness_size: u64 = args[7].parse()?;
    ensure!(witness_size > 0 && witness_size <= MAX_WITNESS_BYTES, "invalid witness size");
    let elf = checked_read(&args[1], elf_size, ELF_SHA256)?;
    let expected = checked_read(&args[2], PUBLIC_BYTES, &args[8])?;
    let witness = checked_read(&args[4], witness_size, &args[9])?;
    let signed = checked_read(&args[5], SIGNED_BYTES, &args[10])?;
    let mut stdin = SP1Stdin::new();
    stdin.write_vec(witness);
    stdin.write_vec(signed);
    let start = Instant::now();
    eprintln!("STAGE setup start");
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(Elf::from(elf))?;
    eprintln!("STAGE setup end {:.3} vk={}", start.elapsed().as_secs_f64(), pk.verifying_key().bytes32());
    ensure!(pk.verifying_key().bytes32() == EXPECTED_VKEY, "unexpected vkey");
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
        ensure!(!groth.encoded_proof.is_empty(), "empty proof");
        let i = groth.encoded_proof.len() - 1;
        let old = groth.encoded_proof.as_bytes()[i];
        groth.encoded_proof.replace_range(i..i + 1, if old == b'0' { "1" } else { "0" });
    }
    ensure!(client.verify(&bad_proof, pk.verifying_key(), None).is_err(), "altered proof accepted");
    let solidity_path = format!("{}.solidity", &args[3]);
    let mut out = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&args[3])?;
    let solidity = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&solidity_path);
    let result = match solidity {
        Ok(mut solidity) => {
            let result = (|| -> Result<()> {
                bincode::serialize_into(&mut out, &proof)?;
                solidity.write_all(&proof.bytes())?;
                Ok(())
            })();
            if result.is_err() { let _ = fs::remove_file(&solidity_path); }
            result
        }
        Err(error) => Err(error.into()),
    };
    if result.is_err() { let _ = fs::remove_file(&args[3]); }
    result?;
    eprintln!("SDK verify OK, altered public and proof rejected; solidity bytes {}", proof.bytes().len());
    Ok(())
}
