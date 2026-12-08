// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read-only SDK check of a previously produced proof; does not produce a proof.
use anyhow::{ensure, Context, Result};
use sp1_sdk::{blocking::{prelude::*, ProverClient, SP1PublicValues}, SP1Proof};
use std::{env, fs, io::Write, process::{Command, Stdio}};

const ELF_SHA256: &str = "43989f4c072149ee9bc26b06c301f1a838f39a3ac7555161b63f05e6163eb43c";
const VKEY: &str = "0x0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17";

fn sha256(bytes: &[u8]) -> Result<String> {
    let mut child = Command::new("/usr/bin/shasum").args(["-a", "256"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    child.stdin.take().context("shasum stdin")?.write_all(bytes)?;
    let out = child.wait_with_output()?;
    ensure!(out.status.success(), "shasum failed");
    Ok(String::from_utf8(out.stdout)?.split_whitespace().next().context("missing digest")?.to_owned())
}

fn check_snapshots(public: &[u8], expected: &[u8], encoded: &[u8], solidity: &[u8]) -> Result<()> {
    ensure!(public == expected, "public values mismatch");
    ensure!(encoded == solidity, "solidity proof mismatch");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_comparison_rejects_changes() {
        let public = vec![7; 873];
        let encoded = vec![9; 356];
        assert!(check_snapshots(&public, &public, &encoded, &encoded).is_ok());
        let mut altered = public.clone();
        altered[0] ^= 1;
        assert!(check_snapshots(&altered, &public, &encoded, &encoded).is_err());
        let mut altered = encoded.clone();
        altered[0] ^= 1;
        assert!(check_snapshots(&public, &public, &altered, &encoded).is_err());
        assert!(check_snapshots(&public[..872], &public, &encoded, &encoded).is_err());
        assert!(check_snapshots(&public, &public, &encoded[..355], &encoded).is_err());
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().collect();
    ensure!(args.len() == 5, "usage: snapshot-check ELF EXPECTED_PUBLIC PROOF PROOF_SOLIDITY");
    let elf = fs::read(&args[1])?;
    ensure!(sha256(&elf)? == ELF_SHA256, "ELF hash mismatch");
    let expected = fs::read(&args[2])?;
    ensure!(expected.len() == 873, "expected public values must be 873 bytes");
    let solidity = fs::read(&args[4])?;
    ensure!(solidity.len() == 356, "solidity proof must be 356 bytes");
    let proof = SP1ProofWithPublicValues::load(&args[3])?;
    ensure!(matches!(proof.proof, SP1Proof::Groth16(_)), "wrong proof mode");
    check_snapshots(proof.public_values.as_slice(), &expected, &proof.bytes(), &solidity)?;
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(Elf::from(elf))?;
    ensure!(pk.verifying_key().bytes32() == VKEY, "vkey mismatch");
    client.verify(&proof, pk.verifying_key(), None)?;
    let mut changed = proof.clone();
    let mut altered = expected.clone();
    altered[0] ^= 1;
    changed.public_values = SP1PublicValues::from(&altered);
    ensure!(client.verify(&changed, pk.verifying_key(), None).is_err(), "altered public values accepted");
    let mut changed = proof.clone();
    if let SP1Proof::Groth16(ref mut groth) = changed.proof {
        let i = groth.encoded_proof.len().checked_sub(1).context("empty proof")?;
        let old = groth.encoded_proof.as_bytes()[i];
        groth.encoded_proof.replace_range(i..i + 1, if old == b'0' { "1" } else { "0" });
    }
    ensure!(client.verify(&changed, pk.verifying_key(), None).is_err(), "altered proof accepted");
    println!("SDK verification passed; altered public values and proof rejected");
    Ok(())
}
