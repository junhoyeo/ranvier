// SPDX-License-Identifier: AGPL-3.0-or-later
use sha2::{Digest, Sha256};
use sp1_verifier::{Groth16Verifier, GROTH16_VK_BYTES};
use std::{env, fs, process};

const PROGRAM_VKEY: &str = "0x001319f86c7f1ab259c26e7fc7406c6f9476467c1541abd4ee1e24c1a5d01efd";
const PROOF_SHA256: &str = "0560a30b3c9ee4ced5e03a8b45241b1c2dc8780dc2688caeee9fdaca04dcb841";
const PUBLIC_SHA256: &str = "fe89a5d7a3263607f5d0e7b16dd463dcb95c999b5b14e787d7d32604660bc0e7";
const GROTH16_VK_SHA256: &str = "4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696";

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 2 {
        return Err("usage: ranvier-sp1-groth16-independent PROOF_SOLIDITY PUBLIC_VALUES".into());
    }
    let proof = fs::read(&args[0]).map_err(|e| format!("read proof: {e}"))?;
    let public = fs::read(&args[1]).map_err(|e| format!("read public values: {e}"))?;
    for (name, actual, expected) in [
        ("proof", sha256(&proof), PROOF_SHA256),
        ("public", sha256(&public), PUBLIC_SHA256),
        ("embedded groth16 vk", sha256(&GROTH16_VK_BYTES), GROTH16_VK_SHA256),
    ] {
        println!("{name} sha256 {actual}");
        if actual != expected {
            return Err(format!("{name} hash mismatch"));
        }
    }
    let verify = |proof: &[u8], public: &[u8]| {
        Groth16Verifier::verify(proof, public, PROGRAM_VKEY, &GROTH16_VK_BYTES)
    };
    verify(&proof, &public).map_err(|e| format!("valid proof rejected: {e:?}"))?;
    println!("valid proof accepted");

    let mut altered_public = public.clone();
    *altered_public.last_mut().ok_or("empty public values")? ^= 1;
    match verify(&proof, &altered_public) {
        Err(e) => println!("altered public rejected: {e:?}"),
        Ok(()) => return Err("altered public accepted".into()),
    }
    let mut altered_proof = proof.clone();
    *altered_proof.last_mut().ok_or("empty proof")? ^= 1;
    match verify(&altered_proof, &public) {
        Err(e) => println!("altered proof rejected: {e:?}"),
        Ok(()) => return Err("altered proof accepted".into()),
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        process::exit(1);
    }
}
