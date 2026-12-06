// SPDX-License-Identifier: AGPL-3.0-or-later
use sha2::{Digest, Sha256};
use sp1_verifier::{Groth16Verifier, GROTH16_VK_BYTES};
use std::{env, ffi::OsStr, fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt, process};

const AMM_VKEY: &str = "0x001319f86c7f1ab259c26e7fc7406c6f9476467c1541abd4ee1e24c1a5d01efd";
const AMM_PROOF_SHA256: &str = "0560a30b3c9ee4ced5e03a8b45241b1c2dc8780dc2688caeee9fdaca04dcb841";
const AMM_PUBLIC_SHA256: &str = "fe89a5d7a3263607f5d0e7b16dd463dcb95c999b5b14e787d7d32604660bc0e7";
const A_VKEY: &str = "0x0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17";
const GROTH16_VK_SHA256: &str = "4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696";

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn read_input(path: &OsStr, expected_len: usize) -> Result<Vec<u8>, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open input: {e}"))?;
    let metadata = file.metadata().map_err(|e| format!("stat input: {e}"))?;
    if !metadata.is_file() || metadata.len() != expected_len as u64 {
        return Err(format!("input must be a regular file of {expected_len} bytes"));
    }
    let mut bytes = Vec::with_capacity(expected_len + 1);
    file.take(expected_len as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read input: {e}"))?;
    if bytes.len() != expected_len {
        return Err(format!("input must contain {expected_len} bytes"));
    }
    Ok(bytes)
}

fn pin(value: &OsStr) -> Result<&str, String> {
    let text = value.to_str().ok_or("non-UTF-8 hash")?;
    if text.len() != 64 || !text.bytes().all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)) {
        return Err("hash must be 64 lowercase hexadecimal characters".into());
    }
    Ok(text)
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let (proof_path, public_path, program_vkey, public_len, proof_pin, public_pin) = match args.as_slice() {
        [mode, proof, public] if mode == "amm" =>
            (proof, public, AMM_VKEY, 88_230, AMM_PROOF_SHA256, AMM_PUBLIC_SHA256),
        [mode, vkey, proof, public, proof_hash, public_hash] if mode == "a" => {
            if vkey != A_VKEY { return Err("wrong A program vkey".into()); }
            (proof, public, A_VKEY, 873, pin(proof_hash)?, pin(public_hash)?)
        }
        _ => return Err("usage: ranvier-sp1-groth16-independent amm PROOF PUBLIC | a VKEY PROOF PUBLIC PROOF_SHA256 PUBLIC_SHA256".into()),
    };
    let proof = read_input(proof_path, 356)?;
    let public = read_input(public_path, public_len)?;
    for (name, actual, expected) in [
        ("proof", sha256(&proof), proof_pin),
        ("public", sha256(&public), public_pin),
        ("embedded groth16 vk", sha256(&GROTH16_VK_BYTES), GROTH16_VK_SHA256),
    ] {
        println!("{name} sha256 {actual}");
        if actual != expected { return Err(format!("{name} hash mismatch")); }
    }
    let verify = |proof: &[u8], public: &[u8]| {
        Groth16Verifier::verify(proof, public, program_vkey, &GROTH16_VK_BYTES)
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
    println!("all verification checks passed");
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pins_are_strict_lowercase_sha256() {
        assert!(pin(OsStr::new(&"a".repeat(64))).is_ok());
        assert!(pin(OsStr::new(&"A".repeat(64))).is_err());
        assert!(pin(OsStr::new(&"g".repeat(64))).is_err());
        assert!(pin(OsStr::new("abc")).is_err());
    }
    #[test]
    fn profiles_use_distinct_keys() {
        assert_ne!(AMM_VKEY, A_VKEY);
    }
}
