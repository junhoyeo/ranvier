// SPDX-License-Identifier: AGPL-3.0-or-later
//! Proves market batches on an NVIDIA GPU for the subnet's miner. It stays running, so the key is set up only once.
//!
//!     ranvier-subnet-prover GUEST_ELF
//!
//! One line per batch on stdin:   {"folder": "...", "nonce": [n, n, n, n]}
//! One line per batch on stdout:  {"proof": "<hex>", "seconds": n} or {"error": "..."}
//!
//! The folder holds the three input files. The proof is the 356 bytes that the settlement contract checks.
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::json;
use sp1_sdk::blocking::{prelude::*, ProverClient};
use std::{
    env, fs,
    io::{self, BufRead, Write},
    path::PathBuf,
    time::Instant,
};

/// In the order in which the guest reads them.
const INPUTS: [&str; 3] = ["parent.bcs", "batch.bcs", "instance.bin"];

#[derive(Deserialize)]
struct Batch {
    folder: PathBuf,
    /// Four words below 2^30. The finished proof carries them, and they cannot be changed in it.
    nonce: [u32; 4],
}

fn main() -> Result<()> {
    let guest = env::args_os().nth(1).context("usage: ranvier-subnet-prover GUEST_ELF")?;
    let guest = fs::read(&guest).with_context(|| format!("read {}", guest.to_string_lossy()))?;
    sp1_sdk::setup_logger();
    let client = ProverClient::builder().cuda().build();
    let key = client.setup(Elf::from(guest)).context("set up the proving key")?;
    eprintln!("ready, program key {}", key.verifying_key().bytes32());
    let prove = |line: &str| -> Result<(Vec<u8>, f64)> {
        let batch: Batch = serde_json::from_str(line)?;
        let mut stdin = SP1Stdin::new();
        for name in INPUTS {
            let path = batch.folder.join(name);
            stdin.write_vec(fs::read(&path).with_context(|| format!("read {}", path.display()))?);
        }
        let started = Instant::now();
        let proof = client.prove(&key, stdin).groth16().with_proof_nonce(batch.nonce).run()?;
        client.verify(&proof, key.verifying_key(), None).context("the finished proof does not verify")?;
        let bytes = proof.bytes();
        ensure!(bytes.len() == 356, "unexpected proof size {}", bytes.len());
        Ok((bytes, started.elapsed().as_secs_f64()))
    };
    for line in io::stdin().lock().lines() {
        let answer = match prove(&line?) {
            Ok((proof, seconds)) => {
                let hex: String = proof.iter().map(|byte| format!("{byte:02x}")).collect();
                json!({"proof": hex, "seconds": seconds})
            }
            Err(error) => json!({"error": format!("{error:#}")}),
        };
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{answer}")?;
        stdout.flush()?;
    }
    // Dropping SP1's blocking CUDA client panics, so leave without dropping it.
    std::process::exit(0)
}
