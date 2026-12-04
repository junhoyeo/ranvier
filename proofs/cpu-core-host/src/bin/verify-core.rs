use anyhow::{ensure, Context, Result};
use sp1_sdk::{
    blocking::{prelude::*, LightProver},
    SP1Proof, SP1ProofWithPublicValues, SP1PublicValues,
};
use std::{env, fs, path::PathBuf};

fn main() -> Result<()> {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    ensure!(
        args.len() == 3,
        "usage: verify-core TRUSTED_ELF EXPECTED_PUBLIC_VALUES CORE_PROOF"
    );
    let elf = Elf::from(fs::read(&args[0]).context("read trusted ELF")?);
    let expected = fs::read(&args[1]).context("read expected public values")?;
    ensure!(
        !expected.is_empty(),
        "expected public values must be nonempty"
    );
    let mut proof = SP1ProofWithPublicValues::load(&args[2]).context("load core proof")?;
    ensure!(
        matches!(&proof.proof, SP1Proof::Core(shards) if !shards.is_empty()),
        "expected nonempty core proof"
    );
    let client = LightProver::new();
    let pk = client.setup(elf).context("derive verifying key from ELF")?;
    client
        .verify(&proof, pk.verifying_key(), None)
        .context("verify core proof")?;
    ensure!(
        proof.public_values.as_slice() == expected,
        "verified public values differ from expected"
    );
    let mut changed = proof.public_values.to_vec();
    changed[0] ^= 1;
    proof.public_values = SP1PublicValues::from(&changed);
    ensure!(
        matches!(
            client.verify(&proof, pk.verifying_key(), None),
            Err(sp1_sdk::SP1VerificationError::InvalidPublicValues)
        ),
        "modified public values were not rejected"
    );
    println!(
        "Verified local SP1 CPU core proof: vk={} public_bytes={}",
        pk.verifying_key().bytes32(),
        expected.len()
    );
    Ok(())
}
