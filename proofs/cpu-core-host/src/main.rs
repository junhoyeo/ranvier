use anyhow::{ensure, Context, Result};
use sp1_sdk::{
    blocking::{prelude::*, ProverClient},
    SP1Proof,
};
use std::{env, fs, path::PathBuf};

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1).map(PathBuf::from);
    let elf = args
        .next()
        .context("usage: ranvier-cpu-core-precheck ELF EXPECTED NEW_OUTPUT_DIR INPUT...")?;
    let expected = fs::read(args.next().context("expected public values file")?)?;
    ensure!(
        !expected.is_empty(),
        "expected public values must be nonempty"
    );
    let out = args.next().context("expected new output directory")?;
    ensure!(!out.exists(), "output directory already exists");
    let mut stdin = SP1Stdin::new();
    let mut inputs = args.peekable();
    ensure!(
        inputs.peek().is_some(),
        "expected at least one input record"
    );
    for input in inputs {
        stdin.write_vec(fs::read(input)?);
    }
    let elf = Elf::from(fs::read(elf)?);
    // The SDK dump shortcut exits with status 0 without generating a proof.
    ensure!(
        env::var_os("SP1_DUMP").is_none(),
        "unset SP1_DUMP before proving"
    );
    sp1_sdk::setup_logger();
    eprintln!("Setting up the local CPU prover");
    let client = ProverClient::builder().cpu().build();
    eprintln!("CPU prover ready; deriving the verifying key from the supplied ELF");
    let pk = client.setup(elf)?;
    eprintln!("Proving with vk={}", pk.verifying_key().bytes32());
    let mut proof = client.prove(&pk, stdin).core().run()?;
    ensure!(
        matches!(&proof.proof, SP1Proof::Core(shards) if !shards.is_empty()),
        "expected nonempty core proof"
    );
    eprintln!("Core proof generated; verifying");
    client.verify(&proof, pk.verifying_key(), None)?;
    ensure!(
        proof.public_values.as_slice() == expected,
        "verified proof has unexpected public values"
    );
    let mut changed = proof.public_values.to_vec();
    changed[0] ^= 1;
    let original = std::mem::replace(
        &mut proof.public_values,
        sp1_sdk::SP1PublicValues::from(&changed),
    );
    ensure!(
        matches!(
            client.verify(&proof, pk.verifying_key(), None),
            Err(sp1_sdk::SP1VerificationError::InvalidPublicValues)
        ),
        "modified public values were not rejected as expected"
    );
    proof.public_values = original;
    fs::create_dir(&out)?;
    proof.save(out.join("core.proof"))?;
    fs::write(out.join("public.bin"), proof.public_values.as_slice())?;
    println!(
        "Verified local SP1 CPU core proof: vk={} public_bytes={}",
        pk.verifying_key().bytes32(),
        expected.len()
    );
    Ok(())
}
