use anyhow::{ensure, Result};
use sp1_core_executor::{Program, SP1Context, SP1CoreOpts};
use sp1_core_machine::{riscv::RiscvAir, utils::prove_core};
use sp1_hypercube::prover::{CpuShardProver, SimpleProver};
use sp1_prover::{CpuSP1ProverComponents, SP1ProverComponents};
use sp1_sdk::{
    blocking::{prelude::*, LightProver},
    SP1Proof, SP1PublicValues, SP1_CIRCUIT_VERSION,
};
use std::{env, fs, sync::Arc};

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().collect();
    ensure!(
        args.len() >= 5,
        "usage: core-only ELF EXPECTED OUT_PROOF INPUT..."
    );
    let elf = fs::read(&args[1])?;
    let expected = fs::read(&args[2])?;
    ensure!(!expected.is_empty(), "empty public values");
    ensure!(!std::path::Path::new(&args[3]).exists(), "output exists");
    let mut stdin = SP1Stdin::new();
    for input in &args[4..] {
        stdin.write_vec(fs::read(input)?);
    }
    let program =
        Arc::new(Program::from(elf.as_slice()).map_err(|e| anyhow::anyhow!("parse ELF: {e}"))?);
    let verifier = CpuSP1ProverComponents::core_verifier(RiscvAir::machine());
    let shard_verifier = verifier.shard_verifier().clone();
    let shard_prover: <CpuSP1ProverComponents as SP1ProverComponents>::CoreProver =
        CpuShardProver::new(shard_verifier.clone());
    let prover = SimpleProver::new(shard_verifier, shard_prover);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let proof = rt.block_on(async {
        eprintln!("core setup");
        let (pk, _vk) = prover.setup(program.clone()).await;
        // This sequential test holds no other proving jobs when the upstream permit is dropped.
        let pk = unsafe { pk.into_inner() };
        eprintln!("proving core");
        prove_core(
            &prover,
            pk,
            program,
            stdin,
            SP1CoreOpts::default(),
            SP1Context::default(),
        )
        .await
    })?;
    eprintln!(
        "generated {} shards in {} cycles",
        proof.0.shard_proofs.len(),
        proof.1
    );
    drop(rt);
    let client = LightProver::new();
    let pk = client.setup(Elf::from(elf))?;
    let mut bundle = SP1ProofWithPublicValues::new(
        SP1Proof::Core(proof.0.shard_proofs),
        SP1PublicValues::from(&expected),
        SP1_CIRCUIT_VERSION.to_string(),
    );
    client.verify(&bundle, pk.verifying_key(), None)?;
    let mut altered = expected.clone();
    altered[0] ^= 1;
    bundle.public_values = SP1PublicValues::from(&altered);
    ensure!(
        matches!(
            client.verify(&bundle, pk.verifying_key(), None),
            Err(sp1_sdk::SP1VerificationError::InvalidPublicValues)
        ),
        "altered output accepted"
    );
    bundle.public_values = SP1PublicValues::from(&expected);
    bundle.save(&args[3])?;
    println!("verified core proof vk={}", pk.verifying_key().bytes32());
    Ok(())
}
