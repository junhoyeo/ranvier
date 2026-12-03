use std::{borrow::Borrow, env, fs, sync::Arc};

use anyhow::{ensure, Result};
use sp1_core_executor::{
    CompressedMemory, CompressedPages, CycleResult, ExecutionRecord, Program, SP1Context,
    SP1CoreOpts, SplicedMinimalTrace, SplicingVMEnum, SplitOpts, SyscallCode,
};
use sp1_core_executor_runner::MinimalExecutorRunner;
use sp1_core_machine::{executor::trace_chunk, io::SP1Stdin, riscv::RiscvAir, utils::emit_globals};
use sp1_hypercube::{
    air::{PublicValues, PROOF_NONCE_NUM_WORDS},
    prover::{CpuShardProver, SimpleProver},
    MachineProof, MachineRecord,
};
use sp1_jit::{MinimalTrace, TraceChunk};
use sp1_primitives::SP1Field;
use sp1_prover::{CpuSP1ProverComponents, SP1ProverComponents};
use sp1_sdk::{
    blocking::{prelude::*, LightProver},
    SP1Proof, SP1PublicValues, SP1_CIRCUIT_VERSION,
};

/// Splice a minimal trace into shard-sized pieces sequentially.
///
/// This is an exact mirror of the private `splice_chunk_sequential` in
/// sp1-core-machine 6.10.0 `src/utils/prove.rs`: the same loop, the same
/// `SplicingVMEnum` construction, and the same touched-address accumulation,
/// so the shards it emits match upstream `generate_records` semantics.
fn splice_chunk_sequential<T: MinimalTrace>(
    program: Arc<Program>,
    chunk: T,
    proof_nonce: [u32; PROOF_NONCE_NUM_WORDS],
    opts: SP1CoreOpts,
    touched_addresses: &mut hashbrown::HashSet<u64>,
    touched_pages: &mut hashbrown::HashSet<u64>,
) -> Vec<(bool, SplicedMinimalTrace<T>)> {
    let mut result = Vec::new();
    let mut compressed_touched = CompressedMemory::new();
    let mut compressed_touched_pages = CompressedPages::new();
    let mut vm = SplicingVMEnum::new(
        &chunk,
        program.clone(),
        &mut compressed_touched,
        &mut compressed_touched_pages,
        proof_nonce,
        opts,
    );

    let mut last_splice = SplicedMinimalTrace::new_full_trace(chunk.clone());
    let start_num_mem_reads = chunk.num_mem_reads();

    loop {
        match vm.execute().expect("splicing execution failed") {
            CycleResult::ShardBoundary => {
                if let Some(spliced) = vm.splice(chunk.clone()) {
                    last_splice.set_last_clk(vm.clk());
                    last_splice
                        .set_last_mem_reads_idx(start_num_mem_reads as usize - vm.mem_reads_len());
                    let splice_to_emit = std::mem::replace(&mut last_splice, spliced);
                    result.push((false, splice_to_emit));
                } else {
                    last_splice.set_last_clk(vm.clk());
                    last_splice
                        .set_last_mem_reads_idx(start_num_mem_reads as usize - vm.mem_reads_len());
                    result.push((true, last_splice));
                    break;
                }
            }
            CycleResult::Done(true) => {
                last_splice.set_last_clk(vm.clk());
                last_splice.set_last_mem_reads_idx(chunk.num_mem_reads() as usize);
                result.push((true, last_splice));
                break;
            }
            CycleResult::Done(false) | CycleResult::TraceEnd => {
                unreachable!("splicing should not return incomplete without shard boundary");
            }
        }
    }

    touched_addresses.extend(compressed_touched.is_set());
    touched_pages.extend(compressed_touched_pages.is_set());
    result
}

fn reject_guest_subproofs(codes: impl IntoIterator<Item = SyscallCode>) -> Result<()> {
    ensure!(
        codes
            .into_iter()
            .all(|code| code != SyscallCode::VERIFY_SP1_PROOF),
        "guest subproof verification is not supported by core-only proving"
    );
    Ok(())
}

fn ordered_shards<K: Ord, V>(mut shards: Vec<(K, V)>) -> Vec<V> {
    shards.sort_by(|a, b| a.0.cmp(&b.0));
    shards.into_iter().map(|(_, proof)| proof).collect()
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().collect();
    ensure!(
        args.len() >= 5,
        "usage: stream-core ELF EXPECTED OUT_PROOF INPUT..."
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

    // Identical verifier and prover construction to the #142 driver: the
    // canonical `CpuSP1ProverComponents::core_verifier` production FRI
    // parameters are the only verifier used anywhere in this binary.
    ensure!(
        !program.enable_untrusted_programs,
        "page-protected/untrusted programs are not supported by this test-only driver"
    );
    let verifier = CpuSP1ProverComponents::core_verifier(RiscvAir::machine());
    let shard_verifier = verifier.shard_verifier().clone();
    let shard_prover: <CpuSP1ProverComponents as SP1ProverComponents>::CoreProver =
        CpuShardProver::new(shard_verifier.clone());
    let prover = SimpleProver::new(shard_verifier, shard_prover);
    let machine = RiscvAir::<SP1Field>::machine();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let (proof, cycles, traced_records) = rt.block_on(async {
        eprintln!("core setup");
        let (pk, _vk) = prover.setup(program.clone()).await;
        // This sequential test holds no other proving jobs when the upstream permit is dropped.
        let pk = unsafe { pk.into_inner() };
        eprintln!("proving core (streaming)");
        let opts = SP1CoreOpts::default();
        eprintln!("opts: {opts:?}");
        let split_opts = SplitOpts::new(&opts, program.instructions.len(), false);
        let proof_nonce = SP1Context::default().proof_nonce;

        // Mirror upstream `generate_records` + `prove_core`, but stream: execute
        // chunk by chunk, splice, trace, prove each record as soon as it is
        // complete, then drop it. At most one trace chunk, one spliced-trace
        // iteration of records, and the cross-chunk deferred record are held.
        // Shard proofs accumulate in memory for the final complete bundle.
        let mut runner = MinimalExecutorRunner::new(
            program.clone(),
            false,
            Some(opts.minimal_trace_chunk_threshold),
            opts.memory_limit,
            opts.trace_chunk_slots,
        );
        for buf in &stdin.buffer {
            runner.with_input(buf);
        }

        let mut deferred =
            ExecutionRecord::new(program.clone(), proof_nonce, opts.global_dependencies_opt);
        let mut touched_addresses: hashbrown::HashSet<u64> = Default::default();
        let mut touched_pages: hashbrown::HashSet<u64> = Default::default();
        let mut shard_proofs = Vec::new();
        let mut traced_records: usize = 0;
        let mut execution_completed = false;

        'chunks: while let Some(raw) = runner
            .try_execute_chunk()
            .map_err(|e| anyhow::anyhow!("execute chunk: {e}"))?
        {
            // Own the chunk so the executor's ring slot is released immediately.
            let chunk: TraceChunk = raw.into();
            let spliced_traces = splice_chunk_sequential(
                program.clone(),
                chunk,
                proof_nonce,
                opts.clone(),
                &mut touched_addresses,
                &mut touched_pages,
            );
            for (is_last, spliced) in spliced_traces {
                let record = ExecutionRecord::new(
                    program.clone(),
                    proof_nonce,
                    opts.global_dependencies_opt,
                );
                let (done, mut record, final_registers) = trace_chunk::<SP1Field>(
                    program.clone(),
                    opts.clone(),
                    spliced,
                    proof_nonce,
                    record,
                )
                .map_err(|e| anyhow::anyhow!("trace chunk: {e}"))?;

                reject_guest_subproofs(
                    record
                        .syscall_events
                        .iter()
                        .map(|(event, _)| event.syscall_code),
                )?;
                if done {
                    ensure!(is_last, "completed trace has trailing splices");
                    ensure!(
                        runner
                            .try_execute_chunk()
                            .map_err(|e| anyhow::anyhow!("finalize executor: {e}"))?
                            .is_none(),
                        "completed trace has an unexpected trailing chunk"
                    );
                    execution_completed = true;
                    // The native runner exposes its final hints only after it is drained.
                    emit_globals(
                        &runner,
                        &mut record,
                        final_registers,
                        touched_addresses.clone(),
                        touched_pages.clone(),
                    );
                }

                // Handle deferral exactly as upstream `generate_records` does.
                deferred.append(&mut record.defer(&opts.retained_events_presets));
                let can_pack = done
                    && record.estimated_trace_area <= split_opts.pack_trace_threshold
                    && deferred.global_memory_initialize_events.len()
                        <= split_opts.combine_memory_threshold
                    && deferred.global_memory_finalize_events.len()
                        <= split_opts.combine_memory_threshold
                    && deferred.global_page_prot_initialize_events.len()
                        <= split_opts.combine_page_prot_threshold
                    && deferred.global_page_prot_finalize_events.len()
                        <= split_opts.combine_page_prot_threshold;
                let deferred_records =
                    deferred.split(done || is_last, &mut record, can_pack, &split_opts);

                let mut records = vec![record];
                records.extend(deferred_records);
                machine.generate_dependencies(records.iter_mut(), None);

                // Prove now and drop the records instead of retaining them.
                for record in records {
                    eprintln!(
                        "proving record {} (cpu_events={})",
                        traced_records, record.cpu_event_count
                    );
                    traced_records += 1;
                    let proof = prover.prove_shard(pk.clone(), record).await;
                    let public_values: &PublicValues<
                        [SP1Field; 4],
                        [SP1Field; 3],
                        [SP1Field; 4],
                        SP1Field,
                    > = proof.public_values.as_slice().borrow();
                    let key = public_values.range();
                    shard_proofs.push((key, proof));
                }
                if done {
                    break 'chunks;
                }
            }
        }

        ensure!(
            execution_completed,
            "executor ended without a completed trace"
        );
        let cycles = runner.global_clk();
        drop(runner);
        let shard_proofs = ordered_shards(shard_proofs);
        ensure!(
            shard_proofs.len() == traced_records,
            "proof/record count mismatch"
        );
        anyhow::Ok((MachineProof { shard_proofs }, cycles, traced_records))
    })?;
    eprintln!(
        "generated {} shards in {} cycles",
        proof.shard_proofs.len(),
        cycles
    );
    drop(rt);
    let client = LightProver::new();
    let pk = client.setup(Elf::from(elf))?;
    let mut bundle = SP1ProofWithPublicValues::new(
        SP1Proof::Core(proof.shard_proofs),
        SP1PublicValues::from(&expected),
        SP1_CIRCUIT_VERSION.to_string(),
    );
    client.verify(&bundle, pk.verifying_key(), None)?;
    if let SP1Proof::Core(shards) = &bundle.proof {
        let last = shards
            .last()
            .ok_or_else(|| anyhow::anyhow!("empty core proof"))?;
        let public_values: &PublicValues<[SP1Field; 4], [SP1Field; 3], [SP1Field; 4], SP1Field> =
            last.public_values.as_slice().borrow();
        ensure!(
            public_values
                .deferred_proofs_digest
                .iter()
                .all(|value| *value == SP1Field::default()),
            "nonzero deferred proof digest is not supported"
        );
    }
    ensure!(
        matches!(&bundle.proof, SP1Proof::Core(shards) if shards.len() == traced_records),
        "verified proof/record count mismatch"
    );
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
    println!(
        "verified streaming core proof vk={}",
        pk.verifying_key().bytes32()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ordered_shards, reject_guest_subproofs, SyscallCode};

    #[test]
    fn observed_guest_subproof_request_is_rejected() {
        assert!(reject_guest_subproofs([SyscallCode::VERIFY_SP1_PROOF]).is_err());
        assert!(reject_guest_subproofs([]).is_ok());
    }

    #[test]
    fn ordering_preserves_duplicate_keys_and_stable_order() {
        assert_eq!(
            ordered_shards(vec![(2, "last"), (1, "first"), (1, "second")]),
            vec!["first", "second", "last"]
        );
    }
}
