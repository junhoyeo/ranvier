use std::{env, fs, sync::Arc};

use anyhow::{ensure, Context, Result};
use sp1_core_executor::{
    rv64im_costs, CompressedMemory, CompressedPages, CycleResult, Program, RiscvAirId, SP1Context,
    SP1CoreOpts, ShardingThreshold, SplitOpts, BYTE_NUM_ROWS, RANGE_NUM_ROWS,
};
use sp1_core_executor_runner::MinimalExecutorRunner;
use sp1_core_machine::io::SP1Stdin;
use sp1_jit::{MinimalTrace, TraceChunk};

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().collect();
    ensure!(
        args.len() >= 5,
        "usage: stream-size ELF ELEMENT_THRESHOLD HEIGHT_THRESHOLD INPUT..."
    );
    let elf = fs::read(&args[1]).context("read ELF")?;
    let element_threshold = args[2]
        .to_string_lossy()
        .parse::<u64>()
        .context("parse ELEMENT_THRESHOLD")?;
    let height_threshold = args[3]
        .to_string_lossy()
        .parse::<u64>()
        .context("parse HEIGHT_THRESHOLD")?;
    let chunk_limit = env::var("STREAM_CHUNK_LIMIT")
        .ok()
        .and_then(|s| s.parse::<usize>().ok());

    let program =
        Arc::new(Program::from(elf.as_slice()).map_err(|e| anyhow::anyhow!("parse ELF: {e}"))?);

    // Mirror the fixed-area assertion of upstream `SplitOpts::new` so an unusable
    // threshold is rejected with a measured reason instead of a panic.
    let costs = rv64im_costs();
    let fixed_trace_area = program.instructions.len().next_multiple_of(32)
        * costs[&RiscvAirId::Program]
        + BYTE_NUM_ROWS as usize * costs[&RiscvAirId::Byte]
        + RANGE_NUM_ROWS as usize * costs[&RiscvAirId::Range];
    ensure!(
        element_threshold >= fixed_trace_area as u64,
        "element threshold {element_threshold} is below the upstream fixed trace area {fixed_trace_area}"
    );
    eprintln!(
        "program_instructions={} fixed_trace_area={}",
        program.instructions.len(),
        fixed_trace_area
    );

    let mut stdin = SP1Stdin::new();
    for input in &args[4..] {
        stdin.write_vec(fs::read(input).context("read input")?);
    }

    let mut opts = SP1CoreOpts::default();
    opts.sharding_threshold = ShardingThreshold {
        element_threshold,
        height_threshold,
    };
    // Hard-bound the executor child process well below the host watchdog budget.
    opts.memory_limit = 4 * 1024 * 1024 * 1024;
    eprintln!("opts: {opts:?}");
    let split_opts = SplitOpts::new(&opts, program.instructions.len(), false);
    eprintln!(
        "split_opts: pack_trace_threshold={} combine_memory_threshold={} combine_page_prot_threshold={}",
        split_opts.pack_trace_threshold,
        split_opts.combine_memory_threshold,
        split_opts.combine_page_prot_threshold
    );

    // Stream execution chunk by chunk, exactly like upstream `generate_records` Phase 1,
    // but drop each chunk after splicing instead of retaining all chunks and records.
    let mut runner = MinimalExecutorRunner::new(
        program.clone(),
        false,
        Some(opts.minimal_trace_chunk_threshold),
        opts.memory_limit,
        opts.trace_chunk_slots,
    );
    for buf in stdin.buffer {
        runner.with_input(&buf);
    }

    // Accumulate touched addresses and pages exactly like upstream
    // `generate_records` does across its chunks.
    let mut touched_addresses: std::collections::HashSet<u64> = Default::default();
    let mut touched_pages: std::collections::HashSet<u64> = Default::default();
    let proof_nonce = SP1Context::default().proof_nonce;

    let mut chunk_index: usize = 0;
    let mut total_boundaries: u64 = 0;
    let mut total_mem_reads: u64 = 0;
    let mut total_chunk_cycles: u64 = 0;
    while let Some(raw) = runner.try_execute_chunk().context("execute chunk")? {
        let chunk: TraceChunk = raw.into();
        let mut estimator = sp1_core_executor::GasEstimatingVMEnum::new(
            &chunk,
            program.clone(),
            proof_nonce,
            opts.clone(),
        );
        let report = estimator
            .execute()
            .map_err(|e| anyhow::anyhow!("gas estimation failed: {e}"))?;
        let (complexity, area) = estimator.costs();
        println!(
            "estimate[{chunk_index}] keccak_events={} complexity={} trace_area={} exit={}",
            report.syscall_counts[sp1_core_executor::SyscallCode::KECCAK_PERMUTE],
            complexity,
            area,
            report.exit_code
        );

        let chunk_mem_reads = chunk.num_mem_reads();
        let chunk_cycles = chunk.clk_end().saturating_sub(chunk.clk_start());

        // Mirror `splice_chunk_sequential` from sp1-core-machine 6.10.0
        // `utils/prove.rs`: count the shards this chunk splices into without
        // materializing execution records.
        let mut compressed_touched = CompressedMemory::new();
        let mut compressed_touched_pages = CompressedPages::new();
        let mut vm = sp1_core_executor::SplicingVMEnum::new(
            &chunk,
            program.clone(),
            &mut compressed_touched,
            &mut compressed_touched_pages,
            proof_nonce,
            opts.clone(),
        );
        let mut boundaries: u64 = 0;
        loop {
            match vm
                .execute()
                .map_err(|e| anyhow::anyhow!("splicing execution failed: {e}"))?
            {
                CycleResult::ShardBoundary => {
                    // This boundary closes one shard of the chunk.
                    boundaries += 1;
                    if vm.splice(chunk.clone()).is_none() {
                        // The trace is exhausted; the boundary closed the final shard.
                        break;
                    }
                }
                CycleResult::Done(true) => {
                    // The program halted; the current partial shard is the final one.
                    boundaries += 1;
                    break;
                }
                CycleResult::Done(false) | CycleResult::TraceEnd => {
                    unreachable!("splicing should not return incomplete without shard boundary");
                }
            }
        }
        touched_addresses.extend(compressed_touched.is_set());
        touched_pages.extend(compressed_touched_pages.is_set());

        println!(
            "chunk[{chunk_index}] clk_start={} clk_end={} cycles={chunk_cycles} mem_reads={chunk_mem_reads} shards={boundaries}",
            chunk.clk_start(),
            chunk.clk_end(),
        );
        total_boundaries += boundaries;
        total_mem_reads += chunk_mem_reads;
        total_chunk_cycles += chunk_cycles;
        chunk_index += 1;
        if let Some(limit) = chunk_limit {
            if chunk_index >= limit {
                eprintln!("chunk limit {limit} reached; reporting partial measurement");
                break;
            }
        }
    }

    println!(
        "cycles={} chunks={chunk_index} spliced_execution_shards={total_boundaries} total_mem_reads={total_mem_reads} covered_chunk_cycles={total_chunk_cycles} chunk_limit={:?}",
        runner.global_clk(),
        chunk_limit,
    );
    eprintln!(
        "touched_addresses={} touched_pages={}",
        touched_addresses.len(),
        touched_pages.len(),
    );
    Ok(())
}
