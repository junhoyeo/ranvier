use std::{env, fs, sync::Arc};

use anyhow::{ensure, Context, Result};
use sp1_core_executor::{
    rv64im_costs, Program, RiscvAirId, SP1Context, SP1CoreOpts, ShardingThreshold, SplitOpts,
    BYTE_NUM_ROWS, RANGE_NUM_ROWS,
};
use sp1_core_machine::{io::SP1Stdin, utils::generate_records};
use sp1_primitives::SP1Field;

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().collect();
    ensure!(
        args.len() >= 5,
        "usage: shard-sweep ELF ELEMENT_THRESHOLD HEIGHT_THRESHOLD INPUT..."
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
    eprintln!("opts: {opts:?}");
    // Construct exactly what `generate_records` constructs internally, so derived
    // thresholds are visible and the same assertion runs before execution.
    let split_opts = SplitOpts::new(&opts, program.instructions.len(), false);
    eprintln!(
        "split_opts: pack_trace_threshold={} combine_memory_threshold={} combine_page_prot_threshold={}",
        split_opts.pack_trace_threshold,
        split_opts.combine_memory_threshold,
        split_opts.combine_page_prot_threshold
    );

    let (records, cycles) =
        generate_records::<SP1Field>(program, stdin, opts, SP1Context::default().proof_nonce)?;
    println!("cycles={cycles} records={}", records.len());
    for (i, record) in records.iter().enumerate() {
        println!(
            "record[{i}] cpu_events={} initial_ts={} last_ts={} span={} estimated_area={} mem_init={} mem_final={} page_init={} page_final={} local_mem={} syscalls={} fetch={} decode={}",
            record.cpu_event_count,
            record.initial_timestamp,
            record.last_timestamp,
            record.last_timestamp.saturating_sub(record.initial_timestamp),
            record.estimated_trace_area,
            record.global_memory_initialize_events.len(),
            record.global_memory_finalize_events.len(),
            record.global_page_prot_initialize_events.len(),
            record.global_page_prot_finalize_events.len(),
            record.cpu_local_memory_access.len(),
            record.syscall_events.len(),
            record.instruction_fetch_events.len(),
            record.instruction_decode_events.len(),
        );
    }
    Ok(())
}
