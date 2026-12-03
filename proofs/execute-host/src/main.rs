//! Execute a trusted local Ranvier SP1 guest. No prover, key or chain connection.
use sp1_core_executor::Program;
use sp1_core_executor_runner::MinimalExecutorRunner;
use std::{env, fs, io::Write, process::ExitCode, sync::Arc, time::Instant};

fn execute() -> Result<(), String> {
    let mut args = env::args_os().skip(1);
    let elf = args
        .next()
        .ok_or("usage: ranvier-guest-execute GUEST.elf NEW_PUBLIC_VALUES INPUT [INPUT ...]")?;
    let output = args.next().ok_or("expected path for public values")?;
    let inputs: Vec<_> = args
        .map(fs::read)
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    if inputs.is_empty() {
        return Err("expected at least one raw input record".into());
    }
    let bytes = fs::read(elf).map_err(|e| e.to_string())?;
    let program = Program::from(&bytes).map_err(|e| e.to_string())?;
    let mut vm = MinimalExecutorRunner::simple(Arc::new(program));
    for input in &inputs {
        vm.with_input(input);
    }
    let start = Instant::now();
    while vm.try_execute_chunk().map_err(|e| e.to_string())?.is_some() {}
    eprintln!(
        "SP1 execution: exit={}, global_clk={}, elapsed_ms={}, public_bytes={}",
        vm.exit_code(),
        vm.global_clk(),
        start.elapsed().as_millis(),
        vm.public_values_stream().len()
    );
    if vm.exit_code() != 0 {
        return Err("guest did not accept the input".into());
    }
    fs::File::create_new(output)
        .and_then(|mut file| file.write_all(vm.public_values_stream()))
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
