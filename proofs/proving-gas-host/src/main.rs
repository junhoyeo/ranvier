// SPDX-License-Identifier: AGPL-3.0-or-later
use anyhow::{bail, ensure, Context, Result};
use sp1_sdk::blocking::{prelude::*, ProverClient};
use std::{env, fs, path::PathBuf};

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1).map(PathBuf::from);
    let elf_path = args
        .next()
        .context("usage: ranvier-proving-gas-host ELF INPUT [INPUT ...]")?;
    let inputs: Vec<_> = args
        .map(|p| fs::read(&p).with_context(|| format!("read {}", p.display())))
        .collect::<Result<_>>()?;
    ensure!(!inputs.is_empty(), "expected at least one input record");
    let elf_bytes = fs::read(&elf_path).with_context(|| format!("read {}", elf_path.display()))?;
    let mut stdin = SP1Stdin::new();
    for input in inputs {
        stdin.write_vec(input);
    }
    let client = ProverClient::builder().mock().build();
    let (public, report) = client
        .execute(Elf::from(elf_bytes), stdin)
        .calculate_gas(true)
        .run()?;
    if report.exit_code != 0 {
        bail!("guest exited with status {}", report.exit_code);
    }
    let gas = report
        .gas()
        .context("SP1 did not return normalized proving gas")?;
    let public_hex: String = public
        .as_slice()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    println!(
        "pgu={gas} instructions={} exit={} public_hex={public_hex}",
        report.total_instruction_count(),
        report.exit_code
    );
    let mut syscalls: Vec<_> = report
        .syscall_counts
        .iter()
        .filter(|(_, count)| **count != 0)
        .map(|(code, count)| (format!("{code:?}"), *count))
        .collect();
    syscalls.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    for (name, count) in syscalls {
        println!("syscall={name} count={count}");
    }
    Ok(())
}
