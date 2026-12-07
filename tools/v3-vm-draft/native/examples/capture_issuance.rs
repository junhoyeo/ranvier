//! Capture only local synthetic candidates for independent review.
//! This program deliberately bypasses the deny-all reviewed-transcript gate;
//! its outputs are not qualified, funded, admitted, or proof of L1 deposits.
use anyhow::{ensure, Context, Result};
use aptos_vm::diagnostic_v3::DiagnosticExecutor;
use ranvier_aptos_executor::wire::{
    batch_digest,
    diagnostic_v3::{check_successor, output_bcs, verify_genesis},
};
use std::{env, fs, path::PathBuf};

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    ensure!(
        args.len() == 2,
        "usage: capture_issuance GENESIS.bcs NEW_OUTPUT_DIR"
    );
    let genesis = fs::read(&args[0])?;
    let out = PathBuf::from(&args[1]);
    verify_genesis(&genesis)?;
    fs::create_dir(&out).context("output directory must be new")?;
    let mut vm = DiagnosticExecutor::open(&genesis)?;
    let mut prior = genesis;
    println!("UNQUALIFIED synthetic candidate; not L1 evidence or production authority");
    for batch in 0..2 {
        let records = vm.preview_fixed_issuance_batch()?;
        ensure!(records.len() == 2, "expected two issuance records");
        for (offset, (output, successor)) in records.into_iter().enumerate() {
            let index = batch * 2 + offset;
            let (old_root, new_root) = check_successor(&prior, &output, &successor)?;
            let encoded = output_bcs(&output)?;
            println!("index={index} parent_sha3={} output_sha3={} successor_sha3={} parent_root={old_root:x} successor_root={new_root:x}", batch_digest(&prior), batch_digest(&encoded), batch_digest(&successor));
            fs::write(out.join(format!("issuance-{index}.output.bcs")), &encoded)?;
            fs::write(
                out.join(format!("issuance-{index}.post-parent.bcs")),
                &successor,
            )?;
            prior = successor;
        }
        ensure!(
            vm.pending_parent_bcs()?.as_deref() == Some(prior.as_slice()),
            "pending candidate mismatch"
        );
        // This direct commit is deliberately non-authoritative. The qualified
        // harness refuses to commit until each transcript hash is reviewed.
        vm.commit_pending()?;
        ensure!(vm.parent_bcs()? == prior, "candidate commit mismatch");
    }
    ensure!(
        vm.preview_fixed_issuance_batch().is_err(),
        "unexpected extra issuance"
    );
    Ok(())
}
