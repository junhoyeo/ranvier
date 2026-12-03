#![cfg_attr(target_os = "zkvm", no_main)]
use ranvier_signed_transaction_prologue::{run, Stage};
#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);
#[cfg(target_os = "zkvm")]
pub fn main() {
    let root = sp1_zkvm::io::read_vec().try_into().expect("32-byte root");
    let signed_inputs = sp1_zkvm::io::read_vec();
    let state = sp1_zkvm::io::read_vec();
    sp1_zkvm::io::commit_slice(&run(
        root,
        &signed_inputs,
        Stage::PaymentBody(&state, &sp1_zkvm::io::read_vec()),
    ));
}
#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs, io::Write};
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 5 {
        return Err(
            "usage: payment-body ROOT SIGNED_INPUT STATE_READS V1_WITNESS NEW_REPORT".into(),
        );
    }
    let root = fs::read(&args[0])?.try_into().map_err(|_| "32-byte root")?;
    let report = run(
        root,
        &fs::read(&args[1])?,
        Stage::PaymentBody(&fs::read(&args[2])?, &fs::read(&args[3])?),
    );
    fs::File::create_new(&args[4])?.write_all(&report)?;
    Ok(())
}
