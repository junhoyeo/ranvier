#![cfg_attr(target_os = "zkvm", no_main)]
use ranvier_sp1_move_core_session::module_link::link;

#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);
#[cfg(target_os = "zkvm")]
pub fn main() {
    let catalog = sp1_zkvm::io::read_vec();
    let script = sp1_zkvm::io::read_vec();
    let report = link(&catalog, &script);
    sp1_zkvm::io::commit_slice(&bcs::to_bytes(&report).unwrap());
}

#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs, io::Write};
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: module-link CATALOG.bcs SCRIPT.mv NEW_REPORT.bcs".into());
    }
    let report = link(&fs::read(&args[0])?, &fs::read(&args[1])?);
    eprintln!("{:?}", report.status);
    fs::File::create_new(&args[2])?.write_all(&bcs::to_bytes(&report)?)?;
    Ok(())
}
