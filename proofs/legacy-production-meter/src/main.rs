#![cfg_attr(target_os = "zkvm", no_main)]
use ranvier_legacy_production_meter::observe;
#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);
#[cfg(target_os = "zkvm")]
pub fn main() {
    use sp1_zkvm::io::{commit_slice, read_vec};
    let root = read_vec().try_into().expect("expected 32-byte root");
    let bytes = observe(
        &root,
        &read_vec(),
        &read_vec(),
        &read_vec(),
        &read_vec(),
        &read_vec(),
    )
    .expect("fresh meter");
    commit_slice(&bytes);
}
#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs, io::Write};
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [root, tx, account, schedule, approved, features, out] = args.as_slice() else {
        return Err(
            "usage: meter ROOT SIGNED ACCOUNT SCHEDULE APPROVED FEATURES NEW_PUBLIC".into(),
        );
    };
    let root = fs::read(root)?
        .try_into()
        .map_err(|_| "expected 32-byte root")?;
    let bytes = observe(
        &root,
        &fs::read(tx)?,
        &fs::read(account)?,
        &fs::read(schedule)?,
        &fs::read(approved)?,
        &fs::read(features)?,
    )?;
    fs::File::create_new(out)?.write_all(&bytes)?;
    Ok(())
}
