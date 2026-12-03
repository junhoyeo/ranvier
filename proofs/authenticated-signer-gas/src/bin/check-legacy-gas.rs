#![cfg_attr(target_os = "zkvm", no_main)]
use ranvier_authenticated_signer_gas::check_legacy_preliminary_gas;
use ranvier_signed_account_precheck::precheck_signed_script;

fn run(
    root: &[u8],
    signed: &[u8],
    account: &[u8],
    schedule: &[u8],
    approved: &[u8],
) -> Result<Vec<u8>, String> {
    let root = root
        .try_into()
        .map_err(|_| "expected 32-byte parent root")?;
    let tx = precheck_signed_script(root, signed, account)?;
    let report = check_legacy_preliminary_gas(&tx, schedule, approved)?;
    bcs::to_bytes(&(b"RVLGAS01", root, tx.signed_bcs_sha3, report)).map_err(|e| e.to_string())
}

#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);
#[cfg(target_os = "zkvm")]
pub fn main() {
    use sp1_zkvm::io::{commit_slice, read_vec};
    let report = run(
        &read_vec(),
        &read_vec(),
        &read_vec(),
        &read_vec(),
        &read_vec(),
    )
    .expect("preliminary gas precheck");
    commit_slice(&report);
}

#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs, io::Write};
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [root, signed, account, schedule, approved, out] = args.as_slice() else {
        return Err(
            "usage: check-legacy-gas ROOT SIGNED ACCOUNT SCHEDULE APPROVED NEW_OUTPUT".into(),
        );
    };
    let report = run(
        &fs::read(root)?,
        &fs::read(signed)?,
        &fs::read(account)?,
        &fs::read(schedule)?,
        &fs::read(approved)?,
    )?;
    fs::File::create_new(out)?.write_all(&report)?;
    Ok(())
}
