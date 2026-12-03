#![cfg_attr(target_os = "zkvm", no_main)]
#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);
#[cfg(target_os = "zkvm")]
pub fn main() {
    use sp1_zkvm::io::{commit_slice, read_vec};
    let root = read_vec().try_into().expect("32-byte expected root");
    let handle = bcs::from_bytes(&read_vec()).expect("table handle");
    let record = ranvier_pinned_state_row::record(&root, &handle, &read_vec(), &read_vec())
        .expect("authenticated table row");
    commit_slice(&record);
}
#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs, io::Write};
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [root, handle, key, witness, out] = args.as_slice() else {
        return Err("usage: pinned-state-row ROOT HANDLE KEY WITNESS NEW_REPORT".into());
    };
    let r = ranvier_pinned_state_row::record(
        &fs::read(root)?.try_into().map_err(|_| "32-byte root")?,
        &bcs::from_bytes(&fs::read(handle)?)?,
        &fs::read(key)?,
        &fs::read(witness)?,
    )?;
    fs::File::create_new(out)?.write_all(&r)?;
    Ok(())
}
