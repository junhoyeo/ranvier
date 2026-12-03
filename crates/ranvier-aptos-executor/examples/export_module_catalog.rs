//! Export code bytes for the local Move loader diagnostic, not an authenticated state witness.
use anyhow::{ensure, Context, Result};
use aptos_types::{
    access_path::Path,
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_value::StateValue,
    },
};
use move_binary_format::CompiledModule;
use ranvier_aptos_executor::wire::decode_snapshot;
use std::{collections::BTreeMap, env, fs, io::Write};

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    ensure!(
        args.len() == 3,
        "usage: export_module_catalog PARENT.bcs EXPECTED_ROOT NEW_CATALOG.bcs"
    );
    let parent = decode_snapshot(&fs::read(&args[0])?)?;
    ensure!(
        Some(parent.root.as_str()) == args[1].to_str(),
        "wrong snapshot root"
    );
    let mut modules = BTreeMap::new();
    for (key, val) in parent.entries {
        let key: StateKey = bcs::from_bytes(&key)?;
        let StateKeyInner::AccessPath(path) = key.inner() else {
            continue;
        };
        let Path::Code(id) = bcs::from_bytes(&path.path)? else {
            continue;
        };
        let val: StateValue = bcs::from_bytes(&val)?;
        let module = CompiledModule::deserialize(val.bytes()).context("bad module")?;
        ensure!(
            path.address == *id.address() && module.self_id() == id,
            "module key mismatch"
        );
        ensure!(
            modules.insert(id, val.into_bytes()).is_none(),
            "duplicate module"
        );
    }
    fs::File::create_new(&args[2])?.write_all(&bcs::to_bytes(&modules)?)?;
    eprintln!(
        "parent={} version={} module_count={}",
        parent.root,
        parent.version,
        modules.len()
    );
    Ok(())
}
