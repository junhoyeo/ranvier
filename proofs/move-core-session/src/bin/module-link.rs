//! Load and link a script with a code catalog. Never executes the script or creates signers.
#![cfg_attr(target_os = "zkvm", no_main)]
use move_binary_format::{access::ScriptAccess, file_format::CompiledScript, CompiledModule};
use move_core_types::language_storage::ModuleId;
use move_vm_runtime::{
    dispatch_loader,
    module_traversal::{TraversalContext, TraversalStorage},
    AsUnsyncCodeStorage, LegacyLoaderConfig, ScriptLoader,
};
use move_vm_test_utils::{
    gas_schedule::{Gas, GasStatus, INITIAL_COST_SCHEDULE},
    InMemoryStorage,
};
use serde::Serialize;
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;

#[derive(Debug, Serialize)]
enum LoadStatus {
    Linked {
        immediate_dependencies: Vec<ModuleId>,
        parameters: u32,
    },
    Rejected {
        major: u64,
        sub: Option<u64>,
    },
}

#[derive(Debug, Serialize)]
struct LoadReport {
    domain: [u8; 8],
    catalog_sha3: [u8; 32],
    script_sha3: [u8; 32],
    status: LoadStatus,
}

fn link(catalog: &[u8], script: &[u8]) -> LoadReport {
    let modules: BTreeMap<ModuleId, Vec<u8>> =
        bcs::from_bytes(catalog).expect("canonical module catalog");
    let mut storage = InMemoryStorage::new();
    for (id, blob) in modules {
        let module = CompiledModule::deserialize(&blob).expect("module bytes");
        assert_eq!(module.self_id(), id, "module key must match bytecode");
        storage.add_module_bytes(id.address(), id.name(), blob.into());
    }
    let code = storage.as_unsync_code_storage();
    let traversal = TraversalStorage::new();
    let mut context = TraversalContext::new(&traversal);
    let mut meter = GasStatus::new(INITIAL_COST_SCHEDULE.clone(), Gas::new(1_000));
    let config = LegacyLoaderConfig {
        charge_for_dependencies: true,
        charge_for_ty_tag_dependencies: true,
    };
    let result = dispatch_loader!(&code, loader, {
        loader.load_script(&config, &mut meter, &mut context, script, &[])
    });
    let status = match result {
        Ok(function) => LoadStatus::Linked {
            immediate_dependencies: CompiledScript::deserialize(script)
                .expect("loaded bytecode")
                .immediate_dependencies(),
            parameters: function.param_tys().len().try_into().unwrap(),
        },
        Err(e) => LoadStatus::Rejected {
            major: e.major_status() as u64,
            sub: e.sub_status(),
        },
    };
    LoadReport {
        domain: *b"RVMLNK01",
        catalog_sha3: Sha3_256::digest(catalog).into(),
        script_sha3: Sha3_256::digest(script).into(),
        status,
    }
}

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
