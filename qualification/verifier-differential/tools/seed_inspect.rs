// SPDX-License-Identifier: AGPL-3.0-or-later
use move_binary_format::file_format::{Bytecode, CompiledModule, ModuleHandleIndex};
use std::{env, fs};
fn main() {
    let args: Vec<String> = env::args().collect();
    assert_eq!(args.len(), 3);
    let bytes = fs::read(&args[1]).unwrap();
    let module = CompiledModule::deserialize(&bytes).unwrap();
    for (f, def) in module.function_defs.iter().enumerate() {
        if let Some(code) = &def.code {
            for (off, op) in code.code.iter().enumerate() {
                if matches!(op, Bytecode::CallGeneric(_)) {
                    println!("function={f} offset={off} opcode={op:?}");
                }
            }
        }
    }
    fs::create_dir(&args[2]).unwrap();
    fs::write(format!("{}/original.mv", args[2]), &bytes).unwrap();
    let mut m = module.clone();
    m.self_module_handle_idx = ModuleHandleIndex(u16::MAX);
    let mut out = Vec::new();
    m.serialize_for_version(Some(m.version), &mut out).unwrap();
    fs::write(format!("{}/malformed-module-index.mv", args[2]), out).unwrap();
    let mut m = module;
    m.function_handles.push(m.function_handles[0].clone());
    let mut out = Vec::new();
    m.serialize_for_version(Some(m.version), &mut out).unwrap();
    fs::write(format!("{}/duplicate-function-handle.mv", args[2]), out).unwrap();
}
