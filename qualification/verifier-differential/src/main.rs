// SPDX-License-Identifier: AGPL-3.0-or-later
use move_binary_format::file_format::{CompiledModule, StructDefinitionIndex};
use move_bytecode_verifier::{verify_module_with_config, VerifierConfig};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
};

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn verify(bytes: &[u8], config: &VerifierConfig) -> Value {
    match catch_unwind(AssertUnwindSafe(|| {
        let m = match CompiledModule::deserialize(bytes) {
            Ok(m) => m,
            Err(e) => {
                let error = e.finish(move_binary_format::errors::Location::Undefined);
                return error_json("decode_error", &error);
            }
        };
        match verify_module_with_config(config, &m) {
            Ok(()) => json!({"outcome":"accept"}),
            Err(e) => error_json("verify_error", &e),
        }
    })) {
        Ok(v) => v,
        Err(_) => json!({"outcome":"panic"}),
    }
}
fn error_json(outcome: &str, e: &move_binary_format::errors::VMError) -> Value {
    json!({"outcome":outcome, "major_name": format!("{:?}", e.major_status()),
        "major_code": e.major_status() as u64, "sub_status": e.sub_status(),
        "location": format!("{:?}", e.location()), "indices": format!("{:?}", e.indices()),
        "offsets": format!("{:?}", e.offsets()), "message": e.message(),
        "execution_state": format!("{:?}", e.exec_state()), "debug": format!("{e:?}")})
}
fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: verifier-differential verify <default|unbounded> FILE... | mutate <INPUT> <NEW_OUTPUT_DIR>");
        std::process::exit(2);
    }
    if args[1] == "mutate" {
        mutate(Path::new(&args[2]), Path::new(&args[3]));
        return;
    }
    assert_eq!(args[1], "verify");
    let config = match args[2].as_str() {
        "default" => VerifierConfig::default(),
        "unbounded" => VerifierConfig::unbounded(),
        _ => panic!("unknown config"),
    };
    for path in &args[3..] {
        let bytes = fs::read(path).expect("read input");
        println!(
            "{}",
            json!({"path":path, "sha256":hash(&bytes), "bytes":bytes.len(), "config":args[2], "config_debug":format!("{config:?}"), "result":verify(&bytes, &config)})
        );
    }
}
fn mutate(input: &Path, out: &Path) {
    let bytes = fs::read(input).expect("read input");
    let module = CompiledModule::deserialize(&bytes).expect("deserialize input");
    let config = VerifierConfig::default();
    assert_eq!(
        verify(&bytes, &config)["outcome"],
        "accept",
        "input must verify"
    );
    fs::create_dir(out).expect("output directory must not exist");
    fs::write(out.join("original.mv"), &bytes).expect("write original");
    let mut records = Vec::new();
    for i in 0..module.function_defs.len() {
        let f = &module.function_defs[i];
        if f.code.is_none() {
            continue;
        }
        for j in 0..f.acquires_global_resources.len() {
            let mut m = module.clone();
            let removed = m.function_defs[i].acquires_global_resources.remove(j);
            save_mutant(
                &m,
                &config,
                out,
                &mut records,
                format!("remove-f{i}-a{j}"),
                format!("remove struct {} from function {i}", removed.0),
                "MISSING_ACQUIRES_ANNOTATION",
            );
            let mut m = module.clone();
            m.function_defs[i].acquires_global_resources.push(removed);
            save_mutant(
                &m,
                &config,
                out,
                &mut records,
                format!("duplicate-f{i}-a{j}"),
                format!("duplicate struct {} in function {i}", removed.0),
                "DUPLICATE_ACQUIRES_ANNOTATION",
            );
        }
        for first in 0..f.acquires_global_resources.len() {
            for second in (first + 1)..f.acquires_global_resources.len() {
                let mut m = module.clone();
                let removed_second = m.function_defs[i].acquires_global_resources.remove(second);
                let removed_first = m.function_defs[i].acquires_global_resources.remove(first);
                save_mutant(
                    &m,
                    &config,
                    out,
                    &mut records,
                    format!("multiple-f{i}-a{first}-a{second}"),
                    format!(
                        "remove structs {} and {} from function {i}",
                        removed_first.0, removed_second.0
                    ),
                    "MISSING_ACQUIRES_ANNOTATION",
                );
            }
        }
        for s in 0..module.struct_defs.len() {
            let s = StructDefinitionIndex(s.try_into().expect("struct index"));
            if f.acquires_global_resources.contains(&s) {
                continue;
            }
            let mut m = module.clone();
            m.function_defs[i].acquires_global_resources.push(s);
            save_mutant(
                &m,
                &config,
                out,
                &mut records,
                format!("extra-f{i}-s{}", s.0),
                format!("add struct {} to function {i}", s.0),
                "EXTRANEOUS_ACQUIRES_ANNOTATION",
            );
        }
    }
    let required = [
        "MISSING_ACQUIRES_ANNOTATION",
        "EXTRANEOUS_ACQUIRES_ANNOTATION",
        "DUPLICATE_ACQUIRES_ANNOTATION",
    ];
    let missing: Vec<_> = required
        .iter()
        .filter(|status| {
            !records
                .iter()
                .any(|record| record["matched"] == true && record["expected"] == **status)
        })
        .collect();
    let panics = records.iter().any(|record| {
        record["result"]["outcome"] == "panic"
            || record["result"]["major_name"] == "VERIFIER_INVARIANT_VIOLATION"
    });
    fs::write(out.join("manifest.json"), serde_json::to_vec_pretty(&json!({"source_path":input, "source_sha256":hash(&bytes), "config":"default", "attempts":records, "missing_required":missing, "panic_or_invariant":panics})).unwrap()).expect("write manifest");
    assert!(
        !panics && missing.is_empty(),
        "mutation coverage incomplete or panic/invariant; inspect manifest"
    );
}
fn save_mutant(
    module: &CompiledModule,
    config: &VerifierConfig,
    out: &Path,
    records: &mut Vec<Value>,
    name: String,
    operation: String,
    expected: &str,
) {
    let mut bytes = Vec::new();
    module
        .serialize_for_version(Some(module.version), &mut bytes)
        .expect("serialize mutant");
    let result = verify(&bytes, config);
    let matched = result["major_name"] == expected && result["outcome"] == "verify_error";
    let file = format!("{name}.mv");
    fs::write(out.join(&file), &bytes).expect("write mutant");
    records.push(
        json!({"file":file, "sha256":hash(&bytes), "operation":operation,
        "expected":expected, "matched":matched, "result":result}),
    );
}
