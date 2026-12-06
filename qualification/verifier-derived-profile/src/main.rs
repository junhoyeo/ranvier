// SPDX-License-Identifier: AGPL-3.0-or-later
use aptos_types::on_chain_config::{Features, GasScheduleV2};
use aptos_vm_environment::prod_configs::{
    aptos_prod_deserializer_config, aptos_prod_verifier_config,
};
use move_binary_format::{
    errors::{Location, VMError},
    file_format::CompiledModule,
};
use move_bytecode_verifier::verify_module_with_config;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    panic::{catch_unwind, AssertUnwindSafe},
};

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn error_json(outcome: &str, error: &VMError) -> Value {
    json!({"outcome": outcome, "major_name": format!("{:?}",error.major_status()), "major_code": error.major_status() as u64,
        "sub_status": error.sub_status(), "location": format!("{:?}",error.location()), "indices":format!("{:?}",error.indices()),
        "offsets":format!("{:?}",error.offsets()), "message":error.message(), "execution_state":format!("{:?}",error.exec_state()), "debug":format!("{error:?}")})
}
fn main() {
    let args: Vec<_> = env::args().collect();
    assert!(
        args.len() >= 4,
        "usage: verifier-derived-profile FEATURES.bcs GAS_V2.bcs MODULE.mv..."
    );
    let feature_bytes = fs::read(&args[1]).expect("read features");
    let gas_bytes = fs::read(&args[2]).expect("read gas schedule");
    let features: Features = bcs::from_bytes(&feature_bytes).expect("decode features");
    let gas: GasScheduleV2 = bcs::from_bytes(&gas_bytes).expect("decode gas schedule");
    assert_eq!(
        bcs::to_bytes(&features).expect("serialize features"),
        feature_bytes,
        "noncanonical features"
    );
    assert_eq!(
        bcs::to_bytes(&gas).expect("serialize gas"),
        gas_bytes,
        "noncanonical gas"
    );
    let verifier = aptos_prod_verifier_config(gas.feature_version, &features);
    let deserializer = aptos_prod_deserializer_config(&features);
    let verifier_hash = hash(&bcs::to_bytes(&verifier).expect("serialize verifier config"));
    let deserializer_hash =
        hash(&bcs::to_bytes(&deserializer).expect("serialize deserializer config"));
    let mut fatal = false;
    for path in &args[3..] {
        let bytes = fs::read(path).expect("read module");
        let result = match catch_unwind(AssertUnwindSafe(|| {
            let module = match CompiledModule::deserialize_with_config(&bytes, &deserializer) {
                Ok(module) => module,
                Err(error) => {
                    return error_json("decode_error", &error.finish(Location::Undefined))
                }
            };
            match verify_module_with_config(&verifier, &module) {
                Ok(()) => json!({"outcome":"accept"}),
                Err(error) => error_json("verify_error", &error),
            }
        })) {
            Ok(result) => result,
            Err(_) => json!({"outcome":"panic"}),
        };
        if result["outcome"] == "panic" || result["major_name"] == "VERIFIER_INVARIANT_VIOLATION" {
            fatal = true;
        }
        println!(
            "{}",
            json!({"path":path,"sha256":hash(&bytes),"bytes":bytes.len(),"features_sha256":hash(&feature_bytes),"gas_sha256":hash(&gas_bytes),"gas_feature_version":gas.feature_version,"verifier_config":format!("{verifier:?}"),"verifier_config_bcs_sha256":verifier_hash,"deserializer_config":format!("{deserializer:?}"),"deserializer_config_bcs_sha256":deserializer_hash,"result":result})
        );
    }
    if fatal {
        use std::io::Write;
        std::io::stdout().flush().expect("flush results");
        std::process::exit(1);
    }
}
