#![no_main]

use move_binary_format::file_format::CompiledScript;
use move_bytecode_verifier::verify_script;

// Static verification only: there is no authenticated transaction or parent state.
sp1_zkvm::entrypoint!(main);

pub fn main() {
    let code = sp1_zkvm::io::read_vec();
    let script = CompiledScript::deserialize(&code).expect("decode script");
    verify_script(&script).expect("verify Move bytecode");
}
