// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(target_os = "zkvm", no_main)]

#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);

#[cfg(target_os = "zkvm")]
pub fn main() {
    let input = sp1_zkvm::io::read_vec();
    assert_eq!(
        input.len(),
        5,
        "expected mode byte and little-endian u32 count"
    );
    let abort = match input[0] {
        0 => false,
        1 => true,
        _ => panic!("unsupported diagnostic mode"),
    };
    let repetitions = u32::from_le_bytes(input[1..5].try_into().unwrap());
    ranvier_sp1_move_core_session::opcode_bench::run(repetitions, abort)
        .expect("diagnostic failed");
    // Returned only after every selected Move result was checked.
    sp1_zkvm::io::commit_slice(&input);
}

#[cfg(not(target_os = "zkvm"))]
fn main() {
    eprintln!("opcode-bench is an SP1 guest; use the execution host");
    std::process::exit(1);
}
