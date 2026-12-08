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
    let repetitions = u32::from_le_bytes(input[1..5].try_into().unwrap());
    if input[0] == 7 {
        assert_eq!(repetitions, 0, "script export requires zero count");
        let bytes = ranvier_sp1_move_core_session::opcode_bench::matched::script_bytes(
            ranvier_sp1_move_core_session::opcode_bench::matched::Operation::Mul,
        )
        .expect("script export failed");
        sp1_zkvm::io::commit_slice(&bytes);
        return;
    }
    match input[0] {
        0 | 1 => ranvier_sp1_move_core_session::opcode_bench::run(repetitions, input[0] == 1)
            .map_err(|err| err.to_string()),
        2..=6 => {
            use ranvier_sp1_move_core_session::opcode_bench::matched::{run, Operation};
            let operation = match input[0] {
                2 => Operation::Baseline,
                3 => Operation::Add,
                4 => Operation::Mul,
                5 => Operation::Xor,
                6 => Operation::MulBaseline,
                _ => unreachable!(),
            };
            run(repetitions, operation)
        }
        _ => panic!("unsupported diagnostic mode"),
    }
    .expect("diagnostic failed");
    // Returned only after every selected Move result was checked.
    sp1_zkvm::io::commit_slice(&input);
}

#[cfg(not(target_os = "zkvm"))]
fn main() {
    eprintln!("opcode-bench is an SP1 guest; use the execution host");
    std::process::exit(1);
}
