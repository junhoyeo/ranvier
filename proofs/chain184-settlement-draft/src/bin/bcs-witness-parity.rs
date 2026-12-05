// SPDX-License-Identifier: AGPL-3.0-or-later
#![no_main]
sp1_zkvm::entrypoint!(main);
use authenticated_state::WitnessRow;
use ranvier_aptos_executor::authenticated_state;
#[path = "../../../../crates/ranvier-aptos-executor/src/fast_witness.rs"]
mod fast_witness;

fn check(input: &[u8]) {
    let reference = bcs::from_bytes::<Vec<WitnessRow>>(input);
    let candidate = fast_witness::decode(input);
    match (reference, candidate) {
        (Ok(reference), Ok(candidate)) => {
            assert_eq!(reference.len(), candidate.len());
            for (left, right) in reference.iter().zip(&candidate) {
                assert_eq!(left.key, right.key);
                assert_eq!(left.value, right.value);
                assert_eq!(left.proof, right.proof);
                assert_eq!(left.internal_children, right.internal_children);
            }
            assert_eq!(
                bcs::to_bytes(&reference).unwrap(),
                bcs::to_bytes(&candidate).unwrap()
            );
        }
        (Err(reference), Err(candidate)) => assert_eq!(reference, candidate),
        _ => panic!("witness decoder acceptance differs"),
    }
}

pub fn main() {
    let input = sp1_zkvm::io::read_vec();
    let reference = bcs::from_bytes::<Vec<WitnessRow>>(&input).expect("baseline reference rejected");
    let candidate = fast_witness::decode(&input).expect("baseline fast decoder rejected");
    assert!(!reference.is_empty() && !candidate.is_empty(), "empty baseline witness");
    assert_eq!(bcs::to_bytes(&reference).unwrap(), input, "noncanonical baseline reference");
    assert_eq!(bcs::to_bytes(&candidate).unwrap(), input, "noncanonical baseline fast decode");
    let mut count = 0u32;
    check(&input);
    count += 1;
    for cut in [
        0,
        1,
        2,
        3,
        4,
        8,
        16,
        31,
        32,
        33,
        input.len() / 4,
        input.len() / 2,
        input.len().saturating_sub(33),
        input.len().saturating_sub(32),
        input.len().saturating_sub(1),
    ] {
        check(&input[..cut.min(input.len())]);
        count += 1;
    }
    let mut trailing = input.clone();
    trailing.push(0);
    check(&trailing);
    count += 1;
    for i in [0, 1, 2, 32, 64, 128, input.len() / 2, input.len().saturating_sub(1)] {
        if i < input.len() {
            let mut altered = input.clone();
            altered[i] ^= 0x80;
            check(&altered);
            count += 1;
        }
    }
    sp1_zkvm::io::commit_slice(&count.to_le_bytes());
}
