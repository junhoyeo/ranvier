// SPDX-License-Identifier: AGPL-3.0-or-later
//! Source-only diagnostic. This is not a transition guest or proof authority.
#![no_main]

use ranvier_aptos_executor::execution_spec::CompiledExecutionSpecV1;

sp1_zkvm::entrypoint!(main);

// Synthetic wire vector from execution_spec.rs, not a qualified profile.
static SPEC: &[u8] = include_bytes!("../../fixtures/v3-spec-synthetic.bcs");
static DIGEST: [u8; 32] = [
    151, 241, 127, 248, 195, 246, 236, 33, 73, 154, 179, 103, 169, 57, 136, 223,
    251, 9, 6, 96, 27, 51, 116, 231, 218, 220, 126, 112, 203, 188, 27, 190,
];

pub fn main() {
    let compiled = CompiledExecutionSpecV1::from_embedded(SPEC, &DIGEST)
        .expect("invalid embedded diagnostic spec");
    // Finalization is deliberately unavailable; no public values are emitted.
    compiled.spec().validate_for_finalization(compiled.digest())
        .expect("diagnostic spec is not qualified");
}
