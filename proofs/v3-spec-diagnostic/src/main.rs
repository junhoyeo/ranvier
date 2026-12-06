// SPDX-License-Identifier: AGPL-3.0-or-later
//! Source-only diagnostic. This is not a transition guest or proof authority.
#![no_main]

use ranvier_aptos_executor::execution_spec::CompiledExecutionSpecV1;

sp1_zkvm::entrypoint!(main);

// Synthetic wire vector from execution_spec.rs, not a qualified profile.
static SPEC: &[u8] = include_bytes!("../../chain184-settlement-draft/fixtures/v3-spec-synthetic.bcs");
static DIGEST: [u8; 32] = [
    127, 190, 63, 191, 189, 172, 83, 19, 188, 131, 224, 225, 187, 1, 15, 143,
    138, 19, 90, 170, 208, 18, 110, 4, 162, 62, 50, 121, 89, 210, 190, 65,
];

pub fn main() {
    let compiled = CompiledExecutionSpecV1::from_embedded(SPEC, &DIGEST)
        .expect("invalid embedded diagnostic spec");
    // Finalization is deliberately unavailable; no public values are emitted.
    compiled.spec().validate_for_finalization(compiled.digest())
        .expect("diagnostic spec is not qualified");
}
