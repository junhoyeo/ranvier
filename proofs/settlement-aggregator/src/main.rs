// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bounded recursive aggregation shell for canonical v3 transitions.
//!
//! This guest is deliberately fail-closed until `child_identity.rs` pins an
//! audited generic child ELF and its SP1 machine key. It never accepts the
//! existing payment-specific guest or a diagnostic replay as a child.
#![no_main]

use ranvier_core::{
    sha256::sha256,
    v3_aggregate::{compose, MAX_CHILDREN},
    v3_transition::{Transition, ENCODED_LEN},
};

#[path = "../child_identity.rs"]
mod child_identity;

sp1_zkvm::entrypoint!(main);

/// The first stdin frame is exactly this unsigned big-endian child count.
const COUNT_BYTES: usize = 4;

pub fn main() {
    let identity = child_identity::QUALIFIED_CHILD
        .expect("recursive aggregation is disabled: no generic child is qualified");
    assert!(
        identity.machine_vk_hash_u32 != [0; 8],
        "qualified child identity contains an all-zero machine verification key"
    );
    assert!(
        identity.has_canonical_words(),
        "qualified child identity contains a non-canonical KoalaBear word"
    );

    let count_frame = sp1_zkvm::io::read_vec();
    assert_eq!(
        count_frame.len(),
        COUNT_BYTES,
        "child count must be a four-byte big-endian frame"
    );
    let count = u32::from_be_bytes(
        count_frame
            .as_slice()
            .try_into()
            .expect("checked child count frame length"),
    ) as usize;
    assert!(
        (1..=MAX_CHILDREN).contains(&count),
        "child count must be in 1..=MAX_CHILDREN"
    );

    let mut children = Vec::with_capacity(count);
    for _index in 0..count {
        let raw = sp1_zkvm::io::read_vec();
        assert_eq!(
            raw.len(),
            ENCODED_LEN,
            "each child public-values frame must be exactly 906 bytes"
        );
        let transition = Transition::from_bytes(&raw)
            .expect("child public values are not a structurally valid v3 transition");
        assert_eq!(
            transition.bytes(),
            raw,
            "child public values are not canonical v3 bytes"
        );
        let raw_sha256 = sha256(&raw);
        // The next deferred proof must be for this exact child key and this
        // exact raw public-values SHA-256. SP1's recursion circuit validates
        // the queued compressed proof; this guest does not perform a pairing
        // or FRI verification itself.
        sp1_zkvm::lib::verify::verify_sp1_proof(&identity.machine_vk_hash_u32, &raw_sha256);
        children.push(transition);
    }

    let aggregate = compose(identity.machine_vk_hash_u32, &children)
        .expect("child transitions do not form a valid contiguous aggregate");
    sp1_zkvm::io::commit_slice(&aggregate.bytes());
}
