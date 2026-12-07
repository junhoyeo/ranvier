// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cross-check the v3 no-Alpha constant, not the absence of Alpha effects.
use ranvier_core::v3_transition::{ALPHA_EMPTY, ALPHA_NONE_DOMAIN};
use sha3::{Digest, Keccak256};

#[test]
fn no_alpha_constant_is_keccak_of_exact_non_nul_domain() {
    assert_eq!(ALPHA_NONE_DOMAIN.len(), 32);
    assert_eq!(Keccak256::digest(ALPHA_NONE_DOMAIN).as_slice(), ALPHA_EMPTY);
    let mut nul_terminated = ALPHA_NONE_DOMAIN.to_vec();
    nul_terminated.push(0);
    assert_ne!(Keccak256::digest(&nul_terminated).as_slice(), ALPHA_EMPTY);
}
