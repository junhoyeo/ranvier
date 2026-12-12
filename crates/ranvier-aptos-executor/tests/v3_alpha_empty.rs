// SPDX-License-Identifier: AGPL-3.0-or-later
//! Derive the v3 no-Alpha commitment from its documented domain.
use ranvier_core::v3_aggregate::ALPHA_EMPTY;
use sha3::{Digest, Keccak256};

const DOMAIN: &[u8] = b"ranvier/v3/alpha-effects/none/v1";

#[test]
fn alpha_empty_is_keccak_of_exact_non_nul_domain() {
    assert_eq!(DOMAIN.len(), 32);
    assert_eq!(Keccak256::digest(DOMAIN).as_slice(), ALPHA_EMPTY);
    let mut nul_terminated = DOMAIN.to_vec();
    nul_terminated.push(0);
    assert_ne!(Keccak256::digest(&nul_terminated).as_slice(), ALPHA_EMPTY);
}
