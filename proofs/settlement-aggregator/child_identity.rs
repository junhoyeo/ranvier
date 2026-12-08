// SPDX-License-Identifier: AGPL-3.0-or-later
//! Source-controlled authorization for the one generic child program.
//!
//! This module is included by both the guest and the host adapter. It starts
//! disabled: no existing payment-specific guest and no diagnostic replay guest
//! is an eligible child. Qualification must replace `None` with the SHA-256
//! of one audited generic-child ELF and the exact eight canonical KoalaBear
//! words returned by that program's SP1 machine verification key.
//!
//! The word digest is the argument used by SP1's deferred-proof syscall. It
//! is deliberately distinct from SP1's BN254 `bytes32()` representation.

/// SP1's KoalaBear base-field modulus: `2^31 - 2^24 + 1`.
pub const KOALABEAR_MODULUS: u32 = 0x7f00_0001;

/// Immutable identity for a qualified generic child program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QualifiedChildIdentity {
    /// SHA-256 of the exact generic-child ELF bytes.
    pub elf_sha256: [u8; 32],
    /// `SP1VerifyingKey::hash_u32()`, in SP1's syscall word order.
    pub machine_vk_hash_u32: [u32; 8],
}

impl QualifiedChildIdentity {
    /// Reject an all-zero key or non-canonical field representatives before
    /// they can be supplied to the deferred-verification syscall.
    pub const fn has_canonical_words(self) -> bool {
        let mut index = 0;
        let mut has_nonzero_word = false;
        while index < self.machine_vk_hash_u32.len() {
            let word = self.machine_vk_hash_u32[index];
            if word >= KOALABEAR_MODULUS {
                return false;
            }
            if word != 0 {
                has_nonzero_word = true;
            }
            index += 1;
        }
        has_nonzero_word
    }
}

/// There is no qualified generic child at this revision. This intentionally
/// fails closed; it is not a zero-key placeholder and cannot be configured by
/// environment variables or a host allowlist.
pub const QUALIFIED_CHILD: Option<QualifiedChildIdentity> = None;
