// SPDX-License-Identifier: AGPL-3.0-or-later
//! Source-controlled authorization for the one generic child program.
//!
//! This module is included by both the guest and the host adapter. It pins the
//! general-move-v3 serial VM program, including its execution profile. Changing
//! that program requires rebuilding the ELF and deriving its machine key again.
//! Local integration qualification does not imply an external security audit.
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

/// Generic serial Move ELF with exact native/RV64 agreement for bind and two
/// consecutive application chunks (publish, calls, abort, refund, withdrawal).
/// There is no environment override or host-controlled program allowlist.
pub const QUALIFIED_CHILD: Option<QualifiedChildIdentity> = Some(QualifiedChildIdentity {
    elf_sha256: [
        0xe6, 0x50, 0xbf, 0xd1, 0xd0, 0x0f, 0x7c, 0x00, 0x8d, 0x90, 0x7b, 0x38, 0x54, 0x90, 0xd6,
        0xc9, 0xea, 0xf7, 0x1b, 0xe9, 0xe4, 0x88, 0x64, 0xe4, 0x96, 0xb9, 0xc8, 0x38, 0x06, 0x84,
        0xb6, 0xdc,
    ],
    machine_vk_hash_u32: [
        0x19177492, 0x152cc4a3, 0x567d77fd, 0x1c3fa1f8, 0x39e8ac75, 0x07377049, 0x7050ee92,
        0x4ae3ea1e,
    ],
});
