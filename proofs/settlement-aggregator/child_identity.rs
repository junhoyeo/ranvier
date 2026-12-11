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
        0x46, 0x64, 0xd5, 0x2f, 0x6e, 0x4c, 0x81, 0xa5, 0xba, 0x59, 0x04, 0xcd, 0xfb, 0x6b, 0xaa,
        0x5f, 0xdc, 0x0f, 0x19, 0xa3, 0x51, 0xfd, 0x79, 0xeb, 0xa6, 0xa9, 0x50, 0x62, 0x8f, 0x38,
        0xf6, 0xef,
    ],
    machine_vk_hash_u32: [
        0x771db3e2, 0x06e3c54d, 0x08ccad73, 0x24692749, 0x27ee3e7b, 0x40a47120, 0x438e54a1,
        0x565e0849,
    ],
});
