// SPDX-License-Identifier: AGPL-3.0-or-later
//! Host-side framing adapter for the settlement aggregation guest.
//!
//! The adapter performs format and identity checks before it constructs
//! `SP1Stdin`. It deliberately does not call `Prover::verify`: the recursive
//! proof circuit validates each queued compressed proof once the aggregator
//! guest has issued the matching deferred-verification syscall.

use std::fmt;

use ranvier_core::{
    sha256::{sha256, Sha256},
    v3_aggregate::MAX_CHILDREN,
    v3_transition::{DecodeError, Transition},
};
use sp1_sdk::{
    HashableKey, SP1Proof, SP1ProofWithPublicValues, SP1Stdin, SP1VerifyingKey, SP1_CIRCUIT_VERSION,
};

#[path = "../../settlement-aggregator/child_identity.rs"]
mod child_identity;

pub use child_identity::{QualifiedChildIdentity, KOALABEAR_MODULUS};

pub mod artifacts;

/// Return the one source-controlled child authorization, if this revision has
/// been qualified.  The host runner exposes this read-only accessor so it can
/// hard-gate proving without copying a caller-supplied allowlist.
#[must_use]
pub const fn qualified_child_identity() -> Option<QualifiedChildIdentity> {
    child_identity::QUALIFIED_CHILD
}

/// A child proof plus the independent raw public-values bytes the guest will
/// decode and bind. `raw_public_values` is intentionally not inferred from
/// `proof_with_public_values`: the equality check below detects substitution.
pub struct ChildProofBundle {
    pub proof_with_public_values: SP1ProofWithPublicValues,
    pub machine_vk: SP1VerifyingKey,
    pub raw_public_values: Vec<u8>,
}

/// Audit metadata emitted with a constructed aggregate input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregationMetadata {
    /// SHA-256 of the exact aggregator ELF supplied to this adapter.
    ///
    /// This is audit metadata only. The adapter cannot establish that these
    /// bytes are the ELF used by a later prover invocation.
    pub aggregator_elf_sha256: [u8; 32],
    /// Source-pinned SHA-256 of the qualified generic-child ELF.
    pub child_elf_sha256: [u8; 32],
    /// SP1 deferred-verification key in syscall `[u32; 8]` form.
    pub child_machine_vk_hash_u32: [u32; 8],
    /// Big-endian rendering of the syscall words for logs and review only.
    /// This is not SP1's BN254 `bytes32()` representation.
    pub child_machine_vk_words_be_display: [u8; 32],
    pub child_count: u32,
    /// SHA-256 of the exact raw `write_vec` frames for the aggregation guest.
    /// The queued recursion proofs are intentionally not serialized here;
    /// callers bind them through their verified child artifacts.
    pub stdin_frames_sha256: [u8; 32],
    pub children: Vec<ChildMetadata>,
}

/// Per-child raw-public-values commitment recorded by the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildMetadata {
    pub raw_public_values_len: usize,
    pub raw_public_values_sha256: [u8; 32],
}

/// Exact input stream for one aggregator execution.
pub struct PreparedAggregationInput {
    stdin: SP1Stdin,
    pub metadata: AggregationMetadata,
}

impl PreparedAggregationInput {
    /// Consume the validated wrapper to obtain the stdin for a prover call.
    ///
    /// The adapter's exact-frame and exact-proof guarantees apply only up to
    /// this transfer. A caller that mutates the returned `SP1Stdin` takes
    /// responsibility for re-establishing those invariants.
    #[must_use]
    pub fn into_stdin(self) -> SP1Stdin {
        self.stdin
    }

    /// Inspect the immutable audit metadata before consuming the checked stdin.
    #[must_use]
    pub const fn metadata(&self) -> &AggregationMetadata {
        &self.metadata
    }
}

/// Rejection before any proof is queued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggregationInputError {
    NoQualifiedChild,
    ZeroQualifiedChildKey,
    NonCanonicalQualifiedChildKey,
    EmptyChildren,
    TooManyChildren {
        max: usize,
        actual: usize,
    },
    ChildPublicValuesMismatch {
        index: usize,
        proof_len: usize,
        raw_len: usize,
    },
    InvalidChildPublicValues {
        index: usize,
        source: DecodeError,
    },
    NonCanonicalChildPublicValues {
        index: usize,
    },
    NonCanonicalChildMachineKey {
        index: usize,
        word: usize,
        value: u32,
    },
    ChildMachineKeyMismatch {
        index: usize,
    },
    ChildCircuitVersionMismatch {
        index: usize,
        expected: &'static str,
        actual: String,
    },
    UnsupportedChildProof {
        index: usize,
        kind: &'static str,
    },
    InternalFrameCountMismatch {
        expected: usize,
        actual: usize,
    },
    InternalProofCountMismatch {
        expected: usize,
        actual: usize,
    },
}

impl fmt::Display for AggregationInputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoQualifiedChild => write!(formatter, "recursive aggregation is disabled: no generic child is qualified"),
            Self::ZeroQualifiedChildKey => write!(formatter, "qualified child identity has an all-zero machine verification key"),
            Self::NonCanonicalQualifiedChildKey => write!(formatter, "qualified child identity has a non-canonical KoalaBear key word"),
            Self::EmptyChildren => write!(formatter, "aggregation requires at least one child"),
            Self::TooManyChildren { max, actual } => {
                write!(formatter, "aggregation has {actual} children; maximum is {max}")
            }
            Self::ChildPublicValuesMismatch { index, proof_len, raw_len } => write!(
                formatter,
                "child {index} proof public values ({proof_len} bytes) differ from independent raw values ({raw_len} bytes)"
            ),
            Self::InvalidChildPublicValues { index, source } => {
                write!(formatter, "child {index} has invalid v3 public values: {source}")
            }
            Self::NonCanonicalChildPublicValues { index } => {
                write!(formatter, "child {index} public values do not round-trip canonically")
            }
            Self::NonCanonicalChildMachineKey { index, word, value } => write!(
                formatter,
                "child {index} machine key word {word} is not canonical: {value:#x}"
            ),
            Self::ChildMachineKeyMismatch { index } => {
                write!(formatter, "child {index} machine key does not match the pinned generic child")
            }
            Self::ChildCircuitVersionMismatch {
                index,
                expected,
                actual,
            } => write!(
                formatter,
                "child {index} uses SP1 circuit version {actual:?}; expected {expected:?}"
            ),
            Self::UnsupportedChildProof { index, kind } => {
                write!(formatter, "child {index} proof kind {kind} is not compressed")
            }
            Self::InternalFrameCountMismatch { expected, actual } => write!(
                formatter,
                "adapter frame invariant failed: expected {expected}, constructed {actual}"
            ),
            Self::InternalProofCountMismatch { expected, actual } => write!(
                formatter,
                "adapter proof invariant failed: expected {expected}, constructed {actual}"
            ),
        }
    }
}

impl std::error::Error for AggregationInputError {}

/// Construct the only permitted stdin layout for the guest.
///
/// There is no caller-supplied `SP1Stdin` or separate proof stream. Therefore
/// the adapter can prove it queued exactly one raw PV frame and exactly one
/// compressed proof for each declared child, with no extra entries.
pub fn prepare_aggregation_input(
    aggregator_elf: &[u8],
    children: Vec<ChildProofBundle>,
) -> Result<PreparedAggregationInput, AggregationInputError> {
    ensure_child_count(children.len())?;
    let identity =
        child_identity::QUALIFIED_CHILD.ok_or(AggregationInputError::NoQualifiedChild)?;
    prepare_with_identity(aggregator_elf, children, identity)
}

fn prepare_with_identity(
    aggregator_elf: &[u8],
    children: Vec<ChildProofBundle>,
    identity: QualifiedChildIdentity,
) -> Result<PreparedAggregationInput, AggregationInputError> {
    let count = children.len();
    ensure_child_count(count)?;
    if identity.machine_vk_hash_u32 == [0; 8] {
        return Err(AggregationInputError::ZeroQualifiedChildKey);
    }
    if !identity.has_canonical_words() {
        return Err(AggregationInputError::NonCanonicalQualifiedChildKey);
    }

    let mut child_metadata = Vec::with_capacity(count);
    for (index, child) in children.iter().enumerate() {
        validate_child_bundle(index, child, identity)?;
        child_metadata.push(ChildMetadata {
            raw_public_values_len: child.raw_public_values.len(),
            raw_public_values_sha256: sha256(&child.raw_public_values),
        });
    }

    let mut stdin = SP1Stdin::new();
    let mut stdin_frames = Vec::with_capacity(count + 1);
    // `write_vec`, rather than `write`, preserves the raw four-byte frame.
    let count_frame = (count as u32).to_be_bytes().to_vec();
    stdin_frames.push(count_frame.clone());
    stdin.write_vec(count_frame);
    for child in children {
        stdin_frames.push(child.raw_public_values.clone());
        let proof = match child.proof_with_public_values.proof {
            SP1Proof::Compressed(proof) => *proof,
            // Validation above already made this exhaustive. Keep this branch
            // defensive in case the construction changes later.
            proof => {
                return Err(AggregationInputError::UnsupportedChildProof {
                    index: stdin.proofs.len(),
                    kind: proof_kind(&proof),
                });
            }
        };
        stdin.write_vec(child.raw_public_values);
        stdin.write_proof(proof, child.machine_vk.vk.clone());
    }

    let expected_frames = count + 1;
    if stdin.buffer.len() != expected_frames {
        return Err(AggregationInputError::InternalFrameCountMismatch {
            expected: expected_frames,
            actual: stdin.buffer.len(),
        });
    }
    if stdin.proofs.len() != count {
        return Err(AggregationInputError::InternalProofCountMismatch {
            expected: count,
            actual: stdin.proofs.len(),
        });
    }

    Ok(PreparedAggregationInput {
        stdin,
        metadata: AggregationMetadata {
            aggregator_elf_sha256: sha256(aggregator_elf),
            child_elf_sha256: identity.elf_sha256,
            child_machine_vk_hash_u32: identity.machine_vk_hash_u32,
            child_machine_vk_words_be_display: vk_words_to_be_bytes(identity.machine_vk_hash_u32),
            child_count: count as u32,
            stdin_frames_sha256: stdin_frames_sha256(&stdin_frames),
            children: child_metadata,
        },
    })
}

fn validate_child_bundle(
    index: usize,
    child: &ChildProofBundle,
    identity: QualifiedChildIdentity,
) -> Result<(), AggregationInputError> {
    if child.proof_with_public_values.sp1_version != SP1_CIRCUIT_VERSION {
        return Err(AggregationInputError::ChildCircuitVersionMismatch {
            index,
            expected: SP1_CIRCUIT_VERSION,
            actual: child.proof_with_public_values.sp1_version.clone(),
        });
    }
    let proof_public_values = child.proof_with_public_values.public_values.as_slice();
    if proof_public_values != child.raw_public_values.as_slice() {
        return Err(AggregationInputError::ChildPublicValuesMismatch {
            index,
            proof_len: proof_public_values.len(),
            raw_len: child.raw_public_values.len(),
        });
    }
    validate_raw_transition(index, &child.raw_public_values)?;

    let machine_key = child.machine_vk.hash_u32();
    if let Some((word, value)) = noncanonical_word(machine_key) {
        return Err(AggregationInputError::NonCanonicalChildMachineKey { index, word, value });
    }
    if machine_key != identity.machine_vk_hash_u32 {
        return Err(AggregationInputError::ChildMachineKeyMismatch { index });
    }
    if !matches!(
        &child.proof_with_public_values.proof,
        SP1Proof::Compressed(_)
    ) {
        return Err(AggregationInputError::UnsupportedChildProof {
            index,
            kind: proof_kind(&child.proof_with_public_values.proof),
        });
    }
    Ok(())
}

/// Strictly validate the 906-byte canonical v3 representation independently
/// from SP1 proof verification.
pub fn validate_raw_transition(
    index: usize,
    raw_public_values: &[u8],
) -> Result<Transition, AggregationInputError> {
    let transition = Transition::from_bytes(raw_public_values)
        .map_err(|source| AggregationInputError::InvalidChildPublicValues { index, source })?;
    if transition.bytes() != raw_public_values {
        return Err(AggregationInputError::NonCanonicalChildPublicValues { index });
    }
    Ok(transition)
}

/// SP1's syscall key uses eight KoalaBear field representatives.
pub const fn is_canonical_machine_vk_hash(words: [u32; 8]) -> bool {
    let mut index = 0;
    while index < words.len() {
        if words[index] >= KOALABEAR_MODULUS {
            return false;
        }
        index += 1;
    }
    true
}

fn noncanonical_word(words: [u32; 8]) -> Option<(usize, u32)> {
    words
        .into_iter()
        .enumerate()
        .find(|(_, value)| *value >= KOALABEAR_MODULUS)
}

/// Serialize syscall words for display. This must never be substituted for
/// `SP1VerifyingKey::bytes32()`, which encodes a BN254 field element.
pub fn vk_words_to_be_bytes(words: [u32; 8]) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (index, word) in words.into_iter().enumerate() {
        bytes[index * 4..(index + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    bytes
}

/// Commit a sequence of exact `SP1Stdin::write_vec` frames with unambiguous
/// count and length delimiters.  This is shared by the adapter, artifact
/// writer, and runner so audit checks cannot drift from the constructed input.
#[must_use]
pub fn stdin_frames_sha256(frames: &[Vec<u8>]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ranvier/settlement-aggregator-host/stdin-frames/v1\0");
    hasher.update(&(frames.len() as u64).to_be_bytes());
    for frame in frames {
        hasher.update(&(frame.len() as u64).to_be_bytes());
        hasher.update(frame);
    }
    hasher.finish()
}

fn proof_kind(proof: &SP1Proof) -> &'static str {
    match proof {
        SP1Proof::Core(_) => "Core",
        SP1Proof::Compressed(_) => "Compressed",
        SP1Proof::Plonk(_) => "Plonk",
        SP1Proof::Groth16(_) => "Groth16",
    }
}

fn ensure_child_count(count: usize) -> Result<(), AggregationInputError> {
    if count == 0 {
        return Err(AggregationInputError::EmptyChildren);
    }
    if count > MAX_CHILDREN {
        return Err(AggregationInputError::TooManyChildren {
            max: MAX_CHILDREN,
            actual: count,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ranvier_core::v3_transition::ENCODED_LEN;
    use slop_algebra::AbstractField;
    use sp1_hypercube::{septic_digest::SepticDigest, MachineVerifyingKey, UntrustedConfig};
    use sp1_primitives::{SP1Field, SP1GlobalContext};
    use sp1_sdk::{SP1ProofMode, SP1PublicValues};

    fn mock_machine_vk() -> SP1VerifyingKey {
        SP1VerifyingKey {
            vk: MachineVerifyingKey::<SP1GlobalContext> {
                pc_start: [SP1Field::zero(); 3],
                initial_global_cumulative_sum: SepticDigest::zero(),
                preprocessed_commit: [SP1Field::zero(); 8],
                untrusted_config: UntrustedConfig::zero(),
            },
        }
    }

    fn different_mock_machine_vk() -> SP1VerifyingKey {
        let mut machine_vk = mock_machine_vk();
        machine_vk.vk.pc_start[0] = SP1Field::one();
        machine_vk
    }

    fn child_0() -> Vec<u8> {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/v3-aggregate/child-0.bin"
        ))
        .to_vec()
    }

    fn child_1() -> Vec<u8> {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/v3-aggregate/child-1.bin"
        ))
        .to_vec()
    }

    fn identity_for(machine_vk: &SP1VerifyingKey) -> QualifiedChildIdentity {
        QualifiedChildIdentity {
            elf_sha256: [0x5a; 32],
            machine_vk_hash_u32: machine_vk.hash_u32(),
        }
    }

    /// Build a deliberately synthetic compressed proof whose merkle index is
    /// a test-only payload marker. It exercises adapter ordering only; it is
    /// not a cryptographically valid recursive child proof.
    fn compressed_bundle(
        machine_vk: &SP1VerifyingKey,
        raw_public_values: Vec<u8>,
        proof_marker: usize,
    ) -> ChildProofBundle {
        let mut proof_with_public_values = SP1ProofWithPublicValues::create_mock_proof(
            machine_vk,
            SP1PublicValues::from(&raw_public_values),
            SP1ProofMode::Compressed,
            SP1_CIRCUIT_VERSION,
        );
        let SP1Proof::Compressed(proof) = &mut proof_with_public_values.proof else {
            unreachable!("requested compressed mock proof")
        };
        proof.vk_merkle_proof.index = proof_marker;

        ChildProofBundle {
            proof_with_public_values,
            machine_vk: machine_vk.clone(),
            raw_public_values,
        }
    }

    #[test]
    fn adapter_queues_exact_frames_and_compressed_proof_in_child_order() {
        let first_raw = child_0();
        let second_raw = child_1();
        let machine_vk = mock_machine_vk();
        let identity = identity_for(&machine_vk);
        let first = compressed_bundle(&machine_vk, first_raw.clone(), 17);
        let second = compressed_bundle(&machine_vk, second_raw.clone(), 29);

        let prepared = prepare_with_identity(b"test aggregator ELF", vec![first, second], identity)
            .expect("canonical compressed children should frame");
        assert_eq!(prepared.metadata.child_count, 2);
        assert_eq!(
            prepared.metadata.stdin_frames_sha256,
            stdin_frames_sha256(&[vec![0, 0, 0, 2], first_raw.clone(), second_raw.clone(),])
        );
        assert_eq!(
            prepared.metadata.aggregator_elf_sha256,
            sha256(b"test aggregator ELF")
        );
        assert_eq!(prepared.metadata.children.len(), 2);
        assert_eq!(
            prepared.metadata.children[0].raw_public_values_sha256,
            sha256(&first_raw)
        );
        assert_eq!(
            prepared.metadata.children[1].raw_public_values_sha256,
            sha256(&second_raw)
        );

        let stdin = prepared.into_stdin();
        assert_eq!(stdin.buffer, vec![vec![0, 0, 0, 2], first_raw, second_raw]);
        assert_eq!(stdin.proofs.len(), 2);
        assert_eq!(stdin.proofs[0].1, machine_vk.vk);
        assert_eq!(stdin.proofs[1].1, machine_vk.vk);
        assert_eq!(
            stdin
                .proofs
                .iter()
                .map(|(proof, _)| proof.vk_merkle_proof.index)
                .collect::<Vec<_>>(),
            vec![17, 29]
        );
    }

    #[test]
    fn adapter_rejects_a_compressed_child_from_another_circuit_version() {
        let raw = child_0();
        let machine_vk = mock_machine_vk();
        let identity = identity_for(&machine_vk);
        let bundle = ChildProofBundle {
            proof_with_public_values: SP1ProofWithPublicValues::create_mock_proof(
                &machine_vk,
                SP1PublicValues::from(&raw),
                SP1ProofMode::Compressed,
                "incompatible-circuit",
            ),
            machine_vk,
            raw_public_values: raw,
        };

        assert!(matches!(
            prepare_with_identity(b"test aggregator ELF", vec![bundle], identity),
            Err(AggregationInputError::ChildCircuitVersionMismatch {
                index: 0,
                expected: SP1_CIRCUIT_VERSION,
                actual,
            }) if actual == "incompatible-circuit"
        ));
    }

    #[test]
    fn adapter_rejects_an_all_zero_qualified_child_key() {
        let raw = child_0();
        let machine_vk = mock_machine_vk();
        let bundle = ChildProofBundle {
            proof_with_public_values: SP1ProofWithPublicValues::create_mock_proof(
                &machine_vk,
                SP1PublicValues::from(&raw),
                SP1ProofMode::Compressed,
                SP1_CIRCUIT_VERSION,
            ),
            machine_vk,
            raw_public_values: raw,
        };
        let identity = QualifiedChildIdentity {
            elf_sha256: [0x5a; 32],
            machine_vk_hash_u32: [0; 8],
        };
        assert!(!identity.has_canonical_words());

        assert!(matches!(
            prepare_with_identity(b"test aggregator ELF", vec![bundle], identity),
            Err(AggregationInputError::ZeroQualifiedChildKey)
        ));
    }

    #[test]
    fn public_adapter_rejects_a_child_outside_the_source_pin() {
        let machine_vk = mock_machine_vk();
        let bundle = compressed_bundle(&machine_vk, child_0(), 17);

        assert!(matches!(
            prepare_aggregation_input(b"test aggregator ELF", vec![bundle]),
            Err(AggregationInputError::ChildMachineKeyMismatch { index: 0 })
        ));
        assert!(qualified_child_identity().unwrap().has_canonical_words());
    }

    #[test]
    fn adapter_rejects_substituted_raw_public_values() {
        let machine_vk = mock_machine_vk();
        let identity = identity_for(&machine_vk);
        let mut bundle = compressed_bundle(&machine_vk, child_0(), 17);
        bundle.raw_public_values = child_1();

        assert!(matches!(
            prepare_with_identity(b"test aggregator ELF", vec![bundle], identity),
            Err(AggregationInputError::ChildPublicValuesMismatch {
                index: 0,
                proof_len: ENCODED_LEN,
                raw_len: ENCODED_LEN,
            })
        ));
    }

    #[test]
    fn adapter_rejects_a_child_machine_key_that_differs_from_the_identity() {
        let expected_machine_vk = mock_machine_vk();
        let child_machine_vk = different_mock_machine_vk();
        assert_ne!(
            expected_machine_vk.hash_u32(),
            child_machine_vk.hash_u32(),
            "test keys must have distinct syscall hashes"
        );
        let identity = identity_for(&expected_machine_vk);
        let bundle = compressed_bundle(&child_machine_vk, child_0(), 17);

        assert!(matches!(
            prepare_with_identity(b"test aggregator ELF", vec![bundle], identity),
            Err(AggregationInputError::ChildMachineKeyMismatch { index: 0 })
        ));
    }

    #[test]
    fn adapter_rejects_a_core_proof() {
        let raw = child_0();
        let machine_vk = mock_machine_vk();
        let identity = identity_for(&machine_vk);
        let bundle = ChildProofBundle {
            proof_with_public_values: SP1ProofWithPublicValues::create_mock_proof(
                &machine_vk,
                SP1PublicValues::from(&raw),
                SP1ProofMode::Core,
                SP1_CIRCUIT_VERSION,
            ),
            machine_vk,
            raw_public_values: raw,
        };

        assert!(matches!(
            prepare_with_identity(b"test aggregator ELF", vec![bundle], identity),
            Err(AggregationInputError::UnsupportedChildProof {
                index: 0,
                kind: "Core",
            })
        ));
    }

    #[test]
    fn sha256_known_vector_is_raw_byte_hash() {
        assert_eq!(
            sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    #[test]
    fn syscall_words_have_pinned_big_endian_display_order() {
        let words = [
            0x0102_0304,
            0x1112_1314,
            0x2122_2324,
            0x3132_3334,
            0x4142_4344,
            0x5152_5354,
            0x6162_6364,
            0x7172_7374,
        ];
        assert_eq!(
            vk_words_to_be_bytes(words),
            [
                0x01, 0x02, 0x03, 0x04, 0x11, 0x12, 0x13, 0x14, 0x21, 0x22, 0x23, 0x24, 0x31, 0x32,
                0x33, 0x34, 0x41, 0x42, 0x43, 0x44, 0x51, 0x52, 0x53, 0x54, 0x61, 0x62, 0x63, 0x64,
                0x71, 0x72, 0x73, 0x74,
            ]
        );
    }

    #[test]
    fn noncanonical_koalabear_words_reject() {
        let mut words = [KOALABEAR_MODULUS - 1; 8];
        assert!(is_canonical_machine_vk_hash(words));
        words[3] = KOALABEAR_MODULUS;
        assert!(!is_canonical_machine_vk_hash(words));
        assert_eq!(noncanonical_word(words), Some((3, KOALABEAR_MODULUS)));
    }

    #[test]
    fn count_bounds_are_exact() {
        assert_eq!(
            ensure_child_count(0),
            Err(AggregationInputError::EmptyChildren)
        );
        assert!(ensure_child_count(1).is_ok());
        assert!(ensure_child_count(MAX_CHILDREN).is_ok());
        assert_eq!(
            ensure_child_count(MAX_CHILDREN + 1),
            Err(AggregationInputError::TooManyChildren {
                max: MAX_CHILDREN,
                actual: MAX_CHILDREN + 1,
            })
        );
    }

    #[test]
    fn malformed_or_wrong_length_raw_public_values_reject() {
        assert!(matches!(
            validate_raw_transition(0, &[0u8; ENCODED_LEN - 1]),
            Err(AggregationInputError::InvalidChildPublicValues {
                source: DecodeError::InvalidLength { .. },
                ..
            })
        ));
        assert!(matches!(
            validate_raw_transition(0, &[0u8; ENCODED_LEN]),
            Err(AggregationInputError::InvalidChildPublicValues {
                source: DecodeError::InvalidDomain,
                ..
            })
        ));
    }
}
