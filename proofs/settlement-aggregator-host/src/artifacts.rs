// SPDX-License-Identifier: AGPL-3.0-or-later
//! Durable, self-checking artifacts for the local recursive-proving runner.
//!
//! These artifacts are deliberately local-audit material, not an authorization
//! surface.  In particular, a serialized child key never selects the program
//! the aggregator accepts: callers must still compare it with the immutable
//! source pin and a freshly derived verification key.

use std::{fs, fs::File, io::Write, path::Path};

use anyhow::{ensure, Context, Result};
use bincode::Options;
use ranvier_core::{
    sha256::{hex, sha256},
    v3_aggregate::{AggregateTransition, ENCODED_LEN as AGGREGATE_ENCODED_LEN, MAX_CHILDREN},
};
use serde::{Deserialize, Serialize};
use sp1_sdk::{
    HashableKey, SP1Proof, SP1ProofWithPublicValues, SP1VerifyingKey, SP1_CIRCUIT_VERSION,
};

use crate::{
    is_canonical_machine_vk_hash, stdin_frames_sha256, validate_raw_transition,
    QualifiedChildIdentity,
};

/// Bump this before changing the binary serialization of either bundle.
pub const ARTIFACT_SCHEMA_VERSION: u32 = 1;

/// The only child artifact file consumed by aggregate proving.
pub const CHILD_BUNDLE_FILE: &str = "child.bundle";
pub const CHILD_PROOF_FILE: &str = "compressed.proof";
pub const AGGREGATE_BUNDLE_FILE: &str = "aggregate.bundle";
pub const AGGREGATE_PROOF_FILE: &str = "aggregate.proof";
pub const PUBLIC_VALUES_FILE: &str = "public-values.bin";
pub const MACHINE_VK_FILE: &str = "machine-vk.bin";
pub const STDIN_FRAMES_FILE: &str = "stdin-frames.bin";
pub const AGGREGATION_STDIN_FRAMES_FILE: &str = "aggregation-stdin-frames.bin";
pub const METADATA_FILE: &str = "metadata.txt";

/// Reject accidental or hostile artifact files before bincode can allocate an
/// unbounded amount of memory.  A real compressed proof is comfortably below
/// this cap, while the runner itself remains responsible for an external RAM
/// guard during actual proving.
const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

/// A compressed proof and every byte-level value needed to bind it to a child
/// ELF, stdin stream, and public statement.
#[derive(Clone, Serialize, Deserialize)]
pub struct ChildBundle {
    pub schema_version: u32,
    pub child_elf_sha256: [u8; 32],
    pub machine_vk: SP1VerifyingKey,
    pub machine_vk_hash_u32: [u32; 8],
    /// SP1's BN254/L1 representation, not the syscall words above.
    pub machine_vk_bytes32: String,
    /// Original raw frames supplied with `SP1Stdin::write_vec`.
    pub stdin_frames: Vec<Vec<u8>>,
    pub stdin_frames_sha256: [u8; 32],
    pub raw_public_values: Vec<u8>,
    pub raw_public_values_sha256: [u8; 32],
    pub sp1_circuit_version: String,
    pub proof: SP1ProofWithPublicValues,
}

/// A validated child artifact plus a commitment to its exact serialized
/// `child.bundle` file.  Aggregate bundles retain that commitment in their
/// ordered child list.
pub struct LoadedChildBundle {
    pub bundle: ChildBundle,
    pub bundle_sha256: [u8; 32],
}

/// The final aggregate proof and its exact ordered child-artifact binding.
#[derive(Clone, Serialize, Deserialize)]
pub struct AggregateBundle {
    pub schema_version: u32,
    pub aggregator_elf_sha256: [u8; 32],
    pub aggregate_machine_vk: SP1VerifyingKey,
    pub aggregate_machine_vk_hash_u32: [u32; 8],
    /// SP1's BN254/L1 representation for the aggregate guest.
    pub aggregate_machine_vk_bytes32: String,
    pub child_elf_sha256: [u8; 32],
    pub child_machine_vk_hash_u32: [u32; 8],
    pub child_count: u32,
    /// SHA-256 of `child.bundle` files, in the order proved by the aggregate.
    pub child_bundle_sha256s: Vec<[u8; 32]>,
    pub child_public_values_sha256s: Vec<[u8; 32]>,
    /// Hash of the exact raw stdin frames sent to the aggregation guest.  The
    /// queued recursion proofs are separately bound by `child_bundle_sha256s`.
    pub aggregation_stdin_frames: Vec<Vec<u8>>,
    pub aggregation_stdin_frames_sha256: [u8; 32],
    pub raw_public_values: Vec<u8>,
    pub raw_public_values_sha256: [u8; 32],
    pub sp1_circuit_version: String,
    pub proof: SP1ProofWithPublicValues,
}

impl ChildBundle {
    /// Construct a self-consistent compressed-child artifact.  This performs
    /// no cryptographic proof verification; the runner does that immediately
    /// before persisting and again before aggregate proving.
    pub fn new(
        child_elf_sha256: [u8; 32],
        machine_vk: SP1VerifyingKey,
        stdin_frames: Vec<Vec<u8>>,
        raw_public_values: Vec<u8>,
        proof: SP1ProofWithPublicValues,
    ) -> Result<Self> {
        let bundle = Self {
            schema_version: ARTIFACT_SCHEMA_VERSION,
            child_elf_sha256,
            machine_vk_hash_u32: machine_vk.hash_u32(),
            machine_vk_bytes32: machine_vk.bytes32(),
            machine_vk,
            stdin_frames_sha256: stdin_frames_sha256(&stdin_frames),
            stdin_frames,
            raw_public_values_sha256: sha256(&raw_public_values),
            raw_public_values,
            sp1_circuit_version: proof.sp1_version.clone(),
            proof,
        };
        bundle.validate_structural()?;
        Ok(bundle)
    }

    /// Check every persisted field that can be checked without a fresh setup
    /// or proof verifier.  This catches substituted public values, stale
    /// checksums, proof-mode substitution, and malformed canonical v3 bytes.
    pub fn validate_structural(&self) -> Result<()> {
        ensure!(
            self.schema_version == ARTIFACT_SCHEMA_VERSION,
            "unsupported child bundle schema {}; expected {}",
            self.schema_version,
            ARTIFACT_SCHEMA_VERSION
        );
        ensure!(
            !self.stdin_frames.is_empty(),
            "child bundle has no stdin frames"
        );
        ensure!(
            self.stdin_frames_sha256 == stdin_frames_sha256(&self.stdin_frames),
            "child bundle stdin-frame checksum mismatch"
        );
        ensure!(
            self.raw_public_values_sha256 == sha256(&self.raw_public_values),
            "child bundle raw-public-values checksum mismatch"
        );
        validate_raw_transition(0, &self.raw_public_values).map_err(|error| {
            anyhow::anyhow!("child bundle has invalid raw public values: {error}")
        })?;
        ensure!(
            self.proof.public_values.as_slice() == self.raw_public_values.as_slice(),
            "child bundle proof public values differ from raw public values"
        );
        ensure!(
            self.sp1_circuit_version == SP1_CIRCUIT_VERSION,
            "child bundle circuit version {:?}; expected {:?}",
            self.sp1_circuit_version,
            SP1_CIRCUIT_VERSION
        );
        ensure!(
            self.proof.sp1_version == self.sp1_circuit_version,
            "child bundle proof circuit version differs from bundle metadata"
        );
        ensure!(
            matches!(&self.proof.proof, SP1Proof::Compressed(_)),
            "child bundle proof is not Compressed"
        );
        ensure!(
            self.machine_vk_hash_u32 != [0; 8],
            "child bundle machine VK has an all-zero syscall hash"
        );
        ensure!(
            is_canonical_machine_vk_hash(self.machine_vk_hash_u32),
            "child bundle machine VK contains a non-canonical KoalaBear word"
        );
        ensure!(
            self.machine_vk.hash_u32() == self.machine_vk_hash_u32,
            "child bundle machine VK syscall hash mismatch"
        );
        ensure!(
            self.machine_vk.bytes32() == self.machine_vk_bytes32,
            "child bundle machine VK L1 bytes32 mismatch"
        );
        Ok(())
    }

    /// Validate that this artifact remains tied to a freshly derived key for
    /// the supplied ELF and to the one source-controlled authorization.
    pub fn validate_against_source_pin(
        &self,
        identity: QualifiedChildIdentity,
        supplied_child_elf_sha256: [u8; 32],
        freshly_derived_machine_vk: &SP1VerifyingKey,
    ) -> Result<()> {
        self.validate_structural()?;
        ensure!(
            identity.has_canonical_words(),
            "source-pinned child identity has an invalid syscall key"
        );
        ensure!(
            self.child_elf_sha256 == supplied_child_elf_sha256,
            "child bundle ELF checksum does not match supplied child ELF"
        );
        ensure!(
            self.child_elf_sha256 == identity.elf_sha256,
            "child bundle ELF checksum does not match source-pinned child ELF"
        );
        ensure!(
            self.machine_vk_hash_u32 == identity.machine_vk_hash_u32,
            "child bundle machine VK does not match source-pinned child key"
        );
        ensure!(
            freshly_derived_machine_vk.hash_u32() == identity.machine_vk_hash_u32,
            "supplied child ELF machine VK does not match source-pinned child key"
        );
        ensure!(
            same_machine_vk(&self.machine_vk, freshly_derived_machine_vk)?,
            "serialized child bundle machine VK differs from freshly derived ELF key"
        );
        Ok(())
    }
}

impl AggregateBundle {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        aggregator_elf_sha256: [u8; 32],
        aggregate_machine_vk: SP1VerifyingKey,
        child_elf_sha256: [u8; 32],
        child_machine_vk_hash_u32: [u32; 8],
        child_bundle_sha256s: Vec<[u8; 32]>,
        child_public_values_sha256s: Vec<[u8; 32]>,
        aggregation_stdin_frames: Vec<Vec<u8>>,
        raw_public_values: Vec<u8>,
        proof: SP1ProofWithPublicValues,
    ) -> Result<Self> {
        let bundle = Self {
            schema_version: ARTIFACT_SCHEMA_VERSION,
            aggregator_elf_sha256,
            aggregate_machine_vk_hash_u32: aggregate_machine_vk.hash_u32(),
            aggregate_machine_vk_bytes32: aggregate_machine_vk.bytes32(),
            aggregate_machine_vk,
            child_elf_sha256,
            child_machine_vk_hash_u32,
            child_count: child_bundle_sha256s.len() as u32,
            child_bundle_sha256s,
            child_public_values_sha256s,
            aggregation_stdin_frames_sha256: stdin_frames_sha256(&aggregation_stdin_frames),
            aggregation_stdin_frames,
            raw_public_values_sha256: sha256(&raw_public_values),
            raw_public_values,
            sp1_circuit_version: proof.sp1_version.clone(),
            proof,
        };
        bundle.validate_structural()?;
        Ok(bundle)
    }

    /// Structural validation before writing an aggregate artifact.  SDK proof
    /// verification is intentionally separate and always performed by the
    /// runner before this constructor is reached.
    pub fn validate_structural(&self) -> Result<()> {
        ensure!(
            self.schema_version == ARTIFACT_SCHEMA_VERSION,
            "unsupported aggregate bundle schema {}; expected {}",
            self.schema_version,
            ARTIFACT_SCHEMA_VERSION
        );
        ensure!(
            self.child_count as usize == self.child_bundle_sha256s.len(),
            "aggregate child count differs from ordered child bundle list"
        );
        ensure!(
            self.child_count as usize == self.child_public_values_sha256s.len(),
            "aggregate child count differs from ordered child public-values list"
        );
        ensure!(
            (1..=MAX_CHILDREN).contains(&(self.child_count as usize)),
            "aggregate child count {} is outside 1..={MAX_CHILDREN}",
            self.child_count
        );
        ensure!(
            self.aggregation_stdin_frames.len() == self.child_count as usize + 1,
            "aggregate stdin frame count does not equal child count plus one"
        );
        ensure!(
            self.aggregation_stdin_frames_sha256
                == stdin_frames_sha256(&self.aggregation_stdin_frames),
            "aggregate stdin-frame checksum mismatch"
        );
        let declared_child_count = self
            .aggregation_stdin_frames
            .first()
            .context("aggregate stdin has no count frame")?;
        ensure!(
            declared_child_count.as_slice() == (self.child_count).to_be_bytes().as_slice(),
            "aggregate stdin count frame does not match child count"
        );
        for (index, raw_public_values) in self.aggregation_stdin_frames[1..].iter().enumerate() {
            ensure!(
                sha256(raw_public_values) == self.child_public_values_sha256s[index],
                "aggregate stdin child frame {index} does not match ordered child public-values hash"
            );
        }
        ensure!(
            self.child_machine_vk_hash_u32 != [0; 8]
                && is_canonical_machine_vk_hash(self.child_machine_vk_hash_u32),
            "aggregate has an invalid child syscall key"
        );
        ensure!(
            self.aggregate_machine_vk_hash_u32 != [0; 8]
                && is_canonical_machine_vk_hash(self.aggregate_machine_vk_hash_u32),
            "aggregate machine VK has an invalid syscall hash"
        );
        ensure!(
            self.aggregate_machine_vk.hash_u32() == self.aggregate_machine_vk_hash_u32,
            "aggregate machine VK syscall hash mismatch"
        );
        ensure!(
            self.aggregate_machine_vk.bytes32() == self.aggregate_machine_vk_bytes32,
            "aggregate machine VK L1 bytes32 mismatch"
        );
        ensure!(
            self.raw_public_values.len() == AGGREGATE_ENCODED_LEN,
            "aggregate public values have {} bytes; expected {AGGREGATE_ENCODED_LEN}",
            self.raw_public_values.len()
        );
        ensure!(
            self.raw_public_values_sha256 == sha256(&self.raw_public_values),
            "aggregate raw-public-values checksum mismatch"
        );
        let aggregate = AggregateTransition::from_bytes(&self.raw_public_values)
            .map_err(|error| anyhow::anyhow!("aggregate public values are malformed: {error}"))?;
        ensure!(
            aggregate.bytes() == self.raw_public_values,
            "aggregate public values are not canonical"
        );
        ensure!(
            self.sp1_circuit_version == SP1_CIRCUIT_VERSION,
            "aggregate circuit version {:?}; expected {:?}",
            self.sp1_circuit_version,
            SP1_CIRCUIT_VERSION
        );
        ensure!(
            self.proof.sp1_version == self.sp1_circuit_version,
            "aggregate proof circuit version differs from bundle metadata"
        );
        ensure!(
            self.proof.public_values.as_slice() == self.raw_public_values.as_slice(),
            "aggregate proof public values differ from raw public values"
        );
        ensure!(
            matches!(&self.proof.proof, SP1Proof::Groth16(proof) if !proof.encoded_proof.is_empty()),
            "aggregate bundle proof is not a nonempty Groth16 proof"
        );
        Ok(())
    }
}

/// Persist a child bundle in a newly created directory.  Sidecars are
/// redundant audit material; aggregate proving consumes and validates the
/// self-contained `child.bundle` plus each sidecar's exact byte binding.
pub fn write_child_bundle(output_dir: &Path, bundle: &ChildBundle) -> Result<()> {
    bundle.validate_structural()?;
    create_new_output_dir(output_dir)?;

    let bundle_bytes = serialize(bundle)?;
    let proof_bytes = serialize(&bundle.proof)?;
    let machine_vk_bytes = serialize(&bundle.machine_vk)?;
    let frames_bytes = serialize(&bundle.stdin_frames)?;

    write_new(&output_dir.join(CHILD_BUNDLE_FILE), &bundle_bytes)?;
    // Keep the SDK-native proof serialization as a directly consumable
    // forensic artifact. `save` uses the same pinned bincode encoding.
    bundle.proof.save(output_dir.join(CHILD_PROOF_FILE))?;
    ensure!(
        read_limited(&output_dir.join(CHILD_PROOF_FILE))? == proof_bytes,
        "SDK child proof serialization changed while writing artifact"
    );
    write_new(
        &output_dir.join(PUBLIC_VALUES_FILE),
        &bundle.raw_public_values,
    )?;
    write_new(&output_dir.join(MACHINE_VK_FILE), &machine_vk_bytes)?;
    write_new(&output_dir.join(STDIN_FRAMES_FILE), &frames_bytes)?;
    write_new(
        &output_dir.join(METADATA_FILE),
        child_metadata(
            bundle,
            &bundle_bytes,
            &proof_bytes,
            &machine_vk_bytes,
            &frames_bytes,
        )
        .as_bytes(),
    )?;
    Ok(())
}

/// Load a child bundle and require every sidecar emitted by
/// [`write_child_bundle`] to still match its self-contained statement.
pub fn load_child_bundle(output_dir: &Path) -> Result<LoadedChildBundle> {
    ensure!(
        output_dir.is_dir(),
        "child bundle path is not a directory: {}",
        output_dir.display()
    );
    let bundle_path = output_dir.join(CHILD_BUNDLE_FILE);
    let bundle_bytes = read_limited(&bundle_path)?;
    let bundle: ChildBundle = deserialize(&bundle_bytes)
        .with_context(|| format!("failed to decode child bundle: {}", bundle_path.display()))?;
    bundle.validate_structural()?;

    ensure_sidecar_eq(
        &output_dir.join(CHILD_PROOF_FILE),
        &serialize(&bundle.proof)?,
        "compressed proof",
    )?;
    ensure_sidecar_eq(
        &output_dir.join(PUBLIC_VALUES_FILE),
        &bundle.raw_public_values,
        "raw public values",
    )?;
    ensure_sidecar_eq(
        &output_dir.join(MACHINE_VK_FILE),
        &serialize(&bundle.machine_vk)?,
        "machine VK",
    )?;
    ensure_sidecar_eq(
        &output_dir.join(STDIN_FRAMES_FILE),
        &serialize(&bundle.stdin_frames)?,
        "stdin frames",
    )?;
    ensure!(
        output_dir.join(METADATA_FILE).is_file(),
        "child bundle is missing {}",
        METADATA_FILE
    );

    Ok(LoadedChildBundle {
        bundle,
        bundle_sha256: sha256(&bundle_bytes),
    })
}

/// Persist the final Groth16 aggregate and Solidity-compatible exports in a
/// newly created directory.
pub fn write_aggregate_bundle(output_dir: &Path, bundle: &AggregateBundle) -> Result<()> {
    bundle.validate_structural()?;
    create_new_output_dir(output_dir)?;

    let bundle_bytes = serialize(bundle)?;
    let proof_bytes = serialize(&bundle.proof)?;
    let machine_vk_bytes = serialize(&bundle.aggregate_machine_vk)?;
    let aggregation_frames_bytes = serialize(&bundle.aggregation_stdin_frames)?;
    let solidity_proof = bundle.proof.bytes();
    ensure!(
        !solidity_proof.is_empty(),
        "Groth16 Solidity proof bytes are empty"
    );

    write_new(&output_dir.join(AGGREGATE_BUNDLE_FILE), &bundle_bytes)?;
    bundle.proof.save(output_dir.join(AGGREGATE_PROOF_FILE))?;
    ensure!(
        read_limited(&output_dir.join(AGGREGATE_PROOF_FILE))? == proof_bytes,
        "SDK aggregate proof serialization changed while writing artifact"
    );
    write_new(
        &output_dir.join(PUBLIC_VALUES_FILE),
        &bundle.raw_public_values,
    )?;
    write_new(&output_dir.join(MACHINE_VK_FILE), &machine_vk_bytes)?;
    write_new(
        &output_dir.join(AGGREGATION_STDIN_FRAMES_FILE),
        &aggregation_frames_bytes,
    )?;
    write_new(&output_dir.join("solidity-proof.bin"), &solidity_proof)?;
    write_new(
        &output_dir.join("solidity-vk.txt"),
        format!("{}\n", bundle.aggregate_machine_vk_bytes32).as_bytes(),
    )?;
    write_new(
        &output_dir.join("machine-vk-hash-u32.txt"),
        machine_vk_words(&bundle.aggregate_machine_vk_hash_u32).as_bytes(),
    )?;
    write_new(
        &output_dir.join(METADATA_FILE),
        aggregate_metadata(
            bundle,
            &bundle_bytes,
            &proof_bytes,
            &machine_vk_bytes,
            &aggregation_frames_bytes,
            &solidity_proof,
        )
        .as_bytes(),
    )?;
    Ok(())
}

/// Write an auditable candidate for a later source review.  It deliberately
/// does not, and cannot, modify `child_identity.rs` or authorize the ELF.
pub fn write_setup_candidate(
    output_dir: &Path,
    child_elf_sha256: [u8; 32],
    machine_vk: &SP1VerifyingKey,
) -> Result<()> {
    write_setup_bundle(output_dir, child_elf_sha256, machine_vk, [0; 32], None)
}

/// Persist a key-derivation receipt for a supplied child and aggregator ELF.
/// The child candidate is intentionally review-only; no value written here is
/// consulted as authorization by any later stage.
pub fn write_setup_bundle(
    output_dir: &Path,
    child_elf_sha256: [u8; 32],
    child_machine_vk: &SP1VerifyingKey,
    aggregator_elf_sha256: [u8; 32],
    aggregate_machine_vk: Option<&SP1VerifyingKey>,
) -> Result<()> {
    create_new_output_dir(output_dir)?;
    let child_machine_vk_bytes = serialize(child_machine_vk)?;
    let words = child_machine_vk.hash_u32();
    ensure!(
        words != [0; 8] && is_canonical_machine_vk_hash(words),
        "derived child machine VK has an invalid syscall hash"
    );
    write_new(
        &output_dir.join("child-machine-vk.bin"),
        &child_machine_vk_bytes,
    )?;
    write_new(
        &output_dir.join("source-pin-candidate.rs"),
        source_pin_candidate(child_elf_sha256, words).as_bytes(),
    )?;
    let aggregate_metadata = if let Some(aggregate_machine_vk) = aggregate_machine_vk {
        let aggregate_machine_vk_bytes = serialize(aggregate_machine_vk)?;
        let aggregate_words = aggregate_machine_vk.hash_u32();
        ensure!(
            aggregate_words != [0; 8] && is_canonical_machine_vk_hash(aggregate_words),
            "derived aggregator machine VK has an invalid syscall hash"
        );
        write_new(
            &output_dir.join("aggregator-machine-vk.bin"),
            &aggregate_machine_vk_bytes,
        )?;
        format!(
            "aggregator_elf_sha256={}\naggregator_machine_vk_hash_u32={}\naggregator_machine_vk_bytes32={}\naggregator_machine_vk_file_sha256={}\n",
            hex(&aggregator_elf_sha256),
            machine_vk_words(&aggregate_words).trim(),
            aggregate_machine_vk.bytes32(),
            hex(&sha256(&aggregate_machine_vk_bytes)),
        )
    } else {
        ensure!(
            aggregator_elf_sha256 == [0; 32],
            "an aggregator ELF checksum requires an aggregator verification key"
        );
        String::new()
    };
    write_new(
        &output_dir.join(METADATA_FILE),
        format!(
            "schema_version={ARTIFACT_SCHEMA_VERSION}\nkind=unqualified-source-pin-candidate\nchild_elf_sha256={}\nchild_machine_vk_hash_u32={}\nchild_machine_vk_bytes32={}\nchild_machine_vk_file_sha256={}\n{aggregate_metadata}\nThis file is evidence for code review only. It does not authorize this ELF. A reviewed source change to proofs/settlement-aggregator/child_identity.rs is required before compressed-child or aggregate proving can succeed.\n",
            hex(&child_elf_sha256),
            machine_vk_words(&words).trim(),
            child_machine_vk.bytes32(),
            hex(&sha256(&child_machine_vk_bytes)),
        )
        .as_bytes(),
    )?;
    Ok(())
}

/// Render the only form that may be proposed for the source-controlled pin.
#[must_use]
pub fn source_pin_candidate(child_elf_sha256: [u8; 32], words: [u32; 8]) -> String {
    let elf_words = child_elf_sha256
        .iter()
        .map(|byte| format!("0x{byte:02x}"))
        .collect::<Vec<_>>()
        .join(", ");
    let key_words = words
        .iter()
        .map(|word| format!("0x{word:08x}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "// Candidate only: review the ELF provenance and this derived key before changing source.\n// Do not add a runtime allowlist or environment override.\npub const QUALIFIED_CHILD: Option<QualifiedChildIdentity> = Some(QualifiedChildIdentity {{\n    elf_sha256: [{elf_words}],\n    machine_vk_hash_u32: [{key_words}],\n}});\n"
    )
}

/// Bincode has no stable semantic equality for this opaque SDK type.  The
/// pinned dependency graph makes its exact serialization a suitable equality
/// check, while the caller separately compares the cryptographic hash.
pub fn same_machine_vk(left: &SP1VerifyingKey, right: &SP1VerifyingKey) -> Result<bool> {
    Ok(serialize(left)? == serialize(right)?)
}

fn child_metadata(
    bundle: &ChildBundle,
    bundle_bytes: &[u8],
    proof_bytes: &[u8],
    machine_vk_bytes: &[u8],
    frames_bytes: &[u8],
) -> String {
    format!(
        "schema_version={}\nkind=compressed-child\nchild_elf_sha256={}\nmachine_vk_hash_u32={}\nmachine_vk_bytes32={}\nstdin_frame_count={}\nstdin_frames_sha256={}\nraw_public_values_len={}\nraw_public_values_sha256={}\nsp1_circuit_version={}\nchild_bundle_sha256={}\ncompressed_proof_sha256={}\nmachine_vk_file_sha256={}\nstdin_frames_file_sha256={}\n",
        bundle.schema_version,
        hex(&bundle.child_elf_sha256),
        machine_vk_words(&bundle.machine_vk_hash_u32).trim(),
        bundle.machine_vk_bytes32,
        bundle.stdin_frames.len(),
        hex(&bundle.stdin_frames_sha256),
        bundle.raw_public_values.len(),
        hex(&bundle.raw_public_values_sha256),
        bundle.sp1_circuit_version,
        hex(&sha256(bundle_bytes)),
        hex(&sha256(proof_bytes)),
        hex(&sha256(machine_vk_bytes)),
        hex(&sha256(frames_bytes)),
    )
}

fn aggregate_metadata(
    bundle: &AggregateBundle,
    bundle_bytes: &[u8],
    proof_bytes: &[u8],
    machine_vk_bytes: &[u8],
    aggregation_frames_bytes: &[u8],
    solidity_proof: &[u8],
) -> String {
    let child_bundles = bundle
        .child_bundle_sha256s
        .iter()
        .map(|digest| hex(digest))
        .collect::<Vec<_>>()
        .join(",");
    let child_pvs = bundle
        .child_public_values_sha256s
        .iter()
        .map(|digest| hex(digest))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "schema_version={}\nkind=aggregate-groth16\naggregator_elf_sha256={}\naggregate_machine_vk_hash_u32={}\naggregate_machine_vk_bytes32={}\nchild_elf_sha256={}\nchild_machine_vk_hash_u32={}\nchild_count={}\nchild_bundle_sha256s={}\nchild_public_values_sha256s={}\naggregation_stdin_frame_count={}\naggregation_stdin_frames_sha256={}\naggregation_stdin_frames_file_sha256={}\nraw_public_values_len={}\nraw_public_values_sha256={}\nsp1_circuit_version={}\naggregate_bundle_sha256={}\naggregate_proof_sha256={}\nmachine_vk_file_sha256={}\nsolidity_proof_sha256={}\nsolidity_proof_len={}\n",
        bundle.schema_version,
        hex(&bundle.aggregator_elf_sha256),
        machine_vk_words(&bundle.aggregate_machine_vk_hash_u32).trim(),
        bundle.aggregate_machine_vk_bytes32,
        hex(&bundle.child_elf_sha256),
        machine_vk_words(&bundle.child_machine_vk_hash_u32).trim(),
        bundle.child_count,
        child_bundles,
        child_pvs,
        bundle.aggregation_stdin_frames.len(),
        hex(&bundle.aggregation_stdin_frames_sha256),
        hex(&sha256(aggregation_frames_bytes)),
        bundle.raw_public_values.len(),
        hex(&bundle.raw_public_values_sha256),
        bundle.sp1_circuit_version,
        hex(&sha256(bundle_bytes)),
        hex(&sha256(proof_bytes)),
        hex(&sha256(machine_vk_bytes)),
        hex(&sha256(solidity_proof)),
        solidity_proof.len(),
    )
}

fn machine_vk_words(words: &[u32; 8]) -> String {
    let values = words
        .iter()
        .map(|word| format!("0x{word:08x}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{values}]\n")
}

fn create_new_output_dir(output_dir: &Path) -> Result<()> {
    ensure!(
        !output_dir.exists(),
        "refusing to overwrite existing output path: {}",
        output_dir.display()
    );
    fs::create_dir(output_dir).with_context(|| {
        format!(
            "failed to create output directory: {}",
            output_dir.display()
        )
    })?;
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("failed to create artifact: {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write artifact: {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to sync artifact: {}", path.display()))?;
    Ok(())
}

fn ensure_sidecar_eq(path: &Path, expected: &[u8], label: &str) -> Result<()> {
    let actual = read_limited(path)?;
    ensure!(
        actual == expected,
        "child bundle {label} sidecar does not match child.bundle"
    );
    Ok(())
}

fn read_limited(path: &Path) -> Result<Vec<u8>> {
    let length = fs::metadata(path)
        .with_context(|| format!("failed to stat artifact: {}", path.display()))?
        .len();
    ensure!(
        length <= MAX_ARTIFACT_BYTES,
        "artifact is too large ({} bytes; limit is {}): {}",
        length,
        MAX_ARTIFACT_BYTES,
        path.display()
    );
    fs::read(path).with_context(|| format!("failed to read artifact: {}", path.display()))
}

fn serialize<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    bincode::serialize(value).context("failed to serialize artifact")
}

fn deserialize<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_ARTIFACT_BYTES)
        .reject_trailing_bytes()
        .deserialize(bytes)
        .context("invalid bincode artifact encoding")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{QualifiedChildIdentity, KOALABEAR_MODULUS};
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

    fn child_0() -> Vec<u8> {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/v3-aggregate/child-0.bin"
        ))
        .to_vec()
    }

    fn aggregate_fixture() -> Vec<u8> {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/v3-aggregate/aggregate.bin"
        ))
        .to_vec()
    }

    fn structural_child_bundle() -> ChildBundle {
        let machine_vk = mock_machine_vk();
        let raw = child_0();
        let proof = SP1ProofWithPublicValues::create_mock_proof(
            &machine_vk,
            SP1PublicValues::from(&raw),
            SP1ProofMode::Compressed,
            SP1_CIRCUIT_VERSION,
        );
        ChildBundle::new(
            [0x5a; 32],
            machine_vk,
            vec![b"first stdin frame".to_vec()],
            raw,
            proof,
        )
        .expect("synthetic unit-test artifact is structurally valid")
    }

    #[test]
    fn stdin_frames_digest_binds_boundaries_and_order() {
        assert_ne!(
            stdin_frames_sha256(&[b"a".to_vec(), b"bc".to_vec()]),
            stdin_frames_sha256(&[b"ab".to_vec(), b"c".to_vec()])
        );
        assert_ne!(
            stdin_frames_sha256(&[b"a".to_vec(), b"bc".to_vec()]),
            stdin_frames_sha256(&[b"bc".to_vec(), b"a".to_vec()])
        );
    }

    #[test]
    fn child_bundle_rejects_substituted_public_values_and_checksum() {
        let mut bundle = structural_child_bundle();
        bundle.raw_public_values[0] ^= 1;
        assert!(bundle.validate_structural().is_err());

        let mut bundle = structural_child_bundle();
        bundle.stdin_frames_sha256[0] ^= 1;
        assert!(bundle.validate_structural().is_err());
    }

    #[test]
    fn child_bundle_rejects_non_compressed_proof_substitution() {
        let mut bundle = structural_child_bundle();
        bundle.proof = SP1ProofWithPublicValues::create_mock_proof(
            &bundle.machine_vk,
            SP1PublicValues::from(&bundle.raw_public_values),
            SP1ProofMode::Core,
            SP1_CIRCUIT_VERSION,
        );
        assert!(bundle.validate_structural().is_err());
    }

    #[test]
    fn source_pin_validation_rejects_wrong_elf_and_key() {
        let bundle = structural_child_bundle();
        let identity = QualifiedChildIdentity {
            elf_sha256: [0x5a; 32],
            machine_vk_hash_u32: bundle.machine_vk.hash_u32(),
        };
        assert!(bundle
            .validate_against_source_pin(identity, [0x5a; 32], &bundle.machine_vk)
            .is_ok());
        assert!(bundle
            .validate_against_source_pin(identity, [0x33; 32], &bundle.machine_vk)
            .is_err());
    }

    #[test]
    fn candidate_is_source_edit_only_and_contains_exact_words() {
        let candidate = source_pin_candidate([0x5a; 32], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(candidate.contains("Candidate only"));
        assert!(candidate.contains("0x00000001"));
        assert!(candidate.contains("0x5a"));
        assert!(!candidate.contains("std::env"));
    }

    #[test]
    fn noncanonical_child_key_is_rejected_before_any_proof_verification() {
        let mut bundle = structural_child_bundle();
        bundle.machine_vk_hash_u32[0] = KOALABEAR_MODULUS;
        assert!(bundle.validate_structural().is_err());
    }

    #[test]
    fn persisted_child_sidecars_cannot_be_substituted() {
        let root = std::env::temp_dir().join(format!(
            "ranvier-settlement-aggregator-host-artifact-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock is after epoch")
                .as_nanos()
        ));
        let bundle = structural_child_bundle();
        write_child_bundle(&root, &bundle).expect("writes a new test artifact directory");
        std::fs::write(root.join(PUBLIC_VALUES_FILE), b"substituted")
            .expect("can simulate a hostile sidecar substitution");
        assert!(load_child_bundle(&root).is_err());
        std::fs::remove_dir_all(root).expect("removes only the test directory it created");
    }

    #[test]
    fn aggregate_bundle_rejects_reordered_or_tampered_stdin_frames() {
        let child = structural_child_bundle();
        let frames = vec![1u32.to_be_bytes().to_vec(), child.raw_public_values.clone()];
        let aggregate_key = mock_machine_vk();
        let aggregate_raw = aggregate_fixture();
        let proof = SP1ProofWithPublicValues::create_mock_proof(
            &aggregate_key,
            SP1PublicValues::from(&aggregate_raw),
            SP1ProofMode::Groth16,
            SP1_CIRCUIT_VERSION,
        );
        let mut proof = proof;
        let SP1Proof::Groth16(groth16) = &mut proof.proof else {
            unreachable!("requested a Groth16 test proof")
        };
        // The SDK mock intentionally has no on-chain payload.  This test only
        // exercises artifact-frame structural binding, so make its mode
        // distinguishable from an empty mock without claiming validity.
        groth16.encoded_proof = "00".to_owned();
        let mut bundle = AggregateBundle::new(
            [0x71; 32],
            aggregate_key,
            child.child_elf_sha256,
            child.machine_vk_hash_u32,
            vec![[0x72; 32]],
            vec![child.raw_public_values_sha256],
            frames,
            aggregate_raw,
            proof,
        )
        .expect("synthetic aggregate fixture is structurally valid");
        bundle.aggregation_stdin_frames[1][0] ^= 1;
        assert!(bundle.validate_structural().is_err());
    }
}
