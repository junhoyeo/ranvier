//! SOURCE-ONLY DESIGN SCAFFOLD. Not linked, compiled, or proof eligible.
//! No builder may emit public values until the fresh lineage and its pins exist.
use anyhow::{bail, Result};

/// All fields must come from one versioned, review-pinned fresh-lineage manifest.
/// A caller-provided manifest hash is not a pin; the guest's compiled identity
/// must fix the manifest digest. No such digest exists yet.
pub struct LineageManifestV1 {
    pub genesis_root: [u8; 32],
    pub issuance_post_root: [u8; 32],
    pub setup_post_root: [u8; 32],
    pub payment_post_root: [u8; 32],
    pub withdrawal_post_root: [u8; 32],
    pub issuance_version: u64,
    pub setup_version: u64,
    pub payment_version: u64,
    pub withdrawal_version: u64,
    pub setup_signed_sha3: [u8; 32],
    pub payment_signed_sha3: [u8; 32],
    pub withdrawal_signed_sha3: [u8; 32],
}

/// Refuses even if supplied a plausible manifest: there is no reviewed manifest
/// digest, L1 record finality, complete fresh replay, or execution-spec identity.
pub fn issuance_statement(_manifest: &LineageManifestV1, _inputs: &[u8]) -> Result<Vec<u8>> {
    bail!("fresh lineage manifest and issuance statement derivation unavailable")
}

/// Setup must execute all signed inputs and derive full output/fee/Alpha and
/// TAO effects, not treat an intermediate post-root as proof of execution.
pub fn setup_statement(_manifest: &LineageManifestV1, _inputs: &[u8]) -> Result<Vec<u8>> {
    bail!("fresh setup envelope, executor projection, and policy unavailable")
}
