//! Canonical test-Tao batch framing and ordered input binding, not VM execution.
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

const TEST_TAO_BATCH_V1: [u8; 8] = *b"RVRBAT01";

// Matches the pinned native wire::Batch BCS layout, without native/VM dependencies.
#[derive(Serialize, Deserialize)]
struct Batch {
    tag: [u8; 8],
    build_identity: String,
    chain_id: u8,
    parent_version: u64,
    parent_root: [u8; 32],
    transactions: Vec<Vec<u8>>,
}

/// Caller must obtain these values independently from the trusted statement/chain.
/// Supplying an anchor does not itself authenticate it.
#[derive(Clone, Serialize, Deserialize)]
pub struct BatchAnchor {
    pub execution_spec_id: String,
    pub chain_id: u8,
    pub parent_version: u64,
    pub parent_root: [u8; 32],
    pub input_count: u64,
    pub ordered_inputs: [u8; 32],
}

/// Carries the immutable ordered transaction bytes after envelope binding. It
/// does not authenticate transactions, execute them, or establish intermediate roots.
pub struct VerifiedBatch {
    batch: Batch,
    digest: [u8; 32],
}
impl VerifiedBatch {
    pub fn parent_root(&self) -> &[u8; 32] {
        &self.batch.parent_root
    }
    pub fn parent_version(&self) -> u64 {
        self.batch.parent_version
    }
    pub fn chain_id(&self) -> u8 {
        self.batch.chain_id
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    pub fn transactions(&self) -> &[Vec<u8>] {
        &self.batch.transactions
    }
    /// Only the first transaction is checked against the original parent.
    /// Later transactions require execution and authenticated intermediate state.
    pub fn precheck_first(
        &self,
        sender: &[u8],
        payer: &[u8],
        chain: &[u8],
        features: &[u8],
    ) -> Result<super::sponsored::PrecheckedSponsored, &'static str> {
        let signed = self.batch.transactions.first().ok_or("empty batch")?;
        let checked = super::sponsored::precheck(
            &self.batch.parent_root,
            signed,
            sender,
            payer,
            chain,
            features,
        )?;
        if checked.chain_id != self.batch.chain_id {
            return Err("transaction chain mismatch");
        }
        Ok(checked)
    }
}

/// Decode canonical native RVRBAT01, require every supplied anchor and hash the
/// entire exact envelope. The expected digest and all other anchors are external
/// commitments; matching them is not authentication of their provenance.
pub fn verify_envelope(bytes: &[u8], anchor: &BatchAnchor) -> Result<VerifiedBatch, &'static str> {
    let batch: Batch = bcs::from_bytes(bytes).map_err(|_| "invalid batch BCS")?;
    if bcs::to_bytes(&batch).map_err(|_| "invalid batch encoding")? != bytes {
        return Err("noncanonical batch");
    }
    if batch.tag != TEST_TAO_BATCH_V1 {
        return Err("wrong batch tag");
    }
    if batch.build_identity != anchor.execution_spec_id {
        return Err("execution spec mismatch");
    }
    if batch.chain_id != anchor.chain_id {
        return Err("batch chain mismatch");
    }
    if batch.parent_version == u64::MAX || batch.parent_version != anchor.parent_version {
        return Err("parent version mismatch");
    }
    if batch.parent_root != anchor.parent_root {
        return Err("parent root mismatch");
    }
    if u64::try_from(batch.transactions.len()).map_err(|_| "batch count overflow")?
        != anchor.input_count
    {
        return Err("input count mismatch");
    }
    let digest: [u8; 32] = Sha3_256::digest(bytes).into();
    if digest != anchor.ordered_inputs {
        return Err("ordered input digest mismatch");
    }
    Ok(VerifiedBatch { batch, digest })
}

#[cfg(test)]
mod tests {
    use super::*;
    const SPEC: &str = "0379c8c3142fb974a4eceb7310059b6150fc6b7035353e318868d198e2e057ec";
    fn hash(hex: &str) -> [u8; 32] {
        let mut result = [0; 32];
        for (i, b) in result.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        result
    }
    fn anchor(root: [u8; 32], version: u64, count: u64, digest: &str) -> BatchAnchor {
        BatchAnchor {
            execution_spec_id: SPEC.into(),
            chain_id: 79,
            parent_version: version,
            parent_root: root,
            input_count: count,
            ordered_inputs: hash(digest),
        }
    }
    #[test]
    fn native_corpus_order_and_mismatches() {
        let full = include_bytes!("../fixtures/sponsored/batch.full");
        let success = include_bytes!("../fixtures/sponsored/batch.success");
        let abort = include_bytes!("../fixtures/sponsored/batch.abort");
        let ar = *include_bytes!("../fixtures/sponsored/success.root");
        let br = *include_bytes!("../fixtures/sponsored/abort.root");
        let a = anchor(
            ar,
            5,
            2,
            "31d09e806a6c07495eefd0277981628a4d4b2d867534897119319780632403c4",
        );
        let first = anchor(
            ar,
            5,
            1,
            "2006c02956fdd07c794d7b71c4923e1c896d86f1394745c18c8f0b69f10d57d8",
        );
        let second = anchor(
            br,
            6,
            1,
            "3228976678e945e707e678c8c27df608f840a7edca962a502fe5c2b8e9975f34",
        );
        let b = verify_envelope(full, &a).unwrap();
        assert_eq!(
            b.transactions()[0],
            include_bytes!("../fixtures/sponsored/success.signed")
        );
        assert_eq!(
            b.transactions()[1],
            include_bytes!("../fixtures/sponsored/abort.signed")
        );
        assert_eq!(
            verify_envelope(success, &first).unwrap().transactions()[0],
            b.transactions()[0]
        );
        assert_eq!(
            verify_envelope(abort, &second).unwrap().transactions()[0],
            b.transactions()[1]
        );
        let sender = include_bytes!("../fixtures/sponsored/success.sender.state");
        let payer = include_bytes!("../fixtures/sponsored/success.payer.state");
        let chain = include_bytes!("../fixtures/sponsored/success.chain");
        let features = include_bytes!("../fixtures/sponsored/success.features.state");
        assert!(b.precheck_first(sender, payer, chain, features).is_ok());
        assert!(super::super::sponsored::precheck(
            &ar,
            &b.transactions()[1],
            sender,
            payer,
            chain,
            features
        )
        .is_err());
        let mut swapped: Batch = bcs::from_bytes(full).unwrap();
        swapped.transactions.swap(0, 1);
        assert!(verify_envelope(&bcs::to_bytes(&swapped).unwrap(), &a).is_err());
        let mut wrong = a.clone();
        wrong.input_count = 1;
        assert!(verify_envelope(full, &wrong).is_err());
        let mut wrong = a.clone();
        wrong.parent_version = 6;
        assert!(verify_envelope(full, &wrong).is_err());
        let mut wrong = a.clone();
        wrong.parent_root = br;
        assert!(verify_envelope(full, &wrong).is_err());
        let mut wrong = a.clone();
        wrong.execution_spec_id.push('0');
        assert!(verify_envelope(full, &wrong).is_err());
        let mut wrong = a.clone();
        wrong.chain_id = 4;
        assert!(verify_envelope(full, &wrong).is_err());
        let mut trailing = full.to_vec();
        trailing.push(0);
        assert!(verify_envelope(&trailing, &a).is_err());
    }
}
