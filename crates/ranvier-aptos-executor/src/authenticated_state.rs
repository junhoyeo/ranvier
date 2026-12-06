//! Adapted from #174 commit be869a0; source-only extension is unverified.
//! Authenticated sparse state for the private chain-83 deposit experiment.
//! Not a general Aptos ledger view or proof admission. The committed state root
//! authenticates keys and values, not value-version, hotness, or storage usage.
//! This view deliberately mirrors the #156 full-snapshot model: all slots are
//! cold, existing values are assigned the parent version, and usage is untracked.
//! Qualification applies only to that exact local session and its checks.
use anyhow::{ensure, Result};
use aptos_crypto::{
    hash::{CryptoHash, SPARSE_MERKLE_PLACEHOLDER_HASH},
    HashValue,
};
use aptos_scratchpad::{ProofRead, SparseMerkleTree};
use aptos_types::{
    proof::{definition::NodeInProof, SparseMerkleInternalNode, SparseMerkleProofExt},
    state_store::{
        errors::StateViewError, state_key::StateKey, state_slot::StateSlot,
        state_storage_usage::StateStorageUsage, state_value::StateValue, StateViewResult,
        TStateView,
    },
    transaction::{TransactionOutput, TransactionStatus},
    write_set::TransactionWrite,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

/// Current sparse decoder bounds. A future execution spec may set lower bounds.
pub const MAX_WITNESS_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_WITNESS_ROWS: usize = 4096;

/// One authenticated parent-state row. `internal_children` is parallel to the
/// root-to-leaf siblings. Non-placeholder opaque siblings need a full internal
/// node preimage: a verified hash alone does not authenticate its node type.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct WitnessRow {
    pub key: StateKey,
    pub value: Option<StateValue>,
    pub proof: SparseMerkleProofExt,
    pub internal_children: Vec<Option<(HashValue, HashValue)>>,
}

/// Parse a canonical module state key without panicking on malformed paths.
pub(crate) fn strict_module_id(key: &aptos_types::state_store::state_key::StateKey) -> Result<Option<move_core_types::language_storage::ModuleId>> {
    use aptos_types::{access_path::Path, state_store::state_key::inner::StateKeyInner};
    match key.inner() {
        StateKeyInner::AccessPath(access) => match bcs::from_bytes::<Path>(&access.path)? {
            Path::Code(id) => {
                ensure!(access.address == *id.address(), "module state-key address mismatch");
                Ok(Some(id))
            },
            Path::Resource(_) | Path::ResourceGroup(_) => Ok(None),
        },
        _ => Ok(None),
    }
}

/// Verified against an externally pinned root. No omitted key means absence.
pub struct WitnessState {
    root: HashValue,
    version: u64,
    rows: BTreeMap<StateKey, WitnessRow>,
    proof_by_hash: BTreeMap<HashValue, SparseMerkleProofExt>,
    used: Mutex<BTreeSet<StateKey>>,
    missing: Mutex<BTreeSet<StateKey>>,
}
impl WitnessState {
    pub fn root(&self) -> HashValue {
        self.root
    }
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Copy already-authenticated rows into an independent execution audit.
    /// Prior reads and missing-key observations are never inherited.
    pub(crate) fn fresh_execution(&self) -> Self {
        Self {
            root: self.root,
            version: self.version,
            rows: self.rows.clone(),
            proof_by_hash: self.proof_by_hash.clone(),
            used: Mutex::new(BTreeSet::new()),
            missing: Mutex::new(BTreeSet::new()),
        }
    }

    /// Module identities and byte hashes from rows authenticated by this
    /// witness. Authentication does not establish prior verifier validity.
    pub fn authenticated_module_rows(&self) -> Vec<(move_core_types::language_storage::ModuleId, [u8; 32])> {
        use aptos_types::state_store::state_key::inner::StateKeyInner;
        self.rows.iter().filter_map(|(key, row)| {
            let value = row.value.as_ref()?;
            match key.inner() {
                StateKeyInner::AccessPath(path) => {
                    let module_id = path.try_get_module_id()?;
                    Some((module_id, *HashValue::sha3_256_of(value.bytes()).as_ref()))
                }
                _ => None,
            }
        }).collect()
    }

    /// Derive strict inventory only from the rows authenticated by this view.
    /// This authenticates bytes and absence, not previous verification or chain acceptance.
    pub(crate) fn strict_module_inventory(&self) -> Result<(
        Vec<(move_core_types::language_storage::ModuleId, [u8; 32])>,
        Vec<move_core_types::language_storage::ModuleId>,
        Vec<(move_core_types::language_storage::ModuleId, Vec<u8>)>,
    )> {
        let mut present = Vec::new();
        let mut absent = Vec::new();
        let mut metadata = Vec::new();
        for (key, row) in &self.rows {
            let Some(id) = strict_module_id(key)? else { continue; };
            if let Some(value) = &row.value {
                present.push((id.clone(), *HashValue::sha3_256_of(value.bytes()).as_ref()));
                metadata.push((id, bcs::to_bytes(&value.metadata().clone().into_persistable())?));
            } else {
                absent.push(id);
            }
        }
        Ok((present, absent, metadata))
    }

    /// Canonical metadata for authenticated present module rows.
    pub fn authenticated_module_metadata(&self) -> Result<Vec<(move_core_types::language_storage::ModuleId, Vec<u8>)>> {
        use aptos_types::state_store::state_key::inner::StateKeyInner;
        self.rows.iter().filter_map(|(key, row)| {
            let value = row.value.as_ref()?;
            match key.inner() {
                StateKeyInner::AccessPath(path) => {
                    let id = path.try_get_module_id()?;
                    Some(bcs::to_bytes(&value.metadata().clone().into_persistable()).map(|metadata| (id, metadata)).map_err(Into::into))
                },
                _ => None,
            }
        }).collect()
    }

    /// Module IDs whose nonmembership rows were authenticated by this witness.
    /// An ID omitted from the witness is unknown, not absent.
    pub fn authenticated_absent_module_rows(&self) -> Vec<move_core_types::language_storage::ModuleId> {
        use aptos_types::state_store::state_key::inner::StateKeyInner;
        self.rows.iter().filter_map(|(key, row)| {
            if row.value.is_some() { return None; }
            match key.inner() {
                StateKeyInner::AccessPath(path) => path.try_get_module_id(),
                _ => None,
            }
        }).collect()
    }

    /// Hashes retained for the fixed payment profile's diagnostic checks.
    pub fn module_row_hashes(&self) -> Result<Vec<HashValue>> {
        Ok(self.authenticated_module_rows().into_iter().map(|(_, hash)| HashValue::new(hash)).collect())
    }

    /// Derive the effective verifier/deserializer identity from authenticated
    /// Features and GasScheduleV2 rows for diagnostic warm execution. This
    /// does not establish that the parent modules were ever verified under it.
    /// Missing or malformed config is an error; callers may choose cold mode.
    #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
    pub fn diagnostic_verifier_identity(&self) -> Result<move_vm_runtime::VerifierIdentity> {
        use aptos_types::on_chain_config::{Features, GasScheduleV2, OnChainConfig};
        let features = Features::fetch_config(self).ok_or_else(|| anyhow::anyhow!("missing or invalid Features"))?;
        let gas = GasScheduleV2::fetch_config(self).ok_or_else(|| anyhow::anyhow!("missing or invalid GasScheduleV2"))?;
        Ok(move_vm_runtime::VerifierIdentity::new(
            aptos_vm_environment::prod_configs::aptos_prod_verifier_config(gas.feature_version, &features),
            aptos_vm_environment::prod_configs::aptos_prod_deserializer_config(&features),
        ))
    }

    /// Read-access audit for the local witness exporter, not a trust claim.
    pub fn accessed_keys(&self) -> Result<BTreeSet<StateKey>> {
        Ok(self
            .used
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned access set"))?
            .clone())
    }
    /// Missing opens are recorded even when the VM returns an error.
    pub fn missing_keys(&self) -> Result<BTreeSet<StateKey>> {
        Ok(self
            .missing
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned missing set"))?
            .clone())
    }
    /// Parse canonical bounded bytes, verify every row and authenticate sibling types.
    pub fn new(root: HashValue, version: u64, bytes: &[u8]) -> Result<Self> {
        ensure!(version < u64::MAX, "exhausted version");
        ensure!(bytes.len() <= MAX_WITNESS_BYTES, "oversized state witness");
        #[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
        let witness = crate::fast_witness::decode(bytes)?;
        #[cfg(not(all(target_os = "zkvm", target_arch = "riscv64")))]
        let witness: Vec<WitnessRow> = bcs::from_bytes(bytes)?;
        ensure!(
            !witness.is_empty() && witness.len() <= MAX_WITNESS_ROWS,
            "invalid witness row count"
        );
        ensure!(bcs::to_bytes(&witness)? == bytes, "noncanonical witness");
        let mut rows = BTreeMap::new();
        let mut proofs = BTreeMap::new();
        for row in witness {
            ensure!(
                row.proof.root_depth() == 0,
                "partial proof is not rooted at pinned state"
            );
            ensure!(
                row.proof.bottom_depth() <= 256
                    && row.internal_children.len() == row.proof.bottom_depth(),
                "invalid proof sidecar length"
            );
            for (index, children) in row.internal_children.iter().enumerate() {
                match (row.proof.sibling_at_depth(index + 1)?, children) {
                    (NodeInProof::Leaf(_), None) => (),
                    (NodeInProof::Other(h), None) if *h == *SPARSE_MERKLE_PLACEHOLDER_HASH => (),
                    (NodeInProof::Other(h), Some((left, right))) => {
                        ensure!(
                            *h != *SPARSE_MERKLE_PLACEHOLDER_HASH
                                && SparseMerkleInternalNode::new(*left, *right).hash() == *h,
                            "invalid internal sibling preimage"
                        );
                    }
                    _ => anyhow::bail!("unauthenticated sibling type"),
                }
            }
            let kh = row.key.hash();
            row.proof.verify(root, kh, row.value.as_ref())?;
            ensure!(
                proofs.insert(kh, row.proof.clone()).is_none(),
                "duplicate key hash"
            );
            ensure!(
                rows.insert(row.key.clone(), row).is_none(),
                "duplicate state key"
            );
        }
        Ok(Self {
            root,
            version,
            rows,
            proof_by_hash: proofs,
            used: Mutex::new(BTreeSet::new()),
            missing: Mutex::new(BTreeSet::new()),
        })
    }

    /// Compute an atomic root for one complete materialized output.
    pub fn root_after(&self, output: &TransactionOutput) -> Result<HashValue> {
        Ok(self.roots_after(std::slice::from_ref(output))?[0])
    }

    /// Apply a complete ordered output vector to one authenticated base tree.
    /// Openings are all against the original root, while later updates use the
    /// in-memory tree produced by earlier writes. No sibling fork is combined.
    pub fn roots_after(&self, outputs: &[TransactionOutput]) -> Result<Vec<HashValue>> {
        let tree = SparseMerkleTree::new(self.root);
        let mut current = tree.freeze(&tree);
        let mut changed: BTreeMap<StateKey, Option<StateValue>> = BTreeMap::new();
        let mut roots = Vec::with_capacity(outputs.len());
        for output in outputs {
            ensure!(
                matches!(output.status(), TransactionStatus::Keep(_))
                    && !output.has_new_epoch_event(),
                "unsupported output"
            );
            let mut updates = Vec::new();
            let mut seen = BTreeSet::new();
            for (key, op) in output.write_set().write_op_iter() {
                ensure!(seen.insert(key.clone()), "duplicate write key");
                let Some(row) = self.rows.get(key) else {
                    self.missing
                        .lock()
                        .map_err(|_| anyhow::anyhow!("poisoned missing set"))?
                        .insert(key.clone());
                    anyhow::bail!("write key lacks old proof");
                };
                let old = changed.get(key).unwrap_or(&row.value);
                ensure!(
                    (op.is_creation() && old.is_none())
                        || ((op.is_modification() || op.is_deletion()) && old.is_some()),
                    "write operation disagrees with authenticated old state"
                );
                self.used
                    .lock()
                    .map_err(|_| anyhow::anyhow!("poisoned access set"))?
                    .insert(key.clone());
                let value = op.as_state_value();
                updates.push((key.hash(), value.as_ref().map(CryptoHash::hash)));
                changed.insert(key.clone(), value);
            }
            current = current.batch_update(updates.iter(), self)?;
            roots.push(current.root_hash());
        }
        Ok(roots)
    }

    /// Enforce that the witness contains no unused rows after execution and
    /// complete output validation. Missing rows fail as reads or writes occur.
    pub fn ensure_no_extra(&self) -> Result<()> {
        let used = self
            .used
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned access set"))?;
        ensure!(
            self.missing
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned missing set"))?
                .is_empty(),
            "state witness read was missing"
        );
        ensure!(used.len() == self.rows.len(), "unused witness row");
        Ok(())
    }
}
impl ProofRead for WitnessState {
    fn get_proof(&self, key: &HashValue, root_depth: usize) -> Option<SparseMerkleProofExt> {
        let proof = self.proof_by_hash.get(key)?;
        (root_depth <= proof.bottom_depth()).then(|| proof.clone())
    }
}
impl TStateView for WitnessState {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        let Some(row) = self.rows.get(key) else {
            self.missing
                .lock()
                .map_err(|_| StateViewError::Other("poisoned missing set".into()))?
                .insert(key.clone());
            return Err(StateViewError::NotFound("state witness row".into()));
        };
        self.used
            .lock()
            .map_err(|_| StateViewError::Other("poisoned access set".into()))?
            .insert(key.clone());
        Ok(StateSlot::from_db_get(
            row.value.clone().map(|value| (self.version, value)),
        ))
    }
}

/// Sequential overlay for VM-derived outputs over the authenticated parent.
/// Every untouched read falls through to the verified witness and fails closed
/// if the opening is absent. The overlay itself does not authenticate outputs;
/// callers must obtain them from the actual VM and validate roots_after.
pub struct CumulativeOverlay<'a> {
    base: &'a WitnessState,
    writes: BTreeMap<StateKey, Option<StateValue>>,
}
impl<'a> CumulativeOverlay<'a> {
    pub fn new(base: &'a WitnessState) -> Self {
        Self {
            base,
            writes: BTreeMap::new(),
        }
    }
    pub fn apply(&mut self, output: &TransactionOutput) -> Result<()> {
        ensure!(
            matches!(output.status(), TransactionStatus::Keep(_)) && !output.has_new_epoch_event(),
            "unsupported output"
        );
        let mut seen = BTreeSet::new();
        for (key, op) in output.write_set().write_op_iter() {
            ensure!(seen.insert(key.clone()), "duplicate write key");
            // Require an authenticated parent opening, including for creation.
            // roots_after performs the old-value/operation checks separately.
            self.base.get_state_slot(key)?;
            self.writes.insert(key.clone(), op.as_state_value());
        }
        Ok(())
    }
}
impl TStateView for CumulativeOverlay<'_> {
    type Key = StateKey;
    // Match the existing #173 observation Parent, which fixes the view version
    // at the original parent while applying successive output writes.
    fn next_version(&self) -> u64 {
        self.base.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        match self.writes.get(key) {
            Some(value) => Ok(StateSlot::from_db_get(
                value.clone().map(|v| (self.base.version, v)),
            )),
            None => self.base.get_state_slot(key),
        }
    }
}

/// In-memory view of one verified execution's materialized writes. This view
/// does not authenticate the output; callers must obtain it from actual VM execution.
pub struct OutputOverlay<'a> {
    base: &'a WitnessState,
    writes: BTreeMap<StateKey, Option<StateValue>>,
}
impl<'a> OutputOverlay<'a> {
    pub fn new(base: &'a WitnessState, output: &TransactionOutput) -> Result<(Self, HashValue)> {
        ensure!(base.version < u64::MAX - 1, "post-state version exhausted");
        let root = base.root_after(output)?;
        let writes = output
            .write_set()
            .write_op_iter()
            .map(|(key, op)| (key.clone(), op.as_state_value()))
            .collect();
        Ok((Self { base, writes }, root))
    }
}
impl TStateView for OutputOverlay<'_> {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.base.version + 2
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        match self.writes.get(key) {
            Some(value) => Ok(StateSlot::from_db_get(
                value.clone().map(|v| (self.base.version + 1, v)),
            )),
            None => self.base.get_state_slot(key),
        }
    }
}
