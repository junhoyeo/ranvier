// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline publication-evidence replay (diagnostic, issue #310).
//!
//! `replay` re-executes real signed transactions from an authenticated full
//! parent snapshot under the cold v3 environment, once per attempt, and checks
//! every kept publication against what the VM actually staged and verified for
//! that attempt. The result is a deterministic transcript for native/RV64
//! comparison. It is not an admission path. Every attempt gets a fresh
//! environment with no assumed-parent scope, so nothing is adopted across
//! attempts. The process-wide ordinary verification cache can still serve
//! unchanged modules; publication verification never uses it. The only
//! authority is a one-use `NextViewGrant`, minted at commit and consumed by the
//! next attempt for an isolated comparison whose output is discarded.
//!
//! Requires an Aptos VM that exposes
//! `AptosVM::ranvier_observe_user_transaction`. That observation hook belongs
//! to a distinct diagnostic VM binary, not to the canonical executor.
//!
//! The trusted root, trusted version and profile are independent inputs. The
//! input itself carries no receipt, configuration or authority.
use crate::{
    execution_spec::{ExecutionSpecV1, FeePolicyV1},
    proving_cost_policy as cost,
    proving_work_spec::Calibrated,
    snapshot::{apply_outputs, state_commitment, StateSnapshot},
    wire::{general_user_output::check_user_output, v3_general::TrustedProfile},
};
use anyhow::{bail, ensure, Context, Result};
use aptos_block_executor::code_cache_global_manager::AptosModuleCacheManager;
use aptos_crypto::HashValue;
use aptos_types::{
    access_path::Path,
    block_executor::{
        config::BlockExecutorConfig, transaction_slice_metadata::TransactionSliceMetadata,
    },
    chain_id::ChainId,
    on_chain_config::{Features, GasScheduleV2, OnChainConfig},
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_slot::StateSlot,
        state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{
        ExecutionStatus, SignedTransaction, TransactionOutput, TransactionPayload,
        TransactionStatus,
    },
    write_set::TransactionWrite,
};
use aptos_vm::aptos_vm::AptosVM;
use move_core_types::{account_address::AccountAddress, language_storage::ModuleId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const TRANSCRIPT_DOMAIN: &str = "ranvier.publication-evidence.transcript.v1";
pub const PARENT_TAG: [u8; 8] = *b"RVAPAR01";
pub const MAX_INPUT_BYTES: usize = 24 * 1024 * 1024;
pub const MAX_PARENT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PARENT_ROWS: usize = 1 << 20;
const PROFILE_BYTES: &[u8] = include_bytes!("../../../proofs/general-move-v3/profile/profile.bcs");
const DIAGNOSTIC_VM_SHA3: &[u8; 32] =
    include_bytes!("../../../qualification/publication-evidence/diagnostic-vm.sha3");
const PROFILE_SHA3: &[u8; 32] =
    include_bytes!("../../../proofs/general-move-v3/profile/profile-sha3.bin");

#[derive(Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

/// Deterministic result. Every digest is plain SHA3-256 over the stated bytes
/// so an independent oracle can recompute it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transcript {
    pub domain: String,
    /// SHA3-256 of the complete replay input.
    pub input_digest: [u8; 32],
    /// SHA3-256 of the canonical parent BCS.
    pub parent_digest: [u8; 32],
    pub profile_sha3: [u8; 32],
    /// Committed pin of the diagnostic VM binary that produced this evidence.
    pub diagnostic_vm_sha3: [u8; 32],
    pub trusted_root: [u8; 32],
    pub trusted_version: u64,
    /// SHA3-256 of the BCS of the verifier config from the pinned spec.
    pub expected_verifier_digest: [u8; 32],
    /// SHA3-256 of the BCS of `aptos_prod_deserializer_config(pinned Features)`.
    pub expected_deserializer_digest: [u8; 32],
    pub attempts: Vec<AttemptRecord>,
    pub final_root: [u8; 32],
    pub final_version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptRecord {
    pub index: u32,
    /// SHA3-256 of the canonical signed transaction BCS.
    pub txn_digest: [u8; 32],
    /// SHA3-256 of `bcs(TransactionOutput)`.
    pub output_digest: [u8; 32],
    pub kept_success: bool,
    pub pre_root: [u8; 32],
    pub pre_version: u64,
    pub post_root: [u8; 32],
    pub post_version: u64,
    pub publication: Option<PublicationRecord>,
    /// Evidence of the isolated warm N+1 comparison. `None` when no scoped
    /// grant was used. Output only; never an input.
    pub scoped_hit: Option<ScopedHit>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedHit {
    /// Evidenced modules the scoped call actually used.
    pub targeted_hits: u32,
}

/// One-use authority for a single scoped comparison. Built only by
/// `Attempt::commit`, from that publishing attempt's own verified changes, and
/// bound to the post-state and the identity the VM staged under. Not `Clone`,
/// not serde; the next attempt takes it whether or not it is eligible.
pub(crate) struct NextViewGrant {
    pub(crate) root: [u8; 32],
    pub(crate) version: u64,
    pub(crate) index: u32,
    pub(crate) verifier_digest: [u8; 32],
    pub(crate) deserializer_digest: [u8; 32],
    pub(crate) modules: Vec<(ModuleId, [u8; 32])>,
}

impl NextViewGrant {
    /// An ordinary top-level entry function call into a granted module.
    pub(crate) fn covers(&self, payload: &TransactionPayload) -> bool {
        matches!(payload, TransactionPayload::EntryFunction(entry)
            if self.modules.iter().any(|(id, _)| id == entry.module()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationRecord {
    /// SHA3-256 of the verifier config BCS the VM reported for this attempt.
    pub verifier_digest: [u8; 32],
    /// SHA3-256 of the deserializer config BCS the VM reported.
    pub deserializer_digest: [u8; 32],
    /// Sorted by module id.
    pub modules: Vec<ModuleRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModuleChange {
    Create,
    Upgrade,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleRecord {
    pub address: [u8; 32],
    pub name: String,
    pub change: ModuleChange,
    /// SHA3-256 of the previous module bytes; absent for a creation.
    pub old_digest: Option<[u8; 32]>,
    /// SHA3-256 of the committed (and staged) module bytes.
    pub new_digest: [u8; 32],
    pub len: u64,
}

fn sha3(bytes: &[u8]) -> [u8; 32] {
    *HashValue::sha3_256_of(bytes).as_ref()
}

fn value<T: Clone>(c: &Calibrated<T>, what: &str) -> Result<T> {
    match c {
        Calibrated::Value(v) => Ok(v.clone()),
        Calibrated::Placeholder => bail!("{what} uncalibrated"),
    }
}

/// Trusted, independently derived expectations for one replay.
struct Expected {
    verifier_config: move_bytecode_verifier::verifier::VerifierConfig,
    verifier: Vec<u8>,
    deserializer: Vec<u8>,
    reserved: Vec<AccountAddress>,
}

impl Expected {
    fn from_spec(spec: &ExecutionSpecV1) -> Result<Self> {
        let verifier_config = spec.v3_verifier_config()?;
        let features: Features = bcs::from_bytes(&value(&spec.features_bcs, "features")?)?;
        let deserializer = bcs::to_bytes(
            &aptos_vm_environment::prod_configs::aptos_prod_deserializer_config(&features),
        )?;
        Ok(Self {
            verifier: bcs::to_bytes(&verifier_config)?,
            verifier_config,
            deserializer,
            reserved: spec
                .reserved_addresses
                .iter()
                .copied()
                .map(AccountAddress::new)
                .collect(),
        })
    }
}

/// What the VM reported for one attempt, taken apart immediately so nothing
/// outlives the attempt.
struct Observed {
    verifier: Vec<u8>,
    deserializer: Vec<u8>,
    modules: BTreeMap<ModuleId, Vec<u8>>,
}

/// Owned full snapshot, as in the cold fixture parent: every key reads at the
/// current version. A failed replay returns an error and drops the session, so
/// no partial state is ever published.
struct Session {
    state: StateSnapshot,
    version: u64,
    root: [u8; 32],
    /// Minted by the latest commit of a publication; taken by the next attempt.
    pending: Option<NextViewGrant>,
}

impl TStateView for Session {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.state.get(key).cloned().map(|v| (self.version, v)),
        ))
    }
}

/// One attempt, bound to the state it executed against. Not `Clone`, fields are
/// private, and `commit` consumes it: the observation cannot be reused for
/// another attempt, state or output.
struct Attempt<'s> {
    session: &'s mut Session,
    index: u32,
    txn_digest: [u8; 32],
    pre_root: [u8; 32],
    pre_version: u64,
    txn: SignedTransaction,
    output: TransactionOutput,
    observed: Option<Observed>,
    grant: Option<NextViewGrant>,
    scoped_hit: Option<ScopedHit>,
}

struct Change {
    id: ModuleId,
    kind: ModuleChange,
    old: Option<[u8; 32]>,
    new: Vec<u8>,
}

/// Module key, or `None` for every other key. BCS decoding is strict, so an
/// access path with trailing bytes does not parse.
fn module_of(key: &StateKey) -> Result<Option<ModuleId>> {
    match key.inner() {
        StateKeyInner::AccessPath(access) => {
            let path: Path = bcs::from_bytes(&access.path).context("invalid access path")?;
            match path {
                Path::Code(id) => {
                    ensure!(
                        access.address == *id.address() && StateKey::module_id(&id) == *key,
                        "inconsistent module key"
                    );
                    Ok(Some(id))
                }
                _ => Ok(None),
            }
        }
        StateKeyInner::TableItem { .. } => Ok(None),
        StateKeyInner::Raw(_) => bail!("raw state key unsupported"),
    }
}

/// Check one committed output against the attempt's observation and the exact
/// pre-state. Pure: the same function serves the unit controls and real flows.
fn validate_commit(
    before: &impl TStateView<Key = StateKey>,
    output: &TransactionOutput,
    observed: Option<&Observed>,
    expected: &Expected,
) -> Result<Vec<Change>> {
    ensure!(
        matches!(output.status(), TransactionStatus::Keep(_)),
        "output is not kept"
    );
    check_user_output(before, output, &expected.reserved)?;
    let mut seen = BTreeSet::new();
    let mut written: BTreeMap<ModuleId, (Option<[u8; 32]>, ModuleChange, Vec<u8>)> =
        BTreeMap::new();
    for (key, op) in output.write_set().write_op_iter() {
        ensure!(seen.insert(key.clone()), "duplicate write key");
        let old = before.get_state_value(key)?;
        ensure!(
            op.is_creation() == old.is_none() && !(op.is_deletion() && old.is_none()),
            "write operation disagrees with state"
        );
        let Some(id) = module_of(key)? else { continue };
        ensure!(!op.is_deletion(), "module deletion");
        let bytes = op.bytes().context("module write without bytes")?.to_vec();
        ensure!(!bytes.is_empty(), "empty module bytes");
        let change = if op.is_creation() {
            ModuleChange::Create
        } else {
            ModuleChange::Upgrade
        };
        let old = old.map(|v| sha3(v.bytes()));
        ensure!(
            written.insert(id, (old, change, bytes)).is_none(),
            "duplicate module write"
        );
    }
    match observed {
        None => ensure!(
            written.is_empty(),
            "module write without staged publication"
        ),
        Some(observed) => {
            ensure!(
                matches!(
                    output.status(),
                    TransactionStatus::Keep(ExecutionStatus::Success)
                ),
                "staged publication in an unsuccessful attempt"
            );
            ensure!(
                observed.verifier == expected.verifier,
                "staging verifier differs from the trusted pin"
            );
            ensure!(
                observed.deserializer == expected.deserializer,
                "staging deserializer differs from the trusted pin"
            );
            ensure!(
                observed.modules.len() == written.len(),
                "staged and committed module counts differ"
            );
            for (id, bytes) in &observed.modules {
                let (_, _, committed) = written.get(id).context("staged module not committed")?;
                ensure!(
                    committed == bytes,
                    "committed bytes differ from staged bytes"
                );
            }
        }
    }
    Ok(written
        .into_iter()
        .map(|(id, (old, kind, new))| Change { id, kind, old, new })
        .collect())
}

impl Session {
    /// The grant is consumed by the very next attempt, eligible or not, so it
    /// can never authorize a later step.
    fn take_grant(&mut self) -> Option<NextViewGrant> {
        self.pending.take()
    }

    fn begin<'s>(
        &'s mut self,
        index: u32,
        raw: &[u8],
        spec: &ExecutionSpecV1,
        expected: &Expected,
    ) -> Result<Attempt<'s>> {
        let grant = self.take_grant();
        let txn: SignedTransaction = bcs::from_bytes(raw).context("invalid signed transaction")?;
        ensure!(
            bcs::to_bytes(&txn)? == raw,
            "noncanonical signed transaction"
        );
        ensure!(
            cost::classify_authenticator_shape(&txn.authenticator()).is_some(),
            "unsupported authenticator"
        );
        spec.check_user_gas_price(txn.gas_unit_price())?;
        let (output, observed) = self.observe(&txn, index, expected)?;
        Ok(Attempt {
            txn_digest: sha3(raw),
            pre_root: self.root,
            pre_version: self.version,
            session: self,
            index,
            txn,
            output,
            observed,
            grant,
            scoped_hit: None,
        })
    }

    /// Fresh cold manager and environment for this attempt only.
    fn observe(
        &self,
        txn: &SignedTransaction,
        index: u32,
        expected: &Expected,
    ) -> Result<(TransactionOutput, Option<Observed>)> {
        let manager =
            AptosModuleCacheManager::new_with_v3_escrow_verifier(expected.verifier_config.clone());
        let mut config = BlockExecutorConfig::new_no_block_limit(1);
        config.local.module_cache_config.prefetch_framework_code = false;
        let guard = manager
            .try_lock(
                self,
                &config.local.module_cache_config,
                TransactionSliceMetadata::unknown(),
            )
            .map_err(|status| anyhow::anyhow!("cold environment: {status:?}"))?;
        let env = guard.environment();
        let vm_config = env.vm_config();
        ensure!(
            bcs::to_bytes(&vm_config.verifier_config)? == expected.verifier
                && *env.verifier_config_bytes() == expected.verifier,
            "effective verifier configuration differs from the trusted pin"
        );
        ensure!(
            bcs::to_bytes(&vm_config.deserializer_config)? == expected.deserializer,
            "effective deserializer configuration differs from the trusted pin"
        );
        let (output, staged) = AptosVM::ranvier_observe_user_transaction(env, self, txn, index)
            .map_err(|status| anyhow::anyhow!("VM: {status:?}"))?;
        let observed = staged.map(|staged| {
            let (verifier, deserializer, modules) = staged.into_parts();
            Observed {
                verifier,
                deserializer,
                modules,
            }
        });
        Ok((output, observed))
    }
}

impl Attempt<'_> {
    fn commit(self, expected: &Expected) -> Result<AttemptRecord> {
        let Attempt {
            session,
            index,
            txn_digest,
            pre_root,
            pre_version,
            txn: _,
            output,
            observed,
            grant: _,
            scoped_hit,
        } = self;
        let changes = validate_commit(&*session, &output, observed.as_ref(), expected)?;
        let kept_success = matches!(
            output.status(),
            TransactionStatus::Keep(ExecutionStatus::Success)
        );
        let output_digest = sha3(&bcs::to_bytes(&output)?);
        let post_version = session
            .version
            .checked_add(1)
            .context("version exhausted")?;
        apply_outputs(&mut session.state, std::slice::from_ref(&output));
        session.version = post_version;
        let post_root = *state_commitment(&session.state)?.as_ref();
        session.root = post_root;
        if let Some(o) = &observed {
            session.pending = Some(NextViewGrant {
                root: post_root,
                version: post_version,
                index,
                verifier_digest: sha3(&o.verifier),
                deserializer_digest: sha3(&o.deserializer),
                modules: changes
                    .iter()
                    .map(|c| (c.id.clone(), sha3(&c.new)))
                    .collect(),
            });
        }
        let publication = observed.map(|observed| PublicationRecord {
            verifier_digest: sha3(&observed.verifier),
            deserializer_digest: sha3(&observed.deserializer),
            modules: changes
                .iter()
                .map(|c| ModuleRecord {
                    address: c.id.address().into_bytes(),
                    name: c.id.name().to_string(),
                    change: c.kind,
                    old_digest: c.old,
                    new_digest: sha3(&c.new),
                    len: c.new.len() as u64,
                })
                .collect(),
        });
        Ok(AttemptRecord {
            index,
            txn_digest,
            output_digest,
            kept_success,
            pre_root,
            pre_version,
            post_root,
            post_version,
            publication,
            scoped_hit,
        })
    }

    /// Run the isolated warm comparison when this attempt holds a grant and is
    /// an ordinary entry-function call into a granted module. An unused grant
    /// is dropped with the attempt. Once eligible, any mismatch fails the replay.
    fn scoped(&mut self, expected: &Expected) -> Result<()> {
        let Some(grant) = self.grant.take() else {
            return Ok(());
        };
        if self.observed.is_some() || !grant.covers(self.txn.payload()) {
            return Ok(());
        }
        let report = crate::warm::scoped_call(
            grant,
            &*self.session,
            self.pre_root,
            self.pre_version,
            &self.txn,
            self.index,
            &self.output,
            &expected.verifier_config,
        )?;
        self.scoped_hit = Some(ScopedHit {
            targeted_hits: report.targeted_hits,
        });
        Ok(())
    }
}

/// The parent must be the pinned profile's state: chain, Features, gas
/// schedule and framework modules.
fn check_profile_state(state: &Session, profile: &TrustedProfile) -> Result<()> {
    let spec = &profile.data().spec;
    let chain = ChainId::fetch_config(state).context("missing chain id")?;
    ensure!(
        chain.id() == value(&spec.chain_id, "chain id")?,
        "chain id mismatch"
    );
    let features = Features::fetch_config(state).context("missing Features")?;
    ensure!(
        bcs::to_bytes(&features)? == value(&spec.features_bcs, "features")?,
        "Features mismatch"
    );
    let gas = state
        .get_state_value(&StateKey::on_chain_config::<GasScheduleV2>()?)?
        .context("missing gas schedule")?;
    ensure!(
        sha3(gas.bytes()) == value(&spec.gas_schedule_hash, "gas hash")?,
        "gas schedule mismatch"
    );
    for pin in &profile.data().framework_modules {
        let module = state
            .get_state_value(&StateKey::module_id(&pin.id))?
            .context("pinned framework module missing")?;
        ensure!(
            sha3(module.bytes()) == pin.sha3_256,
            "framework module hash mismatch"
        );
    }
    Ok(())
}

/// Replay `input` = BCS `(parent_bcs, signed_transactions)` from the pinned
/// parent. `trusted_root` and `trusted_version` must come from a source that is
/// independent of `input`.
pub fn replay(input: &[u8], trusted_root: [u8; 32], trusted_version: u64) -> Result<Vec<u8>> {
    ensure!(input.len() <= MAX_INPUT_BYTES, "oversized input");
    let profile = TrustedProfile::from_bytes_owned(PROFILE_BYTES, PROFILE_SHA3)?;
    let spec = &profile.data().spec;
    ensure!(
        matches!(
            spec.fee_policy,
            Calibrated::Value(FeePolicyV1::TransferToHolder)
        ),
        "unsupported fee policy"
    );
    let expected = Expected::from_spec(spec)?;
    let (parent_bytes, transactions): (Vec<u8>, Vec<Vec<u8>>) = bcs::from_bytes(input)?;
    ensure!(
        bcs::to_bytes(&(&parent_bytes, &transactions))? == input,
        "noncanonical input"
    );
    ensure!(parent_bytes.len() <= MAX_PARENT_BYTES, "oversized parent");
    let max_transactions = profile.data().max_transactions as usize;
    ensure!(
        !transactions.is_empty() && transactions.len() <= max_transactions,
        "invalid transaction count"
    );
    let tx_cap = value(&spec.proving_work.max_tx_bytes, "transaction byte cap")? as usize;
    ensure!(
        transactions
            .iter()
            .all(|t| !t.is_empty() && t.len() <= tx_cap),
        "transaction byte cap"
    );
    let parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        parent.tag == PARENT_TAG && bcs::to_bytes(&parent)? == parent_bytes,
        "noncanonical parent"
    );
    ensure!(
        parent.values.len() <= MAX_PARENT_ROWS && parent.version == trusted_version,
        "parent version differs from the trusted version"
    );
    ensure!(
        trusted_version < u64::MAX - max_transactions as u64,
        "version exhausted"
    );
    let root = *state_commitment(&parent.values)?.as_ref();
    ensure!(
        root == trusted_root,
        "parent root differs from the trusted root"
    );
    let mut session = Session {
        state: parent.values,
        version: parent.version,
        root,
        pending: None,
    };
    check_profile_state(&session, &profile)?;
    let mut attempts = Vec::with_capacity(transactions.len());
    for (index, raw) in transactions.iter().enumerate() {
        let mut attempt = session.begin(index as u32, raw, spec, &expected)?;
        attempt.scoped(&expected)?;
        attempts.push(attempt.commit(&expected)?);
    }
    Ok(bcs::to_bytes(&Transcript {
        domain: TRANSCRIPT_DOMAIN.to_string(),
        input_digest: sha3(input),
        parent_digest: sha3(&parent_bytes),
        profile_sha3: *PROFILE_SHA3,
        diagnostic_vm_sha3: *DIAGNOSTIC_VM_SHA3,
        trusted_root,
        trusted_version,
        expected_verifier_digest: sha3(&expected.verifier),
        expected_deserializer_digest: sha3(&expected.deserializer),
        attempts,
        final_root: session.root,
        final_version: session.version,
    })?)
}

#[cfg(test)]
mod unit_controls {
    //! Unit controls on `validate_commit` with synthetic outputs. These do not
    //! run the VM; real VM flows live in the staged native wrapper tests.
    use super::*;
    use aptos_types::{
        state_store::state_value::StateValue,
        write_set::{WriteOp, WriteSetMut},
    };

    struct View(BTreeMap<StateKey, StateValue>);
    impl TStateView for View {
        type Key = StateKey;
        fn next_version(&self) -> u64 {
            1
        }
        fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
            Ok(StateStorageUsage::Untracked)
        }
        fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
            Ok(StateSlot::from_db_get(
                self.0.get(key).cloned().map(|v| (0, v)),
            ))
        }
    }

    fn expected() -> Expected {
        Expected {
            verifier_config: Default::default(),
            verifier: vec![1],
            deserializer: vec![2],
            reserved: vec![],
        }
    }
    fn id(name: &str) -> ModuleId {
        ModuleId::new(
            AccountAddress::from_hex_literal("0xbeef").unwrap(),
            name.parse().unwrap(),
        )
    }
    fn output(ops: Vec<(StateKey, WriteOp)>) -> TransactionOutput {
        TransactionOutput::new_success_with_write_set(WriteSetMut::new(ops).freeze().unwrap())
    }
    fn create(name: &str, bytes: &[u8]) -> (StateKey, WriteOp) {
        (
            StateKey::module_id(&id(name)),
            WriteOp::legacy_creation(bytes.to_vec().into()),
        )
    }
    fn observed(modules: &[(&str, &[u8])]) -> Observed {
        Observed {
            verifier: vec![1],
            deserializer: vec![2],
            modules: modules.iter().map(|(n, b)| (id(n), b.to_vec())).collect(),
        }
    }
    fn existing(name: &str, bytes: &[u8]) -> View {
        View(
            [(
                StateKey::module_id(&id(name)),
                StateValue::new_legacy(bytes.to_vec().into()),
            )]
            .into(),
        )
    }
    fn empty() -> View {
        View(BTreeMap::new())
    }

    #[test]
    fn matching_create_and_upgrade_pass() {
        let out = output(vec![create("m", b"new")]);
        let changes = validate_commit(
            &empty(),
            &out,
            Some(&observed(&[("m", b"new")])),
            &expected(),
        )
        .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].kind, ModuleChange::Create);
        assert_eq!(changes[0].old, None);
        let up = output(vec![(
            StateKey::module_id(&id("m")),
            WriteOp::legacy_modification(b"v2".to_vec().into()),
        )]);
        let changes = validate_commit(
            &existing("m", b"v1"),
            &up,
            Some(&observed(&[("m", b"v2")])),
            &expected(),
        )
        .unwrap();
        assert_eq!(changes[0].kind, ModuleChange::Upgrade);
        assert_eq!(changes[0].old, Some(sha3(b"v1")));
    }

    fn rejects(view: &View, out: TransactionOutput, obs: Option<Observed>, why: &str) {
        let err = validate_commit(view, &out, obs.as_ref(), &expected()).unwrap_err();
        assert!(
            format!("{err:#}").contains(why),
            "expected {why:?}, got {err:#}"
        );
    }

    #[test]
    fn staged_and_committed_must_be_one_bijection() {
        let o = output(vec![create("m", b"new")]);
        rejects(
            &empty(),
            o.clone(),
            Some(observed(&[("m", b"other")])),
            "differ from staged",
        );
        rejects(
            &empty(),
            o.clone(),
            Some(observed(&[("n", b"new")])),
            "not committed",
        );
        rejects(
            &empty(),
            o.clone(),
            Some(observed(&[("m", b"new"), ("n", b"x")])),
            "counts differ",
        );
        rejects(
            &empty(),
            output(vec![]),
            Some(observed(&[("m", b"new")])),
            "counts differ",
        );
        let two = output(vec![create("m", b"new"), create("n", b"x")]);
        rejects(
            &empty(),
            two,
            Some(observed(&[("m", b"new")])),
            "counts differ",
        );
        rejects(&empty(), o, None, "without staged publication");
    }

    #[test]
    fn identity_must_match_the_pin() {
        let o = output(vec![create("m", b"new")]);
        let mut wrong = observed(&[("m", b"new")]);
        wrong.verifier = vec![9];
        rejects(&empty(), o.clone(), Some(wrong), "verifier");
        let mut wrong = observed(&[("m", b"new")]);
        wrong.deserializer = vec![9];
        rejects(&empty(), o, Some(wrong), "deserializer");
    }

    #[test]
    fn operation_must_agree_with_authenticated_old_state() {
        let o = output(vec![create("m", b"new")]);
        rejects(
            &existing("m", b"old"),
            o,
            Some(observed(&[("m", b"new")])),
            "disagrees",
        );
        let modify = output(vec![(
            StateKey::module_id(&id("m")),
            WriteOp::legacy_modification(b"new".to_vec().into()),
        )]);
        rejects(
            &empty(),
            modify,
            Some(observed(&[("m", b"new")])),
            "disagrees",
        );
    }

    #[test]
    fn deletion_and_noncanonical_keys_are_rejected() {
        let del = output(vec![(
            StateKey::module_id(&id("m")),
            WriteOp::legacy_deletion(),
        )]);
        rejects(
            &existing("m", b"old"),
            del,
            Some(observed(&[])),
            "module deletion",
        );
        let mut path = bcs::to_bytes(&Path::Code(id("m"))).unwrap();
        path.push(0);
        let hidden = StateKey::access_path(aptos_types::access_path::AccessPath::new(
            *id("m").address(),
            path,
        ));
        let o = output(vec![(
            hidden,
            WriteOp::legacy_creation(b"x".to_vec().into()),
        )]);
        rejects(&empty(), o, None, "invalid access path");
        let other = ModuleId::new(
            AccountAddress::from_hex_literal("0xcafe").unwrap(),
            "m".parse().unwrap(),
        );
        let wrong_address = StateKey::access_path(aptos_types::access_path::AccessPath::new(
            AccountAddress::from_hex_literal("0xbeef").unwrap(),
            bcs::to_bytes(&Path::Code(other)).unwrap(),
        ));
        let o = output(vec![(
            wrong_address,
            WriteOp::legacy_creation(b"x".to_vec().into()),
        )]);
        rejects(&empty(), o, None, "module address");
    }

    #[test]
    fn staged_publication_requires_success_and_kept_output() {
        let abort = TransactionOutput::new_empty_discard(
            move_core_types::vm_status::StatusCode::UNKNOWN_STATUS,
        );
        rejects(&empty(), abort, None, "not kept");
    }

    #[test]
    fn reserved_address_publication_is_rejected() {
        let key = StateKey::module_id(&ModuleId::new(AccountAddress::ONE, "m".parse().unwrap()));
        let o = output(vec![(key, WriteOp::legacy_creation(b"x".to_vec().into()))]);
        rejects(&empty(), o, None, "reserved module write");
    }

    fn grant() -> NextViewGrant {
        NextViewGrant {
            root: [1; 32],
            version: 5,
            index: 0,
            verifier_digest: [2; 32],
            deserializer_digest: [3; 32],
            modules: vec![(id("m"), [4; 32])],
        }
    }

    fn entry(module: ModuleId) -> TransactionPayload {
        TransactionPayload::EntryFunction(aptos_types::transaction::EntryFunction::new(
            module,
            "f".parse().unwrap(),
            vec![],
            vec![],
        ))
    }

    #[test]
    fn grant_covers_only_entry_calls_into_its_modules() {
        let g = grant();
        assert!(g.covers(&entry(id("m"))));
        assert!(!g.covers(&entry(id("other"))));
        assert!(!g.covers(&TransactionPayload::Script(
            aptos_types::transaction::Script::new(vec![], vec![], vec![])
        )));
    }

    #[test]
    fn grant_is_consumed_by_the_next_attempt_and_cannot_reach_a_later_one() {
        let mut session = Session {
            state: StateSnapshot::new(),
            version: 5,
            root: [1; 32],
            pending: Some(grant()),
        };
        assert!(session.take_grant().is_some());
        assert!(session.take_grant().is_none());
    }

    #[test]
    fn kept_failure_with_staged_publication_is_rejected() {
        let failed = TransactionOutput::new(
            aptos_types::write_set::WriteSet::default(),
            vec![],
            0,
            TransactionStatus::Keep(ExecutionStatus::OutOfGas),
            aptos_types::transaction::TransactionAuxiliaryData::None,
        );
        rejects(
            &empty(),
            failed,
            Some(observed(&[("m", b"x")])),
            "unsuccessful",
        );
    }
}
