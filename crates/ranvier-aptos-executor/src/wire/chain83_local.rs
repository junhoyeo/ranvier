//! Offline-only chain-83 local signed-user batch envelope. Not an admitted
//! ledger, a funded profile, a proof key, or any settlement authority.
//!
//! This is the chain-83 counterpart of the RVRBAT01 test-Tao frame: the same
//! canonical BCS layout as the native batch (tag, build identity, chain,
//! parent version, parent root, ordered canonical signed transactions) under a
//! distinct qualification tag, so the #123 statement's `ordered_inputs` digest
//! can be derived for the measured chain-83 windows. Nothing here executes
//! transactions, authenticates a post-state, mints identity, or admits a batch
//! into any generic ledger path: `wire::execute` and the node backend keep
//! rejecting this tag, and chain-79 RVRBAT01 inputs stay untouched.
//!
//! Scope and state classification, frozen:
//! - chain: 83, the local combined TaoCoin chain of the #137 measured manifest.
//! - profile: restricted local-only diagnostic. The corpus assets are unbacked
//!   test values. This is not funded activation, and no payout, verifier key,
//!   or L1 authority is claimed or derived here.
//! - before state: the envelope's parent root and version, plus this spec. The
//!   spec is recomputed from the actual parent state (framework and module
//!   bytecode, gas schedule, features) and must equal the frozen identity
//!   below; a witness cannot select its own execution spec or fee policy.
//! - after state: never claimed by this envelope. Post-state root, version and
//!   outputs are execution-derived facts that live outside these bytes.
//! - qualified inputs: the two measured signed-user windows of the recorded
//!   corpus (v7->v9 payment, v9->v10 withdrawal). The semantics of arbitrary
//!   other signed inputs are not qualified, which is exactly why this profile
//!   stays a restricted diagnostic instead of a funded execution policy.
//!
//! Digest definitions (frozen, all SHA3-256, hex inputs are 64 lowercase hex
//! characters and integers are BCS little-endian):
//! - `gas_preimage_sha3` / `features_preimage_sha3`: SHA3-256 of the raw BCS
//!   on-chain config values found in the parent state.
//! - `fee_policy_id` = SHA3-256 of `"ranvier/chain83-local/fee-policy/v1\0"
//!   || bcs((fee policy label, gas preimage sha3, features preimage sha3))`.
//! - `module_bytecode_digest` = SHA3-256 of `"ranvier/chain83-local/modules/v1\0"
//!   || bcs(BTreeMap<ModuleId, SHA3-256(module bytecode)>)` over every module
//!   stored in the parent state, framework and published code alike.
//! - `execution_spec_id` = SHA3-256 of `"ranvier/chain83-local/execution-spec/v1\0"
//!   || bcs((schema version, Aptos pin, chain id, scope, strict zero genesis
//!   root, framework digest, module bytecode digest, fee policy id))`.
//! - `ordered_inputs` for a window = SHA3-256 of the full canonical envelope
//!   bytes, exactly the native `batch_digest` semantics of issue #123.
//!
//! The strict zero genesis root, the Aptos pin, the scope, the schema version
//! and the fee policy label are qualification constants with recorded
//! provenance; every other input is recomputed from actual parent state.
use super::*;
use anyhow::{ensure, Context, Result};
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{Features, GasScheduleV2},
    state_store::state_key::StateKey,
    transaction::SignedTransaction,
};
use std::collections::BTreeMap;

/// The local combined TaoCoin chain of the #137 measured manifest.
pub const CHAIN83_LOCAL_CHAIN_ID: u8 = 83;
/// Envelope qualification tag; deliberately distinct from every other batch tag.
pub const CHAIN83_LOCAL_BATCH_V1: [u8; 8] = *b"RVQBAT01";
/// Restricted local-only diagnostic scope; never a funded activation scope.
pub const CHAIN83_LOCAL_SCOPE: &str = "local-only-diagnostic";
/// Version of this qualification schema.
pub const CHAIN83_LOCAL_SCHEMA_VERSION: u32 = 1;
/// Measured fee policy: charges transfer into the fee holding store and
/// storage refunds are zero in every qualified window output.
pub const CHAIN83_LOCAL_FEE_POLICY: &str = "ranvier/chain83-local/fee/v1/holding-store-zero-refund";
/// Strict zero-supply genesis state root of the measured manifest (#137): all
/// three native supply views `Some(0)`. Ancestry pin, not state re-derivable.
pub const CHAIN83_LOCAL_GENESIS_ROOT: &str =
    "16e2eb2733faf566a735bb0bb3be14b15cb749a24e9877008bde1919d44b9da2";
/// Framework digest recomputed from every qualified window parent (the #137
/// pinned combined framework).
pub const CHAIN83_LOCAL_FRAMEWORK_DIGEST: &str =
    "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf";
/// Module bytecode digest recomputed from every qualified window parent.
pub const CHAIN83_LOCAL_MODULE_BYTECODE_DIGEST: &str =
    "60e21b193bc4df2b91137043ce292420637fe8b4e38435c43e1e4bb812e0956a";
/// SHA3-256 of the raw GasScheduleV2 BCS in every qualified window parent.
pub const CHAIN83_LOCAL_GAS_PREIMAGE_SHA3: &str =
    "55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc";
/// SHA3-256 of the raw Features BCS in every qualified window parent.
pub const CHAIN83_LOCAL_FEATURES_PREIMAGE_SHA3: &str =
    "6dfb77183d283a1bec48419a2b2b32a0d53678204e2a2ce400a1b0302aea935e";
/// Frozen execution-spec identity of the measured corpus (see module docs).
pub const CHAIN83_LOCAL_EXECUTION_SPEC_ID: &str =
    "db55ac6c83770408454d6d5f23ad4f2523db1d834194ef2adda3c1c0818d8efb";
/// Frozen fee-policy identity of the measured corpus (see module docs).
pub const CHAIN83_LOCAL_FEE_POLICY_ID: &str =
    "e263283b25dd6fd19082cd785e4afa1209c4aefa171fcb415aa95d5e0797cae2";

fn hash(tag: &[u8], bytes: &[u8]) -> String {
    let mut message = tag.to_vec();
    message.push(0);
    message.extend_from_slice(bytes);
    format!("{:x}", HashValue::sha3_256_of(&message))
}

/// The restricted chain-83 local profile, recomputed from actual parent state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain83LocalSpec {
    pub schema_version: u32,
    pub chain_id: u8,
    pub scope: &'static str,
    pub aptos_pin: &'static str,
    pub genesis_root: &'static str,
    pub framework_digest: String,
    pub module_bytecode_digest: String,
    pub gas_preimage_sha3: String,
    pub features_preimage_sha3: String,
    pub fee_policy_id: String,
    pub execution_spec_id: String,
    pub asset_status: &'static str,
}

impl Chain83LocalSpec {
    /// Distinct ledger namespace; never reused by a funded deployment.
    pub fn qualification_domain(&self) -> String {
        format!(
            "ranvier/chain83-local/v{}/{}",
            self.schema_version, self.execution_spec_id
        )
    }
}

/// Digest over every module bytecode stored in the parent state: the framework
/// at the reserved addresses plus all published code, with per-module SHA3-256.
pub fn module_bytecode_digest(state: &StateSnapshot) -> Result<String> {
    let mut modules = BTreeMap::new();
    for (key, value) in state {
        if let aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(path) =
            key.inner()
        {
            if let Some(id) = path.try_get_module_id() {
                modules.insert(id, HashValue::sha3_256_of(value.bytes()));
            }
        }
    }
    ensure!(!modules.is_empty(), "empty chain83 module set");
    Ok(hash(
        b"ranvier/chain83-local/modules/v1",
        &bcs::to_bytes(&modules)?,
    ))
}

/// Recompute the restricted chain-83 local profile from actual parent state and
/// require it to equal the frozen measured identity. Wrong chain, framework,
/// module bytecode, gas schedule or features all fail here, so no witness can
/// substitute unqualified code or fees and no self-selected identity passes.
pub fn chain83_local_spec(state: &StateSnapshot) -> Result<Chain83LocalSpec> {
    let get = |key: &StateKey| -> Result<&[u8]> {
        state
            .get(key)
            .map(|v| v.bytes().as_ref())
            .context("required chain83 local state absent")
    };
    let cid: u8 = bcs::from_bytes(get(&StateKey::on_chain_config::<ChainId>()?)?)?;
    ensure!(
        cid == CHAIN83_LOCAL_CHAIN_ID,
        "wrong chain83 local chain id: {cid}"
    );
    let framework_digest = crate::profile::framework_digest(state)?;
    let module_bytecode_digest = module_bytecode_digest(state)?;
    let gas_preimage_sha3 = format!(
        "{:x}",
        HashValue::sha3_256_of(get(&StateKey::on_chain_config::<GasScheduleV2>()?,)?)
    );
    let features_preimage_sha3 = format!(
        "{:x}",
        HashValue::sha3_256_of(get(&StateKey::on_chain_config::<Features>()?,)?)
    );
    ensure!(
        framework_digest == CHAIN83_LOCAL_FRAMEWORK_DIGEST,
        "unqualified chain83 local framework: {framework_digest}"
    );
    ensure!(
        module_bytecode_digest == CHAIN83_LOCAL_MODULE_BYTECODE_DIGEST,
        "unqualified chain83 local module bytecode: {module_bytecode_digest}"
    );
    ensure!(
        gas_preimage_sha3 == CHAIN83_LOCAL_GAS_PREIMAGE_SHA3,
        "unqualified chain83 local gas preimage: {gas_preimage_sha3}"
    );
    ensure!(
        features_preimage_sha3 == CHAIN83_LOCAL_FEATURES_PREIMAGE_SHA3,
        "unqualified chain83 local features preimage: {features_preimage_sha3}"
    );
    let fee_policy_id = hash(
        b"ranvier/chain83-local/fee-policy/v1",
        &bcs::to_bytes(&(
            CHAIN83_LOCAL_FEE_POLICY,
            gas_preimage_sha3.as_str(),
            features_preimage_sha3.as_str(),
        ))?,
    );
    let execution_spec_id = hash(
        b"ranvier/chain83-local/execution-spec/v1",
        &bcs::to_bytes(&(
            CHAIN83_LOCAL_SCHEMA_VERSION,
            APTOS_PIN,
            CHAIN83_LOCAL_CHAIN_ID,
            CHAIN83_LOCAL_SCOPE,
            CHAIN83_LOCAL_GENESIS_ROOT,
            framework_digest.as_str(),
            module_bytecode_digest.as_str(),
            fee_policy_id.as_str(),
        ))?,
    );
    ensure!(
        fee_policy_id == CHAIN83_LOCAL_FEE_POLICY_ID,
        "unqualified chain83 local fee policy: {fee_policy_id}"
    );
    ensure!(
        execution_spec_id == CHAIN83_LOCAL_EXECUTION_SPEC_ID,
        "unqualified chain83 local execution spec: {execution_spec_id}"
    );
    Ok(Chain83LocalSpec {
        schema_version: CHAIN83_LOCAL_SCHEMA_VERSION,
        chain_id: CHAIN83_LOCAL_CHAIN_ID,
        scope: CHAIN83_LOCAL_SCOPE,
        aptos_pin: APTOS_PIN,
        genesis_root: CHAIN83_LOCAL_GENESIS_ROOT,
        framework_digest,
        module_bytecode_digest,
        gas_preimage_sha3,
        features_preimage_sha3,
        fee_policy_id,
        execution_spec_id,
        asset_status: "local-only; unbacked; not redeemable",
    })
}

/// Discriminator for callers that must never confuse this with other tags.
pub fn is_chain83_local_batch(bytes: &[u8]) -> bool {
    bytes.starts_with(&CHAIN83_LOCAL_BATCH_V1)
}

/// Encode a canonical chain-83 local envelope. Same BCS layout as every other
/// native batch; the identity is the recomputed qualification, not a choice.
pub fn encode_chain83_local_batch(
    spec: &Chain83LocalSpec,
    parent_version: u64,
    parent_root: HashValue,
    txns: &[SignedTransaction],
) -> Result<Vec<u8>> {
    encode(
        CHAIN83_LOCAL_BATCH_V1,
        &spec.execution_spec_id,
        parent_version,
        parent_root,
        CHAIN83_LOCAL_CHAIN_ID,
        txns,
    )
}

/// External commitments the verifier must hold from trusted records. Matching
/// them is binding, not authentication of their provenance. The spec identity
/// and chain are additionally pinned to this module's frozen values, so a
/// witness cannot substitute its own.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct LocalBatchAnchor {
    pub execution_spec_id: String,
    pub chain_id: u8,
    pub parent_version: u64,
    pub parent_root: [u8; 32],
    pub input_count: u64,
    pub ordered_inputs: [u8; 32],
}

/// A validated envelope. Carries the immutable ordered signed inputs and the
/// before-state pins; it does not execute anything or establish a post-state.
pub struct VerifiedLocalBatch {
    batch: Batch,
    digest: HashValue,
}
impl VerifiedLocalBatch {
    pub fn parent_root(&self) -> HashValue {
        self.batch.parent_root
    }
    pub fn parent_version(&self) -> u64 {
        self.batch.parent_version
    }
    pub fn chain_id(&self) -> u8 {
        self.batch.chain_id
    }
    pub fn digest(&self) -> HashValue {
        self.digest
    }
    pub fn transactions(&self) -> &[Vec<u8>] {
        &self.batch.transactions
    }
    /// Canonical `bcs(Vec<SignedTransaction>)` exactly as the native execution
    /// adapters consume it, rebuilt from the validated envelope.
    pub fn signed_batch_bcs(&self) -> Result<Vec<SignedTransaction>> {
        decode_signed_transactions(&self.batch)
    }
}

fn decode_signed_transactions(batch: &Batch) -> Result<Vec<SignedTransaction>> {
    batch
        .transactions
        .iter()
        .enumerate()
        .map(|(i, bytes)| -> Result<SignedTransaction> {
            let tx: SignedTransaction = bcs::from_bytes(bytes)
                .with_context(|| format!("transaction {i}: invalid signed Aptos BCS"))?;
            ensure!(
                tx.chain_id().id() == batch.chain_id,
                "transaction {i}: chain id mismatch"
            );
            ensure!(
                &bcs::to_bytes(&tx)? == bytes,
                "transaction {i}: noncanonical signed bytes"
            );
            Ok(tx)
        })
        .collect()
}

/// Validate the envelope against caller-held anchors plus this module's frozen
/// qualification. Canonical bytes, pinned tag, chain, identity, count and full
/// digest must all match. Signature verification itself belongs to execution.
pub fn verify_chain83_local_batch(
    bytes: &[u8],
    anchor: &LocalBatchAnchor,
) -> Result<VerifiedLocalBatch> {
    ensure!(
        bytes.starts_with(&CHAIN83_LOCAL_BATCH_V1),
        "not a chain83 local batch"
    );
    let batch: Batch = bcs::from_bytes(bytes).context("invalid chain83 local batch BCS")?;
    ensure!(
        bcs::to_bytes(&batch)? == bytes,
        "noncanonical chain83 local batch"
    );
    ensure!(
        batch.build_identity == CHAIN83_LOCAL_EXECUTION_SPEC_ID
            && anchor.execution_spec_id == CHAIN83_LOCAL_EXECUTION_SPEC_ID,
        "chain83 local execution spec mismatch"
    );
    ensure!(
        batch.chain_id == CHAIN83_LOCAL_CHAIN_ID,
        "wrong chain83 local chain id"
    );
    ensure!(
        anchor.chain_id == CHAIN83_LOCAL_CHAIN_ID,
        "wrong anchor chain id"
    );
    ensure!(
        batch.parent_version != u64::MAX && batch.parent_version == anchor.parent_version,
        "chain83 local parent version mismatch"
    );
    ensure!(
        *batch.parent_root.as_ref() == anchor.parent_root,
        "chain83 local parent root mismatch"
    );
    let count = u64::try_from(batch.transactions.len()).context("batch count overflow")?;
    ensure!(
        count == anchor.input_count,
        "chain83 local input count mismatch"
    );
    let digest = HashValue::sha3_256_of(bytes);
    ensure!(
        *digest.as_ref() == anchor.ordered_inputs,
        "chain83 local ordered input digest mismatch"
    );
    decode_signed_transactions(&batch)?;
    Ok(VerifiedLocalBatch { batch, digest })
}

/// Full offline validation against the actual parent state: canonical parent,
/// recomputed spec equal to the frozen identity (framework, modules, gas,
/// features, chain), envelope bound to that exact root and version, canonical
/// transactions on chain 83. Returns the validated envelope with its digest,
/// which is the `ordered_inputs` value for the #123 statement.
pub fn verify_chain83_local(parent_bytes: &[u8], batch_bytes: &[u8]) -> Result<VerifiedLocalBatch> {
    ensure!(
        parent_bytes.starts_with(&PARENT_V1),
        "not a native Aptos parent v1"
    );
    let parent: Parent = bcs::from_bytes(parent_bytes).context("invalid Aptos snapshot BCS")?;
    ensure!(
        bcs::to_bytes(&parent)? == parent_bytes,
        "noncanonical Aptos snapshot bytes"
    );
    ensure!(parent.version < u64::MAX, "parent version exhausted");
    let root = state_commitment(&parent.values)?;
    let spec = chain83_local_spec(&parent.values)?;
    ensure!(
        batch_bytes.starts_with(&CHAIN83_LOCAL_BATCH_V1),
        "not a chain83 local batch"
    );
    let batch: Batch = bcs::from_bytes(batch_bytes).context("invalid chain83 local batch BCS")?;
    ensure!(
        bcs::to_bytes(&batch)? == batch_bytes,
        "noncanonical chain83 local batch"
    );
    ensure!(
        batch.build_identity == spec.execution_spec_id,
        "chain83 local batch/parent execution spec mismatch"
    );
    ensure!(
        batch.chain_id == CHAIN83_LOCAL_CHAIN_ID,
        "wrong chain83 local chain id"
    );
    ensure!(
        parent.version == batch.parent_version && root == batch.parent_root,
        "chain83 local batch/parent identity mismatch"
    );
    decode_signed_transactions(&batch)?;
    let digest = HashValue::sha3_256_of(batch_bytes);
    Ok(VerifiedLocalBatch { batch, digest })
}
