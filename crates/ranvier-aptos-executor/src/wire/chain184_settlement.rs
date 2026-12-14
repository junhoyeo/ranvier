//! Source-only payment-window publication-v2 adapter. Not built or qualified.
use super::*;
use crate::authenticated_state::WitnessState;
use anyhow::Context as _;
use ranvier_core::{
    alpha_effects,
    sha256::Sha256,
    tao_statement::{Statement, TaoBoundary},
};

const INSTANCE: &str = "888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb";
const PUBLIC: &[u8] = b"ranvier/tao-proof/publication/v2\0";
const PUBLICATION: &[u8] = b"ranvier/local-native-inbox-publication/v1\0";

#[derive(serde::Serialize, serde::Deserialize)]
pub struct BoundaryInput {
    pub deposits_count: u64,
    pub deposits_digest: [u8; 32],
    pub deposits_cumulative: u128,
    pub supply: u128,
    pub issued_withdrawals: u128,
    pub issued_deposit_refunds: u128,
    pub fee_account_transferred: u128,
    pub escrow_deposited: u128,
    pub escrow_refunded: u128,
}
impl From<BoundaryInput> for TaoBoundary {
    fn from(b: BoundaryInput) -> Self {
        Self {
            deposits_count: b.deposits_count,
            deposits_digest: b.deposits_digest,
            deposits_cumulative: b.deposits_cumulative,
            supply: b.supply,
            issued_withdrawals: b.issued_withdrawals,
            issued_deposit_refunds: b.issued_deposit_refunds,
            fee_account_transferred: b.fee_account_transferred,
            escrow_deposited: b.escrow_deposited,
            escrow_refunded: b.escrow_refunded,
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Publication {
    pub chain_id: [u8; 32],
    pub inbox: [u8; 20],
    pub ordered_inputs: [u8; 32],
    pub input_count: u64,
    pub predecessor: [u8; 32],
    pub epoch: u64,
    pub mode: u8,
    pub visible_count: u64,
    pub eligible_count: u64,
    pub height: [u8; 32],
    pub timestamp: [u8; 32],
    pub cutoff: [u8; 32],
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Context {
    pub vkey: [u8; 32],
    pub predecessor: [u8; 32],
    pub height: u64,
    pub epoch: u64,
    pub mode: u8,
    pub pre_root: [u8; 32],
    pub pre_version: u64,
    pub old: BoundaryInput,
    pub publication: Publication,
}
fn digest32(s: &str) -> Result<[u8; 32]> {
    Ok(*HashValue::from_hex(s)?.as_ref())
}
pub(crate) fn publication_id(p: &Publication, instance: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PUBLICATION);
    h.update(&p.chain_id);
    h.update(&p.inbox);
    h.update(instance);
    h.update(&p.ordered_inputs);
    h.update(&p.input_count.to_be_bytes());
    h.update(&p.predecessor);
    h.update(&p.epoch.to_be_bytes());
    h.update(&[p.mode]);
    h.update(&p.visible_count.to_be_bytes());
    h.update(&p.eligible_count.to_be_bytes());
    h.update(&p.height);
    h.update(&p.timestamp);
    h.update(&p.cutoff);
    h.finish()
}
/// The verifier contract authenticates context and publication; this function
/// binds them to the authenticated sparse execution, not to caller output bytes.
pub fn execute(witness_bytes: &[u8], envelope: &[u8], c: Context) -> Result<Vec<u8>> {
    let root = HashValue::from_slice(c.pre_root)?;
    let witness = WitnessState::new(root, c.pre_version, witness_bytes)?;
    execute_on_witness(&witness, envelope, c)
}

/// Derive the same statement using a tracked witness for local capture.
/// This does not authenticate the context or turn the local root into an accepted head.
pub fn execute_on_witness(witness: &WitnessState, envelope: &[u8], c: Context) -> Result<Vec<u8>> {
    let instance = digest32(INSTANCE)?;
    let root = HashValue::from_slice(c.pre_root)?;
    ensure!(
        witness.root() == root && witness.version() == c.pre_version,
        "witness context mismatch"
    );
    let ordered = HashValue::sha3_256_of(envelope);
    let signed = super::chain184_envelope::open_payment_sparse(witness, envelope, ordered)?;
    // Solidity publication timestamp is uint256 seconds; signed Aptos expiry
    // is u64 seconds and the authenticated Move clock is u64 microseconds.
    let stamp = &c.publication.timestamp;
    ensure!(
        stamp[..24].iter().all(|b| *b == 0),
        "publication timestamp exceeds expiry range"
    );
    let publication_seconds = u64::from_be_bytes(stamp[24..].try_into()?);
    let clock = CurrentTimeMicroseconds::fetch_config(&witness).context("missing parent clock")?;
    ensure!(
        u128::from(clock.microseconds) <= u128::from(publication_seconds) * 1_000_000,
        "parent clock after publication"
    );
    let txns: Vec<SignedTransaction> = bcs::from_bytes(&signed)?;
    ensure!(
        txns.iter()
            .all(|tx| tx.expiration_timestamp_secs() > publication_seconds),
        "transaction expired at publication"
    );
    let projection = super::chain184_sparse_qualification::derive_on_witness(witness, &signed)?;
    let t = &projection.transition;
    ensure!(
        t.capability_expirations.len() == txns.len()
            && t.capability_expirations
                .iter()
                .all(|expiry| *expiry >= publication_seconds),
        "capability expired at publication"
    );
    let p = &c.publication;
    let old: TaoBoundary = c.old.into();
    ensure!(
        p.ordered_inputs == *ordered.as_ref()
            && p.input_count == 2
            && p.predecessor == c.predecessor
            && p.epoch == c.epoch
            && p.mode == c.mode
            && c.mode == 0,
        "publication mismatch"
    );
    ensure!(
        old.deposits_count == projection.consumed_next_index
            && old.deposits_digest.as_slice() == projection.consumed_prefix_digest.as_slice()
            && old.deposits_cumulative == projection.consumed_cumulative_rao,
        "cursor mismatch"
    );
    let before = t
        .tao_supply
        .first()
        .context("missing supply")?
        .total
        .context("unknown pre supply")?;
    let after = t
        .tao_supply
        .last()
        .context("missing supply")?
        .total
        .context("unknown post supply")?;
    ensure!(
        old.supply == before
            && before == after
            && t.parent_root == root
            && old.escrow_refunded <= old.escrow_deposited,
        "parent boundary mismatch"
    );
    ensure!(
        projection.new_withdrawal_obligations == 0 && projection.new_withdrawal_rao == 0,
        "unsupported outbox"
    );
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&t.outputs_bcs)?;
    let kept = u64::try_from(
        outputs
            .iter()
            .filter(|o| matches!(o.status(), TransactionStatus::Keep(_)))
            .count(),
    )?;
    ensure!(
        kept == 2 && c.pre_version.checked_add(kept) == Some(t.final_version),
        "version mismatch"
    );
    let mut new = old;
    new.supply = after;
    new.fee_account_transferred = old
        .fee_account_transferred
        .checked_add(projection.holding_inflow_rao)
        .context("fee overflow")?;
    let holding_before = *t
        .holding_balances
        .first()
        .context("missing holding balance")?;
    let holding_after = *t
        .holding_balances
        .last()
        .context("missing holding balance")?;
    ensure!(
        u128::from(
            holding_after
                .checked_sub(holding_before)
                .context("holding decreased")?
        ) == projection.holding_inflow_rao,
        "holding inflow mismatch"
    );
    // This fee policy treats storage principal as non-refundable; escrow is unchanged.
    let pre_root = *t.parent_root.as_ref();
    let post_root = *t.final_root.as_ref();
    let outputs_digest = *projection.native_outputs_sha3.as_ref();
    let batch_digest = *ordered.as_ref();
    let alpha = alpha_effects::digest(
        &instance,
        c.epoch,
        c.height,
        &batch_digest,
        &outputs_digest,
        &pre_root,
        &post_root,
        &t.alpha_effects,
    );
    let mut statement = Statement {
        instance,
        vkey: c.vkey,
        proof_system: ranvier_core::tao_statement::sp1_groth16_v61(),
        execution_spec: digest32(super::chain184_envelope::EXECUTION_SPEC)?,
        fee_policy: digest32(super::chain184_envelope::FEE_POLICY)?,
        predecessor: c.predecessor,
        height: c.height,
        epoch: c.epoch,
        mode: c.mode,
        input_count: 2,
        kept_count: kept,
        ordered_inputs: batch_digest,
        outputs: outputs_digest,
        tao_effects: [0; 32],
        alpha_effects: alpha,
        pre_state_root: pre_root,
        pre_version: c.pre_version,
        post_state_root: post_root,
        post_version: t.final_version,
        old,
        new,
        outbox_count: 0,
        outbox_root: [0; 32],
    };
    statement.tao_effects = statement.tao_effects_digest();
    let mut public = PUBLIC.to_vec();
    public.extend_from_slice(&publication_id(p, &instance));
    public.extend_from_slice(&statement.bytes());
    Ok(public)
}
