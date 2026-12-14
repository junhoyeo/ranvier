//! Canonical public values for the TAO payment proof, and the admission checks
//! that bind them to independently trusted records.
//!
//! This module fixes bytes only. It has no proof authority: nothing here
//! accepts a transition, mints, or pays. The settlement verifier authenticates
//! the pinned program identity, both deposit prefixes, the complete VM
//! transition and the derived obligation leaves; claim inclusion and
//! single-use intent IDs are consumed atomically with payout on L1.
//!
//! Amounts are rao. All integers are unsigned, big endian, fixed width. There is
//! no ABI padding, no length prefix, and no text hex inside a preimage.

use crate::sha256::{sha256, Sha256};

pub type Digest = [u8; 32];

pub const STATEMENT_DOMAIN: &[u8] = b"ranvier/tao-proof/statement/v1\0";
pub const LEAF_DOMAIN: &[u8] = b"ranvier/tao-obligation/leaf/v1\0";
pub const NODE_DOMAIN: &[u8] = b"ranvier/tao-obligation/node/v1\0";
pub const WITHDRAWAL_INTENT_DOMAIN: &[u8] = b"ranvier/tao-intent/withdrawal/v1\0";
pub const DEPOSIT_REFUND_INTENT_DOMAIN: &[u8] = b"ranvier/tao-intent/deposit-refund/v1\0";
pub const TAO_EFFECTS_DOMAIN: &[u8] = b"ranvier/tao-proof/tao-effects/v1\0";

/// The root of an empty outbox. The genesis boundary and any zero-output
/// transition carry exactly this value.
pub const EMPTY_OUTBOX_ROOT: Digest = [0; 32];

/// Digest of the pinned proof-system tag `ranvier/proof-system/sp1-groth16/v6.0.0`.
/// The settlement contract pins the same value; a proof produced by any other
/// system cannot produce a matching statement.
pub fn sp1_groth16_v6() -> Digest {
    sha256(b"ranvier/proof-system/sp1-groth16/v6.0.0\0")
}

/// SP1 Groth16 v6.1 identity used by NativePublicationSettlement.
pub const SP1_GROTH16_V61_TAG: &[u8] = b"ranvier/proof-system/sp1-groth16/v6.1.0\0";
pub fn sp1_groth16_v61() -> Digest {
    sha256(SP1_GROTH16_V61_TAG)
}

/// Reserve accounting boundary. The deposit prefix is the prefix of deposits
/// **actually consumed** by the accepted history: `deposits_count` consumed
/// deposits, `deposits_digest` their prefix digest, and
/// `deposits_cumulative` the rao those deposits carried, which is exactly the
/// consumed amount. It is not the visible queue tail. `supply` is the
/// authoritative full TaoCoin supply observed by the VM at this boundary: the
/// sum of the Coin branch and the fungible-asset branch from a complete
/// readback, never one branch, a fixture balance, or a subset. The fee and
/// escrow fields are cumulative inflow/outflow counters, not liquid balances:
/// `fee_account_transferred` is total rao transferred into the fee account
/// inside represented supply (never a burn), `escrow_deposited` is total rao
/// moved into refundable escrow, `escrow_refunded` is total rao refunded out
/// of it, and liquid escrow is the difference. Issued counters are cumulative
/// obligations, checked separately from new issuance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaoBoundary {
    pub deposits_count: u64,
    pub deposits_digest: Digest,
    pub deposits_cumulative: u128,
    pub supply: u128,
    pub issued_withdrawals: u128,
    pub issued_deposit_refunds: u128,
    pub fee_account_transferred: u128,
    pub escrow_deposited: u128,
    pub escrow_refunded: u128,
}

impl TaoBoundary {
    fn append_hash(&self, h: &mut Sha256) {
        h.update(&self.deposits_count.to_be_bytes());
        h.update(&self.deposits_digest);
        h.update(&self.deposits_cumulative.to_be_bytes());
        h.update(&self.supply.to_be_bytes());
        h.update(&self.issued_withdrawals.to_be_bytes());
        h.update(&self.issued_deposit_refunds.to_be_bytes());
        h.update(&self.fee_account_transferred.to_be_bytes());
        h.update(&self.escrow_deposited.to_be_bytes());
        h.update(&self.escrow_refunded.to_be_bytes());
    }

    pub(crate) fn append(&self, out: &mut Vec<u8>) {
        out.extend(self.deposits_count.to_be_bytes());
        out.extend(self.deposits_digest);
        out.extend(self.deposits_cumulative.to_be_bytes());
        out.extend(self.supply.to_be_bytes());
        out.extend(self.issued_withdrawals.to_be_bytes());
        out.extend(self.issued_deposit_refunds.to_be_bytes());
        out.extend(self.fee_account_transferred.to_be_bytes());
        out.extend(self.escrow_deposited.to_be_bytes());
        out.extend(self.escrow_refunded.to_be_bytes());
    }

    /// The boundary the L1 contract tracks for an accepted head. The old
    /// boundary of an admissible statement must equal this exactly.
    pub fn is_genesis(&self) -> bool {
        *self == Self::default()
    }
}

/// Canonical proof public values. The pinned guest must derive, not echo, every
/// commitment field: the state roots and versions from authenticated parent
/// state and executed writes, `ordered_inputs` from the exact batch envelope it
/// consumed, `outputs` from the complete output BCS, and both effect digests
/// from the effects it actually produced.
///
/// Digest definitions (frozen):
/// - `ordered_inputs` = SHA3-256 of the canonical BCS batch envelope the guest
///   consumed, exactly the native `batch_digest`: BCS of
///   `{ tag, execution spec identity, chain id, parent version, parent root,
///   transactions: Vec<Vec<u8>> }` with each transaction in canonical BCS.
/// - `outputs` = SHA3-256 of `bcs::to_bytes(Vec<TransactionOutput>)`, exactly
///   the native `outputs_digest`, including statuses, gas, writes and events.
/// - state roots are the 32 decoded bytes of the Aptos state commitment, never
///   their hex text.
/// - `post_version` = `pre_version + kept_count` (checked add) where kept means
///   `TransactionStatus::Keep`; discards and retries do not advance version.
/// - `execution_spec` and `fee_policy` are the pinned instance identities for
///   the execution spec and fee policy; a proof under any other identity
///   cannot be admitted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Statement {
    pub instance: Digest,
    pub vkey: Digest,
    pub proof_system: Digest,
    pub execution_spec: Digest,
    pub fee_policy: Digest,
    pub predecessor: Digest,
    pub height: u64,
    pub epoch: u64,
    pub mode: u8,
    pub input_count: u64,
    pub kept_count: u64,
    pub ordered_inputs: Digest,
    pub outputs: Digest,
    pub tao_effects: Digest,
    pub alpha_effects: Digest,
    pub pre_state_root: Digest,
    pub pre_version: u64,
    pub post_state_root: Digest,
    pub post_version: u64,
    pub old: TaoBoundary,
    pub new: TaoBoundary,
    pub outbox_count: u64,
    pub outbox_root: Digest,
}

impl Statement {
    /// The exact statement bytes (808). These are the proof public values: the
    /// pinned verifier must accept a proof over exactly these bytes.
    pub fn bytes(&self) -> Vec<u8> {
        // 31 domain bytes, six digests, five scalars, four digests, two
        // root/version pairs, two 152-byte boundaries, outbox count and root.
        let mut out = Vec::with_capacity(808);
        out.extend(STATEMENT_DOMAIN);
        out.extend(self.instance);
        out.extend(self.vkey);
        out.extend(self.proof_system);
        out.extend(self.execution_spec);
        out.extend(self.fee_policy);
        out.extend(self.predecessor);
        out.extend(self.height.to_be_bytes());
        out.extend(self.epoch.to_be_bytes());
        out.push(self.mode);
        out.extend(self.input_count.to_be_bytes());
        out.extend(self.kept_count.to_be_bytes());
        out.extend(self.ordered_inputs);
        out.extend(self.outputs);
        out.extend(self.tao_effects);
        out.extend(self.alpha_effects);
        out.extend(self.pre_state_root);
        out.extend(self.pre_version.to_be_bytes());
        out.extend(self.post_state_root);
        out.extend(self.post_version.to_be_bytes());
        self.old.append(&mut out);
        self.new.append(&mut out);
        out.extend(self.outbox_count.to_be_bytes());
        out.extend(self.outbox_root);
        out
    }

    /// The statement digest. It is the accepted head ID carried by the next
    /// statement's `predecessor` and stored by the settlement contract.
    pub fn digest(&self) -> Digest {
        sha256(&self.bytes())
    }

    /// The Tao effect commitment, reconstructible by anyone from the canonical
    /// fields of this statement: it binds the exact boundary transition and the
    /// exact outbox the guest claims. The guest must derive it from the effects
    /// it produced; the settlement verifier recomputes it and requires equality,
    /// so a guest that mis-derives its own effects cannot match.
    pub fn tao_effects_digest(&self) -> Digest {
        let mut h = Sha256::new();
        h.update(TAO_EFFECTS_DOMAIN);
        h.update(&self.instance);
        h.update(&self.epoch.to_be_bytes());
        h.update(&self.height.to_be_bytes());
        self.old.append_hash(&mut h);
        self.new.append_hash(&mut h);
        h.update(&self.outbox_count.to_be_bytes());
        h.update(&self.outbox_root);
        h.finish()
    }
}

/// Proposed local publication v2 identity. U256 fields are 32-byte big-endian
/// values and the address is exactly 20 bytes. This does not authenticate a
/// publication or make the existing guest emit v2 public values.
#[derive(Clone, Copy, Debug)]
pub struct LocalPublication {
    pub chain_id: Digest,
    pub vault: [u8; 20],
    pub instance: Digest,
    pub ordered_inputs: Digest,
    pub input_count: u64,
    pub predecessor: Digest,
    pub epoch: u64,
    pub mode: u8,
    pub visible_count: u64,
    pub height: Digest,
    pub timestamp: Digest,
    pub cutoff: Digest,
}

impl LocalPublication {
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = b"ranvier/local-publication/v2\0".to_vec();
        out.extend(self.chain_id);
        out.extend(self.vault);
        out.extend(self.instance);
        out.extend(self.ordered_inputs);
        out.extend(self.input_count.to_be_bytes());
        out.extend(self.predecessor);
        out.extend(self.epoch.to_be_bytes());
        out.push(self.mode);
        out.extend(self.visible_count.to_be_bytes());
        out.extend(self.height);
        out.extend(self.timestamp);
        out.extend(self.cutoff);
        out
    }
    pub fn id(&self) -> Digest {
        sha256(&self.bytes())
    }
}

/// Proposed v2 guest output; the v1 codec and its domain stay unchanged.
pub fn publication_public_values(id: &Digest, statement: &Statement) -> Vec<u8> {
    let mut out = b"ranvier/tao-proof/publication/v2\0".to_vec();
    out.extend(id);
    out.extend(statement.bytes());
    out
}

/// A single TAO obligation leaf. `beneficiary` is the native 32-byte refund or
/// withdrawal identity recorded by the deposit; it is never caller chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Withdrawal = 0,
    DepositRefund = 1,
}

/// Hash the decoded fields of the qualified `WithdrawalRequested` event. Integer
/// fields in this preimage are big endian, not the event's raw Move BCS bytes.
pub fn withdrawal_request_digest(
    sender: &Digest,
    nonce: u64,
    amount: u64,
    beneficiary: &Digest,
) -> Digest {
    let mut h = Sha256::new();
    h.update(b"ranvier/tao-withdrawal/request/v1\0");
    h.update(sender);
    h.update(&nonce.to_be_bytes());
    h.update(&amount.to_be_bytes());
    h.update(beneficiary);
    h.finish()
}

/// Intent for a proven withdrawal: binds the instance and the canonical digest
/// of the verified withdrawal request in the guest's own disjoint domain. The
/// guest derives `request` from the executed withdrawal, never from a caller.
pub fn withdrawal_intent(instance: &Digest, request: &Digest) -> Digest {
    let mut h = Sha256::new();
    h.update(WITHDRAWAL_INTENT_DOMAIN);
    h.update(instance);
    h.update(request);
    h.finish()
}

/// Intent for a deposit refund: binds the instance and the exact deposit index
/// whose consumed principal is being returned. One deposit index yields exactly
/// one refund intent for the instance, across all heights and kinds.
pub fn deposit_refund_intent(instance: &Digest, deposit_index: u64) -> Digest {
    let mut h = Sha256::new();
    h.update(DEPOSIT_REFUND_INTENT_DOMAIN);
    h.update(instance);
    h.update(&deposit_index.to_be_bytes());
    h.finish()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Obligation {
    pub instance: Digest,
    pub epoch: u64,
    pub height: u64,
    pub index: u64,
    pub intent: Digest,
    pub kind: Kind,
    pub amount: u64,
    pub beneficiary: Digest,
}

impl Obligation {
    /// `None` for a leaf no outbox may contain: zero amount, unknown kind, or a
    /// missing beneficiary.
    pub fn bytes(&self) -> Option<Vec<u8>> {
        if self.amount == 0 || self.beneficiary == [0; 32] {
            return None;
        }
        // 31 domain bytes + 129 field bytes.
        let mut out = Vec::with_capacity(160);
        out.extend(LEAF_DOMAIN);
        out.extend(self.instance);
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.height.to_be_bytes());
        out.extend(self.index.to_be_bytes());
        out.extend(self.intent);
        out.push(self.kind as u8);
        out.extend(self.amount.to_be_bytes());
        out.extend(self.beneficiary);
        Some(out)
    }

    fn digest(&self) -> Option<Digest> {
        self.bytes().map(|b| sha256(&b))
    }
}

fn node(left: &Digest, right: &Digest) -> Digest {
    let mut h = Sha256::new();
    h.update(NODE_DOMAIN);
    h.update(left);
    h.update(right);
    h.finish()
}

/// Ordered binary outbox root. Leaf `i` is the obligation at zero-based outbox
/// index `i`. Each internal level pairs adjacent nodes left to right; an odd
/// trailing node is promoted unchanged, never duplicated. The leaf itself binds
/// its own index, so a leaf cannot be replayed at another position.
/// The empty outbox has exactly `EMPTY_OUTBOX_ROOT`.
pub fn outbox_root(leaves: &[Obligation]) -> Option<Digest> {
    if leaves.is_empty() {
        return Some(EMPTY_OUTBOX_ROOT);
    }
    let mut level: Vec<Digest> = Vec::with_capacity(leaves.len());
    for leaf in leaves {
        level.push(leaf.digest()?);
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i + 1 < level.len() {
            next.push(node(&level[i], &level[i + 1]));
            i += 2;
        }
        if i < level.len() {
            next.push(level[i]);
        }
        level = next;
    }
    Some(level[0])
}

/// Inclusion witness for one obligation leaf. `siblings` carries, bottom-up,
/// only the sibling digests that exist on the leaf's path; a promoted level has
/// no sibling. Level membership is derived from `count`, so a witness cannot
/// claim a different tree shape.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inclusion {
    pub count: u64,
    pub index: u64,
    pub siblings: Vec<Digest>,
}

/// Verify one leaf against an outbox root. `count` must be the outbox count of
/// the accepted statement that produced `root`. Fail-closed on every
/// inconsistency: wrong tree shape, wrong index, wrong leaf, or wrong siblings.
pub fn verify_inclusion(root: &Digest, count: u64, leaf: &Obligation, proof: &Inclusion) -> bool {
    if count == 0 || leaf.index >= count || proof.count != count || proof.index != leaf.index {
        return false;
    }
    let Some(mut current) = leaf.digest() else {
        return false;
    };
    let mut position = leaf.index;
    let mut level_len = count;
    let mut used = 0usize;
    while level_len > 1 {
        if position % 2 == 1 {
            let Some(&sibling) = proof.siblings.get(used) else {
                return false;
            };
            current = node(&sibling, &current);
            used += 1;
        } else if position + 1 < level_len {
            let Some(&sibling) = proof.siblings.get(used) else {
                return false;
            };
            current = node(&current, &sibling);
            used += 1;
        }
        position /= 2;
        level_len = level_len.div_ceil(2);
    }
    used == proof.siblings.len() && current == *root
}

/// Produce the inclusion witness for a leaf known to be in the outbox.
pub fn inclusion_for(leaves: &[Obligation], index: u64) -> Option<Inclusion> {
    if leaves.is_empty() || index >= leaves.len() as u64 {
        return None;
    }
    let mut level: Vec<Digest> = Vec::with_capacity(leaves.len());
    for leaf in leaves {
        level.push(leaf.digest()?);
    }
    let mut siblings = Vec::new();
    let mut position = index;
    while level.len() > 1 {
        if position % 2 == 1 {
            siblings.push(level[(position - 1) as usize]);
        } else if position + 1 < level.len() as u64 {
            siblings.push(level[(position + 1) as usize]);
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i + 1 < level.len() {
            next.push(node(&level[i], &level[i + 1]));
            i += 2;
        }
        if i < level.len() {
            next.push(level[i]);
        }
        level = next;
        position /= 2;
    }
    Some(Inclusion {
        count: leaves.len() as u64,
        index,
        siblings,
    })
}

/// The independently trusted state the settlement contract tracks: the accepted
/// statement digest, height, epoch, the exact boundary, and the canonical VM
/// state root and ledger version that the next statement must extend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptedHead {
    pub height: u64,
    pub digest: Digest,
    pub epoch: u64,
    pub boundary: TaoBoundary,
    pub state_root: Digest,
    pub version: u64,
}

impl AcceptedHead {
    /// The genesis head: height zero, no predecessor, empty outbox digest, and
    /// a zero boundary. The funded instance pins its own trusted genesis state
    /// root and version when it constructs the wiring; the model here starts
    /// from zero for the value-free fixtures.
    pub fn genesis() -> Self {
        Self {
            height: 0,
            digest: EMPTY_OUTBOX_ROOT,
            epoch: 0,
            boundary: TaoBoundary::default(),
            state_root: Digest::default(),
            version: 0,
        }
    }

    /// Genesis head for modeling an instance whose test genesis already
    /// supplies TaoCoin (the test genesis holds 1.1B raw across the Coin and
    /// fungible-asset branches). Modeling only: the funded settlement wiring
    /// requires a zero genesis boundary and never accepts a nonzero one.
    pub fn genesis_with_supply(genesis_supply: u128) -> Self {
        Self {
            boundary: TaoBoundary {
                supply: genesis_supply,
                ..TaoBoundary::default()
            },
            ..Self::genesis()
        }
    }
}

/// The historical deposit record the L1 returns for a prefix count. It is read
/// from the deposit contract's own storage; a caller never supplies authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepositRecord {
    pub count: u64,
    pub digest: Digest,
    pub cumulative_rao: u128,
}

/// Admission checks for a candidate statement, mirroring the fail-closed
/// Solidity wiring. Every check is necessary, not sufficient: only the pinned
/// verifier's acceptance of a proof over exactly `Statement::bytes()` makes a
/// transition accepted. Unit tests of this function authorize nothing.
///
/// The pinned identities (`instance`, `vkey`, `proof_system`, `execution_spec`,
/// `fee_policy`) come from the receiving deployment, never from a witness. The
/// guest commits them as public inputs from authenticated instance
/// configuration; a statement echoing different values is rejected here.
pub struct Admission<'a> {
    pub instance: &'a Digest,
    pub vkey: &'a Digest,
    pub proof_system: &'a Digest,
    pub execution_spec: &'a Digest,
    pub fee_policy: &'a Digest,
    pub head: &'a AcceptedHead,
    /// Historical record at `old.deposits_count`; `None` if the L1 has none.
    pub old_deposit_record: Option<DepositRecord>,
    /// Historical record at `new.deposits_count`; `None` if the L1 has none.
    pub new_deposit_record: Option<DepositRecord>,
}

impl Admission<'_> {
    /// The successor head on success. Checked, overflow-free, fail-closed.
    pub fn check(&self, statement: &Statement) -> Option<AcceptedHead> {
        if statement.instance != *self.instance
            || statement.vkey != *self.vkey
            || statement.proof_system != *self.proof_system
            || statement.execution_spec != *self.execution_spec
            || statement.fee_policy != *self.fee_policy
            || statement.mode > 1
            || statement.epoch < self.head.epoch
            || statement.height != self.head.height.checked_add(1)?
            || statement.predecessor != self.head.digest
            || statement.old != self.head.boundary
            // Continuity of the canonical VM state chain, including the first
            // transition, which extends the pinned genesis root and version.
            || statement.pre_state_root != self.head.state_root
            || statement.pre_version != self.head.version
            || statement.kept_count > statement.input_count
            // Version advances exactly by the kept transactions: discards and
            // retries do not commit a ledger version.
            || statement.post_version != statement.pre_version.checked_add(statement.kept_count)?
            || statement.tao_effects != statement.tao_effects_digest()
        {
            return None;
        }
        let old_record = self.old_deposit_record?;
        let new_record = self.new_deposit_record?;
        let check_record = |record: &DepositRecord, boundary: &TaoBoundary| {
            record.count == boundary.deposits_count
                && record.digest == boundary.deposits_digest
                && record.cumulative_rao == boundary.deposits_cumulative
        };
        if !check_record(&old_record, &statement.old) || !check_record(&new_record, &statement.new)
        {
            return None;
        }
        let new = &statement.new;
        let old = &statement.old;
        if new.deposits_count < old.deposits_count
            || new.deposits_cumulative < old.deposits_cumulative
            || new.issued_withdrawals < old.issued_withdrawals
            || new.issued_deposit_refunds < old.issued_deposit_refunds
            || new.fee_account_transferred < old.fee_account_transferred
            || new.escrow_deposited < old.escrow_deposited
            || new.escrow_refunded < old.escrow_refunded
            || new.escrow_refunded > new.escrow_deposited
            || old.escrow_refunded > old.escrow_deposited
        {
            return None;
        }
        // Conservation, mirroring `tao_reserves::apply_transition`: the newly
        // consumed rao splits exactly into minted supply and refund obligations,
        // and proven withdrawals leave supply.
        let consumed = new
            .deposits_cumulative
            .checked_sub(old.deposits_cumulative)?;
        let refunds = new
            .issued_deposit_refunds
            .checked_sub(old.issued_deposit_refunds)?;
        let withdrawals = new.issued_withdrawals.checked_sub(old.issued_withdrawals)?;
        let minted = consumed.checked_sub(refunds)?;
        let supply = old.supply.checked_add(minted)?.checked_sub(withdrawals)?;
        if supply != new.supply {
            return None;
        }
        if statement.outbox_count == 0 && statement.outbox_root != EMPTY_OUTBOX_ROOT {
            return None;
        }
        if statement.outbox_count > 0 && statement.outbox_root == EMPTY_OUTBOX_ROOT {
            return None;
        }
        Some(AcceptedHead {
            height: statement.height,
            digest: statement.digest(),
            epoch: statement.epoch,
            boundary: *new,
            state_root: statement.post_state_root,
            version: statement.post_version,
        })
    }
}
