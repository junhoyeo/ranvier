// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signed exit-recipient registration, change and isolation on the real v3
//! candidate genesis (root `cbc24b90…`), and how the two payout paths read it.
//!
//! Inputs (required; a missing one fails the test): `RANVIER_V3_PARENT` is the
//! generated genesis `parent.bcs` and `RANVIER_V3_PROFILE` its `profile.bcs`.
//! Deterministic public test keys sign every transaction.
//!
//! Provenance of what is checked:
//! - Every batch goes through `Chain::step`: full-view execution over the complete
//!   parent, then sparse replay from openings exported over that same parent. The
//!   outputs are compared and the post root is recomputed.
//! - The fixture rows are fresh openings (`sparse_openings::export`) over the
//!   committed full snapshot at each named point, accepted by `WitnessState`. They
//!   are not the guest's witness.
//! - Six labelled batches are executed again (full view and sparse) on their
//!   pre-state to write the guest `request.bcs` and 906 public bytes; those bytes
//!   must equal the committed step's. Only these six have an RV64 comparison.
//! - The named points (`funded`, `frozen`, `changed`) are snapshots of this local
//!   run. No vault accepts, freezes or pays them, and no proof exists for them.
//!
//! What is real: the pinned genesis, profile, framework, `0xa11ce::exit_recipient`
//! module, Move VM, signed transactions, guest transition logic and Aptos proofs.
//! What is not established: any SP1 proof, finality, L1 payout or deployment.
//!
//! `RANVIER_EXIT_FIXTURE_OUT` (a new file path) writes the L1 exit witnesses that
//! `contracts/v3-settlement/test/ExitRecipientNativeV3.t.sol` consumes.
//! `RANVIER_EXIT_FIXTURE_CHECK` (an existing file path) requires the run to
//! reproduce that file byte for byte. `RANVIER_EXIT_CAPTURE_DIR` (a new
//! directory) receives the six guest requests and their public values.
mod common;

use anyhow::{anyhow, bail, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{AccountResource, FungibleStoreResource, ObjectGroupResource},
    contract_event::ContractEvent,
    proof::SparseMerkleProof,
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_value::StateValue,
        table::TableHandle,
        TStateView,
    },
    transaction::{
        ExecutionStatus, SignedTransaction, TransactionOutput, TransactionPayload,
        TransactionStatus,
    },
    write_set::TransactionWrite,
};
use bytes::Bytes;
use common::*;
use move_core_types::{
    account_address::AccountAddress,
    language_storage::{ModuleId, TypeTag},
    move_resource::MoveStructType,
    vm_status::{AbortLocation, StatusCode},
};
use ranvier_aptos_executor::{
    authenticated_state::{WitnessRow, WitnessState},
    sparse_openings::{self, CaptureLimits, RecordingView},
    state_commitment,
    wire::{
        v3_accounting, v3_fees,
        v3_general::{self, ContextV3, Envelope, Execution, Request},
    },
    AptosExecutor, ExecutionSettings,
};
use ranvier_core::{
    tao_statement::{outbox_root, withdrawal_intent, withdrawal_request_digest, Kind},
    v3_transition::Transition,
    Mode,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

const GENESIS_ROOT: &str = "cbc24b9062540a17021e7d186acdf86ef3197b8669f950b57294f9022eb474e9";
const GENESIS_PARENT_SHA3: &str =
    "0e668f8b7fd8b16d758665d4185722ca5333c271bd69ca554d2a0bfcd64a8d95";
const PROFILE_MANIFEST: &str =
    include_str!("../../../proofs/general-move-v3/profile/manifest.json");
const PROFILE_SHA3: &[u8] =
    include_bytes!("../../../proofs/general-move-v3/profile/profile-sha3.bin");
/// The committed exit policy beside the profile. The test requires it to equal
/// the exit spec inside the SHA3-pinned profile, then exports it for the Forge test.
const EXIT_POLICY: &[u8] =
    include_bytes!("../../../proofs/general-move-v3/profile/exit-policy.bcs");

const MODULE: &str = "0xa11ce::exit_recipient";
const RESOURCE: &str = "0xa11ce::exit_recipient::ExitRecipient";
const E_INVALID_L1_LENGTH: u64 = 1;
const E_ZERO_L1: u64 = 2;
const WITHDRAW_MODULE: &str = "0x1::tao_withdraw";
const E_BENEFICIARY: u64 = 3;

const FUND: u64 = 1_000_000_000;
const MAX_GAS: u64 = 200_000;
const WITHDRAWN: u64 = 100_000;

/// A 32-byte value whose bytes all differ, so a shift, an offset or a byte-order
/// error in a consumer changes it instead of reproducing it.
const fn ramp(seed: u8) -> [u8; 32] {
    let mut v = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        v[i] = seed.wrapping_add((i as u8).wrapping_mul(7));
        i += 1;
    }
    v
}

// AccountId32 values: none equals another and none is the zero sentinel. Bob's is
// the smallest valid recipient (31 zero bytes, then 1).
const ALICE_FIRST: [u8; 32] = ramp(0x11);
const ALICE_SECOND: [u8; 32] = ramp(0x22);
const BOB_SMALLEST: [u8; 32] = {
    let mut v = [0u8; 32];
    v[31] = 1;
    v
};
const CAROL_LATE: [u8; 32] = ramp(0x33);
const PAYOUT_ALICE: [u8; 32] = ramp(0xa1);
const PAYOUT_CAROL: [u8; 32] = ramp(0xc1);

/// Mirror of `0xa11ce::exit_recipient::ExitRecipient`.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ExitRecipient {
    l1: Vec<u8>,
}

/// Mirror of the `0x1::tao_withdraw::WithdrawalRequested` module event.
#[derive(Debug, Serialize, Deserialize)]
struct WithdrawalRequested {
    sender: AccountAddress,
    nonce: u64,
    amount: u64,
    beneficiary: Vec<u8>,
}

fn hx(bytes: &[u8]) -> String {
    format!("0x{}", ranvier_core::sha256::hex(bytes))
}

fn module_id(name: &str) -> Result<ModuleId> {
    Ok(name.parse()?)
}

fn recipient_key(owner: &AccountAddress) -> Result<StateKey> {
    StateKey::resource(owner, &RESOURCE.parse()?)
}

fn register(l1: &[u8]) -> Result<TransactionPayload> {
    entry(
        MODULE,
        "set_exit_recipient",
        vec![bcs::to_bytes(&l1.to_vec())?],
    )
}

fn withdraw(nonce: u64, amount: u64, beneficiary: &[u8]) -> Result<TransactionPayload> {
    entry(
        WITHDRAW_MODULE,
        "withdraw",
        vec![
            bcs::to_bytes(&nonce)?,
            bcs::to_bytes(&amount)?,
            bcs::to_bytes(&beneficiary.to_vec())?,
        ],
    )
}

/// The recipient a verifier derives from authenticated state: the canonical
/// 32-byte, non-zero `ExitRecipient` value of `owner`, or `None` when the
/// resource is absent. A view that does not contain the key is an error, so
/// absence is never inferred from a missing opening.
fn registered(
    view: &impl TStateView<Key = StateKey>,
    owner: &AccountAddress,
) -> Result<Option<[u8; 32]>> {
    let Some(value) = view.get_state_value(&recipient_key(owner)?)? else {
        return Ok(None);
    };
    let resource: ExitRecipient = bcs::from_bytes(value.bytes())?;
    ensure!(
        bcs::to_bytes(&resource)? == value.bytes().to_vec(),
        "noncanonical ExitRecipient"
    );
    let l1: [u8; 32] = resource
        .l1
        .try_into()
        .map_err(|_| anyhow!("recipient is not 32 bytes"))?;
    ensure!(l1 != [0; 32], "zero recipient");
    Ok(Some(l1))
}

/// Primary FungibleStore balance. The v3 profile never creates a legacy
/// `CoinStore<TaoCoin>`; the exit resolver adds it when present.
fn balance(view: &impl TStateView<Key = StateKey>, owner: AccountAddress) -> Result<u64> {
    let store = create_derived_object_address(owner, AccountAddress::TEN);
    let key = StateKey::resource_group(&store, &ObjectGroupResource::struct_tag());
    let Some(value) = view.get_state_value(&key)? else {
        return Ok(0);
    };
    let group: ObjectGroupResource = bcs::from_bytes(value.bytes())?;
    let store: FungibleStoreResource = bcs::from_bytes(
        group
            .group
            .get(&FungibleStoreResource::struct_tag())
            .context("primary store missing")?,
    )?;
    Ok(store.balance)
}

fn move_abort(output: &TransactionOutput) -> Option<(ModuleId, u64)> {
    match output.status() {
        TransactionStatus::Keep(ExecutionStatus::MoveAbort {
            location: AbortLocation::Module(module),
            code,
            ..
        }) => Some((module.clone(), *code)),
        _ => None,
    }
}

fn written(output: &TransactionOutput) -> BTreeSet<StateKey> {
    output
        .write_set()
        .write_op_iter()
        .map(|(key, _)| key.clone())
        .collect()
}

/// Accounts whose `ExitRecipient` slot the output writes.
fn recipient_writes(output: &TransactionOutput) -> Vec<AccountAddress> {
    let module = "exit_recipient";
    output
        .write_set()
        .write_op_iter()
        .filter_map(|(key, _)| match key.inner() {
            StateKeyInner::AccessPath(path) => path
                .get_struct_tag()
                .filter(|tag| {
                    tag.address == AccountAddress::from_hex_literal("0xa11ce").unwrap()
                        && tag.module.as_str() == module
                })
                .map(|_| path.address),
            _ => None,
        })
        .collect()
}

/// Everything a kept transaction by `sender` may write when it changes no user
/// state: the sender account, the fee escrow, the holder and the sender's store.
fn fee_writes(sender: AccountAddress) -> Result<BTreeSet<StateKey>> {
    let holder: AccountAddress = v3_accounting::HOLDER.parse()?;
    let group = |owner| {
        StateKey::resource_group(
            &create_derived_object_address(owner, AccountAddress::TEN),
            &ObjectGroupResource::struct_tag(),
        )
    };
    Ok(BTreeSet::from([
        StateKey::resource_typed::<AccountResource>(&sender)?,
        StateKey::resource(
            &AccountAddress::ONE,
            &"0x1::transaction_fee::StorageEscrow".parse()?,
        )?,
        StateKey::resource_group(&holder, &ObjectGroupResource::struct_tag()),
        group(sender),
    ]))
}

struct Rig {
    chain: Chain,
    price: u64,
    next: BTreeMap<AccountAddress, u64>,
    /// The previous kept transition, from which the next batch's context follows.
    last: Transition,
    /// A new directory that receives the guest `Request` of each labelled batch.
    capture: Option<PathBuf>,
}

impl Rig {
    fn tx(&mut self, who: &Actor, payload: TransactionPayload) -> Result<SignedTransaction> {
        let sequence = self.next.entry(who.address).or_insert(0);
        let gas = Gas {
            price: self.price,
            max: MAX_GAS,
        };
        let signed = sign(who, *sequence, payload, &gas, None)?;
        *sequence += 1;
        Ok(signed)
    }

    /// Write the exact guest input of the next batch: the request an RV64 guest
    /// runs and the public values the native path commits for it. The batch is
    /// not committed here.
    fn capture_request(&self, label: &str, txs: &[&SignedTransaction]) -> Result<()> {
        let Some(dir) = &self.capture else {
            return Ok(());
        };
        let l = &self.last;
        let root = state_commitment(&self.chain.parent.values)?;
        let context = ContextV3 {
            chain_id: l.chain_id,
            vault: l.vault,
            queue: l.queue,
            instance: l.instance,
            predecessor: *HashValue::sha3_256_of(&l.bytes()).as_ref(),
            height: l.height + 1,
            epoch: l.epoch,
            anchor_block: l.anchor_block,
            forced_from: l.forced_to,
            forced_start_accumulator: l.forced_acc_to,
            pre_root: *root.as_ref(),
            pre_version: self.chain.parent.version,
            old_boundary: self.chain.boundary.clone(),
        };
        ensure!(
            context.pre_root == l.post_root && context.pre_version == l.post_version,
            "context does not continue the previous transition"
        );
        let envelope = bcs::to_bytes(&users(txs)?)?;
        let recording = RecordingView::new(&self.chain.parent);
        let native =
            v3_general::execute_on_state(&recording, &context, &envelope, 0, &self.chain.profile)?;
        let witness = sparse_openings::export(
            &self.chain.parent.values,
            root,
            recording.accessed_keys()?,
            &native.outputs,
            CaptureLimits {
                max_rows: 4096,
                max_bytes: 2_097_152,
            },
        )?;
        let request = Request {
            context,
            witness_bcs: witness,
            envelope_bcs: envelope,
        };
        let sparse = v3_general::execute(&request, &self.chain.profile)?;
        ensure!(
            sparse.outputs == native.outputs,
            "sparse and full outputs differ"
        );
        let out = dir.join(label);
        fs::create_dir(&out)?;
        fs::write(out.join("request.bcs"), bcs::to_bytes(&request)?)?;
        fs::write(out.join("public-values.bin"), sparse.transition.bytes())?;
        Ok(())
    }

    /// Like `advance`, after recording the batch's guest request when capturing.
    fn advance_captured(&mut self, label: &str, txs: &[&SignedTransaction]) -> Result<Execution> {
        self.capture_request(label, txs)
            .with_context(|| format!("capture of batch {label}"))?;
        let execution = self
            .advance(txs)
            .with_context(|| format!("batch {label}"))?;
        if let Some(dir) = &self.capture {
            ensure!(
                fs::read(dir.join(label).join("public-values.bin"))?
                    == execution.transition.bytes(),
                "the captured public values differ from the committed transition"
            );
        }
        Ok(execution)
    }

    /// Run one batch through the production path and check the transition
    /// against the committed parent: start, end, version arithmetic.
    fn advance(&mut self, txs: &[&SignedTransaction]) -> Result<Execution> {
        let before_root = state_commitment(&self.chain.parent.values)?;
        let before_version = self.chain.parent.version;
        let execution = self.chain.step(&users(txs)?)?;
        let after_root = state_commitment(&self.chain.parent.values)?;
        self.last = execution.transition.clone();
        let t = &execution.transition;
        ensure!(
            HashValue::new(t.pre_root) == before_root && t.pre_version == before_version,
            "transition does not start at the committed parent"
        );
        ensure!(
            HashValue::new(t.post_root) == after_root,
            "transition does not end at the committed state"
        );
        ensure!(
            execution.outputs.len() == txs.len()
                && t.post_version == before_version + txs.len() as u64
                && self.chain.parent.version == t.post_version,
            "version does not advance by one per kept transaction"
        );
        Ok(execution)
    }
}

/// A committed state with the root and version a verifier would pin.
struct Snap {
    name: &'static str,
    root: HashValue,
    version: u64,
    supply: u128,
    holding: u64,
    parent: Parent,
}

impl Snap {
    fn take(name: &'static str, chain: &Chain) -> Result<Self> {
        let accounting = v3_accounting::read(&chain.parent)?;
        Ok(Self {
            name,
            root: state_commitment(&chain.parent.values)?,
            version: chain.parent.version,
            supply: accounting.supply,
            holding: accounting.holding,
            parent: chain.parent.clone(),
        })
    }
}

/// In this fixture every rao of supply is in one of the listed participants'
/// primary stores or in the fee holder, which no exit claim reaches. This is a
/// property of these states, not a bound for other states: the vault bounds
/// claims with per-account nullifiers and a paid counter.
fn check_conservation(snap: &Snap, participants: &[&Actor]) -> Result<()> {
    let mut total = u128::from(snap.holding);
    for who in participants {
        total += u128::from(balance(&snap.parent, who.address)?);
    }
    ensure!(
        total == snap.supply,
        "{}: balances {total} differ from supply {}",
        snap.name,
        snap.supply
    );
    Ok(())
}

/// Authenticated openings of `keys` under the snapshot's root, accepted by the
/// same `WitnessState` the guest uses for its parent state.
struct Opening {
    bytes: Vec<u8>,
    rows: Vec<WitnessRow>,
    witness: WitnessState,
}

fn open(snap: &Snap, keys: &[StateKey]) -> Result<Opening> {
    let bytes = sparse_openings::export(
        &snap.parent.values,
        snap.root,
        keys.iter().cloned().collect(),
        &[],
        CaptureLimits {
            max_rows: 64,
            max_bytes: 1 << 20,
        },
    )?;
    let rows: Vec<WitnessRow> = bcs::from_bytes(&bytes)?;
    ensure!(bcs::to_bytes(&rows)? == bytes, "noncanonical opening");
    let witness = WitnessState::new(snap.root, snap.version, &bytes)?;
    Ok(Opening {
        bytes,
        rows,
        witness,
    })
}

fn reject_rows(snap: &Snap, rows: &[WitnessRow]) -> Result<String> {
    match WitnessState::new(snap.root, snap.version, &bcs::to_bytes(rows)?) {
        Ok(_) => bail!("tampered rows were accepted at {}", snap.name),
        Err(error) => Ok(format!("{error:#}")),
    }
}

/// The six rows the L1 resolver opens, in its order, plus the physical keys.
struct ExitKeys {
    legacy: StateKey,
    conversion: StateKey,
    pairing: StateKey,
    primary: StateKey,
    metadata: StateKey,
    recipient: StateKey,
}

impl ExitKeys {
    fn new(parent: &Parent, owner: &AccountAddress) -> Result<Self> {
        let conversion = StateKey::resource(
            &AccountAddress::ONE,
            &"0x1::coin::CoinConversionMap".parse()?,
        )?;
        let handle: TableHandle = bcs::from_bytes(
            parent
                .get_state_value(&conversion)?
                .context("missing conversion map")?
                .bytes(),
        )?;
        let mut type_info = bcs::to_bytes(&AccountAddress::ONE)?;
        type_info.extend(bcs::to_bytes(&b"tao_coin".to_vec())?);
        type_info.extend(bcs::to_bytes(&b"TaoCoin".to_vec())?);
        let group = ObjectGroupResource::struct_tag();
        Ok(Self {
            legacy: StateKey::resource(
                owner,
                &"0x1::coin::CoinStore<0x1::tao_coin::TaoCoin>".parse()?,
            )?,
            conversion,
            pairing: StateKey::table_item(&handle, &type_info),
            primary: StateKey::resource_group(
                &create_derived_object_address(*owner, AccountAddress::TEN),
                &group,
            ),
            metadata: StateKey::resource_group(&AccountAddress::TEN, &group),
            recipient: recipient_key(owner)?,
        })
    }

    fn all(&self) -> Vec<StateKey> {
        vec![
            self.legacy.clone(),
            self.conversion.clone(),
            self.pairing.clone(),
            self.primary.clone(),
            self.metadata.clone(),
            self.recipient.clone(),
        ]
    }
}

fn row_json(opening: &Opening, key: &StateKey) -> Result<Value> {
    let row = opening
        .rows
        .iter()
        .find(|row| &row.key == key)
        .context("row missing from the opening")?;
    let proof = SparseMerkleProof::from(row.proof.clone());
    let (leaf_key, leaf_value) = proof
        .leaf()
        .map_or((HashValue::zero(), HashValue::zero()), |leaf| {
            (*leaf.key(), *leaf.value_hash())
        });
    let persisted = match &row.value {
        Some(value) => bcs::to_bytes(value)?,
        None => Vec::new(),
    };
    Ok(json!({
        "exists": row.value.is_some(),
        "physical_key": hx(key.encoded()),
        "proof": {
            "hasLeaf": proof.leaf().is_some(),
            "leafKey": hx(leaf_key.as_ref()),
            "leafValueHash": hx(leaf_value.as_ref()),
            "siblings": proof.siblings().iter().map(|h| hx(h.as_ref())).collect::<Vec<_>>(),
        },
        "value": hx(&persisted),
    }))
}

/// One L1 exit claim: the account's six rows under one committed root, with the
/// recipient and amount derived in Rust from the same authenticated rows.
fn claim_json(snap: &Snap, owner: AccountAddress, expected: Option<[u8; 32]>) -> Result<Value> {
    let keys = ExitKeys::new(&snap.parent, &owner)?;
    let opening = open(snap, &keys.all())?;
    ensure!(
        registered(&opening.witness, &owner)? == expected,
        "authenticated recipient differs from the expectation"
    );
    let amount = balance(&opening.witness, owner)?;
    ensure!(
        amount == balance(&snap.parent, owner)? && amount == fa_balance(&snap.parent, owner)?,
        "authenticated balance differs from the full state"
    );
    Ok(json!({
        "account": hx(owner.as_ref()),
        "expect": {
            "amount": amount,
            "recipient": expected.map(|l1| hx(&l1)),
            "registered": expected.is_some(),
        },
        "point": snap.name,
        "rows": {
            "conversion": row_json(&opening, &keys.conversion)?,
            "legacy": row_json(&opening, &keys.legacy)?,
            "metadata": row_json(&opening, &keys.metadata)?,
            "pairing": row_json(&opening, &keys.pairing)?,
            "primary": row_json(&opening, &keys.primary)?,
            "recipient": row_json(&opening, &keys.recipient)?,
        },
    }))
}

/// The point's root and version, with the 906-byte public values of the kept
/// transition that ends at it. A vault freezes `post_root` and `post_version`
/// of the last accepted transition, so the exit claims must verify under them.
fn point_json(snap: &Snap, last: &Transition) -> Result<Value> {
    ensure!(
        HashValue::new(last.post_root) == snap.root && last.post_version == snap.version,
        "the point is not the end of the transition"
    );
    Ok(json!({
        "holding": snap.holding,
        "public_values": hx(&last.bytes()),
        "root": hx(snap.root.as_ref()),
        "supply": snap.supply.to_string(),
        "version": snap.version,
    }))
}

struct Payout {
    label: &'static str,
    execution: Execution,
    sender: AccountAddress,
    nonce: u64,
    explicit: [u8; 32],
    registered: Option<[u8; 32]>,
}

fn payout_json(p: &Payout) -> Value {
    let o = &p.execution.obligations[0];
    json!({
        "amount": o.amount,
        "explicit_beneficiary": hx(&p.explicit),
        "label": p.label,
        "nonce": p.nonce,
        "obligation": {
            "amount": o.amount,
            "beneficiary": hx(&o.beneficiary),
            "epoch": o.epoch,
            "height": o.height,
            "index": o.index,
            "instance": hx(&o.instance),
            "intent": hx(&o.intent),
            "kind": o.kind as u8,
        },
        "outbox_count": p.execution.transition.outbox_count,
        "outbox_root": hx(&p.execution.transition.outbox_root),
        "registered_recipient": p.registered.map(|l1| hx(&l1)),
        "sender": hx(p.sender.as_ref()),
    })
}

fn check_withdrawal(
    p: &Payout,
    supply_before: u128,
    supply_after: u128,
    receipt_before: u128,
) -> Result<()> {
    let t = &p.execution.transition;
    ensure!(
        p.execution.obligations.len() == 1,
        "one obligation expected"
    );
    let o = &p.execution.obligations[0];
    let amount = u128::from(o.amount);
    let digest = withdrawal_request_digest(&p.sender.into_bytes(), p.nonce, o.amount, &p.explicit);
    ensure!(
        o.kind == Kind::Withdrawal
            && o.index == 0
            && o.beneficiary == p.explicit
            && o.instance == t.instance
            && o.height == t.height
            && o.epoch == t.epoch
            && o.intent == withdrawal_intent(&t.instance, &digest),
        "obligation is not the explicit withdrawal"
    );
    ensure!(
        Some(t.outbox_root) == outbox_root(&p.execution.obligations) && t.outbox_count == 1,
        "outbox commitment differs from the obligation"
    );
    ensure!(
        supply_before.checked_sub(amount) == Some(supply_after)
            && t.new_boundary.issued_withdrawals == receipt_before + amount,
        "burn and issued-withdrawal counter differ from the amount"
    );
    Ok(())
}

fn event_beneficiary(output: &TransactionOutput) -> Result<WithdrawalRequested> {
    let tag: TypeTag = "0x1::tao_withdraw::WithdrawalRequested".parse()?;
    let mut found = output
        .events()
        .iter()
        .filter(|event| event.type_tag() == &tag && matches!(event, ContractEvent::V2(_)));
    let event = found.next().context("no WithdrawalRequested event")?;
    ensure!(found.next().is_none(), "more than one withdrawal event");
    Ok(bcs::from_bytes(event.event_data())?)
}

fn expect_success(output: &TransactionOutput) {
    assert_eq!(
        output.status(),
        &TransactionStatus::Keep(ExecutionStatus::Success),
        "kept transaction did not succeed"
    );
}

/// A registration for `victim`'s address signed with bob's key is discarded as
/// `INVALID_AUTH_KEY` before any module code runs, and the production path
/// refuses the batch. The check belongs to the VM prologue; the module has none.
fn assert_wrong_key_discarded(
    chain: &Chain,
    price: u64,
    victim: &Actor,
    sequence: u64,
) -> Result<()> {
    let mut forged_signer = Actor::from_seed(0x72);
    forged_signer.address = victim.address;
    let gas = Gas {
        price,
        max: MAX_GAS,
    };
    let forged = sign(
        &forged_signer,
        sequence,
        register(&ALICE_FIRST)?,
        &gas,
        None,
    )?;
    let rejected = chain
        .preview(&users(&[&forged])?)
        .err()
        .context("a registration signed by the wrong key was executed")?;
    ensure!(
        format!("{rejected:#}").contains("INVALID_AUTH_KEY"),
        "unexpected rejection: {rejected:#}"
    );
    Ok(())
}

/// Four recipients the module rejects, with the abort code each must produce.
fn invalid_recipients() -> [(&'static str, Vec<u8>, u64); 4] {
    [
        ("zero", vec![0; 32], E_ZERO_L1),
        ("short", vec![1; 31], E_INVALID_L1_LENGTH),
        ("long", vec![1; 33], E_INVALID_L1_LENGTH),
        ("empty", vec![], E_INVALID_L1_LENGTH),
    ]
}

/// `who` submits every invalid recipient in one batch. Each must be a kept abort
/// of the module that writes no `ExitRecipient` slot and nothing but fee state.
fn check_invalid_recipients(rig: &mut Rig, who: &Actor, capture: Option<&str>) -> Result<()> {
    let cases = invalid_recipients();
    let txs = cases
        .iter()
        .map(|(_, l1, _)| rig.tx(who, register(l1)?))
        .collect::<Result<Vec<_>>>()?;
    let refs: Vec<&SignedTransaction> = txs.iter().collect();
    let execution = match capture {
        Some(label) => rig.advance_captured(label, &refs)?,
        None => rig.advance(&refs)?,
    };
    for ((name, _, code), out) in cases.iter().zip(&execution.outputs) {
        let (module, abort) = move_abort(out)
            .with_context(|| format!("{name}: expected a kept Move abort: {:?}", out.status()))?;
        ensure!(
            (module, abort) == (module_id(MODULE)?, *code),
            "{name}: wrong abort {abort}"
        );
        ensure!(recipient_writes(out).is_empty(), "{name} wrote a slot");
        let unexpected: Vec<_> = written(out)
            .difference(&fee_writes(who.address)?)
            .cloned()
            .collect();
        ensure!(
            unexpected.is_empty(),
            "{name}: unexpected writes: {unexpected:?}"
        );
    }
    ensure!(
        sequence_number(&rig.chain.parent, who.address)? == rig.next[&who.address],
        "a kept abort must still advance the sequence number"
    );
    Ok(())
}

#[test]
fn registration_change_isolation_and_payout_paths_on_the_candidate_genesis() -> Result<()> {
    let profile = load_profile()?;
    let parent = load_parent()?;

    // The genesis the run starts from is the immutable candidate, byte for byte.
    let genesis_root = state_commitment(&parent.values)?;
    assert_eq!(format!("{genesis_root:x}"), GENESIS_ROOT);
    assert_eq!(parent.version, 0);
    assert_eq!(
        format!("{:x}", HashValue::sha3_256_of(&bcs::to_bytes(&parent)?)),
        GENESIS_PARENT_SHA3
    );
    let manifest: Value = serde_json::from_str(PROFILE_MANIFEST)?;
    assert_eq!(manifest["genesis_root"], GENESIS_ROOT);
    assert_eq!(manifest["genesis_version"], 0);
    assert_eq!(
        manifest["full_spec_sha3"].as_str(),
        Some(ranvier_core::sha256::hex(&profile.spec_hash()).as_str())
    );
    assert_eq!(
        manifest["spec_commitment"].as_str(),
        Some(ranvier_core::sha256::hex(&profile.commitment()).as_str())
    );
    let price = value(
        &profile.data().spec.minimum_user_gas_unit_price,
        "minimum gas price",
    )?;
    ensure!(price >= 1, "profile minimum gas price is zero");
    let spec_hash = profile.spec_hash();
    let commitment = profile.commitment();
    // The exit policy a vault is built with comes from the SHA3-pinned profile, and
    // equals the committed sidecar next to it.
    ensure!(
        bcs::to_bytes(&value(&profile.data().spec.exit, "exit policy")?)? == EXIT_POLICY,
        "the profile's exit spec differs from the committed exit-policy.bcs"
    );

    let alice = Actor::from_seed(0x71);
    let bob = Actor::from_seed(0x72);
    let carol = Actor::from_seed(0x73);
    let dave = Actor::from_seed(0x74);
    let erin = Actor::from_seed(0x75);
    let accounts = [&alice, &bob, &carol, &dave, &erin];
    assert!(accounts
        .iter()
        .enumerate()
        .all(|(i, a)| accounts[i + 1..].iter().all(|b| a.address != b.address)));

    let capture = std::env::var_os("RANVIER_EXIT_CAPTURE_DIR").map(PathBuf::from);
    if let Some(dir) = &capture {
        fs::create_dir(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    let mut chain = Chain::bind(parent, profile)?;
    assert_eq!(chain.parent.version, 1, "bind is one kept output");
    // erin never receives a deposit: she has no account state at all.
    let funding = chain.deposit(
        &[alice.address, bob.address, carol.address, dave.address],
        FUND,
    )?;
    assert_eq!(chain.parent.version, 5);
    let funded_end = funding.transition.clone();
    let mut rig = Rig {
        chain,
        price,
        next: BTreeMap::new(),
        last: funding.transition,
        capture,
    };
    let funded = Snap::take("funded", &rig.chain)?;
    check_conservation(&funded, &accounts)?;
    for who in [&alice, &bob, &carol, &dave, &erin] {
        assert_eq!(registered(&funded.parent, &who.address)?, None);
    }
    println!(
        "funded: root {} version {} supply {}",
        funded.root, funded.version, funded.supply
    );

    // The VM's authentication-key check, not the module, binds a transaction to its
    // sender: alice's address signed with bob's key is discarded. Here alice has no
    // account resource yet (the key must match the one her address derives).
    assert_wrong_key_discarded(&rig.chain, price, &alice, 0)?;

    // 1. Alice registers. The recipient is the state value, authenticated by the
    //    post root, and nothing but her slot, account and fee state changes.
    let supply0 = v3_accounting::read(&rig.chain.parent)?.supply;
    let alice_registration = rig.tx(&alice, register(&ALICE_FIRST)?)?;
    let after_first = rig.advance_captured("alice-registers", &[&alice_registration])?;
    let out = &after_first.outputs[0];
    expect_success(out);
    assert_eq!(
        registered(&rig.chain.parent, &alice.address)?,
        Some(ALICE_FIRST)
    );
    assert_eq!(recipient_writes(out), vec![alice.address]);
    let (_, op) = out
        .write_set()
        .write_op_iter()
        .find(|(key, _)| **key == recipient_key(&alice.address).unwrap())
        .context("registration did not write the slot")?;
    assert!(op.is_creation());
    let slot = op.as_state_value_opt().context("slot deleted")?;
    assert_eq!(
        slot.bytes().to_vec(),
        [&[0x20u8][..], &ALICE_FIRST[..]].concat(),
        "ExitRecipient is BCS vector<u8> of exactly the registered bytes"
    );
    let first_deposit = slot.metadata().slot_deposit() + slot.metadata().bytes_deposit();
    assert!(first_deposit > 0, "the registrant pays refundable storage");
    let mut expected_writes = fee_writes(alice.address)?;
    expected_writes.insert(recipient_key(&alice.address)?);
    let unexpected: Vec<_> = written(out).difference(&expected_writes).cloned().collect();
    assert!(unexpected.is_empty(), "unexpected writes: {unexpected:?}");
    assert_eq!(v3_accounting::read(&rig.chain.parent)?.supply, supply0);
    println!(
        "alice registered: version {} gas {} slot deposit {}",
        rig.chain.parent.version,
        out.gas_used(),
        first_deposit
    );
    // The same wrong key against an existing account, at her next sequence number.
    assert_wrong_key_discarded(&rig.chain, price, &alice, rig.next[&alice.address])?;

    // 2. Bob registers the smallest valid recipient. Alice's slot is untouched.
    let alice_slot = rig
        .chain
        .parent
        .values
        .get(&recipient_key(&alice.address)?)
        .cloned();
    let bob_registration = rig.tx(&bob, register(&BOB_SMALLEST)?)?;
    let after_bob = rig.advance(&[&bob_registration])?;
    expect_success(&after_bob.outputs[0]);
    assert_eq!(recipient_writes(&after_bob.outputs[0]), vec![bob.address]);
    assert_eq!(
        rig.chain
            .parent
            .values
            .get(&recipient_key(&alice.address)?)
            .cloned(),
        alice_slot,
        "alice's slot changed when bob registered"
    );
    assert_eq!(
        registered(&rig.chain.parent, &alice.address)?,
        Some(ALICE_FIRST)
    );
    assert_eq!(
        registered(&rig.chain.parent, &bob.address)?,
        Some(BOB_SMALLEST)
    );
    for none in [&carol, &dave, &erin] {
        assert_eq!(registered(&rig.chain.parent, &none.address)?, None);
    }

    // 3. Invalid recipients are kept aborts of the module that change nothing. A
    //    registered account keeps its registration through four failed replacements.
    let kept_slot = rig
        .chain
        .parent
        .values
        .get(&recipient_key(&alice.address)?)
        .cloned();
    check_invalid_recipients(&mut rig, &alice, Some("alice-invalid-recipients"))?;
    assert_eq!(
        rig.chain
            .parent
            .values
            .get(&recipient_key(&alice.address)?)
            .cloned(),
        kept_slot,
        "a failed replacement changed the registration"
    );
    assert_eq!(
        registered(&rig.chain.parent, &alice.address)?,
        Some(ALICE_FIRST)
    );

    // 4. Ordinary withdrawals name their beneficiary. Registration neither
    //    supplies nor restricts it: alice is registered, carol is not.
    let mut payouts = Vec::new();
    let alice_slot_before_withdrawal = rig
        .chain
        .parent
        .values
        .get(&recipient_key(&alice.address)?)
        .cloned();
    let (supply_before, issued_before) = (
        v3_accounting::read(&rig.chain.parent)?.supply,
        rig.chain.boundary.issued_withdrawals,
    );
    let balance_before = balance(&rig.chain.parent, alice.address)?;
    let pre_withdrawal = rig.chain.parent.clone();
    let alice_withdrawal = rig.tx(&alice, withdraw(0, WITHDRAWN, &PAYOUT_ALICE)?)?;
    let execution = rig.advance_captured("alice-withdraws", &[&alice_withdrawal])?;
    expect_success(&execution.outputs[0]);
    let supply_after = v3_accounting::read(&rig.chain.parent)?.supply;
    let payout = Payout {
        label: "alice_registered",
        sender: alice.address,
        nonce: 0,
        explicit: PAYOUT_ALICE,
        registered: registered(&rig.chain.parent, &alice.address)?,
        execution,
    };
    check_withdrawal(&payout, supply_before, supply_after, issued_before)?;
    let event = event_beneficiary(&payout.execution.outputs[0])?;
    assert_eq!(
        (
            event.sender,
            event.nonce,
            event.amount,
            event.beneficiary.as_slice()
        ),
        (alice.address, 0, WITHDRAWN, &PAYOUT_ALICE[..])
    );
    assert_ne!(PAYOUT_ALICE, ALICE_FIRST);
    assert!(!written(&payout.execution.outputs[0]).contains(&recipient_key(&alice.address)?));
    assert_eq!(
        rig.chain
            .parent
            .values
            .get(&recipient_key(&alice.address)?)
            .cloned(),
        alice_slot_before_withdrawal
    );
    assert_eq!(payout.registered, Some(ALICE_FIRST));
    let fee = v3_fees::observe(
        &pre_withdrawal,
        &alice_withdrawal,
        &payout.execution.outputs[0],
    )?;
    assert_eq!(
        u128::from(balance_before - balance(&rig.chain.parent, alice.address)?),
        u128::from(WITHDRAWN) + fee.gross_rao - fee.refunded_rao,
        "alice paid the amount and the net fee"
    );
    payouts.push(payout);

    let (supply_before, issued_before) = (
        v3_accounting::read(&rig.chain.parent)?.supply,
        rig.chain.boundary.issued_withdrawals,
    );
    let carol_withdrawal = rig.tx(&carol, withdraw(0, WITHDRAWN, &PAYOUT_CAROL)?)?;
    let execution = rig.advance(&[&carol_withdrawal])?;
    expect_success(&execution.outputs[0]);
    let supply_after = v3_accounting::read(&rig.chain.parent)?.supply;
    let payout = Payout {
        label: "carol_unregistered",
        sender: carol.address,
        nonce: 0,
        explicit: PAYOUT_CAROL,
        registered: registered(&rig.chain.parent, &carol.address)?,
        execution,
    };
    check_withdrawal(&payout, supply_before, supply_after, issued_before)?;
    assert_eq!(payout.registered, None, "withdrawal needs no registration");
    payouts.push(payout);

    // 5. An unregistered account cannot create a slot with an invalid recipient.
    //    Carol's account exists now, so each attempt is a kept abort.
    check_invalid_recipients(&mut rig, &carol, None)?;
    assert_eq!(registered(&rig.chain.parent, &carol.address)?, None);

    // The explicit beneficiary is validated by the withdrawal module itself.
    let bad_zero = rig.tx(&carol, withdraw(1, WITHDRAWN, &[0; 32])?)?;
    let bad_short = rig.tx(&carol, withdraw(1, WITHDRAWN, &[9; 31])?)?;
    let (supply_before, issued_before) = (
        v3_accounting::read(&rig.chain.parent)?.supply,
        rig.chain.boundary.issued_withdrawals,
    );
    let refused = rig.advance_captured("carol-refused-beneficiaries", &[&bad_zero, &bad_short])?;
    for out in &refused.outputs {
        assert_eq!(
            move_abort(out),
            Some((module_id(WITHDRAW_MODULE)?, E_BENEFICIARY))
        );
    }
    assert!(refused.obligations.is_empty() && refused.transition.outbox_count == 0);
    assert_eq!(
        v3_accounting::read(&rig.chain.parent)?.supply,
        supply_before
    );
    assert_eq!(rig.chain.boundary.issued_withdrawals, issued_before);

    // 6. The frozen point. Only what is in this root can authorize an exit.
    let frozen = Snap::take("frozen", &rig.chain)?;
    let frozen_end = rig.last.clone();
    check_conservation(&frozen, &accounts)?;
    println!(
        "frozen: root {} version {} supply {}",
        frozen.root, frozen.version, frozen.supply
    );
    // Version = bind 1 + four deposits + one kept output per signed transaction:
    // alice registers, bob registers, alice's four invalid, alice and carol withdraw,
    // carol's four invalid recipients and two refused beneficiaries.
    assert_eq!(frozen.version, 1 + 4 + 1 + 1 + 4 + 1 + 1 + 4 + 2);
    let frozen_recipients = [
        (&alice, Some(ALICE_FIRST)),
        (&bob, Some(BOB_SMALLEST)),
        (&carol, None),
        (&dave, None),
        (&erin, None),
    ];
    for (who, expected) in &frozen_recipients {
        assert_eq!(registered(&frozen.parent, &who.address)?, *expected);
    }

    // 7. After the freeze alice changes her recipient and carol registers.
    let alice_change = rig.tx(&alice, register(&ALICE_SECOND)?)?;
    let alice_slot_before_change = rig
        .chain
        .parent
        .values
        .get(&recipient_key(&alice.address)?)
        .cloned();
    let change = rig.advance_captured("alice-changes-recipient", &[&alice_change])?;
    expect_success(&change.outputs[0]);
    let (_, op) = change.outputs[0]
        .write_set()
        .write_op_iter()
        .find(|(key, _)| **key == recipient_key(&alice.address).unwrap())
        .context("change did not write the slot")?;
    assert!(
        op.is_modification(),
        "a change replaces the slot, it does not create one"
    );
    assert_eq!(recipient_writes(&change.outputs[0]), vec![alice.address]);
    assert_eq!(
        op.as_state_value_opt().context("slot deleted")?.metadata(),
        alice_slot_before_change.context("slot missing")?.metadata(),
        "the change keeps the slot's storage deposit"
    );
    let carol_registration = rig.tx(&carol, register(&CAROL_LATE)?)?;
    let late = rig.advance_captured("carol-registers-late", &[&carol_registration])?;
    expect_success(&late.outputs[0]);
    assert_eq!(recipient_writes(&late.outputs[0]), vec![carol.address]);
    let changed = Snap::take("changed", &rig.chain)?;
    let changed_end = rig.last.clone();
    check_conservation(&changed, &accounts)?;
    println!(
        "changed: root {} version {} supply {}",
        changed.root, changed.version, changed.supply
    );
    assert_eq!(changed.version, frozen.version + 2);
    assert_ne!(changed.root, frozen.root);
    let changed_recipients = [
        (&alice, Some(ALICE_SECOND)),
        (&bob, Some(BOB_SMALLEST)),
        (&carol, Some(CAROL_LATE)),
        (&dave, None),
        (&erin, None),
    ];
    for (who, expected) in &changed_recipients {
        assert_eq!(registered(&changed.parent, &who.address)?, *expected);
    }
    // Isolation across the whole change: only alice and carol moved.
    assert_eq!(
        frozen.parent.values.get(&recipient_key(&bob.address)?),
        changed.parent.values.get(&recipient_key(&bob.address)?)
    );

    // 8. Authenticated openings under each pinned root: positive reads, then the
    //    stale-root, wrong-account and substituted-value controls.
    let all_recipients: Vec<StateKey> = accounts
        .iter()
        .map(|who| recipient_key(&who.address))
        .collect::<Result<_>>()?;
    let frozen_open = open(&frozen, &all_recipients)?;
    let changed_open = open(&changed, &all_recipients)?;
    for (who, expected) in &frozen_recipients {
        assert_eq!(registered(&frozen_open.witness, &who.address)?, *expected);
    }
    for (who, expected) in &changed_recipients {
        assert_eq!(registered(&changed_open.witness, &who.address)?, *expected);
    }
    // A key that was not opened is an error, never an absence.
    let unopened = open(&frozen, &[recipient_key(&alice.address)?])?;
    assert!(registered(&unopened.witness, &bob.address).is_err());

    let mut controls = Vec::new();
    // Stale: the frozen openings do not authenticate at the later root, and the
    // later openings (alice's change, carol's registration) not at the frozen one.
    let stale = WitnessState::new(changed.root, changed.version, &frozen_open.bytes);
    assert!(stale.is_err(), "frozen openings accepted at the later root");
    controls.push((
        "frozen openings at the later root",
        format!("{:#}", stale.err().unwrap()),
    ));
    let early = WitnessState::new(frozen.root, frozen.version, &changed_open.bytes);
    assert!(early.is_err(), "later openings accepted at the frozen root");
    controls.push((
        "later openings at the frozen root",
        format!("{:#}", early.err().unwrap()),
    ));

    let index = |opening: &Opening, who: &Actor| -> Result<usize> {
        let key = recipient_key(&who.address)?;
        opening
            .rows
            .iter()
            .position(|row| row.key == key)
            .context("row missing")
    };
    // Wrong account: alice's authenticated row presented under bob's key.
    let mut rows = frozen_open.rows.clone();
    let (a, b) = (index(&frozen_open, &alice)?, index(&frozen_open, &bob)?);
    rows[a].key = rows[b].key.clone();
    controls.push(("alice's row under bob's key", reject_rows(&frozen, &rows)?));
    // Substituted value: another recipient under alice's proof.
    let mut rows = frozen_open.rows.clone();
    rows[a].value = Some(StateValue::new_legacy(Bytes::from(bcs::to_bytes(
        &ExitRecipient { l1: vec![0x99; 32] },
    )?)));
    controls.push((
        "substituted recipient under alice's proof",
        reject_rows(&frozen, &rows)?,
    ));
    // Claimed absence of a present registration, and claimed presence of an absent one.
    let mut rows = frozen_open.rows.clone();
    rows[a].value = None;
    controls.push((
        "absence claimed for alice's slot",
        reject_rows(&frozen, &rows)?,
    ));
    let mut rows = frozen_open.rows.clone();
    let c = index(&frozen_open, &carol)?;
    rows[c].value = frozen_open.rows[a].value.clone();
    controls.push((
        "alice's value claimed for carol's absent slot",
        reject_rows(&frozen, &rows)?,
    ));
    for (name, error) in &controls {
        println!("control rejected: {name}: {error}");
    }

    // 9. Forced inclusion, observed case only: dave (funded, no account yet) signs one
    //    registration twice, differing only in max gas. At the pinned forced cap
    //    the VM discards it as below its minimum gas and the queue consumes the
    //    item with no state effect; at the ordinary max gas the same payload is kept.
    let policy = &rig.chain.profile.data().spec.proving_work;
    let forced_cap = value(&policy.max_forced_execution_gas, "forced execution cap")?
        .min(value(&policy.max_forced_io_gas, "forced I/O cap")?);
    let signed_with = |max| {
        sign(
            &dave,
            0,
            register(&ALICE_SECOND)?,
            &Gas { price, max },
            None,
        )
    };
    let (capped, ordinary) = (signed_with(forced_cap)?, signed_with(MAX_GAS)?);
    let executor = AptosExecutor::new_v3_escrow(
        ExecutionSettings {
            concurrency_level: 1,
            max_gas_per_block: u64::MAX,
        },
        &rig.chain.profile.data().spec,
        &rig.chain.profile.spec_hash(),
    )?;
    let run = |tx: &SignedTransaction| {
        executor.execute(&rig.chain.parent, vec![tx.clone()], Mode::SequentialOnly)
    };
    assert_eq!(
        run(&capped)?[0].status(),
        &TransactionStatus::Discard(StatusCode::MAX_GAS_UNITS_BELOW_MIN_TRANSACTION_GAS_UNITS)
    );
    assert_eq!(
        run(&ordinary)?[0].status(),
        &TransactionStatus::Keep(ExecutionStatus::Success)
    );
    let forced = rig.chain.preview(&Envelope::Execute {
        forced: vec![rig.chain.forced_record(&capped)?],
        deposits: vec![],
        users: vec![],
    })?;
    assert!(forced.transition.forced_to != forced.transition.forced_from);
    assert!(forced.outputs.is_empty());
    assert_eq!(registered(&rig.chain.parent, &dave.address)?, None);

    // 10. The L1 exit witnesses and ordinary payouts, for the Forge consumer.
    let fixture = json!({
        "accounts": {
            "alice": hx(alice.address.as_ref()),
            "bob": hx(bob.address.as_ref()),
            "carol": hx(carol.address.as_ref()),
            "dave": hx(dave.address.as_ref()),
            "erin": hx(erin.address.as_ref()),
        },
        "aptos_revision": ranvier_aptos_executor::APTOS_PIN,
        "claims": {
            "alice_changed": claim_json(&changed, alice.address, Some(ALICE_SECOND))?,
            "alice_frozen": claim_json(&frozen, alice.address, Some(ALICE_FIRST))?,
            "alice_funded": claim_json(&funded, alice.address, None)?,
            "bob_frozen": claim_json(&frozen, bob.address, Some(BOB_SMALLEST))?,
            "carol_changed": claim_json(&changed, carol.address, Some(CAROL_LATE))?,
            "carol_frozen": claim_json(&frozen, carol.address, None)?,
            "dave_frozen": claim_json(&frozen, dave.address, None)?,
            "erin_frozen": claim_json(&frozen, erin.address, None)?,
        },
        "format": "ranvier/exit-recipient-native/v1",
        "genesis": {
            "exit_policy_bcs": hx(EXIT_POLICY),
            "full_spec_sha3": hx(&spec_hash),
            "parent_sha3_256": format!("0x{GENESIS_PARENT_SHA3}"),
            "profile_sha3_256": hx(PROFILE_SHA3),
            "root": format!("0x{GENESIS_ROOT}"),
            "spec_commitment": hx(&commitment),
            "version": 0,
        },
        "payouts": payouts.iter().map(payout_json).collect::<Vec<_>>(),
        "points": {
            "changed": point_json(&changed, &changed_end)?,
            "frozen": point_json(&frozen, &frozen_end)?,
            "funded": point_json(&funded, &funded_end)?,
        },
        "recipients": {
            "alice_first": hx(&ALICE_FIRST),
            "alice_second": hx(&ALICE_SECOND),
            "bob": hx(&BOB_SMALLEST),
            "carol_late": hx(&CAROL_LATE),
            "payout_alice": hx(&PAYOUT_ALICE),
            "payout_carol": hx(&PAYOUT_CAROL),
        },
    });
    let mut text = serde_json::to_string_pretty(&fixture)?;
    text.push('\n');
    if let Some(path) = std::env::var_os("RANVIER_EXIT_FIXTURE_OUT") {
        use std::io::Write;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("create {}", std::path::Path::new(&path).display()))?
            .write_all(text.as_bytes())?;
        println!(
            "wrote {} bytes to {}",
            text.len(),
            std::path::Path::new(&path).display()
        );
    }
    if let Some(path) = std::env::var_os("RANVIER_EXIT_FIXTURE_CHECK") {
        let committed = std::fs::read_to_string(&path)
            .with_context(|| format!("read {}", std::path::Path::new(&path).display()))?;
        assert!(
            committed == text,
            "the committed fixture differs from this run"
        );
    }
    Ok(())
}
