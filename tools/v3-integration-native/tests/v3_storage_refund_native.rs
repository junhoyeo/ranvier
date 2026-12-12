// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signed, sponsored storage-refund scenarios on the current v3 genesis and executor.
//!
//! Inputs (required; a missing one fails the test): `RANVIER_V3_PARENT` is the
//! generated genesis `parent.bcs` and `RANVIER_V3_PROFILE` its `profile.bcs`.
//! Every batch runs the production `v3_general` path with sparse replay. The
//! assertions below are an independent oracle over the committed full snapshots.
//! This is local test evidence, not admission or proof.
mod common;

use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::ObjectGroupResource,
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus},
};
use common::*;
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, StructTag},
    move_resource::MoveStructType,
    vm_status::AbortLocation,
};
use ranvier_aptos_executor::{
    storage_principal::live_storage_principal,
    wire::{
        v3_accounting::{self, Accounting},
        v3_fees::{self, DerivedFee},
    },
    StateSnapshot,
};

const SOURCE: &[u8] =
    include_bytes!("../../../fixtures/v3-storage-refund/sources/refund_slot.move");
const MODULE: &[u8] = include_bytes!("../../../fixtures/v3-storage-refund/refund_slot.mv");
const METADATA: &[u8] = include_bytes!("../../../fixtures/v3-storage-refund/package-metadata.bcs");
const SOURCE_SHA3: &str = "022c972b7347a1a3912b6e0c6abe95ed9bda50e46827ce0fb9fa01904310b9c4";
const MODULE_SHA3: &str = "e82bd33af605d1828e800e80b6bf12d6ffaa3577104503c77703112270169db7";
const METADATA_SHA3: &str = "6bb542cd40e36c4f0611ff67ce9d32a6a97f69be2e96496d3ce1c94ae6dddf10";
const PUBLISHER: &str = "0xdea29ee6dde5bd63d7cde47a4a313be6a1fac68f009b60fae4370c5e20e9ba1c";

const MINT_PER_ACTOR: u64 = 1_000_000_000;
const MAX_GAS: u64 = 2_000_000;
const OOG_MAX_GAS: u64 = 400;
const SLOT_BYTES: usize = 4096;

fn sha3_hex(bytes: &[u8]) -> String {
    format!("{:x}", HashValue::sha3_256_of(bytes))
}

struct Settled {
    output: TransactionOutput,
    before: Accounting,
    after: Accounting,
    fee: DerivedFee,
    deposit: u128,
    refund: u128,
    payer_before: u64,
    payer_after: u64,
}

struct Scenario {
    chain: Chain,
    price: u64,
    supply: u128,
    publisher: Actor,
    creator: Actor,
    create_sponsor: Actor,
    delete_sponsor: Actor,
    slot: StateKey,
    module: ModuleId,
}

impl Scenario {
    fn gas(&self, max: u64) -> Gas {
        Gas {
            price: self.price,
            max,
        }
    }

    fn call(
        &self,
        function: &str,
        args: Vec<Vec<u8>>,
    ) -> Result<aptos_types::transaction::TransactionPayload> {
        entry(
            &format!(
                "{}::{}",
                self.module.address().to_hex_literal(),
                self.module.name()
            ),
            function,
            args,
        )
    }

    /// Commit one signed transaction and check the fee flows against the full
    /// snapshots before and after it. Failed (Keep) transactions are included.
    fn settle(&mut self, tx: &SignedTransaction) -> Result<Settled> {
        let payer = tx
            .authenticator_ref()
            .fee_payer_address()
            .context("sponsor missing")?;
        ensure!(tx.sender() != payer, "sender must differ from sponsor");
        let before_parent = self.chain.parent.clone();
        let before_state: &StateSnapshot = &before_parent.values;
        let before = v3_accounting::read(&self.chain.parent)?;
        let payer_before = fa_balance(&self.chain.parent, payer)?;
        let sender_before = fa_balance(&self.chain.parent, tx.sender())?;
        let live_before = live_storage_principal(before_state);
        ensure!(
            u128::from(before.escrow.reserved) == live_before,
            "escrow reserve differs from live principal before the transaction"
        );
        let boundary_before = self.chain.boundary.clone();
        let execution = self
            .chain
            .step(&users(&[tx])?)
            .with_context(|| format!("sender {} sequence {}", tx.sender(), tx.sequence_number()))?;
        ensure!(execution.outputs.len() == 1, "one kept output expected");
        let output = execution.outputs[0].clone();
        println!(
            "seq {} status {:?} gas {} proving_cost {}",
            tx.sequence_number(),
            output.status(),
            output.gas_used(),
            execution.transition.proving_cost_total
        );
        let fee = v3_fees::observe(&before_parent, tx, &output)?;
        let (deposit, refund) = (fee.deposited_rao, fee.refunded_rao);
        let gross = fee.gross_rao;
        ensure!(
            fee.gas_used > 0 && gross <= u128::from(u64::MAX),
            "fee out of range"
        );
        let after = v3_accounting::read(&self.chain.parent)?;
        let live_after = live_storage_principal(&self.chain.parent.values);
        let payer_after = fa_balance(&self.chain.parent, payer)?;

        ensure!(
            u128::from(after.escrow.reserved) == live_after,
            "escrow reserve differs from live principal after the transaction"
        );
        ensure!(
            live_after + refund == live_before + deposit,
            "live principal moved by something other than D and R"
        );
        ensure!(
            u128::from(after.escrow.reserved) + refund
                == u128::from(before.escrow.reserved) + deposit
                && u128::from(after.escrow.earned)
                    == u128::from(before.escrow.earned) + gross - deposit,
            "E or earned fees mismatch"
        );
        ensure!(
            u128::from(after.holding)
                == u128::from(after.escrow.reserved) + u128::from(after.escrow.earned)
                && u128::from(after.holding) + refund == u128::from(before.holding) + gross,
            "holder H mismatch"
        );
        ensure!(
            i128::from(payer_before) - i128::from(payer_after) == gross as i128 - refund as i128,
            "sponsor net flow is not G - R"
        );
        ensure!(
            fa_balance(&self.chain.parent, tx.sender())? == sender_before,
            "sender balance changed"
        );
        ensure!(
            before.supply == self.supply && after.supply == self.supply,
            "TaoCoin supply changed"
        );
        let boundary = &self.chain.boundary;
        ensure!(
            boundary.fee_account_transferred == boundary_before.fee_account_transferred + gross
                && boundary.escrow_deposited == boundary_before.escrow_deposited + deposit
                && boundary.escrow_refunded == boundary_before.escrow_refunded + refund,
            "boundary counters differ from the observed fee"
        );
        Ok(Settled {
            output,
            before,
            after,
            fee,
            deposit,
            refund,
            payer_before,
            payer_after,
        })
    }

    fn slot_value(&self) -> Option<StateValue> {
        self.chain.parent.values.get(&self.slot).cloned()
    }

    fn slot_principal(&self) -> u128 {
        self.slot_value().map_or(0, |v| {
            u128::from(v.metadata().slot_deposit()) + u128::from(v.metadata().bytes_deposit())
        })
    }

    fn expect_success(settled: &Settled) {
        assert_eq!(
            settled.output.status(),
            &TransactionStatus::Keep(ExecutionStatus::Success)
        );
    }
}

#[test]
fn signed_sponsored_refund_rollback_and_live_principal() -> Result<()> {
    assert_eq!(sha3_hex(SOURCE), SOURCE_SHA3, "fixture source changed");
    assert_eq!(sha3_hex(MODULE), MODULE_SHA3, "fixture bytecode changed");
    assert_eq!(
        sha3_hex(METADATA),
        METADATA_SHA3,
        "fixture metadata changed"
    );
    let publisher = Actor::from_seed(0x51);
    let creator = Actor::from_seed(0x52);
    let create_sponsor = Actor::from_seed(0x53);
    let delete_sponsor = Actor::from_seed(0x54);
    assert_eq!(publisher.address.to_hex_literal(), PUBLISHER);
    let all = [
        publisher.address,
        creator.address,
        create_sponsor.address,
        delete_sponsor.address,
    ];
    assert!(
        (0..all.len()).all(|i| (i + 1..all.len()).all(|j| all[i] != all[j])),
        "creator, publisher and sponsors must be distinct"
    );

    let profile = load_profile()?;
    let mut parent_chain = Chain::bind(load_parent()?, profile)?;
    {
        let policy = &parent_chain.profile.data().spec.proving_work;
        println!(
            "caps: user exec {:?} io {:?} witness {:?} budget {:?}",
            policy.max_user_execution_gas,
            policy.max_user_io_gas,
            policy.max_batch_witness_bytes,
            policy.batch_budget
        );
    }
    let price = value(
        &parent_chain.profile.data().spec.minimum_user_gas_unit_price,
        "minimum gas price",
    )?;
    ensure!(price >= 1, "profile minimum gas price is zero");
    let genesis_accounting = v3_accounting::read(&parent_chain.parent)?;
    assert_eq!(
        (
            genesis_accounting.escrow.reserved,
            genesis_accounting.escrow.earned,
            genesis_accounting.holding
        ),
        (0, 0, 0),
        "genesis escrow is not empty"
    );
    assert_eq!(
        live_storage_principal(&parent_chain.parent.values),
        0,
        "genesis has live principal"
    );
    parent_chain.deposit(&all, MINT_PER_ACTOR)?;
    for actor in &all {
        assert_eq!(fa_balance(&parent_chain.parent, *actor)?, MINT_PER_ACTOR);
    }
    let supply = v3_accounting::read(&parent_chain.parent)?.supply;
    assert_eq!(supply, 4 * u128::from(MINT_PER_ACTOR));
    assert_eq!(
        live_storage_principal(&parent_chain.parent.values),
        u128::from(v3_accounting::read(&parent_chain.parent)?.escrow.reserved),
        "issuance must not change principal"
    );

    let module = ModuleId::new(publisher.address, Identifier::new("refund_slot")?);
    let slot = StateKey::resource(
        &creator.address,
        &StructTag {
            address: publisher.address,
            module: module.name().to_owned(),
            name: Identifier::new("Slot")?,
            type_args: vec![],
        },
    )?;
    let mut s = Scenario {
        chain: parent_chain,
        price,
        supply,
        publisher,
        creator,
        create_sponsor,
        delete_sponsor,
        slot,
        module,
    };
    let payload = vec![0x5au8; SLOT_BYTES];

    // Publication, paid by the creation sponsor.
    let publish = sign(
        &s.publisher,
        0,
        entry(
            "0x1::code",
            "publish_package_txn",
            vec![
                bcs::to_bytes(&METADATA.to_vec())?,
                bcs::to_bytes(&vec![MODULE.to_vec()])?,
            ],
        )?,
        &s.gas(MAX_GAS),
        Some(&s.create_sponsor),
    )?;
    let published = s.settle(&publish)?;
    Scenario::expect_success(&published);
    assert!(published.deposit > 0, "publication created no principal");
    assert_eq!(
        s.chain
            .parent
            .values
            .get(&StateKey::module_id(&s.module))
            .context("fixture module was not installed")?
            .bytes()
            .as_ref(),
        MODULE
    );

    let create_payload = bcs::to_bytes(&payload)?;
    // create: creator signs, creation sponsor pays.
    let create = sign(
        &s.creator,
        0,
        s.call("create", vec![create_payload.clone()])?,
        &s.gas(MAX_GAS),
        Some(&s.create_sponsor),
    )?;
    let created = s.settle(&create)?;
    Scenario::expect_success(&created);
    let first_principal = s.slot_principal();
    assert!(first_principal > 0 && created.deposit >= first_principal);
    assert_eq!(created.refund, 0);

    // Oracle sensitivity: dropping the slot from the snapshot must break E == live.
    let mut without_slot = s.chain.parent.values.clone();
    without_slot.remove(&s.slot);
    assert_ne!(
        live_storage_principal(&without_slot),
        u128::from(created.after.escrow.reserved),
        "oracle cannot see the slot"
    );

    // delete: a different sponsor pays, and the refund R exceeds the gross fee G.
    let creator_sponsor_balance = fa_balance(&s.chain.parent, s.create_sponsor.address)?;
    let delete = sign(
        &s.creator,
        1,
        s.call("remove", vec![])?,
        &s.gas(MAX_GAS),
        Some(&s.delete_sponsor),
    )?;
    let deleted = s.settle(&delete)?;
    Scenario::expect_success(&deleted);
    assert!(s.slot_value().is_none(), "slot was not deleted");
    assert!(
        deleted.refund >= u128::from(first_principal) && deleted.refund > deleted.fee.gross_rao,
        "deletion must refund the slot principal and exceed its gross fee: R={} G={}",
        deleted.refund,
        deleted.fee.gross_rao
    );
    assert!(
        deleted.payer_after > deleted.payer_before,
        "sponsor must net-gain when R > G"
    );
    assert_eq!(
        fa_balance(&s.chain.parent, s.create_sponsor.address)?,
        creator_sponsor_balance,
        "deletion refund reached the creation sponsor"
    );
    assert_eq!(
        u128::from(deleted.after.escrow.reserved) + deleted.refund,
        u128::from(deleted.before.escrow.reserved) + deleted.deposit
    );

    // recreate after delete.
    let recreate = sign(
        &s.creator,
        2,
        s.call("create", vec![create_payload])?,
        &s.gas(MAX_GAS),
        Some(&s.create_sponsor),
    )?;
    let recreated = s.settle(&recreate)?;
    Scenario::expect_success(&recreated);
    assert!(s.slot_principal() > 0 && recreated.deposit >= s.slot_principal());

    // abort after a write: kept failure, slot unchanged, principal untouched.
    let account_key = StateKey::resource_typed::<aptos_types::account_config::AccountResource>(
        &s.creator.address,
    )?;
    let escrow_key = StateKey::resource(
        &AccountAddress::ONE,
        &"0x1::transaction_fee::StorageEscrow".parse()?,
    )?;
    let holder: AccountAddress = v3_accounting::HOLDER.parse()?;
    let group_key = |owner| {
        StateKey::resource_group(
            &create_derived_object_address(owner, AccountAddress::TEN),
            &ObjectGroupResource::struct_tag(),
        )
    };
    let slot_before = s.slot_value().context("slot missing before abort")?;
    let abort = sign(
        &s.creator,
        3,
        s.call("abort_after_write", vec![])?,
        &s.gas(MAX_GAS),
        Some(&s.create_sponsor),
    )?;
    let aborted = s.settle(&abort)?;
    assert!(
        matches!(aborted.output.status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort {
            location: AbortLocation::Module(m), code: 17, ..
        }) if m == &s.module),
        "expected fixture abort: {:?}",
        aborted.output.status()
    );
    check_failed_effects(
        &aborted,
        &s,
        &slot_before,
        &[
            account_key.clone(),
            escrow_key.clone(),
            StateKey::resource_group(&holder, &ObjectGroupResource::struct_tag()),
            group_key(s.create_sponsor.address),
        ],
    )?;

    // OOG after a write. The positive control runs the same budget without the loop.
    let control = sign(
        &s.creator,
        4,
        s.call("exhaust_gas_after_write", vec![bcs::to_bytes(&0u64)?])?,
        &s.gas(OOG_MAX_GAS),
        Some(&s.create_sponsor),
    )?;
    let preview = s.chain.preview(&users(&[&control])?)?;
    assert_eq!(preview.outputs.len(), 1);
    assert_eq!(
        preview.outputs[0].status(),
        &TransactionStatus::Keep(ExecutionStatus::Success),
        "same-budget control must succeed"
    );
    let appended = preview.outputs[0]
        .write_set()
        .write_op_iter()
        .find(|(k, _)| *k == &s.slot)
        .and_then(|(_, op)| op.as_state_value_opt().cloned())
        .context("control did not write the slot")?;
    let mut expected: Vec<u8> = bcs::from_bytes(slot_before.bytes())?;
    expected.push(1);
    assert_eq!(
        bcs::from_bytes::<Vec<u8>>(appended.bytes())?,
        expected,
        "control did not append one byte"
    );

    let oog = sign(
        &s.creator,
        4,
        s.call("exhaust_gas_after_write", vec![bcs::to_bytes(&u64::MAX)?])?,
        &s.gas(OOG_MAX_GAS),
        Some(&s.create_sponsor),
    )?;
    assert_eq!(
        bcs::to_bytes(&oog)?.len(),
        bcs::to_bytes(&control)?.len(),
        "control differs in size"
    );
    let exhausted = s.settle(&oog)?;
    assert_eq!(
        exhausted.output.status(),
        &TransactionStatus::Keep(ExecutionStatus::OutOfGas)
    );
    assert_eq!(
        exhausted.output.gas_used(),
        OOG_MAX_GAS,
        "OOG must charge the signed maximum"
    );
    check_failed_effects(
        &exhausted,
        &s,
        &slot_before,
        &[
            account_key,
            escrow_key,
            StateKey::resource_group(&holder, &ObjectGroupResource::struct_tag()),
            group_key(s.create_sponsor.address),
        ],
    )?;

    // Final: the live snapshot still funds E exactly and the sender never paid.
    let end = v3_accounting::read(&s.chain.parent)?;
    assert_eq!(
        u128::from(end.escrow.reserved),
        live_storage_principal(&s.chain.parent.values)
    );
    assert_eq!(
        fa_balance(&s.chain.parent, s.creator.address)?,
        MINT_PER_ACTOR
    );
    assert_eq!(sequence_number(&s.chain.parent, s.creator.address)?, 5);
    Ok(())
}

/// A kept abort or OOG may only write the sender account, the escrow, the holder
/// and the payer's store. It must roll back the user write and leave principal unchanged.
fn check_failed_effects(
    settled: &Settled,
    s: &Scenario,
    slot_before: &StateValue,
    allowed: &[StateKey],
) -> Result<()> {
    for (key, _) in settled.output.write_set().write_op_iter() {
        ensure!(
            allowed.contains(key),
            "unexpected write on failure: {key:?}"
        );
    }
    ensure!(
        settled.deposit == 0 && settled.refund == 0,
        "failure changed principal"
    );
    ensure!(
        settled.before.escrow.reserved == settled.after.escrow.reserved,
        "failure changed E"
    );
    ensure!(
        settled.payer_before > settled.payer_after,
        "failure charged nothing"
    );
    let after = s.slot_value().context("slot vanished")?;
    ensure!(after == *slot_before, "user write survived the failure");
    Ok(())
}
