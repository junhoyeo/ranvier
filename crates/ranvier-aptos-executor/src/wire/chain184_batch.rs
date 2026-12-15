// SPDX-License-Identifier: AGPL-3.0-or-later
//! SOURCE-ONLY EXPERIMENT: NOT BUILT, TESTED, PROOF-ELIGIBLE OR L1 AUTHORITY.
//! Generalized batched settlement prototype: N signed chain-184 payments over
//! ONE authenticated sparse witness, executed through ONE VM/module cache.
//!
//! Differences from `chain184_sparse_alpha` (the fixed two-transaction window):
//! the transaction count is a bounded input instead of a pinned 2; every
//! transaction is classified as success or kept abort; a kept abort is
//! RECORDED WITH ITS FEE and never aborts the batch; per-transaction post
//! roots are retained; fee totals aggregate over the whole range. A discard
//! or retry output is a protocol violation and fails the whole batch. All
//! envelope, witness and observation formats are the existing ones; nothing
//! here changes pinned public values.
use super::chain184_sparse_alpha::{alpha_metadata, alpha_supply, balance, payment_state, supply};
use super::chain83_alpha::{Fee, PaymentState, Supply, TrustedPins};
use super::*;
use crate::{
    authenticated_state::{CumulativeOverlay, WitnessState},
    vm::CheckedForExecution,
};
use anyhow::bail;
use aptos_types::{
    account_config::AccountResource,
    transaction::{
        authenticator::{AccountAuthenticator, TransactionAuthenticator},
        ReplayProtector, TransactionPayload,
    },
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};

/// Upper bound on batch size for this prototype. A real range cap is sequencer
/// policy; this constant only keeps the batch a fixed-size in-memory input.
pub const MAX_BATCH_TXNS: usize = 1024;

/// Per-transaction outcome of the ordered batch. Every admitted transaction
/// is `Keep`; a Move abort is a recorded outcome, not a batch failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchTxStatus {
    Success,
    KeptAbort { code: u64 },
}

/// Statement context the withdrawal obligation leaves bind: the trusted
/// instance, epoch and height of the batch statement. A qualified guest takes
/// these from contract-checked context; this prototype passes them in.
#[derive(Clone, Copy, Debug)]
pub struct BatchContext {
    pub instance: [u8; 32],
    pub epoch: u64,
    pub height: u64,
}

/// The observed withdrawal request and the obligation leaf derived from it.
#[derive(Clone, Debug)]
pub struct WithdrawalObservation {
    pub index: usize,
    pub sender: AccountAddress,
    pub nonce: u64,
    pub amount: u64,
    pub beneficiary: [u8; 32],
    pub request_digest: [u8; 32],
    pub intent: [u8; 32],
    pub obligation: ranvier_core::tao_statement::Obligation,
}

/// Complete ordered observation of one N-transaction payment batch.
pub struct BatchObservation {
    pub parent_root: HashValue,
    /// State root after each kept transaction, in order. The last entry is
    /// the batch post root.
    pub tx_roots: Vec<HashValue>,
    pub final_root: HashValue,
    /// Parent version plus the number of kept transactions.
    pub final_version: u64,
    pub signed_bcs: Vec<u8>,
    pub outputs_bcs: Vec<u8>,
    pub statuses: Vec<BatchTxStatus>,
    pub fees: Vec<Fee>,
    /// Payment states at every boundary: `len == statuses.len() + 1`.
    pub payment_states: Vec<PaymentState>,
    /// Exact, ordered Alpha effect rows, one per transaction, success or abort.
    pub alpha_effects: Vec<ranvier_core::alpha_effects::PaymentEffect>,
    /// Capability expiry authenticated from the pre-state for each payment.
    pub capability_expirations: Vec<u64>,
    pub tao_supply: Vec<Supply>,
    /// Tracked Alpha total, if its pinned Move supply view returns one.
    pub alpha_total_supply: Vec<Option<u128>>,
    pub payer_balances: Vec<u64>,
    pub holding_balances: Vec<u64>,
    /// Sum of every transaction's fee transfer into the holding account.
    pub holding_inflow_rao: u128,
    /// Sum of every transaction's storage principal additions.
    pub new_refundable_principal_rao: u128,
    pub non_storage_remainder_rao: u128,
    /// The single withdrawal this prototype allows, appended after the
    /// payments, with its derived obligation leaf.
    pub withdrawal: Option<WithdrawalObservation>,
    /// Number of withdrawal obligations emitted by the range.
    pub outbox_count: u64,
    /// Root of the ordered obligation outbox; the empty outbox carries the
    /// canonical empty-root digest.
    pub outbox_root: [u8; 32],
    /// Total rao withdrawn from represented supply by the range.
    pub withdrawn_rao: u128,
}

fn parent_sequence_of(witness: &WitnessState, address: &AccountAddress) -> Result<Option<u64>> {
    let key = StateKey::resource_typed::<AccountResource>(address)?;
    Ok(witness
        .get_state_value(&key)?
        .map(|value| {
            bcs::from_bytes::<AccountResource>(value.bytes())
                .map(|account| account.sequence_number())
        })
        .transpose()?)
}

/// One direct fee-payer withdrawal, the shape of the retained lineage:
/// `0x1::tao_withdraw::withdraw(nonce, amount, beneficiary)` signed by the
/// pinned owner.
fn is_withdrawal(tx: &SignedTransaction, pins: &TrustedPins) -> Result<bool> {
    if tx.sender() != pins.owner {
        return Ok(false);
    }
    let TransactionPayload::EntryFunction(entry) = tx.payload() else {
        return Ok(false);
    };
    // Classify by the target; malformed type/argument lists must still be
    // checked under the withdrawal sender and rejected by the exact entry guard.
    Ok(entry.module() == &"0x1::tao_withdraw".parse::<ModuleId>()?
        && entry.function().as_str() == "withdraw")
}

fn check_replay_sequence(parent: Option<u64>, index: usize, replay: ReplayProtector) -> Result<()> {
    let expected = parent
        .unwrap_or(0)
        .checked_add(u64::try_from(index)?)
        .context("sender sequence overflow")?;
    ensure!(
        matches!(replay, ReplayProtector::SequenceNumber(n) if n == expected),
        "unsupported replay protector or wrong sender sequence"
    );
    Ok(())
}

#[cfg(test)]
mod replay_sequence_tests {
    use super::*;
    #[test]
    fn every_intermediate_profile_and_module_write_is_rejected() {
        use aptos_types::{
            on_chain_config::{Features, GasSchedule, GasScheduleV2},
            write_set::{WriteOp, WriteSetMut},
        };
        let write = |key| {
            TransactionOutput::new_success_with_write_set(
                WriteSetMut::new(vec![(key, WriteOp::legacy_modification(vec![1].into()))])
                    .freeze()
                    .unwrap(),
            )
        };
        let module = StateKey::module(
            &AccountAddress::ONE,
            Identifier::new("example").unwrap().as_ident_str(),
        );
        for key in [
            module,
            StateKey::on_chain_config::<Features>().unwrap(),
            StateKey::on_chain_config::<GasSchedule>().unwrap(),
            StateKey::on_chain_config::<GasScheduleV2>().unwrap(),
        ] {
            let ordinary = StateKey::raw(b"ordinary");
            assert!(reject_profile_writes(&[write(key.clone()), write(ordinary.clone())]).is_err());
            assert!(reject_profile_writes(&[write(ordinary), write(key)]).is_err());
        }
        assert!(reject_profile_writes(&[write(StateKey::raw(b"ordinary"))]).is_ok());
    }

    #[test]
    fn captured_batch_cold_and_assumed_warm_match() {
        let _guard = crate::VERIFIER_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root =
            HashValue::from_hex("093ca30c7397760039de7f22b83946b4273a4684578219bf7d54eae3ed7ca9cc")
                .unwrap();
        let bytes = include_bytes!("../../fixtures/chain184-batch-warm/witness.bcs");
        let signed = include_bytes!("../../fixtures/chain184-batch-warm/transactions.bcs");
        let make_state = || WitnessState::new(root, 7, bytes).unwrap();
        let pins = TrustedPins {
            parent_version: 7,
            parent_root: root,
            framework_digest: String::new(),
            owner: "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
                .parse()
                .unwrap(),
            agent: "0x248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83"
                .parse()
                .unwrap(),
            payer: "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6"
                .parse()
                .unwrap(),
            provider: "0x39d9a7a255787180cb5622312c506b265b7ca3d08d6591d61859736e67cbbb68"
                .parse()
                .unwrap(),
            fee_holding: "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d"
                .parse()
                .unwrap(),
            fixture_module_sha3: HashValue::from_hex(
                "636a4b6dc78035598db6a98826057fc1320d229d004c188377867ddd22f21a21",
            )
            .unwrap(),
            vault_module_sha3: HashValue::from_hex(
                "5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb",
            )
            .unwrap(),
        };
        let context = BatchContext {
            instance: [0; 32],
            epoch: 0,
            height: 1,
        };
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let _ = move_vm_runtime::take_verified_module_cache_misses();
        let cold_state = make_state();
        let cold = execute_batch(&cold_state, signed, &pins, &context).unwrap();
        assert!(!move_vm_runtime::take_verified_module_cache_misses().is_empty());
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let _ = move_vm_runtime::take_verified_module_cache_misses();
        let warm_state = make_state();
        let identity = warm_state.diagnostic_verifier_identity().unwrap();
        let warm =
            execute_batch_assuming_verified_parent(&warm_state, signed, &pins, &context, identity)
                .unwrap();
        assert!(move_vm_runtime::take_verified_module_cache_misses().is_empty());
        assert_eq!(cold.outputs_bcs, warm.outputs_bcs);
        assert_eq!(cold.statuses, warm.statuses);
        assert_eq!(cold.tx_roots, warm.tx_roots);
        assert_eq!(cold.final_root, warm.final_root);
        assert_eq!(cold.final_version, warm.final_version);
        assert_eq!(cold.outbox_root, warm.outbox_root);
        cold_state.ensure_no_extra().expect("cold witness closure");
        warm_state.ensure_no_extra().expect("warm witness closure");
    }

    #[test]
    fn closure_predicate_distinguishes_absence_missing_and_unused() {
        let _guard = crate::VERIFIER_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root =
            HashValue::from_hex("093ca30c7397760039de7f22b83946b4273a4684578219bf7d54eae3ed7ca9cc")
                .unwrap();
        let bytes = include_bytes!("../../fixtures/chain184-batch-warm/witness.bcs");
        // The pinned profile admits a deferred agent account, so the committed
        // witness ships that account row as an authenticated absence. Assert
        // the fixture condition directly instead of skipping the control when
        // the row is absent from the witness.
        let agent = {
            use aptos_types::account_config::AccountResource;
            StateKey::resource_typed::<AccountResource>(
                &"0x248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83"
                    .parse::<AccountAddress>()
                    .unwrap(),
            )
        }
        .unwrap();
        // Authenticated absence: a shipped row whose value is None reads as
        // Ok(None) and never enters the missing ledger. A plain is_ok() also
        // passes for a present value, so the value itself is checked.
        let present = WitnessState::new(root, 7, bytes).unwrap();
        assert!(
            present.test_row_keys().contains(&agent),
            "fixture must ship the agent account row"
        );
        assert!(
            present.get_state_value(&agent).unwrap().is_none(),
            "the shipped agent account row must authenticate absence"
        );
        assert!(present.missing_keys().unwrap().is_empty());
        // Missing opening: dropping that same shipped row turns the identical
        // read into an error and exactly one recorded missing opening, not an
        // authenticated absence.
        let mut gapped = WitnessState::new(root, 7, bytes).unwrap();
        assert!(gapped.test_remove_row(&agent));
        assert!(gapped.get_state_value(&agent).is_err());
        let missing = gapped.missing_keys().unwrap();
        assert_eq!(missing.len(), 1);
        assert!(missing.contains(&agent));
        let gap = gapped.ensure_no_extra().unwrap_err().to_string();
        assert!(gap.contains("state witness read was missing"), "{gap}");
        // Unused rows: reading one shipped row leaves the rest unused.
        let partial = WitnessState::new(root, 7, bytes).unwrap();
        assert!(partial.get_state_value(&agent).unwrap().is_none());
        let err = partial.ensure_no_extra().unwrap_err().to_string();
        assert!(err.contains("unused witness row"), "{err}");
    }

    #[test]
    fn a_witness_gap_never_yields_an_observation() {
        let _guard = crate::VERIFIER_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root =
            HashValue::from_hex("093ca30c7397760039de7f22b83946b4273a4684578219bf7d54eae3ed7ca9cc")
                .unwrap();
        let bytes = include_bytes!("../../fixtures/chain184-batch-warm/witness.bcs");
        let signed = include_bytes!("../../fixtures/chain184-batch-warm/transactions.bcs");
        let pins = TrustedPins {
            parent_version: 7,
            parent_root: root,
            framework_digest: String::new(),
            owner: "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
                .parse()
                .unwrap(),
            agent: "0x248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83"
                .parse()
                .unwrap(),
            payer: "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6"
                .parse()
                .unwrap(),
            provider: "0x39d9a7a255787180cb5622312c506b265b7ca3d08d6591d61859736e67cbbb68"
                .parse()
                .unwrap(),
            fee_holding: "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d"
                .parse()
                .unwrap(),
            fixture_module_sha3: HashValue::from_hex(
                "636a4b6dc78035598db6a98826057fc1320d229d004c188377867ddd22f21a21",
            )
            .unwrap(),
            vault_module_sha3: HashValue::from_hex(
                "5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb",
            )
            .unwrap(),
        };
        let context = BatchContext {
            instance: [0; 32],
            epoch: 0,
            height: 1,
        };
        // Establish the fixture condition from a cold run: the committed
        // witness yields an observation, and every row it ships is read.
        // Without that, a dropped row would say nothing about a read path.
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let intact = WitnessState::new(root, 7, bytes).unwrap();
        execute_batch(&intact, signed, &pins, &context)
            .expect("intact witness must yield an observation");
        let shipped = intact.test_row_keys();
        let read = intact.accessed_keys().unwrap();
        assert_eq!(
            read.len(),
            shipped.len(),
            "intact run must read every shipped row"
        );
        // Remove the agent account row the run above read. The adapter reads it
        // before execution, so the gap surfaces as a witness read failure and
        // is never taken for the authenticated absence the profile tolerates.
        let dropped = {
            use aptos_types::account_config::AccountResource;
            StateKey::resource_typed::<AccountResource>(&pins.agent).unwrap()
        };
        assert!(shipped.contains(&dropped));
        assert!(read.contains(&dropped));
        let mut gapped = WitnessState::new(root, 7, bytes).unwrap();
        assert!(gapped.test_remove_row(&dropped));
        let error = match execute_batch(&gapped, signed, &pins, &context) {
            Ok(observation) => panic!(
                "gapped witness yielded an observation with final_root {:?}",
                observation.final_root
            ),
            Err(error) => error,
        };
        // The rejection must be the omitted opening itself, not an unrelated
        // failure that merely leaves the batch without an observation.
        let chain = format!("{error:#}");
        assert!(chain.contains("state witness"), "{chain}");
        assert!(
            !chain.contains("witness closure at the adapter boundary"),
            "the pre-read rejection must not be attributed to the boundary: {chain}"
        );
        let missing = gapped.missing_keys().unwrap();
        assert_eq!(missing.len(), 1, "only the dropped row must be recorded");
        assert!(missing.contains(&dropped));
        // The closure predicate the adapter boundary enforces rejects the same
        // state, so no caller can treat this witness as closed.
        let closure = gapped
            .ensure_no_extra()
            .expect_err("gapped witness must not be closed");
        assert!(closure
            .to_string()
            .contains("state witness read was missing"));
    }

    /// The pre-read control above never reaches the adapter boundary, so it
    /// cannot show the final closure check is load-bearing. This control drops
    /// a row the adapter's own pre-execution reads never touch and that the VM
    /// only reads as an OPTIONAL on-chain config: the VM environment fetches
    /// `0x1::reconfiguration::Configuration` through
    /// `fetch_config_and_update_hash`, whose `ConfigStorage` read discards the
    /// storage error, so the missing opening is recorded but execution still
    /// completes. Reaching the observation is exactly the failure the boundary
    /// exists to stop, and with the boundary check deleted this same witness
    /// returned an observation with the intact run's final root.
    #[test]
    fn a_missing_witness_after_pre_read_is_rejected_at_the_adapter_boundary() {
        let _guard = crate::VERIFIER_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root =
            HashValue::from_hex("093ca30c7397760039de7f22b83946b4273a4684578219bf7d54eae3ed7ca9cc")
                .unwrap();
        let bytes = include_bytes!("../../fixtures/chain184-batch-warm/witness.bcs");
        let signed = include_bytes!("../../fixtures/chain184-batch-warm/transactions.bcs");
        let pins = TrustedPins {
            parent_version: 7,
            parent_root: root,
            framework_digest: String::new(),
            owner: "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
                .parse()
                .unwrap(),
            agent: "0x248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83"
                .parse()
                .unwrap(),
            payer: "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6"
                .parse()
                .unwrap(),
            provider: "0x39d9a7a255787180cb5622312c506b265b7ca3d08d6591d61859736e67cbbb68"
                .parse()
                .unwrap(),
            fee_holding: "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d"
                .parse()
                .unwrap(),
            fixture_module_sha3: HashValue::from_hex(
                "636a4b6dc78035598db6a98826057fc1320d229d004c188377867ddd22f21a21",
            )
            .unwrap(),
            vault_module_sha3: HashValue::from_hex(
                "5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb",
            )
            .unwrap(),
        };
        let context = BatchContext {
            instance: [0; 32],
            epoch: 0,
            height: 1,
        };
        let dropped = {
            use aptos_types::on_chain_config::ConfigurationResource;
            StateKey::on_chain_config::<ConfigurationResource>().unwrap()
        };
        // Fixture conditions, established from a cold run: the committed
        // witness yields an observation, ships the dropped row, and the intact
        // execution reads it. Without that, the removal below would say
        // nothing about either a read path or a tolerated absence.
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let intact = WitnessState::new(root, 7, bytes).unwrap();
        execute_batch(&intact, signed, &pins, &context)
            .expect("intact witness must yield an observation");
        assert!(
            intact.test_row_keys().contains(&dropped),
            "fixture must ship the reconfiguration config row"
        );
        assert!(
            intact.accessed_keys().unwrap().contains(&dropped),
            "intact execution must read the reconfiguration config row"
        );
        let mut gapped = WitnessState::new(root, 7, bytes).unwrap();
        assert!(gapped.test_remove_row(&dropped));
        // The gap is outside the replay guard's pre-execution reads: both
        // sender sequence rows still resolve, so the batch reaches execution
        // instead of failing the way the control above fails.
        assert_eq!(parent_sequence_of(&gapped, &pins.agent).unwrap(), None);
        assert!(parent_sequence_of(&gapped, &pins.owner).unwrap().is_some());
        assert!(gapped.missing_keys().unwrap().is_empty());
        let error = match execute_batch(&gapped, signed, &pins, &context) {
            Ok(observation) => panic!(
                "gapped witness yielded an observation with final_root {:?}",
                observation.final_root
            ),
            Err(error) => error,
        };
        // The rejection must carry the boundary context AND the omitted opening
        // that the VM tolerated, not a pre-read or VM status failure.
        let chain = format!("{error:#}");
        assert!(
            chain.contains("witness closure at the adapter boundary"),
            "{chain}"
        );
        assert!(chain.contains("state witness read was missing"), "{chain}");
        let missing = gapped.missing_keys().unwrap();
        assert_eq!(missing.len(), 1, "only the dropped row must be recorded");
        assert!(missing.contains(&dropped));
    }

    #[test]
    fn every_index_requires_its_consecutive_sequence() {
        assert!(check_replay_sequence(None, 0, ReplayProtector::SequenceNumber(0)).is_ok());
        assert!(check_replay_sequence(None, 5, ReplayProtector::SequenceNumber(5)).is_ok());
        assert!(check_replay_sequence(Some(7), 2, ReplayProtector::SequenceNumber(9)).is_ok());
        assert!(check_replay_sequence(Some(7), 2, ReplayProtector::SequenceNumber(7)).is_err());
        assert!(check_replay_sequence(None, 3, ReplayProtector::SequenceNumber(2)).is_err());
    }
}

#[derive(serde::Deserialize)]
struct Vault {
    owner: AccountAddress,
    custody: u64,
    capabilities: AccountAddress,
    next_id: u64,
    receipts: u64,
}
#[derive(serde::Deserialize)]
struct Capability {
    id: u64,
    owner: AccountAddress,
    agent: AccountAddress,
    total: u64,
    spent: u64,
    expiry: u64,
    min: u64,
    max: u64,
    recipients: Vec<AccountAddress>,
    revoked: bool,
    nonces: AccountAddress,
}
#[derive(serde::Deserialize)]
struct PaymentEvent {
    id: u64,
    owner: AccountAddress,
    agent: AccountAddress,
    nonce: u64,
    recipient: AccountAddress,
    amount: u64,
    spent: u64,
    remaining: u64,
    statement: Vec<u8>,
    _time: u64,
}

fn typed_grant(
    state: &impl TStateView<Key = StateKey>,
    pins: &TrustedPins,
    observed: &PaymentState,
) -> Result<Capability> {
    use aptos_types::state_store::table::TableHandle;
    let tag = format!(
        "{}::payment_vault::Vault<{}::fixture_alpha::Alpha>",
        pins.owner.to_hex_literal(),
        pins.owner.to_hex_literal()
    )
    .parse()?;
    let vault_bytes = state
        .get_state_value(&StateKey::resource(&pins.owner, &tag)?)?
        .context("required vault absent")?;
    let vault: Vault = bcs::from_bytes(vault_bytes.bytes())?;
    let cap_bytes = state
        .get_state_value(&StateKey::table_item(
            &TableHandle(vault.capabilities),
            pins.agent.as_ref(),
        ))?
        .context("required grant absent")?;
    let cap: Capability = bcs::from_bytes(cap_bytes.bytes())?;
    ensure!(
        vault.owner == pins.owner
            && vault.custody == observed.vault
            && vault.receipts == observed.receipts
            && vault.next_id > cap.id
            && cap.owner == pins.owner
            && cap.agent == pins.agent
            && cap.total.checked_sub(cap.spent) == Some(observed.grant_remaining)
            && cap.recipients.contains(&pins.provider)
            && !cap.revoked
            && cap.min == 0,
        "typed grant mismatch"
    );
    Ok(cap)
}
/// Classify one VM status. Kept success and kept Move abort are batch
/// outcomes; anything else (discard, retry) cannot be part of a fee-conserving
/// batch and fails the derivation.
pub fn classify(status: &TransactionStatus) -> Result<BatchTxStatus> {
    match status {
        TransactionStatus::Keep(ExecutionStatus::Success) => Ok(BatchTxStatus::Success),
        TransactionStatus::Keep(ExecutionStatus::MoveAbort { code, .. }) => {
            Ok(BatchTxStatus::KeptAbort { code: *code })
        }
        other => bail!("non-kept status in batch: {other:?}"),
    }
}

#[cfg(test)]
mod classify_tests {
    use super::*;
    #[test]
    fn success_and_kept_abort_classify() {
        assert_eq!(
            classify(&TransactionStatus::Keep(ExecutionStatus::Success)).ok(),
            Some(BatchTxStatus::Success)
        );
        assert_eq!(
            classify(&TransactionStatus::Keep(ExecutionStatus::MoveAbort {
                location: move_core_types::vm_status::AbortLocation::Script,
                code: 204,
                info: None,
            }))
            .ok(),
            Some(BatchTxStatus::KeptAbort { code: 204 })
        );
    }
    #[test]
    fn discard_and_retry_reject_the_batch() {
        assert!(classify(&TransactionStatus::Discard(
            aptos_types::vm_status::DiscardedVMStatus::VERIFICATION_ERROR
        ))
        .is_err());
        assert!(classify(&TransactionStatus::Retry).is_err());
    }
}

/// Execute an ordered N-transaction payment batch over one sparse witness with
/// one VM/module cache. The observation semantics per transaction follow
/// `chain184_sparse_alpha`; the fixed two-transaction shape, the pinned
/// success/abort positions and the pinned abort code are removed.
/// Observe the final withdrawal transaction: exact event allowlist, the
/// typed request, the obligation leaf derivation, the fee triple, and the
/// conservation checks (Alpha state unchanged, TAO supply decreased by the
/// withdrawn amount, payer/holding net fee).
#[allow(clippy::too_many_arguments)]
fn observe_withdrawal(
    tx: &SignedTransaction,
    output: &TransactionOutput,
    index: usize,
    pins: &TrustedPins,
    context: &BatchContext,
    state: &mut CumulativeOverlay<'_>,
    fees: &mut Vec<Fee>,
    payment_states: &mut Vec<PaymentState>,
    tao_supply: &mut Vec<Supply>,
    alpha_total_supply: &mut Vec<Option<u128>>,
    payer_balances: &mut Vec<u64>,
    holding_balances: &mut Vec<u64>,
    withdrawal: &mut Option<WithdrawalObservation>,
) -> Result<()> {
    let withdrawal_event: move_core_types::language_storage::TypeTag =
        "0x1::tao_withdraw::WithdrawalRequested".parse()?;
    let fee_event: move_core_types::language_storage::TypeTag =
        "0x1::transaction_fee::FeeStatement".parse()?;
    let deposit_event: move_core_types::language_storage::TypeTag =
        "0x1::fungible_asset::Deposit".parse()?;
    let withdraw_event: move_core_types::language_storage::TypeTag =
        "0x1::fungible_asset::Withdraw".parse()?;
    ensure!(
        output.events().len() == 5
            && output.events()[0].type_tag() == &withdraw_event
            && output.events()[1].type_tag() == &withdrawal_event
            && output.events()[2].type_tag() == &withdraw_event
            && output.events()[3].type_tag() == &deposit_event
            && output.events()[4].type_tag() == &fee_event,
        "unsupported withdrawal events"
    );
    #[derive(serde::Deserialize)]
    struct WithdrawalRequested {
        sender: AccountAddress,
        nonce: u64,
        amount: u64,
        beneficiary: Vec<u8>,
    }
    let event: WithdrawalRequested = bcs::from_bytes(output.events()[1].event_data())?;
    let TransactionPayload::EntryFunction(entry) = tx.payload() else {
        unreachable!()
    };
    let nonce: u64 = bcs::from_bytes(&entry.args()[0])?;
    let amount: u64 = bcs::from_bytes(&entry.args()[1])?;
    let beneficiary: Vec<u8> = bcs::from_bytes(&entry.args()[2])?;
    ensure!(
        event.sender == pins.owner
            && event.nonce == nonce
            && event.amount == amount
            && event.beneficiary == beneficiary
            && amount > 0
            && beneficiary.len() == 32,
        "withdrawal request mismatch"
    );
    let beneficiary: [u8; 32] = beneficiary.as_slice().try_into()?;
    // The sender's store withdrawal of the requested amount.
    let amount_withdraw: (AccountAddress, u64) = bcs::from_bytes(output.events()[0].event_data())?;
    ensure!(
        amount_withdraw
            == (
                aptos_types::account_address::create_derived_object_address(
                    pins.owner,
                    AccountAddress::TEN
                ),
                amount
            ),
        "withdrawal amount event mismatch"
    );
    // Canonical request digest and intent, exactly as the retained
    // withdrawal lineage derives them.
    let mut request = b"ranvier/tao-withdrawal/request/v1\0".to_vec();
    request.extend_from_slice(event.sender.as_ref());
    request.extend_from_slice(&event.nonce.to_be_bytes());
    request.extend_from_slice(&event.amount.to_be_bytes());
    request.extend_from_slice(&event.beneficiary);
    let request_digest = ranvier_core::sha256::sha256(&request);
    let intent = ranvier_core::tao_statement::withdrawal_intent(&context.instance, &request_digest);
    let obligation = ranvier_core::tao_statement::Obligation {
        instance: context.instance,
        epoch: context.epoch,
        height: context.height,
        // This profile admits a single obligation, at position zero in the outbox.
        index: 0,
        intent,
        kind: ranvier_core::tao_statement::Kind::Withdrawal,
        amount,
        beneficiary,
    };
    ensure!(
        obligation.bytes().is_some(),
        "withdrawal leaf must be redeemable"
    );
    *withdrawal = Some(WithdrawalObservation {
        index,
        sender: event.sender,
        nonce,
        amount,
        beneficiary,
        request_digest,
        intent,
        obligation,
    });
    // Fee triple at offset 2, the same shape as a payment.
    let fee = output
        .try_extract_fee_statement()?
        .context("missing fee statement")?;
    ensure!(fee.gas_used() == output.gas_used(), "gas mismatch");
    let mut old_values = StateSnapshot::new();
    for (key, _) in output.write_set().write_op_iter() {
        if let Some(value) = state.get_state_value(key)? {
            old_values.insert(key.clone(), value);
        }
    }
    let principal = crate::storage_principal::storage_principal(&old_values, output);
    ensure!(
        fee.storage_fee_refund() == 0
            && principal.slot.removed_rao == 0
            && principal.bytes.removed_rao == 0,
        "refund attribution unsupported"
    );
    let added = principal
        .slot
        .added_rao
        .checked_add(principal.bytes.added_rao)
        .context("principal overflow")?;
    ensure!(
        added == u128::from(fee.storage_fee_used()),
        "storage principal mismatch"
    );
    let transfer = u128::from(fee.gas_used()) * u128::from(tx.gas_unit_price());
    let transfer_u64 = u64::try_from(transfer).context("fee transfer overflow")?;
    let fee_withdraw: (AccountAddress, u64) = bcs::from_bytes(output.events()[2].event_data())?;
    let fee_deposit: (AccountAddress, u64) = bcs::from_bytes(output.events()[3].event_data())?;
    ensure!(
        fee_withdraw
            == (
                aptos_types::account_address::create_derived_object_address(
                    pins.payer,
                    AccountAddress::TEN
                ),
                transfer_u64
            )
            && fee_deposit
                == (
                    aptos_types::account_address::create_derived_object_address(
                        pins.fee_holding,
                        AccountAddress::TEN
                    ),
                    transfer_u64
                ),
        "fee transfer event mismatch"
    );
    let non_storage = transfer.checked_sub(added).context("storage exceeds fee")?;
    fees.push(Fee {
        gas_used: fee.gas_used(),
        gas_unit_price: tx.gas_unit_price(),
        storage_fee: fee.storage_fee_used(),
        storage_refund: fee.storage_fee_refund(),
        fee_transfer: transfer,
        non_storage_fee: non_storage,
        principal,
    });
    state.apply(output)?;
    payment_states.push(payment_state(state, pins)?);
    ensure!(
        payment_states[index] == payment_states[index + 1],
        "withdrawal changed Alpha state"
    );
    tao_supply.push(supply(state)?);
    alpha_total_supply.push(alpha_supply(state, pins.owner)?);
    let alpha_count = alpha_total_supply.len();
    // This private TEST profile deliberately has an untracked Alpha supply.
    // `None` is an explicit expected representation, not a numeric balance.
    ensure!(
        alpha_count >= 2
            && alpha_total_supply[alpha_count - 2].is_none()
            && alpha_total_supply[alpha_count - 1].is_none(),
        "unexpected Alpha supply representation"
    );
    payer_balances.push(balance(state, pins.payer)?);
    holding_balances.push(balance(state, pins.fee_holding)?);
    let net_fee = i128::from(fee.gas_used()) * i128::from(tx.gas_unit_price())
        - i128::from(fee.storage_fee_refund());
    let n = payer_balances.len();
    ensure!(
        i128::from(payer_balances[n - 2]) - i128::from(payer_balances[n - 1]) == net_fee,
        "payer balance mismatch"
    );
    ensure!(
        i128::from(holding_balances[n - 1]) - i128::from(holding_balances[n - 2]) == net_fee,
        "fee holding mismatch"
    );
    // The withdrawal leaves represented supply by exactly the amount.
    let before_total = tao_supply[n - 2].total.context("untracked pre supply")?;
    let after_total = tao_supply[n - 1].total.context("untracked post supply")?;
    ensure!(
        before_total.checked_sub(u128::from(amount)) == Some(after_total),
        "withdrawal supply mismatch"
    );
    Ok(())
}

fn reject_profile_writes(outputs: &[TransactionOutput]) -> Result<()> {
    let feature_key = StateKey::on_chain_config::<aptos_types::on_chain_config::Features>()?;
    let gas_v1_key = StateKey::on_chain_config::<aptos_types::on_chain_config::GasSchedule>()?;
    let gas_key = StateKey::on_chain_config::<aptos_types::on_chain_config::GasScheduleV2>()?;
    let clock_key =
        StateKey::on_chain_config::<aptos_types::on_chain_config::CurrentTimeMicroseconds>()?;
    let cursor_key =
        StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?;
    for output in outputs {
        for (key, _) in output.write_set().write_op_iter() {
            ensure!(
                key != &feature_key
                    && key != &gas_v1_key
                    && key != &gas_key
                    && key != &clock_key
                    && key != &cursor_key,
                "profile, cursor or clock write"
            );
            if let aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(path) =
                key.inner()
            {
                ensure!(path.try_get_module_id().is_none(), "module write");
            }
        }
    }
    Ok(())
}

const RETAINED_ALPHA: &str = "0xc91c5d4e02974d0926718d27587abca25253026a208d8a08671b14db3dd50100";

/// Validate both conversion directions and hook absence on each state boundary.
/// Returned table keys are then forbidden in each output write set.
fn checked_conversion_keys(
    state: &impl TStateView<Key = StateKey>,
    owner: AccountAddress,
    alpha: AccountAddress,
) -> Result<[StateKey; 2]> {
    use aptos_types::{
        account_config::{ObjectGroupResource, TypeInfoResource},
        state_store::table::TableHandle,
    };
    use move_core_types::{language_storage::StructTag, move_resource::MoveStructType};
    ensure!(
        super::chain184_sparse_alpha::paired_metadata(
            state,
            &AccountAddress::ONE,
            "tao_coin",
            "TaoCoin"
        )? == Some(AccountAddress::TEN),
        "TAO conversion mapping changed"
    );
    let found =
        super::chain184_sparse_alpha::paired_metadata(state, &owner, "fixture_alpha", "Alpha")?;
    ensure!(
        found == Some(alpha),
        "Alpha conversion mapping changed: pinned {alpha:x}, found {found:?}"
    );
    let map_key = StateKey::resource(
        &AccountAddress::ONE,
        &"0x1::coin::CoinConversionMap".parse()?,
    )?;
    let map = state
        .get_state_value(&map_key)?
        .context("conversion map missing")?;
    let handle: TableHandle = bcs::from_bytes(map.bytes())?;
    let infos = [
        TypeInfoResource {
            account_address: AccountAddress::ONE,
            module_name: b"tao_coin".to_vec(),
            struct_name: b"TaoCoin".to_vec(),
        },
        TypeInfoResource {
            account_address: owner,
            module_name: b"fixture_alpha".to_vec(),
            struct_name: b"Alpha".to_vec(),
        },
    ];
    let paired: StructTag = "0x1::coin::PairedCoinType".parse()?;
    let refs: StructTag = "0x1::coin::PairedFungibleAssetRefs".parse()?;
    let core: StructTag = "0x1::object::ObjectCore".parse()?;
    let metadata: StructTag = "0x1::fungible_asset::Metadata".parse()?;
    let forbidden: Vec<StructTag> = [
        "0x1::fungible_asset::DispatchFunctionStore",
        "0x1::fungible_asset::DeriveSupply",
        "0x1::dispatchable_fungible_asset::TransferRefStore",
    ]
    .iter()
    .map(|s| s.parse())
    .collect::<Result<_, _>>()?;
    for (address, expected) in [(AccountAddress::TEN, &infos[0]), (alpha, &infos[1])] {
        let key = StateKey::resource_group(&address, &ObjectGroupResource::struct_tag());
        let value = state
            .get_state_value(&key)?
            .context("asset metadata group missing")?;
        let group: ObjectGroupResource = bcs::from_bytes(value.bytes())?;
        let actual: TypeInfoResource =
            bcs::from_bytes(group.group.get(&paired).context("paired type missing")?)?;
        ensure!(
            &actual == expected
                && group.group.contains_key(&refs)
                && group.group.contains_key(&core)
                && group.group.contains_key(&metadata)
                && forbidden.iter().all(|tag| !group.group.contains_key(tag)),
            "asset pairing or hook state invalid"
        );
    }
    Ok([
        StateKey::table_item(&handle, &bcs::to_bytes(&infos[0])?),
        StateKey::table_item(&handle, &bcs::to_bytes(&infos[1])?),
    ])
}

/// Reject direct authority-resource writes and mutation of the paired FA
/// authority member. This guards every intermediate output, not just the end.
fn reject_tao_authority_writes(
    state: &impl TStateView<Key = StateKey>,
    output: &TransactionOutput,
    expected_burn: u64,
    expected_alpha_increase: u64,
    conversion_keys: &[StateKey],
    alpha_addr: AccountAddress,
) -> Result<()> {
    use aptos_types::{
        account_config::ObjectGroupResource, state_store::state_key::inner::StateKeyInner,
        write_set::TransactionWrite,
    };
    use move_core_types::{language_storage::StructTag, move_resource::MoveStructType};
    let denied: Vec<StructTag> = [
        "0x1::tao_deposit::Mint",
        "0x1::tao_coin::MintCapStore",
        "0x1::tao_coin::Delegations",
        "0x1::stake::AptosCoinCapabilities",
        "0x1::transaction_fee::AptosCoinCapabilities",
        "0x1::transaction_fee::AptosCoinMintCapability",
        "0x1::managed_coin::Capabilities<0x1::tao_coin::TaoCoin>",
        "0x1::coin::CoinInfo<0x1::tao_coin::TaoCoin>",
        "0x1::coin::PairedFungibleAssetRefs",
        "0x1::coin::CoinConversionMap",
        "0x1::coin::PairedCoinType",
    ]
    .iter()
    .map(|s| s.parse())
    .collect::<Result<_, _>>()?;
    let metadata_key =
        StateKey::resource_group(&AccountAddress::TEN, &ObjectGroupResource::struct_tag());
    let alpha_key = StateKey::resource_group(&alpha_addr, &ObjectGroupResource::struct_tag());
    let refs: StructTag = "0x1::coin::PairedFungibleAssetRefs".parse()?;
    let supply: StructTag = "0x1::fungible_asset::ConcurrentSupply".parse()?;
    let core: StructTag = "0x1::object::ObjectCore".parse()?;
    let metadata: StructTag = "0x1::fungible_asset::Metadata".parse()?;
    let forbidden: Vec<StructTag> = [
        "0x1::fungible_asset::DispatchFunctionStore",
        "0x1::fungible_asset::DeriveSupply",
        "0x1::dispatchable_fungible_asset::TransferRefStore",
    ]
    .iter()
    .map(|s| s.parse())
    .collect::<Result<_, _>>()?;
    let mut saw_tao_supply = false;
    let mut saw_alpha_supply = false;
    for (key, op) in output.write_set().write_op_iter() {
        ensure!(
            !conversion_keys.contains(key),
            "TAO or Alpha conversion row write"
        );
        if let StateKeyInner::AccessPath(path) = key.inner() {
            if let Some(tag) = path.get_struct_tag() {
                ensure!(!denied.contains(&tag), "TAO authority or CoinInfo write");
            }
        }
        if key == &metadata_key || key == &alpha_key {
            ensure!(
                op.is_modification(),
                "asset metadata group creation or deletion"
            );
            let before = state
                .get_state_value(key)?
                .context("missing asset metadata group")?;
            ensure!(
                before.metadata().slot_deposit() == op.metadata().slot_deposit()
                    && before.metadata().bytes_deposit() == op.metadata().bytes_deposit(),
                "asset metadata slot liability changed"
            );
            let mut old: ObjectGroupResource = bcs::from_bytes(before.bytes())?;
            let mut new: ObjectGroupResource =
                bcs::from_bytes(op.bytes().context("missing asset metadata write")?)?;
            for tag in [&core, &metadata] {
                ensure!(
                    old.group.contains_key(tag) && old.group.get(tag) == new.group.get(tag),
                    "asset object core or metadata changed"
                );
            }
            for tag in &forbidden {
                ensure!(
                    !new.group.contains_key(tag),
                    "unsupported asset dispatch authority"
                );
            }
            if key == &metadata_key {
                ensure!(
                    old.group.contains_key(&refs) && old.group.get(&refs) == new.group.get(&refs),
                    "TAO paired authority member changed"
                );
                let old_bytes = old
                    .group
                    .remove(&supply)
                    .context("old TAO supply missing")?;
                let new_bytes = new
                    .group
                    .remove(&supply)
                    .context("new TAO supply missing")?;
                let (before, old_max): (u128, u128) = bcs::from_bytes(&old_bytes)?;
                let (after, new_max): (u128, u128) = bcs::from_bytes(&new_bytes)?;
                ensure!(
                    before.checked_sub(u128::from(expected_burn)) == Some(after)
                        && old_max == new_max
                        && old == new,
                    "unexpected TAO metadata or supply change"
                );
                saw_tao_supply = true;
            } else {
                // The fixture transfers coin-backed Alpha into a paired FA
                // store; its FA component rises by exactly the paid amount.
                let old_bytes = old
                    .group
                    .remove(&supply)
                    .context("old Alpha supply missing")?;
                let new_bytes = new
                    .group
                    .remove(&supply)
                    .context("new Alpha supply missing")?;
                let (before, old_max): (u128, u128) = bcs::from_bytes(&old_bytes)?;
                let (after, new_max): (u128, u128) = bcs::from_bytes(&new_bytes)?;
                ensure!(
                    before.checked_add(u128::from(expected_alpha_increase)) == Some(after)
                        && old_max == new_max
                        && old == new,
                    "unexpected Alpha metadata or supply change"
                );
                saw_alpha_supply = true;
            }
        }
    }
    ensure!(
        expected_burn == 0 || saw_tao_supply,
        "missing TAO burn supply write"
    );
    ensure!(
        expected_alpha_increase == 0 || saw_alpha_supply,
        "missing Alpha conversion supply write"
    );
    Ok(())
}

/// Execute the batch without assuming prior verification of parent modules.
pub fn execute_batch(
    witness: &WitnessState,
    signed_bcs: &[u8],
    pins: &TrustedPins,
    context: &BatchContext,
) -> Result<BatchObservation> {
    execute_batch_inner(
        witness,
        signed_bcs,
        pins,
        context,
        None,
        RETAINED_ALPHA.parse()?,
    )
}

/// Host diagnostics for the public test seed 00..1f. Neither normal execution
/// nor the guest selects this identity from witness data.
#[cfg(all(feature = "local-batch-fixtures", not(target_os = "zkvm")))]
pub fn execute_fixture_batch(
    witness: &WitnessState,
    signed_bcs: &[u8],
    pins: &TrustedPins,
    context: &BatchContext,
) -> Result<BatchObservation> {
    ensure!(
        pins.owner.to_hex_literal()
            == "0x8874d5a0fa6e394c46f709b26157efdb7d69a7e928a490b6a30ed74b14cf7985"
            && pins.payer.to_hex_literal()
                == "0xebbc6aa94b99b4ba8e3cbf56bc19530d121acd4badb00e5bf81d6015c3d5ec82",
        "wrong diagnostic fixture identity"
    );
    execute_batch_inner(
        witness,
        signed_bcs,
        pins,
        context,
        None,
        "0xfc6a8bc59eb9979d5e1fb4d02af086cd791c7e01466b6af2c98bbf2e09e4184c".parse()?,
    )
}

/// Diagnostic only: the caller assumes authenticated parent modules passed
/// verification under `identity`. A state root does not establish that fact.
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
pub fn execute_batch_assuming_verified_parent(
    witness: &WitnessState,
    signed_bcs: &[u8],
    pins: &TrustedPins,
    context: &BatchContext,
    identity: move_vm_runtime::VerifierIdentity,
) -> Result<BatchObservation> {
    execute_batch_inner(
        witness,
        signed_bcs,
        pins,
        context,
        Some(identity),
        RETAINED_ALPHA.parse()?,
    )
}

#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
type DiagnosticIdentity = move_vm_runtime::VerifierIdentity;
#[cfg(not(any(test, all(target_os = "zkvm", target_arch = "riscv64"))))]
type DiagnosticIdentity = ();

fn execute_batch_inner(
    witness: &WitnessState,
    signed_bcs: &[u8],
    pins: &TrustedPins,
    context: &BatchContext,
    assumption: Option<DiagnosticIdentity>,
    alpha: AccountAddress,
) -> Result<BatchObservation> {
    ensure!(
        witness.version() == pins.parent_version && witness.root() == pins.parent_root,
        "wrong authenticated parent"
    );
    let chain = ChainId::fetch_config(witness).context("missing chain")?;
    ensure!(chain.id() == 184, "wrong chain184");
    let mut module_ids = Vec::new();
    for (name, expected) in [
        ("fixture_alpha", pins.fixture_module_sha3),
        ("payment_vault", pins.vault_module_sha3),
    ] {
        let id = ModuleId::new(pins.owner, Identifier::new(name)?);
        let value = witness
            .get_state_value(&StateKey::module_id(&id))?
            .context("fixture module missing")?;
        ensure!(
            HashValue::sha3_256_of(value.bytes()) == expected,
            "fixture module mismatch"
        );
        module_ids.push(id);
    }
    let txns: Vec<SignedTransaction> =
        bcs::from_bytes(signed_bcs).context("invalid signed batch")?;
    ensure!(
        bcs::to_bytes(&txns)? == signed_bcs && !txns.is_empty() && txns.len() <= MAX_BATCH_TXNS,
        "expected a nonempty bounded canonical signed batch"
    );
    // The pinned profile permits deferred creation of the agent account. The
    // authenticated absence is distinct from a missing witness opening.
    let agent_sequence = parent_sequence_of(witness, &pins.agent)?;
    let owner_sequence = parent_sequence_of(witness, &pins.owner)?;
    // This prototype admits N agent payments followed by at most one owner
    // withdrawal as the final transaction. The sequencer's confirmed stream
    // fixes the order; per-sender sequences must be consecutive within it.
    let mut withdrawal_index = None;
    for (index, tx) in txns.iter().enumerate() {
        if is_withdrawal(tx, pins)? {
            ensure!(
                withdrawal_index.is_none(),
                "multiple withdrawals unsupported"
            );
            withdrawal_index = Some(index);
        }
    }
    ensure!(
        withdrawal_index.is_none_or(|index| index + 1 == txns.len()),
        "withdrawal must be the final transaction"
    );
    let mut agent_seen = 0u64;
    let mut owner_seen = 0u64;
    let mut checked = Vec::with_capacity(txns.len());
    for (index, tx) in txns.iter().enumerate() {
        let is_withdrawal_tx = withdrawal_index == Some(index);
        let (sender, parent, seen) = if is_withdrawal_tx {
            (pins.owner, owner_sequence, &mut owner_seen)
        } else {
            (pins.agent, agent_sequence, &mut agent_seen)
        };
        check_replay_sequence(parent, *seen as usize, tx.replay_protector())?;
        *seen += 1;
        ensure!(
            tx.chain_id() == chain && tx.sender() == sender,
            "sender or chain mismatch"
        );
        match tx.authenticator_ref() {
            TransactionAuthenticator::FeePayer {
                sender: AccountAuthenticator::Ed25519 { .. },
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_signer: AccountAuthenticator::Ed25519 { .. },
                fee_payer_address,
                ..
            } if secondary_signer_addresses.is_empty()
                && secondary_signers.is_empty()
                && *fee_payer_address == pins.payer => {}
            _ => bail!("unsupported authenticator"),
        }
        let TransactionPayload::EntryFunction(entry) = tx.payload() else {
            bail!("unsupported payload")
        };
        if is_withdrawal_tx {
            ensure!(
                entry.module() == &"0x1::tao_withdraw".parse::<ModuleId>()?
                    && entry.function().as_str() == "withdraw"
                    && entry.ty_args().is_empty()
                    && entry.args().len() == 3,
                "unsupported withdrawal entry"
            );
            let nonce: u64 = bcs::from_bytes(&entry.args()[0])?;
            let amount: u64 = bcs::from_bytes(&entry.args()[1])?;
            let beneficiary: Vec<u8> = bcs::from_bytes(&entry.args()[2])?;
            ensure!(
                amount > 0 && beneficiary.len() == 32,
                "unsupported withdrawal arguments"
            );
            let _ = nonce;
        } else {
            ensure!(
                entry.module() == &module_ids[0]
                    && entry.function().as_str() == "pay"
                    && entry.ty_args().is_empty()
                    && entry.args().len() == 4,
                "unsupported entry"
            );
            let owner: AccountAddress = bcs::from_bytes(&entry.args()[0])?;
            let nonce: u64 = bcs::from_bytes(&entry.args()[1])?;
            let provider: AccountAddress = bcs::from_bytes(&entry.args()[2])?;
            let amount: u64 = bcs::from_bytes(&entry.args()[3])?;
            ensure!(
                owner == pins.owner
                    && provider == pins.provider
                    && nonce == index as u64
                    && amount > 0,
                "unsupported payment arguments"
            );
            ensure!(
                txns[0].sequence_number().checked_add(u64::try_from(index)?)
                    == Some(tx.sequence_number()),
                "signed order mismatch"
            );
        }
        checked.push(CheckedForExecution::check(tx.clone()).context("invalid signature")?);
    }
    // One executor, one VM/module cache, one gas schedule for the whole batch.
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: u64::try_from(txns.len())?
            .checked_mul(2_000_000)
            .context("block gas cap overflow")?,
    })?;
    let outputs = match assumption {
        #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
        Some(identity) => executor.execute_checked_assuming_verified_parent(
            witness,
            checked,
            Mode::SequentialOnly,
            identity,
        )?,
        #[cfg(not(any(test, all(target_os = "zkvm", target_arch = "riscv64"))))]
        Some(()) => unreachable!("diagnostic assumption is unavailable on this target"),
        None => executor.execute_checked(witness, checked, Mode::SequentialOnly)?,
    };
    ensure!(outputs.len() == txns.len(), "VM output count");
    let statuses = outputs
        .iter()
        .map(|output| classify(output.status()))
        .collect::<Result<Vec<_>>>()?;
    // No transaction in the range may change the execution profile, the
    // deposit cursor, the clock or any module; a kept abort that touched them
    // is a protocol violation, not a payment failure.
    reject_profile_writes(&outputs)?;
    let roots = witness.roots_after(&outputs)?;
    let mut state = CumulativeOverlay::new(witness);
    let conversion_keys = checked_conversion_keys(&state, pins.owner, alpha)?;
    let mut fees = Vec::with_capacity(txns.len());
    let mut alpha_effects = Vec::with_capacity(txns.len());
    let mut capability_expirations = Vec::with_capacity(txns.len());
    let mut payment_states = vec![payment_state(&state, pins)?];
    let mut tao_supply = vec![supply(&state)?];
    let mut alpha_total_supply = vec![alpha_supply(&state, pins.owner)?];
    let mut payer_balances = vec![balance(&state, pins.payer)?];
    let mut holding_balances = vec![balance(&state, pins.fee_holding)?];
    let alpha_type: move_core_types::language_storage::TypeTag =
        format!("{}::fixture_alpha::Alpha", pins.owner.to_hex_literal()).parse()?;
    let alpha_metadata_addr =
        alpha_metadata(&state, pins.owner)?.context("Alpha metadata absent")?;
    let mut withdrawal = None;
    for (index, (tx, output)) in txns.iter().zip(&outputs).enumerate() {
        super::general_user_output::check_user_output(&state, output, &[])?;
        let expected_burn = if withdrawal_index == Some(index) {
            let TransactionPayload::EntryFunction(entry) = tx.payload() else {
                unreachable!()
            };
            bcs::from_bytes::<u64>(&entry.args()[1])?
        } else {
            0
        };
        let expected_alpha_increase = if withdrawal_index != Some(index)
            && matches!(statuses[index], BatchTxStatus::Success)
        {
            let TransactionPayload::EntryFunction(entry) = tx.payload() else {
                unreachable!()
            };
            bcs::from_bytes::<u64>(&entry.args()[3])?
        } else {
            0
        };
        reject_tao_authority_writes(
            &state,
            output,
            expected_burn,
            expected_alpha_increase,
            &conversion_keys,
            alpha,
        )?;
        let status = &statuses[index];
        let before = typed_grant(&state, pins, &payment_states[index])?;
        capability_expirations.push(before.expiry);
        let event_type: move_core_types::language_storage::TypeTag = format!(
            "{}::payment_vault::PaymentExecuted",
            pins.owner.to_hex_literal()
        )
        .parse()?;
        if withdrawal_index == Some(index) {
            observe_withdrawal(
                tx,
                output,
                index,
                pins,
                context,
                &mut state,
                &mut fees,
                &mut payment_states,
                &mut tao_supply,
                &mut alpha_total_supply,
                &mut payer_balances,
                &mut holding_balances,
                &mut withdrawal,
            )?;
            ensure!(
                checked_conversion_keys(&state, pins.owner, alpha)? == conversion_keys,
                "conversion keys changed"
            );
            continue;
        }
        let events: Vec<_> = output
            .events()
            .iter()
            .filter(|event| event.type_tag() == &event_type)
            .collect();
        let fee_event: move_core_types::language_storage::TypeTag =
            "0x1::transaction_fee::FeeStatement".parse()?;
        let deposit_event: move_core_types::language_storage::TypeTag =
            "0x1::fungible_asset::Deposit".parse()?;
        let withdraw_event: move_core_types::language_storage::TypeTag =
            "0x1::fungible_asset::Withdraw".parse()?;
        // Success carries the Alpha deposit and the payment receipt before the
        // three fee events; a kept abort carries only the three fee events.
        // Both shapes end in exactly [Withdraw, Deposit, FeeStatement].
        let success = matches!(status, BatchTxStatus::Success);
        let offset = usize::from(success) * 2;
        ensure!(
            output.events().len() == offset + 3
                && output.events()[offset].type_tag() == &withdraw_event
                && output.events()[offset + 1].type_tag() == &deposit_event
                && output.events()[offset + 2].type_tag() == &fee_event,
            "unsupported fee events"
        );
        if success {
            ensure!(
                events.len() == 1
                    && output.events()[0].type_tag() == &deposit_event
                    && output.events()[1].type_tag() == &event_type,
                "unsupported success events"
            );
            let event: PaymentEvent = bcs::from_bytes(events[0].event_data())?;
            let TransactionPayload::EntryFunction(entry) = tx.payload() else {
                unreachable!()
            };
            let amount: u64 = bcs::from_bytes(&entry.args()[3])?;
            let deposit: (AccountAddress, u64) = bcs::from_bytes(output.events()[0].event_data())?;
            ensure!(
                deposit
                    == (
                        aptos_types::account_address::create_derived_object_address(
                            pins.provider,
                            alpha_metadata_addr
                        ),
                        amount
                    ),
                "Alpha deposit mismatch"
            );
            ensure!(
                event.id == before.id
                    && event.owner == pins.owner
                    && event.agent == pins.agent
                    && event.nonce == index as u64
                    && event.recipient == pins.provider
                    && event.amount == amount
                    && event.statement == b"service"
                    && before.spent.checked_add(amount) == Some(event.spent)
                    && before.total.checked_sub(event.spent) == Some(event.remaining),
                "typed payment event mismatch"
            );
        } else {
            // A kept abort is recorded with its fee; it must not change Alpha
            // application state.
            ensure!(events.is_empty(), "unsupported kept-abort events");
        }
        ensure!(!output.has_new_epoch_event(), "epoch change unsupported");
        let fee = output
            .try_extract_fee_statement()?
            .context("missing fee statement")?;
        ensure!(fee.gas_used() == output.gas_used(), "gas mismatch");
        let mut old_values = StateSnapshot::new();
        for (key, _) in output.write_set().write_op_iter() {
            if let Some(value) = state.get_state_value(key)? {
                old_values.insert(key.clone(), value);
            }
        }
        let principal = crate::storage_principal::storage_principal(&old_values, output);
        ensure!(
            fee.storage_fee_refund() == 0
                && principal.slot.removed_rao == 0
                && principal.bytes.removed_rao == 0,
            "refund attribution unsupported"
        );
        let added = principal
            .slot
            .added_rao
            .checked_add(principal.bytes.added_rao)
            .context("principal overflow")?;
        ensure!(
            added == u128::from(fee.storage_fee_used()),
            "storage principal mismatch"
        );
        let transfer = u128::from(fee.gas_used()) * u128::from(tx.gas_unit_price());
        let transfer_u64 = u64::try_from(transfer).context("fee transfer overflow")?;
        let withdraw: (AccountAddress, u64) =
            bcs::from_bytes(output.events()[offset].event_data())?;
        let deposit: (AccountAddress, u64) =
            bcs::from_bytes(output.events()[offset + 1].event_data())?;
        ensure!(
            withdraw
                == (
                    aptos_types::account_address::create_derived_object_address(
                        pins.payer,
                        AccountAddress::TEN
                    ),
                    transfer_u64
                )
                && deposit
                    == (
                        aptos_types::account_address::create_derived_object_address(
                            pins.fee_holding,
                            AccountAddress::TEN
                        ),
                        transfer_u64
                    ),
            "fee transfer event mismatch"
        );
        let non_storage = transfer.checked_sub(added).context("storage exceeds fee")?;
        fees.push(Fee {
            gas_used: fee.gas_used(),
            gas_unit_price: tx.gas_unit_price(),
            storage_fee: fee.storage_fee_used(),
            storage_refund: fee.storage_fee_refund(),
            fee_transfer: transfer,
            non_storage_fee: non_storage,
            principal,
        });
        state.apply(output)?;
        ensure!(
            checked_conversion_keys(&state, pins.owner, alpha)? == conversion_keys,
            "conversion keys changed"
        );
        payment_states.push(payment_state(&state, pins)?);
        let after = typed_grant(&state, pins, &payment_states[index + 1])?;
        ensure!(
            before.id == after.id
                && before.owner == after.owner
                && before.agent == after.agent
                && before.total == after.total
                && before.expiry == after.expiry
                && before.min == after.min
                && before.max == after.max
                && before.recipients == after.recipients
                && before.revoked == after.revoked
                && before.nonces == after.nonces,
            "grant identity changed"
        );
        let TransactionPayload::EntryFunction(entry) = tx.payload() else {
            unreachable!()
        };
        let nonce: u64 = bcs::from_bytes(&entry.args()[1])?;
        let requested: u64 = bcs::from_bytes(&entry.args()[3])?;
        let state_row = |s: &PaymentState| ranvier_core::alpha_effects::PaymentState {
            vault: s.vault,
            grant_remaining: s.grant_remaining,
            receipts: s.receipts,
            nonce0_used: s.nonce0_used,
            nonce1_used: s.nonce1_used,
            payee_balance: s.provider_balance,
        };
        alpha_effects.push(ranvier_core::alpha_effects::PaymentEffect {
            signed_sha3: *HashValue::sha3_256_of(&bcs::to_bytes(tx)?).as_ref(),
            asset_type_bcs_sha3: *HashValue::sha3_256_of(&bcs::to_bytes(&alpha_type)?).as_ref(),
            metadata: alpha_metadata_addr.into_bytes(),
            fixture_module_sha3: *pins.fixture_module_sha3.as_ref(),
            vault_module_sha3: *pins.vault_module_sha3.as_ref(),
            owner: pins.owner.into_bytes(),
            agent: pins.agent.into_bytes(),
            sponsor: pins.payer.into_bytes(),
            payee: pins.provider.into_bytes(),
            sequence: tx.sequence_number(),
            nonce,
            requested,
            paid: if success { requested } else { 0 },
            grant_id: before.id,
            grant_total: before.total,
            status: if success { 0 } else { 1 },
            abort_code: match status {
                BatchTxStatus::Success => 0,
                BatchTxStatus::KeptAbort { code } => *code,
            },
            before: state_row(&payment_states[index]),
            after: state_row(&payment_states[index + 1]),
        });
        tao_supply.push(supply(&state)?);
        alpha_total_supply.push(alpha_supply(&state, pins.owner)?);
        payer_balances.push(balance(&state, pins.payer)?);
        holding_balances.push(balance(&state, pins.fee_holding)?);
        // The Alpha vault is Coin-backed: its debit is a state delta, not
        // an FA Withdraw event. The only Alpha FA event is the provider deposit.
        let paid = if success { requested } else { 0 };
        let before_alpha = &payment_states[index];
        let after_alpha = &payment_states[index + 1];
        ensure!(
            before_alpha.vault.checked_sub(paid) == Some(after_alpha.vault)
                && before_alpha.provider_balance.checked_add(paid)
                    == Some(after_alpha.provider_balance),
            "per-output Alpha transfer mismatch"
        );
        if !success {
            ensure!(
                before_alpha.vault == after_alpha.vault
                    && before_alpha.grant_remaining == after_alpha.grant_remaining
                    && before_alpha.receipts == after_alpha.receipts
                    && before_alpha.provider_balance == after_alpha.provider_balance,
                "kept abort changed Alpha state"
            );
        }
        // Exact event allowlist above leaves one TAO withdraw and one deposit;
        // both were independently matched to the FeeStatement transfer.
        ensure!(
            withdraw.1 == deposit.1 && u128::from(withdraw.1) == transfer,
            "TAO event conservation mismatch"
        );
        let net_fee = i128::from(fee.gas_used()) * i128::from(tx.gas_unit_price())
            - i128::from(fee.storage_fee_refund());
        let n = payer_balances.len();
        ensure!(
            i128::from(payer_balances[n - 2]) - i128::from(payer_balances[n - 1]) == net_fee,
            "payer balance mismatch"
        );
        ensure!(
            i128::from(holding_balances[n - 1]) - i128::from(holding_balances[n - 2]) == net_fee,
            "fee holding mismatch"
        );
        ensure!(
            tao_supply[n - 1].total.is_some()
                && tao_supply[n - 1].total == tao_supply[n - 2].total
                && tao_supply[n - 1].coin == tao_supply[n - 2].coin
                && tao_supply[n - 1].fungible == tao_supply[n - 2].fungible,
            "TAO supply not conserved"
        );
    }
    for (id, expected) in module_ids
        .iter()
        .zip([pins.fixture_module_sha3, pins.vault_module_sha3])
    {
        let value = state
            .get_state_value(&StateKey::module_id(id))?
            .context("post module missing")?;
        ensure!(
            HashValue::sha3_256_of(value.bytes()) == expected,
            "post module mismatch"
        );
    }
    let final_root = *roots.last().context("no post root")?;
    let final_version = witness
        .version()
        .checked_add(u64::try_from(txns.len())?)
        .context("version overflow")?;
    let holding_inflow_rao = fees
        .iter()
        .try_fold(0u128, |acc, fee| acc.checked_add(fee.fee_transfer))
        .context("holding inflow overflow")?;
    let new_refundable_principal_rao = fees
        .iter()
        .try_fold(0u128, |acc, fee| {
            acc.checked_add(fee.principal.slot.added_rao)
                .and_then(|v| v.checked_add(fee.principal.bytes.added_rao))
        })
        .context("principal overflow")?;
    let non_storage_remainder_rao = holding_inflow_rao
        .checked_sub(new_refundable_principal_rao)
        .context("principal exceeds inflow")?;
    // The fee policy treats storage principal as non-refundable: the whole
    // holding inflow is the fee-account transfer for the range.
    let holding_before = *holding_balances
        .first()
        .context("missing holding balance")?;
    let holding_after = *holding_balances.last().context("missing holding balance")?;
    ensure!(
        u128::from(
            holding_after
                .checked_sub(holding_before)
                .context("holding decreased")?
        ) == holding_inflow_rao,
        "holding inflow mismatch"
    );
    // The outbox is the ordered obligation leaves this range emitted; the
    // empty outbox keeps the canonical empty root.
    let leaves: Vec<ranvier_core::tao_statement::Obligation> = withdrawal
        .iter()
        .map(|observation| observation.obligation)
        .collect();
    let outbox_root =
        ranvier_core::tao_statement::outbox_root(&leaves).context("obligation leaf invalid")?;
    let outbox_count = leaves.len() as u64;
    let withdrawn_rao = withdrawal
        .as_ref()
        .map(|observation| u128::from(observation.amount))
        .unwrap_or(0);
    // Fail closed at the adapter boundary, exactly once for every caller of
    // execute_batch_inner: a missing opening recorded during execution or a
    // row that nothing read must never yield an observation. Authenticated
    // absence (a row whose value is None) is not a missing opening.
    witness
        .ensure_no_extra()
        .context("witness closure at the adapter boundary")?;
    Ok(BatchObservation {
        parent_root: witness.root(),
        tx_roots: roots,
        final_root,
        final_version,
        signed_bcs: signed_bcs.to_vec(),
        outputs_bcs: bcs::to_bytes(&outputs)?,
        statuses,
        fees,
        payment_states,
        alpha_effects,
        capability_expirations,
        tao_supply,
        alpha_total_supply,
        payer_balances,
        holding_balances,
        holding_inflow_rao,
        new_refundable_principal_rao,
        non_storage_remainder_rao,
        withdrawal,
        outbox_count,
        outbox_root,
        withdrawn_rao,
    })
}

#[cfg(test)]
mod fee_totals_tests {

    #[test]
    fn batch_totals_are_the_sum_of_per_transaction_fees() {
        // Algebraic check only; real values come from executed batches.
        let transfers: [u128; 3] = [100, 200, 7];
        let principals: [u128; 3] = [10, 20, 3];
        let inflow = transfers.iter().copied().sum::<u128>();
        let principal = principals.iter().copied().sum::<u128>();
        assert_eq!(inflow, 307);
        assert_eq!(principal, 33);
        assert_eq!(inflow - principal, 274);
    }
}

#[cfg(test)]
mod tao_authority_guard_tests {
    use super::*;
    use aptos_transaction_simulation::InMemoryStateStore;
    use aptos_types::{
        account_config::ObjectGroupResource,
        state_store::state_value::StateValue,
        write_set::{WriteOp, WriteSet},
    };
    use move_core_types::{language_storage::StructTag, move_resource::MoveStructType};

    fn reject_tao_authority_writes(
        state: &impl TStateView<Key = StateKey>,
        output: &TransactionOutput,
        burn: u64,
        increase: u64,
        keys: &[StateKey],
    ) -> Result<()> {
        super::reject_tao_authority_writes(
            state,
            output,
            burn,
            increase,
            keys,
            RETAINED_ALPHA.parse()?,
        )
    }
    fn output(key: StateKey, op: WriteOp) -> TransactionOutput {
        TransactionOutput::new_success_with_write_set(WriteSet::new(vec![(key, op)]).unwrap())
    }
    fn tag(s: &str) -> StructTag {
        s.parse().unwrap()
    }
    fn group() -> ObjectGroupResource {
        let mut g = ObjectGroupResource::default();
        g.group.insert(tag("0x1::object::ObjectCore"), vec![1]);
        g.group
            .insert(tag("0x1::fungible_asset::Metadata"), vec![2]);
        g.group
            .insert(tag("0x1::coin::PairedFungibleAssetRefs"), vec![3]);
        g.group.insert(
            tag("0x1::fungible_asset::ConcurrentSupply"),
            bcs::to_bytes(&(10u128, 100u128)).unwrap(),
        );
        g
    }
    fn state_and_key(address: AccountAddress) -> (InMemoryStateStore, StateKey) {
        let key = StateKey::resource_group(&address, &ObjectGroupResource::struct_tag());
        let mut values = StateSnapshot::new();
        values.insert(
            key.clone(),
            StateValue::new_legacy(bcs::to_bytes(&group()).unwrap().into()),
        );
        (InMemoryStateStore::new_with_state_values(values), key)
    }
    fn modify(g: &ObjectGroupResource) -> WriteOp {
        WriteOp::legacy_modification(bcs::to_bytes(g).unwrap().into())
    }

    #[test]
    fn every_authority_resource_rejects_create_modify_delete_at_any_address() {
        let state = InMemoryStateStore::new_with_state_values(StateSnapshot::new());
        for name in [
            "0x1::tao_deposit::Mint",
            "0x1::tao_coin::MintCapStore",
            "0x1::tao_coin::Delegations",
            "0x1::stake::AptosCoinCapabilities",
            "0x1::transaction_fee::AptosCoinCapabilities",
            "0x1::transaction_fee::AptosCoinMintCapability",
            "0x1::managed_coin::Capabilities<0x1::tao_coin::TaoCoin>",
            "0x1::coin::CoinInfo<0x1::tao_coin::TaoCoin>",
            "0x1::coin::PairedFungibleAssetRefs",
            "0x1::coin::CoinConversionMap",
            "0x1::coin::PairedCoinType",
        ] {
            let key = StateKey::resource(&AccountAddress::new([9; 32]), &tag(name)).unwrap();
            for op in [
                WriteOp::legacy_creation(vec![1].into()),
                WriteOp::legacy_modification(vec![1].into()),
                WriteOp::legacy_deletion(),
            ] {
                assert!(
                    reject_tao_authority_writes(&state, &output(key.clone(), op), 0, 0, &[])
                        .is_err(),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn tao_group_only_exact_burn_supply_change_is_allowed() {
        let (state, key) = state_and_key(AccountAddress::TEN);
        let supply = tag("0x1::fungible_asset::ConcurrentSupply");
        let mut valid = group();
        valid
            .group
            .insert(supply.clone(), bcs::to_bytes(&(5u128, 100u128)).unwrap());
        assert!(reject_tao_authority_writes(
            &state,
            &output(key.clone(), modify(&valid)),
            5,
            0,
            &[]
        )
        .is_ok());
        valid
            .group
            .insert(supply.clone(), bcs::to_bytes(&(5u128, 101u128)).unwrap());
        assert!(reject_tao_authority_writes(
            &state,
            &output(key.clone(), modify(&valid)),
            5,
            0,
            &[]
        )
        .is_err());
        valid
            .group
            .insert(supply, bcs::to_bytes(&(6u128, 100u128)).unwrap());
        assert!(reject_tao_authority_writes(
            &state,
            &output(key.clone(), modify(&valid)),
            5,
            0,
            &[]
        )
        .is_err());
        assert!(reject_tao_authority_writes(
            &state,
            &output(key.clone(), WriteOp::legacy_deletion()),
            0,
            0,
            &[]
        )
        .is_err());
        assert!(reject_tao_authority_writes(
            &state,
            &output(key, WriteOp::legacy_creation(vec![1].into())),
            0,
            0,
            &[]
        )
        .is_err());
    }

    #[test]
    fn both_asset_groups_reject_core_metadata_and_dispatch_authority_changes() {
        let alpha: AccountAddress =
            "0xc91c5d4e02974d0926718d27587abca25253026a208d8a08671b14db3dd50100"
                .parse()
                .unwrap();
        for address in [AccountAddress::TEN, alpha] {
            let (state, key) = state_and_key(address);
            for name in ["0x1::object::ObjectCore", "0x1::fungible_asset::Metadata"] {
                let mut changed = group();
                changed.group.insert(tag(name), vec![99]);
                assert!(
                    reject_tao_authority_writes(
                        &state,
                        &output(key.clone(), modify(&changed)),
                        0,
                        0,
                        &[]
                    )
                    .is_err(),
                    "{name} modify"
                );
                let mut removed = group();
                removed.group.remove(&tag(name));
                assert!(
                    reject_tao_authority_writes(
                        &state,
                        &output(key.clone(), modify(&removed)),
                        0,
                        0,
                        &[]
                    )
                    .is_err(),
                    "{name} delete"
                );
            }
            for name in [
                "0x1::fungible_asset::DispatchFunctionStore",
                "0x1::fungible_asset::DeriveSupply",
                "0x1::dispatchable_fungible_asset::TransferRefStore",
            ] {
                let mut changed = group();
                changed.group.insert(tag(name), vec![99]);
                assert!(
                    reject_tao_authority_writes(
                        &state,
                        &output(key.clone(), modify(&changed)),
                        0,
                        0,
                        &[]
                    )
                    .is_err(),
                    "{name} create"
                );
            }
        }
    }

    #[test]
    fn conversion_mapping_and_preexisting_hook_mutations_reject() {
        use aptos_types::{account_config::TypeInfoResource, state_store::table::TableHandle};
        let owner = AccountAddress::new([7; 32]);
        let alpha: AccountAddress =
            "0xc91c5d4e02974d0926718d27587abca25253026a208d8a08671b14db3dd50100"
                .parse()
                .unwrap();
        let handle = TableHandle(AccountAddress::new([3; 32]));
        let map_key =
            StateKey::resource(&AccountAddress::ONE, &tag("0x1::coin::CoinConversionMap")).unwrap();
        let infos = [
            TypeInfoResource {
                account_address: AccountAddress::ONE,
                module_name: b"tao_coin".to_vec(),
                struct_name: b"TaoCoin".to_vec(),
            },
            TypeInfoResource {
                account_address: owner,
                module_name: b"fixture_alpha".to_vec(),
                struct_name: b"Alpha".to_vec(),
            },
        ];
        let mut values = StateSnapshot::new();
        values.insert(
            map_key,
            StateValue::new_legacy(bcs::to_bytes(&handle).unwrap().into()),
        );
        for (address, info) in [(AccountAddress::TEN, &infos[0]), (alpha, &infos[1])] {
            let mut g = group();
            g.group.insert(
                tag("0x1::coin::PairedCoinType"),
                bcs::to_bytes(info).unwrap(),
            );
            let key = StateKey::resource_group(&address, &ObjectGroupResource::struct_tag());
            values.insert(
                key,
                StateValue::new_legacy(bcs::to_bytes(&g).unwrap().into()),
            );
            values.insert(
                StateKey::table_item(&handle, &bcs::to_bytes(info).unwrap()),
                StateValue::new_legacy(bcs::to_bytes(&address).unwrap().into()),
            );
        }
        let check = |values: StateSnapshot| {
            checked_conversion_keys(
                &InMemoryStateStore::new_with_state_values(values),
                owner,
                RETAINED_ALPHA.parse().unwrap(),
            )
        };
        let actual_keys = check(values.clone()).unwrap();
        let expected_keys = [
            StateKey::table_item(&handle, &bcs::to_bytes(&infos[0]).unwrap()),
            StateKey::table_item(&handle, &bcs::to_bytes(&infos[1]).unwrap()),
        ];
        assert_ne!(expected_keys[0], expected_keys[1]);
        assert_eq!(actual_keys, expected_keys);
        let state = InMemoryStateStore::new_with_state_values(values.clone());
        for key in &actual_keys {
            for op in [
                WriteOp::legacy_creation(vec![1].into()),
                WriteOp::legacy_modification(vec![1].into()),
                WriteOp::legacy_deletion(),
            ] {
                assert!(reject_tao_authority_writes(
                    &state,
                    &output(key.clone(), op),
                    0,
                    0,
                    &actual_keys
                )
                .is_err());
            }
        }
        for info in &infos {
            let mut changed = values.clone();
            changed.insert(
                StateKey::table_item(&handle, &bcs::to_bytes(info).unwrap()),
                StateValue::new_legacy(
                    bcs::to_bytes(&AccountAddress::new([9; 32])).unwrap().into(),
                ),
            );
            assert!(check(changed).is_err());
        }
        for address in [AccountAddress::TEN, alpha] {
            let key = StateKey::resource_group(&address, &ObjectGroupResource::struct_tag());
            // Well-formed but wrong reverse pairing, not malformed bytes.
            let mut changed = values.clone();
            let mut g: ObjectGroupResource =
                bcs::from_bytes(changed.get(&key).unwrap().bytes()).unwrap();
            let wrong = TypeInfoResource {
                account_address: AccountAddress::new([9; 32]),
                module_name: b"other".to_vec(),
                struct_name: b"Other".to_vec(),
            };
            g.group.insert(
                tag("0x1::coin::PairedCoinType"),
                bcs::to_bytes(&wrong).unwrap(),
            );
            changed.insert(
                key.clone(),
                StateValue::new_legacy(bcs::to_bytes(&g).unwrap().into()),
            );
            assert!(check(changed).is_err());
            for hook in [
                "0x1::fungible_asset::DispatchFunctionStore",
                "0x1::fungible_asset::DeriveSupply",
                "0x1::dispatchable_fungible_asset::TransferRefStore",
            ] {
                let mut changed = values.clone();
                let mut g: ObjectGroupResource =
                    bcs::from_bytes(changed.get(&key).unwrap().bytes()).unwrap();
                g.group.insert(tag(hook), vec![1]);
                changed.insert(
                    key.clone(),
                    StateValue::new_legacy(bcs::to_bytes(&g).unwrap().into()),
                );
                assert!(check(changed).is_err(), "{hook}");
            }
        }
    }

    #[test]
    fn both_conversion_rows_reject_all_write_kinds() {
        use aptos_types::state_store::table::TableHandle;
        let handle = TableHandle(AccountAddress::new([3; 32]));
        let keys = [
            StateKey::table_item(&handle, b"tao"),
            StateKey::table_item(&handle, b"alpha"),
        ];
        let state = InMemoryStateStore::new_with_state_values(StateSnapshot::new());
        for key in &keys {
            for op in [
                WriteOp::legacy_creation(vec![1].into()),
                WriteOp::legacy_modification(vec![1].into()),
                WriteOp::legacy_deletion(),
            ] {
                assert!(
                    reject_tao_authority_writes(&state, &output(key.clone(), op), 0, 0, &keys)
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn alpha_group_rejects_non_supply_and_supply_changes() {
        let alpha: AccountAddress =
            "0xc91c5d4e02974d0926718d27587abca25253026a208d8a08671b14db3dd50100"
                .parse()
                .unwrap();
        let (state, key) = state_and_key(alpha);
        for name in [
            "0x1::coin::PairedCoinType",
            "0x1::coin::PairedFungibleAssetRefs",
            "0x1::fungible_asset::ConcurrentSupply",
        ] {
            let mut changed = group();
            changed.group.insert(tag(name), vec![9]);
            assert!(
                reject_tao_authority_writes(
                    &state,
                    &output(key.clone(), modify(&changed)),
                    0,
                    0,
                    &[]
                )
                .is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn alpha_fa_delta_must_equal_payment_and_preserve_maximum() {
        let alpha: AccountAddress =
            "0xc91c5d4e02974d0926718d27587abca25253026a208d8a08671b14db3dd50100"
                .parse()
                .unwrap();
        let (state, key) = state_and_key(alpha);
        let supply = tag("0x1::fungible_asset::ConcurrentSupply");
        let mut after = group();
        after
            .group
            .insert(supply.clone(), bcs::to_bytes(&(15u128, 100u128)).unwrap());
        assert!(reject_tao_authority_writes(
            &state,
            &output(key.clone(), modify(&after)),
            0,
            5,
            &[]
        )
        .is_ok());
        assert!(reject_tao_authority_writes(
            &state,
            &output(key.clone(), modify(&after)),
            0,
            4,
            &[]
        )
        .is_err());
        after
            .group
            .insert(supply, bcs::to_bytes(&(15u128, 101u128)).unwrap());
        assert!(reject_tao_authority_writes(
            &state,
            &output(key.clone(), modify(&after)),
            0,
            5,
            &[]
        )
        .is_err());
        assert!(reject_tao_authority_writes(
            &state,
            &TransactionOutput::new_empty_success(),
            0,
            5,
            &[]
        )
        .is_err());
    }

    #[test]
    fn paired_refs_cannot_change() {
        let (state, key) = state_and_key(AccountAddress::TEN);
        let mut changed = group();
        changed
            .group
            .insert(tag("0x1::coin::PairedFungibleAssetRefs"), vec![9]);
        assert!(
            reject_tao_authority_writes(&state, &output(key, modify(&changed)), 0, 0, &[]).is_err()
        );
    }
}
