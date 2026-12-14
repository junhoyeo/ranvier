// SPDX-License-Identifier: AGPL-3.0-or-later
//! One serial Move execution path for the v3 profile. Privileged operations
//! are typed protocol inputs; ordinary transactions have no application list.
use super::{
    v3_accounting::{self, BindingState},
    v3_fees,
    v3_forced::{self, ForcedRecord},
    v3_withdrawals::WithdrawalOutbox,
};
use crate::{
    authenticated_state::WitnessState,
    execution_spec::{ExecutionSpecV1, FeePolicyV1},
    proving_cost_policy::{self as cost, AuthKind, CostItem},
    proving_work_spec::Calibrated,
    AptosExecutor, ExecutionSettings,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{FeatureFlag, Features, GasScheduleV2, OnChainConfig},
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        state_value::StateValue, StateViewResult, TStateView,
    },
    transaction::{ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus},
    write_set::TransactionWrite,
};
use move_core_types::{
    account_address::AccountAddress, language_storage::ModuleId, vm_status::StatusCode,
};
use ranvier_core::{
    tao_deposits::{DepositPrefix, TaoDeposit},
    tao_statement::{Obligation, TaoBoundary},
    v3_transition::Transition,
    Mode,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;

pub const MAX_REQUEST_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_PROFILE_BYTES: usize = 256 * 1024;
pub const MAX_ITEMS: usize = 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModulePin {
    pub id: ModuleId,
    pub sha3_256: [u8; 32],
}

/// Build-owned configuration. The program embeds its canonical bytes and hash.
/// The cold/untracked storage model is explicit in this version's semantics.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProfileData {
    pub version: u16,
    pub spec: ExecutionSpecV1,
    pub framework_modules: Vec<ModulePin>,
    pub bind_work: u64,
    pub max_transactions: u64,
    pub cold_untracked_storage: bool,
}

pub struct TrustedProfile {
    data: ProfileData,
    spec_hash: [u8; 32],
    commitment: [u8; 32],
}

impl TrustedProfile {
    pub fn from_bytes_owned(bytes: &[u8], expected_sha3: &[u8; 32]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_PROFILE_BYTES, "profile too large");
        ensure!(
            HashValue::sha3_256_of(bytes).as_ref() == expected_sha3,
            "untrusted profile bytes"
        );
        let data: ProfileData = bcs::from_bytes(bytes)?;
        ensure!(bcs::to_bytes(&data)? == bytes, "noncanonical profile");
        ensure!(
            data.version == 1 && data.cold_untracked_storage,
            "unsupported storage semantics"
        );
        ensure!(
            data.bind_work > 0
                && data.max_transactions > 0
                && data.max_transactions <= MAX_ITEMS as u64,
            "invalid work limits"
        );
        data.spec.check_v3_execution_mode(Mode::SequentialOnly)?;
        ensure!(
            data.spec.fee_policy == Calibrated::Value(FeePolicyV1::TransferToHolder),
            "unsupported fee policy"
        );
        data.spec.check_provisional_exit_policy()?;
        data.spec
            .proving_work
            .validate_structure()
            .map_err(|e| anyhow::anyhow!("cost policy: {e:?}"))?;
        let da = &data.spec.data_availability;
        let cost = &data.spec.proving_work;
        ensure!(
            parameter(&da.forced_window_blocks, "forced window")? == v3_forced::DEADLINE_BLOCKS,
            "unsupported forced deadline"
        );
        ensure!(
            parameter(&da.max_forced_tx_bytes, "DA forced byte cap")?
                == parameter(&cost.max_forced_tx_bytes, "forced byte cap")?,
            "inconsistent forced byte caps"
        );
        let auth = cost
            .authenticators
            .iter()
            .find(|entry| entry.kind == AuthKind::SingleEd25519)
            .context("missing forced authenticator")?;
        let execution_work = parameter(&cost.execution_gas, "execution coefficient")?
            .checked_mul(parameter(
                &cost.max_forced_execution_gas,
                "forced execution cap",
            )?)
            .context("forced execution cost overflow")?;
        let io_work = parameter(&cost.io_gas, "I/O coefficient")?
            .checked_mul(parameter(&cost.max_forced_io_gas, "forced I/O cap")?)
            .context("forced I/O cost overflow")?;
        let worst_forced = parameter(&auth.cost, "forced authentication cost")?
            .checked_add(execution_work)
            .and_then(|v| v.checked_add(io_work))
            .context("forced cost overflow")?
            .max(parameter(&cost.discard, "forced discard cost")?);
        ensure!(
            parameter(&da.forced_work_per_tx, "queue transaction work")? >= worst_forced
                && parameter(&da.forced_work_per_byte, "queue byte work")?
                    >= parameter(&cost.signed_byte, "signed byte work")?,
            "queue under-reserves forced transaction work"
        );
        let config = data.spec.v3_verifier_config()?;
        ensure!(
            config.max_function_definitions == Some(2048) && !config.verify_nothing(),
            "invalid verifier limits"
        );
        ensure!(
            !data.framework_modules.is_empty() && data.framework_modules.len() <= 512,
            "missing framework inventory"
        );
        ensure!(
            data.framework_modules.windows(2).all(|p| p[0].id < p[1].id),
            "noncanonical module inventory"
        );
        ensure!(
            data.framework_modules.iter().all(|pin| {
                pin.id.address().is_special()
                    || data
                        .spec
                        .reserved_addresses
                        .contains(&pin.id.address().into_bytes())
            }),
            "genesis module publisher must be reserved"
        );
        for required in [
            "0x1::tao_deposit",
            "0x1::tao_withdraw",
            "0x1::transaction_fee",
            "0x1::transaction_validation",
            "0xa11ce::exit_recipient",
        ] {
            let id: ModuleId = required.parse()?;
            ensure!(
                data.framework_modules.iter().any(|pin| pin.id == id),
                "missing pinned module {required}"
            );
        }
        let spec_hash = data.spec.draft_hash()?;
        let commitment = data.spec.v3_spec_commitment()?;
        Ok(Self {
            data,
            spec_hash,
            commitment,
        })
    }
    pub fn data(&self) -> &ProfileData {
        &self.data
    }
    pub fn spec_hash(&self) -> [u8; 32] {
        self.spec_hash
    }
    pub fn commitment(&self) -> [u8; 32] {
        self.commitment
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Boundary {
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
impl From<&Boundary> for TaoBoundary {
    fn from(b: &Boundary) -> Self {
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
impl From<TaoBoundary> for Boundary {
    fn from(b: TaoBoundary) -> Self {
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContextV3 {
    pub chain_id: [u8; 32],
    pub vault: [u8; 20],
    pub queue: [u8; 20],
    pub instance: [u8; 32],
    pub predecessor: [u8; 32],
    pub height: u64,
    pub epoch: u64,
    pub anchor_block: [u8; 32],
    pub forced_from: [u8; 32],
    pub forced_start_accumulator: [u8; 32],
    pub pre_root: [u8; 32],
    pub pre_version: u64,
    pub old_boundary: Boundary,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DepositRecord {
    pub receiver: [u8; 32],
    pub refund: [u8; 32],
    pub index: u64,
    pub amount: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Envelope {
    Bind {
        instance: [u8; 32],
    },
    Execute {
        forced: Vec<ForcedRecord>,
        deposits: Vec<DepositRecord>,
        users: Vec<Vec<u8>>,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    pub context: ContextV3,
    pub witness_bcs: Vec<u8>,
    pub envelope_bcs: Vec<u8>,
}

pub struct Execution {
    pub transition: Transition,
    pub outputs: Vec<TransactionOutput>,
    pub obligations: Vec<Obligation>,
}

fn parameter<T: Clone>(v: &Calibrated<T>, name: &str) -> Result<T> {
    match v {
        Calibrated::Value(v) => Ok(v.clone()),
        _ => anyhow::bail!("missing profile parameter {name}"),
    }
}

pub fn da_commitment(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Keccak256::new();
    hash.update(b"ranvier/da-envelope/v1\0");
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
    hash.finalize().into()
}

pub fn execute_bytes_with_profile(bytes: &[u8], profile: &TrustedProfile) -> Result<Vec<u8>> {
    ensure!(bytes.len() <= MAX_REQUEST_BYTES, "oversized request");
    let request: Request = bcs::from_bytes(bytes)?;
    ensure!(bcs::to_bytes(&request)? == bytes, "noncanonical request");
    Ok(execute(&request, profile)?.transition.bytes())
}

pub fn execute(request: &Request, profile: &TrustedProfile) -> Result<Execution> {
    let c = &request.context;
    ensure!(
        request.witness_bcs.len()
            <= parameter(&profile.data.spec.witness.max_bytes, "witness bytes")? as usize,
        "witness cap"
    );
    let witness = WitnessState::new(
        HashValue::new(c.pre_root),
        c.pre_version,
        &request.witness_bcs,
    )?;
    let (rows, nodes) = witness.shape();
    let limits = &profile.data.spec.witness;
    ensure!(
        rows <= parameter(&limits.max_rows, "witness rows")? as usize
            && rows <= parameter(&limits.max_reads, "witness reads")? as usize
            && nodes <= parameter(&limits.max_proof_nodes, "witness proof nodes")? as usize,
        "witness structural limit"
    );
    let mut execution = execute_on_state(
        &witness,
        c,
        &request.envelope_bcs,
        request.witness_bcs.len(),
        profile,
    )?;
    let roots = witness.roots_after(&execution.outputs)?;
    execution.transition.post_root = roots.last().map_or(c.pre_root, |root| *root.as_ref());
    witness.ensure_no_extra()?;
    let writes = execution.outputs.iter().try_fold(0usize, |sum, output| {
        sum.checked_add(output.write_set().write_op_iter().count())
            .context("write count overflow")
    })?;
    ensure!(
        writes <= parameter(&limits.max_writes, "write cap")? as usize,
        "write count limit"
    );
    ensure!(
        execution.transition.post_root != c.pre_root
            || execution.transition.new_boundary.deposits_count
                > execution.transition.old_boundary.deposits_count
            || execution.transition.forced_to > execution.transition.forced_from,
        "no state or cursor progress"
    );
    Ok(execution)
}

/// Native witness capture executes this same path over a recording full view.
/// It must subsequently replay `execute` with sparse openings and compare every output.
pub fn execute_on_state<S: TStateView<Key = StateKey> + Sync>(
    base: &S,
    c: &ContextV3,
    envelope_bytes: &[u8],
    witness_bytes: usize,
    profile: &TrustedProfile,
) -> Result<Execution> {
    let spec = &profile.data.spec;
    ensure!(
        c.height > 0 && c.instance != [0; 32] && c.pre_version < u64::MAX,
        "invalid context"
    );
    ensure!(
        envelope_bytes.len()
            <= parameter(&spec.data_availability.max_batch_data_bytes, "DA cap")? as usize,
        "DA cap"
    );
    let envelope: Envelope = bcs::from_bytes(envelope_bytes)?;
    ensure!(
        bcs::to_bytes(&envelope)? == envelope_bytes,
        "noncanonical replay envelope"
    );
    check_profile_state(base, profile)?;
    let init = matches!(&envelope, Envelope::Bind { .. });
    let old: TaoBoundary = (&c.old_boundary).into();
    let before = v3_accounting::read(base)?;
    before.check_boundary(&old, c.instance, init)?;
    let mut state = ReplayState::new(base, c.pre_version);
    let mut outputs = Vec::new();
    let mut outbox = WithdrawalOutbox::new(c.instance, c.epoch, c.height);
    let mut boundary = old;
    let mut costs = Vec::new();
    let mut gas = 0u128;
    let mut deposit_count = 0u64;
    let (forced_to, forced_acc) = match envelope {
        Envelope::Bind { instance } => {
            ensure!(
                instance == c.instance && c.height == 1 && c.epoch == 0 && c.predecessor == [0; 32],
                "invalid bind context"
            );
            ensure!(
                c.pre_root == parameter(&spec.genesis_state_root, "genesis root")?
                    && c.pre_version == parameter(&spec.genesis_version, "genesis version")?,
                "bind is not rooted at genesis"
            );
            ensure!(c.forced_from == [0; 32], "bind forced cursor");
            let forced = v3_forced::authenticate_prefix(
                c.chain_id,
                c.queue,
                c.forced_from,
                c.forced_start_accumulator,
                c.anchor_block,
                &[],
                0,
            )?;
            let output = dispatch_system(
                &state,
                profile,
                "bind_instance",
                vec![bcs::to_bytes(&instance.to_vec())?],
            )?;
            let consumed_key =
                StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?;
            ensure!(
                output.events().is_empty() && output.write_set().write_op_iter().count() == 1,
                "unexpected bind effects"
            );
            ensure!(
                output
                    .write_set()
                    .write_op_iter()
                    .all(|(key, op)| key == &consumed_key && op.is_modification()),
                "bind wrote unexpected key"
            );
            ensure!(
                v3_fees::metadata_principal(&state, &output)? == (0, 0),
                "bind changed storage principal"
            );
            state.apply(&output)?;
            v3_accounting::read(&state)?.check_boundary(&old, c.instance, false)?;
            outputs.push(output);
            forced
        }
        Envelope::Execute {
            forced,
            deposits,
            users,
        } => {
            ensure!(!init && c.height > 1, "ordinary execution before binding");
            ensure!(
                forced.len() + deposits.len() + users.len()
                    <= profile.data.max_transactions as usize,
                "input count cap"
            );
            let forced_end = v3_forced::authenticate_prefix(
                c.chain_id,
                c.queue,
                c.forced_from,
                c.forced_start_accumulator,
                c.anchor_block,
                &forced,
                parameter(&spec.proving_work.forced_count, "forced cap")? as usize,
            )?;
            let executor = AptosExecutor::new_v3_escrow(
                ExecutionSettings {
                    concurrency_level: 1,
                    max_gas_per_block: u64::MAX,
                },
                spec,
                &profile.spec_hash,
            )?;
            for record in forced {
                execute_user(
                    &mut state,
                    &executor,
                    profile,
                    &record.signed_transaction,
                    true,
                    &mut boundary,
                    &mut outbox,
                    &mut outputs,
                    &mut costs,
                    &mut gas,
                )?;
            }
            ensure!(
                deposits.len()
                    <= parameter(&spec.proving_work.max_deposits, "deposit cap")? as usize,
                "deposit cap"
            );
            for record in deposits {
                ensure!(
                    record.index == boundary.deposits_count
                        && record.amount > 0
                        && record.receiver != [0; 32]
                        && record.refund != [0; 32],
                    "invalid deposit record"
                );
                let expected = DepositPrefix {
                    count: boundary.deposits_count,
                    digest: boundary.deposits_digest,
                    cumulative_rao: boundary.deposits_cumulative,
                }
                .append(
                    &c.instance,
                    &TaoDeposit {
                        move_receiver: record.receiver,
                        native_refund_account: record.refund,
                        amount_rao: record.amount,
                    },
                )
                .context("deposit prefix overflow")?;
                let observed = v3_accounting::read(&state)?;
                let args = vec![
                    bcs::to_bytes(&AccountAddress::new(record.receiver))?,
                    bcs::to_bytes(&AccountAddress::new(record.refund))?,
                    bcs::to_bytes(&record.index)?,
                    bcs::to_bytes(&record.amount)?,
                ];
                // A failed session never reaches `finish` or state application.
                // Only deterministic Move execution failures may consume the
                // same exact record as a native refund obligation.
                let (output, refunded) =
                    match dispatch_system(&state, profile, "consume", args.clone()) {
                        Ok(output) => (output, false),
                        Err(error) if is_refundable_deposit_failure(&error) => (
                            dispatch_system(&state, profile, "consume_refund", args)?,
                            true,
                        ),
                        Err(error) => return Err(error),
                    };
                ensure!(
                    v3_fees::metadata_principal(&state, &output)? == (0, 0),
                    "system issuance changed refundable principal"
                );
                let consumed_key = StateKey::resource(
                    &AccountAddress::ONE,
                    &"0x1::tao_deposit::Consumed".parse()?,
                )?;
                if refunded {
                    ensure!(
                        output.events().is_empty()
                            && output.write_set().write_op_iter().count() == 1
                            && output
                                .write_set()
                                .write_op_iter()
                                .all(|(key, op)| key == &consumed_key && op.is_modification()),
                        "deposit refund wrote effects other than Consumed"
                    );
                }
                state.apply(&output)?;
                let after = v3_accounting::read(&state)?;
                ensure!(
                    after.escrow == observed.escrow && after.holding == observed.holding,
                    "issuance changed fee custody"
                );
                boundary.deposits_count = expected.count;
                boundary.deposits_digest = expected.digest;
                boundary.deposits_cumulative = expected.cumulative_rao;
                if refunded {
                    ensure!(
                        after.supply == observed.supply,
                        "deposit refund changed TaoCoin supply"
                    );
                    outbox.deposit_refund(record.index, record.amount, record.refund)?;
                    boundary.issued_deposit_refunds = boundary
                        .issued_deposit_refunds
                        .checked_add(u128::from(record.amount))
                        .context("deposit refund counter overflow")?;
                } else {
                    boundary.supply = boundary
                        .supply
                        .checked_add(u128::from(record.amount))
                        .context("issuance overflow")?;
                }
                after.check_boundary(&boundary, c.instance, false)?;
                outputs.push(output);
                deposit_count += 1;
            }
            for raw in users {
                execute_user(
                    &mut state,
                    &executor,
                    profile,
                    &raw,
                    false,
                    &mut boundary,
                    &mut outbox,
                    &mut outputs,
                    &mut costs,
                    &mut gas,
                )?;
            }
            forced_end
        }
    };
    let mut work = cost::evaluate_cost(
        &spec.proving_work,
        u64::try_from(witness_bytes)?,
        deposit_count,
        &costs,
    )
    .map_err(|e| anyhow::anyhow!("proving budget: {e:?}"))?;
    if init {
        work = work
            .checked_add(profile.data.bind_work)
            .context("bind work overflow")?;
    }
    ensure!(
        work <= parameter(&spec.proving_work.batch_budget, "budget")?,
        "batch budget exceeded"
    );
    v3_accounting::read(&state)?.check_boundary(&boundary, c.instance, false)?;
    let kept = u64::try_from(outputs.len())?;
    ensure!(
        bcs::serialized_size(&outputs)? <= 8 * 1024 * 1024,
        "output byte limit"
    );
    let outputs_bcs = bcs::to_bytes(&outputs)?;
    let transition = Transition {
        chain_id: c.chain_id,
        vault: c.vault,
        queue: c.queue,
        instance: c.instance,
        execution_spec_digest: profile.commitment,
        predecessor: c.predecessor,
        height: c.height,
        epoch: c.epoch,
        mode: 0,
        pre_root: c.pre_root,
        pre_version: c.pre_version,
        post_root: c.pre_root,
        post_version: c
            .pre_version
            .checked_add(kept)
            .context("version overflow")?,
        input_count: kept,
        kept_count: kept,
        outputs_sha3_256: *HashValue::sha3_256_of(&outputs_bcs).as_ref(),
        da_commitment: da_commitment(envelope_bytes),
        forced_from: c.forced_from,
        forced_to,
        anchor_block: c.anchor_block,
        forced_acc_to: forced_acc,
        old_boundary: old,
        new_boundary: boundary,
        outbox_count: u64::try_from(outbox.leaves().len())?,
        outbox_root: ranvier_core::tao_statement::outbox_root(outbox.leaves())
            .context("invalid outbox")?,
        alpha_effects: ranvier_core::v3_aggregate::ALPHA_EMPTY,
        gas_used_total: gas,
        proving_cost_total: u128::from(work),
    };
    Ok(Execution {
        transition,
        obligations: outbox.leaves().to_vec(),
        outputs,
    })
}

fn check_profile_state(
    state: &(impl TStateView<Key = StateKey> + Sync),
    profile: &TrustedProfile,
) -> Result<()> {
    let spec = &profile.data.spec;
    let chain = ChainId::fetch_config(state).context("missing chain id")?;
    ensure!(
        chain.id() == parameter(&spec.chain_id, "chain id")?,
        "chain id mismatch"
    );
    let features = Features::fetch_config(state).context("missing Features")?;
    ensure!(
        bcs::to_bytes(&features)? == parameter(&spec.features_bcs, "features")?,
        "Features mismatch"
    );
    for flag in [
        FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS,
        FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
        FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE,
        FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE,
    ] {
        ensure!(!features.is_enabled(flag), "unsupported v3 feature");
    }
    ensure!(
        features.is_enabled(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE),
        "account resources required"
    );
    let gas = state
        .get_state_value(&StateKey::on_chain_config::<GasScheduleV2>()?)?
        .context("missing gas schedule")?;
    let schedule: GasScheduleV2 = bcs::from_bytes(gas.bytes())?;
    ensure!(
        bcs::to_bytes(&schedule)? == gas.bytes().as_ref(),
        "noncanonical gas schedule"
    );
    use aptos_gas_schedule::{AptosGasParameters, FromOnChainGasSchedule};
    let gas_parameters = AptosGasParameters::from_on_chain_gas_schedule(
        &schedule.clone().into_btree_map(),
        schedule.feature_version,
    )
    .map_err(|e| anyhow::anyhow!("invalid gas schedule: {e}"))?;
    let minimum: u64 = gas_parameters.vm.txn.min_price_per_gas_unit.into();
    ensure!(
        minimum >= 1
            && parameter(&spec.minimum_user_gas_unit_price, "minimum gas price")? == minimum,
        "profile gas minimum mismatch"
    );
    ensure!(
        *HashValue::sha3_256_of(gas.bytes()).as_ref()
            == parameter(&spec.gas_schedule_hash, "gas hash")?,
        "gas schedule mismatch"
    );
    for pin in &profile.data.framework_modules {
        let value = state
            .get_state_value(&StateKey::module_id(&pin.id))?
            .context("pinned framework module missing")?;
        ensure!(
            *HashValue::sha3_256_of(value.bytes()).as_ref() == pin.sha3_256,
            "framework module hash mismatch"
        );
    }
    Ok(())
}

fn execute_user<S: TStateView<Key = StateKey> + Sync>(
    state: &mut ReplayState<'_, S>,
    executor: &AptosExecutor,
    profile: &TrustedProfile,
    raw: &[u8],
    forced: bool,
    boundary: &mut TaoBoundary,
    outbox: &mut WithdrawalOutbox,
    outputs: &mut Vec<TransactionOutput>,
    costs: &mut Vec<CostItem>,
    gas: &mut u128,
) -> Result<()> {
    let policy = &profile.data.spec.proving_work;
    let cap = if forced {
        parameter(&policy.max_forced_tx_bytes, "forced bytes")?
    } else {
        parameter(&policy.max_tx_bytes, "user bytes")?
    };
    ensure!(
        !raw.is_empty() && raw.len() <= cap as usize,
        "signed byte cap"
    );
    let decoded = bcs::from_bytes::<SignedTransaction>(raw);
    let txn = match decoded {
        Ok(txn) => txn,
        Err(error) => {
            ensure!(forced, "invalid user transaction: {error}");
            costs.push(CostItem::ForcedDiscard {
                signed_bytes: raw.len() as u64,
            });
            return Ok(());
        }
    };
    ensure!(
        bcs::to_bytes(&txn)? == raw,
        "noncanonical signed transaction"
    );
    let auth = cost::classify_authenticator_shape(&txn.authenticator());
    if auth.is_none() || (forced && auth != Some(AuthKind::SingleEd25519)) {
        ensure!(forced, "unsupported authenticator");
        costs.push(CostItem::ForcedDiscard {
            signed_bytes: raw.len() as u64,
        });
        return Ok(());
    }
    let auth = auth.unwrap();
    if txn.verify_signature().is_err() {
        ensure!(forced, "invalid signature");
        costs.push(CostItem::ForcedDiscard {
            signed_bytes: raw.len() as u64,
        });
        return Ok(());
    }
    if let Err(error) = profile.data.spec.check_user_gas_price(txn.gas_unit_price()) {
        ensure!(forced, "{error}");
        costs.push(CostItem::ForcedDiscard {
            signed_bytes: raw.len() as u64,
        });
        return Ok(());
    }
    // A forced transaction must fit before execution: its signed total gas
    // budget upper-bounds both externally rounded execution and I/O charges.
    // Oversized gas budgets are authenticated policy discards, so a valid
    // signature cannot pin an unexecutable item at the head of the FIFO.
    if forced
        && txn.max_gas_amount()
            > parameter(&policy.max_forced_execution_gas, "forced execution gas")?
                .min(parameter(&policy.max_forced_io_gas, "forced I/O gas")?)
    {
        costs.push(CostItem::ForcedDiscard {
            signed_bytes: raw.len() as u64,
        });
        return Ok(());
    }
    let before = v3_accounting::read(state)?;
    let mut result = executor.execute(state, vec![txn.clone()], Mode::SequentialOnly)?;
    ensure!(result.len() == 1, "VM output count");
    let output = result.pop().unwrap();
    if let TransactionStatus::Discard(status) = output.status() {
        use move_core_types::vm_status::StatusType;
        ensure!(
            forced
                && matches!(
                    status.status_type(),
                    StatusType::Validation | StatusType::Verification
                )
                && output.write_set().write_op_iter().next().is_none()
                && output.events().is_empty(),
            "ordinary discard or discard effects: {status:?}"
        );
        costs.push(CostItem::ForcedDiscard {
            signed_bytes: raw.len() as u64,
        });
        return Ok(());
    }
    ensure!(
        matches!(output.status(), TransactionStatus::Keep(_)),
        "Retry is forbidden"
    );
    let reserved: Vec<_> = profile
        .data
        .spec
        .reserved_addresses
        .iter()
        .copied()
        .map(AccountAddress::new)
        .collect();
    super::general_user_output::check_user_output(state, &output, &reserved)?;
    let fee = v3_fees::observe(state, &txn, &output)?;
    let mut after_state = state.clone();
    after_state.apply(&output)?;
    let after = v3_accounting::read(&after_state)?;
    before.check_fee_successor(&after, fee.gross_rao, fee.deposited_rao, fee.refunded_rao)?;
    let old_withdrawals = outbox.amount();
    outbox.observe(state, &after_state, &output, before.supply, after.supply)?;
    boundary.supply = after.supply;
    boundary.issued_withdrawals = boundary
        .issued_withdrawals
        .checked_add(outbox.amount() - old_withdrawals)
        .context("withdrawal counter overflow")?;
    boundary.fee_account_transferred = boundary
        .fee_account_transferred
        .checked_add(fee.gross_rao)
        .context("fee counter overflow")?;
    boundary.escrow_deposited = boundary
        .escrow_deposited
        .checked_add(fee.deposited_rao)
        .context("escrow counter overflow")?;
    boundary.escrow_refunded = boundary
        .escrow_refunded
        .checked_add(fee.refunded_rao)
        .context("refund counter overflow")?;
    let BindingState::Bound { instance } = &after.consumed.binding else {
        anyhow::bail!("user unbound cursor")
    };
    after.check_boundary(boundary, instance.as_slice().try_into()?, false)?;
    costs.push(CostItem::Keep {
        signed_bytes: raw.len() as u64,
        authenticator_kind: auth,
        signer_count: if auth == AuthKind::SingleEd25519 {
            1
        } else {
            2
        },
        execution_gas: fee.execution_gas,
        io_gas: fee.io_gas,
        forced,
    });
    *gas = gas
        .checked_add(u128::from(fee.gas_used))
        .context("gas overflow")?;
    *state = after_state;
    outputs.push(output);
    Ok(())
}

struct ReplayState<'a, S> {
    base: &'a S,
    version: u64,
    writes: BTreeMap<StateKey, (u64, Option<StateValue>)>,
}
impl<S> Clone for ReplayState<'_, S> {
    fn clone(&self) -> Self {
        Self {
            base: self.base,
            version: self.version,
            writes: self.writes.clone(),
        }
    }
}
impl<'a, S: TStateView<Key = StateKey>> ReplayState<'a, S> {
    fn new(base: &'a S, version: u64) -> Self {
        Self {
            base,
            version,
            writes: BTreeMap::new(),
        }
    }
    fn apply(&mut self, output: &TransactionOutput) -> Result<()> {
        ensure!(
            matches!(output.status(), TransactionStatus::Keep(_)) && !output.has_new_epoch_event(),
            "invalid output"
        );
        let version = self.version.checked_add(1).context("version exhausted")?;
        for (key, op) in output.write_set().write_op_iter() {
            let old = self.get_state_value(key)?;
            ensure!(
                (op.is_creation() && old.is_none()) || (!op.is_creation() && old.is_some()),
                "write old value mismatch"
            );
            self.writes
                .insert(key.clone(), (version, op.as_state_value()));
        }
        self.version = version;
        Ok(())
    }
}
impl<S: TStateView<Key = StateKey>> TStateView for ReplayState<'_, S> {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        match self.writes.get(key) {
            Some((version, value)) => {
                Ok(StateSlot::from_db_get(value.clone().map(|v| (*version, v))))
            }
            None => self.base.get_state_slot(key),
        }
    }
}

#[derive(Debug)]
struct SystemFailure {
    status: StatusCode,
}

impl std::fmt::Display for SystemFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "system Move execution failed with {:?}", self.status)
    }
}

impl std::error::Error for SystemFailure {}

fn is_refundable_deposit_failure(error: &anyhow::Error) -> bool {
    matches!(
        error
            .downcast_ref::<SystemFailure>()
            .map(|failure| failure.status),
        Some(StatusCode::ABORTED | StatusCode::ARITHMETIC_ERROR)
    )
}

fn dispatch_system(
    state: &(impl TStateView<Key = StateKey> + Sync),
    profile: &TrustedProfile,
    function: &str,
    args: Vec<Vec<u8>>,
) -> Result<TransactionOutput> {
    use aptos_types::fee_statement::FeeStatement;
    use aptos_vm::{data_cache::AsMoveResolver, move_vm_ext::SessionId, AptosVM};
    use aptos_vm_environment::environment::AptosEnvironment;
    use aptos_vm_types::{
        module_and_script_storage::AsAptosCodeStorage, module_write_set::ModuleWriteSet,
        output::VMOutput,
    };
    use move_vm_runtime::module_traversal::{TraversalContext, TraversalStorage};
    use move_vm_types::gas::UnmeteredGasMeter;
    let env =
        AptosEnvironment::new_with_v3_escrow_config(state, profile.data.spec.v3_verifier_config()?);
    let vm = AptosVM::new(&env, state);
    let resolver = state.as_move_resolver();
    let modules = state.as_aptos_code_storage(&env);
    let hash = HashValue::sha3_256_of(&bcs::to_bytes(&(function, &args))?);
    let mut session = vm.new_session(
        &resolver,
        SessionId::ValidatorTxn {
            script_hash: hash.to_vec(),
        },
        None,
    );
    ensure!(
        matches!(function, "bind_instance" | "consume" | "consume_refund"),
        "unknown system dispatch"
    );
    let result = session
        .execute_function_bypass_visibility(
            &"0x1::tao_deposit".parse()?,
            move_core_types::identifier::Identifier::new(function)?.as_ident_str(),
            vec![],
            args,
            &mut UnmeteredGasMeter,
            &mut TraversalContext::new(&TraversalStorage::new()),
            &modules,
        )
        .map_err(|error| {
            anyhow::Error::new(SystemFailure {
                status: error.major_status(),
            })
        })?;
    ensure!(
        result.return_values.is_empty() && result.mutable_reference_outputs.is_empty(),
        "unexpected system returns"
    );
    let cfg = &env
        .storage_gas_params()
        .as_ref()
        .map_err(|e| anyhow::anyhow!("gas parameters {e}"))?
        .change_set_configs;
    let changes = session.finish(cfg, &modules)?;
    ensure!(
        changes.delayed_field_change_set().is_empty(),
        "system delayed fields unsupported"
    );
    VMOutput::new(
        changes,
        ModuleWriteSet::empty(),
        FeeStatement::zero(),
        TransactionStatus::Keep(ExecutionStatus::Success),
    )
    .try_materialize_into_transaction_output(state)
    .map_err(|e| anyhow::anyhow!("system materialization {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system_failure(status: StatusCode) -> anyhow::Error {
        anyhow::Error::new(SystemFailure { status })
    }

    #[test]
    fn deposit_refund_is_limited_to_direct_vm_execution_failures() {
        assert!(is_refundable_deposit_failure(&system_failure(
            StatusCode::ABORTED
        )));
        assert!(is_refundable_deposit_failure(&system_failure(
            StatusCode::ARITHMETIC_ERROR
        )));
        assert!(!is_refundable_deposit_failure(&system_failure(
            StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR
        )));
        assert!(!is_refundable_deposit_failure(&anyhow::Error::msg(
            "system output materialization failed"
        )));
    }
}
