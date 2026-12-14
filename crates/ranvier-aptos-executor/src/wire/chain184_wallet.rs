// SPDX-License-Identifier: AGPL-3.0-or-later
//! LOCAL EXPERIMENT: NOT PROOF-ELIGIBLE, NOT AN ACCEPTED HEAD, NO L1 AUTHORITY.
//! Native admission for TaoCoin transfers on the chain-184 Ethereum-wallet
//! profile (`move-profiles/taocoin-ethereum-wallet-experiment`).
//!
//! This is a separate path. The four Ed25519-only admission paths
//! (`ledger::execute_serial_fixture_payment`, `chain184_batch`,
//! `chain184_sparse_alpha`, `withdrawal_projection`) are not touched, and this
//! module is not compiled for the zkVM target, so no settlement guest changes.
//!
//! Two transaction shapes are admitted over one complete parent snapshot:
//!
//! - the existing sponsored shape, `FeePayer { Ed25519, Ed25519 }` with no
//!   secondary signers, calling `0x1::aptos_account::transfer`;
//! - the wallet shape, `SingleSender { Abstract(DerivableV1) }` whose
//!   authentication function is exactly `0x1::eip712_account::authenticate`,
//!   calling `0x1::eip712_account::transfer`. The wallet-derived account pays
//!   its own gas.
//!
//! Admission checks the envelope, the derived sender address, the payload and
//! the per-sender sequence before the VM runs. It does not re-implement
//! secp256k1 recovery or EIP-712 hashing: the Move authenticator verifies the
//! wallet signature in the prologue, and a transaction it rejects comes back
//! as a discard, which fails the whole batch here.
use super::chain184_batch::{classify, BatchTxStatus};
use super::chain184_sparse_alpha::{balance, supply};
use super::*;
use crate::vm::CheckedForExecution;
use anyhow::bail;
use aptos_types::write_set::TransactionWrite;
use aptos_types::{
    account_address::create_resource_address,
    account_config::AccountResource,
    function_info::FunctionInfo,
    on_chain_config::{FeatureFlag, Features, GasSchedule, GasScheduleV2},
    state_store::state_key::inner::StateKeyInner,
    transaction::{
        authenticator::{
            AbstractAuthenticationData, AccountAuthenticator, AuthenticationKey,
            TransactionAuthenticator,
        },
        ReplayProtector, TransactionPayload,
    },
};
use move_core_types::{account_address::AccountAddress, language_storage::ModuleId};
use std::collections::BTreeMap;

pub const CHAIN_ID: u8 = 184;
/// Framework identity of the wallet profile: every module at a reserved
/// address, including `0x1::eip712_account`. Changing the authenticator source
/// changes this value, every derived account and the EIP-712 domain salt.
pub const FRAMEWORK_DIGEST: &str =
    "f58ce46b70fdf2c3eb043a7d051c8ee7900174ddafa8d46cc76cb3b031a6fa59";
pub const AUTH_MODULE: &str = "eip712_account";
pub const AUTH_FUNCTION: &str = "authenticate";
pub const IDENTITY_TAG: &[u8] = b"ranvier.ethereum.eoa.v1";
pub const MAX_BATCH_TXNS: usize = 1024;

/// What the caller must already trust: the parent it is extending and the
/// settlement instance of this chain.
#[derive(Clone, Copy, Debug)]
pub struct WalletPins {
    pub parent_version: u64,
    pub parent_root: HashValue,
    pub instance: [u8; 32],
}

/// BCS layout of `0x1::eip712_account::Transfer`, the sole argument of the
/// `transfer` entry function. `aptosDigest` is signed but not carried here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferAction {
    pub instance_id: AccountAddress,
    pub destination_chain_id: u64,
    pub account: AccountAddress,
    pub wallet: Vec<u8>,
    pub recipient: AccountAddress,
    pub asset: AccountAddress,
    pub asset_symbol: Vec<u8>,
    pub asset_decimals: u8,
    pub amount: u64,
    pub amount_display: Vec<u8>,
    pub max_gas: u64,
    pub gas_price: u64,
    pub max_fee_display: Vec<u8>,
    pub expiration_ms: u64,
}

pub fn auth_function() -> FunctionInfo {
    FunctionInfo::new(
        AccountAddress::ONE,
        AUTH_MODULE.into(),
        AUTH_FUNCTION.into(),
    )
}

/// BCS `vector<u8>` of the tag followed by the 20 raw wallet bytes.
pub fn abstract_public_key(wallet: &[u8]) -> Result<Vec<u8>> {
    ensure!(wallet.len() == 20, "wallet must be 20 raw bytes");
    let mut identity = IDENTITY_TAG.to_vec();
    identity.extend_from_slice(wallet);
    Ok(bcs::to_bytes(&identity)?)
}

/// The account an Ethereum wallet controls on this profile. A function of the
/// wallet address and the authenticator identity only, never of a signature.
pub fn wallet_account(wallet: &[u8]) -> Result<AccountAddress> {
    Ok(AuthenticationKey::domain_abstraction_address(
        bcs::to_bytes(&auth_function())?,
        &abstract_public_key(wallet)?,
    )
    .account_address())
}

/// One admitted transfer and what it cost. `applied` is false for a kept
/// abort, which still charges `fee_rao`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferEffect {
    pub sender: AccountAddress,
    pub payer: AccountAddress,
    pub recipient: AccountAddress,
    pub amount: u64,
    pub fee_rao: u64,
    pub applied: bool,
    pub wallet_signed: bool,
}

pub struct WalletObservation {
    pub parent_root: HashValue,
    pub final_root: HashValue,
    /// Parent version plus the number of kept transactions.
    pub final_version: u64,
    pub outputs_bcs: Vec<u8>,
    pub outputs_digest: HashValue,
    pub statuses: Vec<BatchTxStatus>,
    pub effects: Vec<TransferEffect>,
    pub holding_inflow_rao: u128,
    /// Canonical parent for the next batch: the committed state.
    pub post_parent: Vec<u8>,
}

struct Admitted {
    sender: AccountAddress,
    payer: AccountAddress,
    recipient: AccountAddress,
    amount: u64,
    wallet_signed: bool,
}

fn fee_holding() -> AccountAddress {
    create_resource_address(AccountAddress::ONE, b"ranvier fee holding")
}

fn admit_wallet(tx: &SignedTransaction, pins: &WalletPins) -> Result<Admitted> {
    let TransactionAuthenticator::SingleSender {
        sender: AccountAuthenticator::Abstract { authenticator },
    } = tx.authenticator_ref()
    else {
        bail!("unsupported authenticator")
    };
    ensure!(
        authenticator.function_info() == &auth_function(),
        "unsupported authentication function"
    );
    let AbstractAuthenticationData::DerivableV1 {
        abstract_signature,
        abstract_public_key: public_key,
        ..
    } = authenticator.auth_data()
    else {
        bail!("unsupported abstract authentication data")
    };
    let TransactionPayload::EntryFunction(entry) = tx.payload() else {
        bail!("unsupported payload")
    };
    ensure!(
        entry.module() == &ModuleId::new(AccountAddress::ONE, ident(AUTH_MODULE)?)
            && entry.function().as_str() == "transfer"
            && entry.ty_args().is_empty()
            && entry.args().len() == 1,
        "unsupported wallet entry"
    );
    let action_bytes: Vec<u8> = bcs::from_bytes(&entry.args()[0])?;
    let action: TransferAction = bcs::from_bytes(&action_bytes)?;
    ensure!(
        bcs::to_bytes(&action)? == action_bytes && bcs::to_bytes(&action_bytes)? == entry.args()[0],
        "noncanonical transfer action"
    );
    // The proof carries the signed action and a 65-byte r||s||v signature.
    // The action the wallet signed must be the action the entry executes.
    let (proof_action, signature): (Vec<u8>, Vec<u8>) = bcs::from_bytes(abstract_signature)?;
    ensure!(
        bcs::to_bytes(&(&proof_action, &signature))? == *abstract_signature
            && proof_action == action_bytes
            && signature.len() == 65,
        "wallet proof does not match the executed action"
    );
    ensure!(
        *public_key == abstract_public_key(&action.wallet)?
            && tx.sender() == wallet_account(&action.wallet)?
            && action.account == tx.sender(),
        "sender is not the wallet-derived account"
    );
    ensure!(
        action.instance_id.into_bytes() == pins.instance,
        "wrong settlement instance"
    );
    ensure!(
        action.destination_chain_id == u64::from(CHAIN_ID),
        "wrong destination chain"
    );
    ensure!(
        action.asset == AccountAddress::TEN && action.amount > 0,
        "unsupported transfer arguments"
    );
    ensure!(
        action.max_gas == tx.max_gas_amount() && action.gas_price == tx.gas_unit_price(),
        "signed gas terms differ from the transaction"
    );
    Ok(Admitted {
        sender: tx.sender(),
        payer: tx.sender(),
        recipient: action.recipient,
        amount: action.amount,
        wallet_signed: true,
    })
}

fn admit_sponsored(tx: &SignedTransaction) -> Result<Admitted> {
    let payer = match tx.authenticator_ref() {
        TransactionAuthenticator::FeePayer {
            sender: AccountAuthenticator::Ed25519 { .. },
            secondary_signer_addresses,
            secondary_signers,
            fee_payer_signer: AccountAuthenticator::Ed25519 { .. },
            fee_payer_address,
            ..
        } if secondary_signer_addresses.is_empty() && secondary_signers.is_empty() => {
            *fee_payer_address
        }
        _ => bail!("unsupported authenticator"),
    };
    let TransactionPayload::EntryFunction(entry) = tx.payload() else {
        bail!("unsupported payload")
    };
    ensure!(
        entry.module() == &ModuleId::new(AccountAddress::ONE, ident("aptos_account")?)
            && entry.function().as_str() == "transfer"
            && entry.ty_args().is_empty()
            && entry.args().len() == 2,
        "unsupported sponsored entry"
    );
    let recipient: AccountAddress = bcs::from_bytes(&entry.args()[0])?;
    let amount: u64 = bcs::from_bytes(&entry.args()[1])?;
    ensure!(amount > 0, "unsupported transfer arguments");
    Ok(Admitted {
        sender: tx.sender(),
        payer,
        recipient,
        amount,
        wallet_signed: false,
    })
}

fn ident(name: &str) -> Result<move_core_types::identifier::Identifier> {
    move_core_types::identifier::Identifier::new(name)
}

fn parent_sequence(parent: &Parent, address: &AccountAddress) -> Result<u64> {
    let key = StateKey::resource_typed::<AccountResource>(address)?;
    // The profile allows deferred account creation, so an absent account
    // resource is sequence zero.
    Ok(parent
        .values
        .get(&key)
        .map(|value| bcs::from_bytes::<AccountResource>(value.bytes()))
        .transpose()?
        .map_or(0, |account| account.sequence_number()))
}

fn reject_profile_writes(outputs: &[TransactionOutput]) -> Result<()> {
    let fixed = [
        StateKey::on_chain_config::<Features>()?,
        StateKey::on_chain_config::<GasSchedule>()?,
        StateKey::on_chain_config::<GasScheduleV2>()?,
        StateKey::on_chain_config::<CurrentTimeMicroseconds>()?,
        StateKey::on_chain_config::<ChainId>()?,
        StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?,
        StateKey::resource(
            &AccountAddress::ONE,
            &"0x1::account_abstraction::DerivableDispatchableAuthenticator".parse()?,
        )?,
    ];
    for output in outputs {
        for (key, _) in output.write_set().write_op_iter() {
            ensure!(
                !fixed.contains(key),
                "profile, cursor, clock or registry write"
            );
            if let StateKeyInner::AccessPath(path) = key.inner() {
                ensure!(path.try_get_module_id().is_none(), "module write");
            }
        }
    }
    Ok(())
}

/// The parent is this profile and belongs to `instance`: chain 184, the
/// pinned framework, the expected features and the deposit-cursor instance.
fn check_profile(parent: &Parent, instance: &[u8; 32]) -> Result<ChainId> {
    let chain = ChainId::fetch_config(parent).context("missing chain")?;
    ensure!(chain.id() == CHAIN_ID, "wrong chain184");
    ensure!(
        crate::profile::framework_digest(&parent.values)? == FRAMEWORK_DIGEST,
        "not the Ethereum wallet profile framework"
    );
    let features = Features::fetch_config(parent).context("missing features")?;
    ensure!(
        !features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS)
            && features.is_enabled(FeatureFlag::ACCOUNT_ABSTRACTION)
            && features.is_enabled(FeatureFlag::DERIVABLE_ACCOUNT_ABSTRACTION),
        "unexpected profile features"
    );
    let cursor = parent
        .values
        .get(&StateKey::resource(
            &AccountAddress::ONE,
            &"0x1::tao_deposit::Consumed".parse()?,
        )?)
        .context("missing deposit cursor")?;
    let (local, _, _, _): (Vec<u8>, u64, u128, Vec<u8>) = bcs::from_bytes(cursor.bytes())?;
    ensure!(local == instance, "wrong local instance");
    Ok(chain)
}

/// Admit, execute and commit one ordered batch on the wallet profile.
///
/// `mode` and `workers` select the execution path only: a miner runs
/// `ParallelOnly` on several workers and a validator `SequentialOnly` on one,
/// and both must return the same `outputs_bcs`, `outputs_digest` and
/// `final_root`. A discard or retry fails the batch; a kept Move abort is a
/// recorded outcome that still pays its fee.
pub fn execute(
    parent_bytes: &[u8],
    signed_bcs: &[u8],
    pins: &WalletPins,
    mode: Mode,
    workers: usize,
) -> Result<WalletObservation> {
    Ok(run(parent_bytes, signed_bcs, pins, mode, workers)?.0)
}

/// `execute`, also returning the VM outputs and the time spent in the VM.
fn run(
    parent_bytes: &[u8],
    signed_bcs: &[u8],
    pins: &WalletPins,
    mode: Mode,
    workers: usize,
) -> Result<(WalletObservation, Vec<TransactionOutput>, u64)> {
    let mut parent: Parent = bcs::from_bytes(parent_bytes).context("invalid parent")?;
    ensure!(
        parent.tag == PARENT_V1
            && parent.version == pins.parent_version
            && parent.version < u64::MAX
            && bcs::to_bytes(&parent)? == parent_bytes,
        "wrong or noncanonical parent"
    );
    let parent_root = state_commitment(&parent.values)?;
    ensure!(parent_root == pins.parent_root, "parent root mismatch");
    let chain = check_profile(&parent, &pins.instance)?;

    let txns: Vec<SignedTransaction> =
        bcs::from_bytes(signed_bcs).context("invalid signed batch")?;
    ensure!(
        bcs::to_bytes(&txns)? == signed_bcs && !txns.is_empty() && txns.len() <= MAX_BATCH_TXNS,
        "expected a nonempty bounded canonical signed batch"
    );
    let mut next_sequence = BTreeMap::new();
    let mut admitted = Vec::with_capacity(txns.len());
    let mut checked = Vec::with_capacity(txns.len());
    for (index, tx) in txns.iter().enumerate() {
        ensure!(
            tx.chain_id() == chain,
            "transaction {index}: chain mismatch"
        );
        let entry = match tx.authenticator_ref() {
            TransactionAuthenticator::FeePayer { .. } => admit_sponsored(tx),
            _ => admit_wallet(tx, pins),
        }
        .with_context(|| format!("transaction {index}"))?;
        let expected = match next_sequence.get(&entry.sender) {
            Some(sequence) => *sequence,
            None => parent_sequence(&parent, &entry.sender)?,
        };
        ensure!(
            matches!(tx.replay_protector(), ReplayProtector::SequenceNumber(n) if n == expected),
            "transaction {index}: unsupported replay protector or wrong sender sequence"
        );
        next_sequence.insert(
            entry.sender,
            expected.checked_add(1).context("sequence overflow")?,
        );
        checked.push(
            CheckedForExecution::check(tx.clone())
                .with_context(|| format!("transaction {index}: invalid signature"))?,
        );
        admitted.push(entry);
    }

    let executor = AptosExecutor::new(ExecutionSettings {
        concurrency_level: workers,
        max_gas_per_block: u64::try_from(txns.len())?
            .checked_mul(2_000_000)
            .context("block gas cap overflow")?,
    })?;
    let started = Instant::now();
    let outputs = executor.execute_checked(&parent, checked, mode)?;
    let execution_us = u64::try_from(started.elapsed().as_micros())?;
    ensure!(outputs.len() == txns.len(), "VM output count");
    let statuses = outputs
        .iter()
        .map(|output| classify(output.status()))
        .collect::<Result<Vec<_>>>()?;
    reject_profile_writes(&outputs)?;

    let holding = fee_holding();
    let supply_before = supply(&parent)?;
    let mut effects = Vec::with_capacity(txns.len());
    let mut holding_inflow = 0u128;
    for (((tx, output), entry), status) in txns.iter().zip(&outputs).zip(&admitted).zip(&statuses) {
        ensure!(!output.has_new_epoch_event(), "epoch change");
        let fee = output
            .try_extract_fee_statement()?
            .context("missing fee statement")?;
        ensure!(
            fee.gas_used() == output.gas_used() && fee.storage_fee_refund() == 0,
            "unsupported fee statement"
        );
        let fee_rao = fee
            .gas_used()
            .checked_mul(tx.gas_unit_price())
            .context("fee overflow")?;
        let applied = *status == BatchTxStatus::Success;
        // Every touched balance must move by exactly the signed amount and
        // the fee, including when two of the roles are the same account.
        let mut expected: BTreeMap<AccountAddress, i128> = BTreeMap::new();
        *expected.entry(entry.payer).or_default() -= i128::from(fee_rao);
        *expected.entry(holding).or_default() += i128::from(fee_rao);
        if applied {
            *expected.entry(entry.sender).or_default() -= i128::from(entry.amount);
            *expected.entry(entry.recipient).or_default() += i128::from(entry.amount);
        } else {
            expected.entry(entry.sender).or_default();
            expected.entry(entry.recipient).or_default();
        }
        let before = expected
            .keys()
            .map(|address| Ok((*address, balance(&parent, *address)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        apply_outputs(&mut parent.values, std::slice::from_ref(output));
        for (address, delta) in &expected {
            ensure!(
                i128::from(balance(&parent, *address)?) - i128::from(before[address]) == *delta,
                "balance change differs from the signed transfer and fee"
            );
        }
        holding_inflow = holding_inflow
            .checked_add(u128::from(fee_rao))
            .context("fee overflow")?;
        effects.push(TransferEffect {
            sender: entry.sender,
            payer: entry.payer,
            recipient: entry.recipient,
            amount: entry.amount,
            fee_rao,
            applied,
            wallet_signed: entry.wallet_signed,
        });
    }
    ensure!(
        supply(&parent)? == supply_before,
        "transfer changed represented supply"
    );
    ensure!(
        crate::profile::framework_digest(&parent.values)? == FRAMEWORK_DIGEST,
        "framework changed"
    );
    let final_root = state_commitment(&parent.values)?;
    parent.version = parent
        .version
        .checked_add(u64::try_from(outputs.len())?)
        .context("version overflow")?;
    let outputs_bcs = bcs::to_bytes(&outputs)?;
    let observation = WalletObservation {
        parent_root,
        final_root,
        final_version: parent.version,
        outputs_digest: HashValue::sha3_256_of(&outputs_bcs),
        outputs_bcs,
        statuses,
        effects,
        holding_inflow_rao: holding_inflow,
        post_parent: bcs::to_bytes(&parent)?,
    };
    Ok((observation, outputs, execution_us))
}

// ---- Node envelope -------------------------------------------------------
//
// `ranvier-node`'s coordinator, miner and validator exchange a tagged batch
// and commit a `NativeOutput` to the SQLite ledger. The functions below give
// this profile the same three entry points the Ed25519 profiles have
// (`decode_snapshot`, `encode_batch`, `execute_native`), all ending in the
// admission of `execute` above. A ledger selects them by its anchor domain.

/// Batch tag of this profile. `RVABAT01` and `RVRBAT01` batches are refused
/// here, and this tag is refused by `wire::execute_native`.
pub const BATCH_TAG: [u8; 8] = *b"RVWBAT01";
const LEDGER_DOMAIN: &str = "ranvier/chain184-ethereum-wallet-experiment/v1/";

/// The ledger anchor domain of this profile for one settlement instance. The
/// instance pin of a node comes from this operator-configured string, not
/// from the state it is about to check.
pub fn ledger_domain(instance: &[u8; 32]) -> String {
    format!("{LEDGER_DOMAIN}{}", ranvier_core::sha256::hex(instance))
}

/// `Some(instance)` for a wallet-profile anchor domain, `None` for any other
/// profile's domain, and an error for a malformed domain in this namespace.
pub fn ledger_instance(domain: &str) -> Result<Option<[u8; 32]>> {
    let Some(text) = domain.strip_prefix(LEDGER_DOMAIN) else {
        return Ok(None);
    };
    let bytes = ranvier_core::sha256::hex_decode(text).map_err(anyhow::Error::msg)?;
    let instance: [u8; 32] = bytes
        .try_into()
        .ok()
        .context("wallet ledger domain needs a 32-byte instance")?;
    ensure!(
        ledger_domain(&instance) == domain,
        "noncanonical wallet ledger domain"
    );
    Ok(Some(instance))
}

pub fn is_wallet_batch(bytes: &[u8]) -> bool {
    bytes.starts_with(&BATCH_TAG)
}

pub fn encode_batch(
    parent_version: u64,
    parent_root: HashValue,
    txns: &[SignedTransaction],
) -> Result<Vec<u8>> {
    super::encode(
        BATCH_TAG,
        FRAMEWORK_DIGEST,
        parent_version,
        parent_root,
        CHAIN_ID,
        txns,
    )
}

/// The rows a ledger stores for a genesis of this profile. Fails unless the
/// image is this profile's framework on chain 184 for `instance`.
pub fn decode_snapshot(bytes: &[u8], instance: &[u8; 32]) -> Result<SnapshotRows> {
    let parent: Parent = bcs::from_bytes(bytes).context("invalid parent")?;
    ensure!(
        parent.tag == PARENT_V1 && parent.version < u64::MAX && bcs::to_bytes(&parent)? == bytes,
        "invalid native snapshot"
    );
    let chain_id = check_profile(&parent, instance)?.id();
    let root = format!("{:x}", state_commitment(&parent.values)?);
    let entries = parent
        .values
        .into_iter()
        .map(|(key, value)| Ok((bcs::to_bytes(&key)?, bcs::to_bytes(&value)?)))
        .collect::<Result<_>>()?;
    Ok(SnapshotRows {
        test_tao: None,
        version: parent.version,
        chain_id,
        root,
        entries,
    })
}

/// What a miner, a validator and the coordinator each compute for one batch
/// of this profile. The parent is bound by the version and root in the batch
/// envelope; `instance` comes from the node's anchor.
pub fn execute_native(
    parent: &[u8],
    batch_bytes: &[u8],
    instance: &[u8; 32],
    mode: Mode,
    workers: usize,
) -> Result<NativeOutput> {
    execute_native_inner(parent, batch_bytes, instance, None, mode, workers)
}

/// Bind the canonical wallet envelope to the expected head before checking its parent and executing.
pub fn execute_native_for_head(
    parent: &[u8],
    batch_bytes: &[u8],
    instance: &[u8; 32],
    expected: &ExpectedParent<'_>,
    mode: Mode,
    workers: usize,
) -> Result<NativeOutput> {
    execute_native_inner(parent, batch_bytes, instance, Some(expected), mode, workers)
}

fn execute_native_inner(
    parent: &[u8],
    batch_bytes: &[u8],
    instance: &[u8; 32],
    expected: Option<&ExpectedParent<'_>>,
    mode: Mode,
    workers: usize,
) -> Result<NativeOutput> {
    ensure!(is_wallet_batch(batch_bytes), "not a wallet profile batch");
    let batch: super::Batch = bcs::from_bytes(batch_bytes).context("invalid wallet batch")?;
    ensure!(
        batch.tag == BATCH_TAG
            && batch.build_identity == FRAMEWORK_DIGEST
            && batch.chain_id == CHAIN_ID
            && bcs::to_bytes(&batch)? == batch_bytes,
        "wrong or noncanonical wallet batch envelope"
    );
    if let Some(expected) = expected {
        expected.check(batch.parent_version, &batch.parent_root, batch.chain_id)?;
    }
    let txns = batch
        .transactions
        .iter()
        .enumerate()
        .map(|(index, bytes)| -> Result<SignedTransaction> {
            let tx: SignedTransaction = bcs::from_bytes(bytes)
                .with_context(|| format!("transaction {index}: invalid signed bytes"))?;
            ensure!(
                &bcs::to_bytes(&tx)? == bytes,
                "transaction {index}: noncanonical signed bytes"
            );
            Ok(tx)
        })
        .collect::<Result<Vec<_>>>()?;
    let pins = WalletPins {
        parent_version: batch.parent_version,
        parent_root: batch.parent_root,
        instance: *instance,
    };
    let (observation, outputs, execution_us) =
        run(parent, &bcs::to_bytes(&txns)?, &pins, mode, workers)?;
    // `run` fails on a discard or retry, so every output is kept and its
    // writes are the ledger's changes, later writes replacing earlier ones.
    let mut changes = BTreeMap::new();
    for output in &outputs {
        for (key, op) in output.write_set().write_op_iter() {
            changes.insert(
                bcs::to_bytes(key)?,
                op.as_state_value()
                    .as_ref()
                    .map(bcs::to_bytes)
                    .transpose()?,
            );
        }
    }
    Ok(NativeOutput {
        test_tao: None,
        parent_version: batch.parent_version,
        parent_root: format!("{:x}", observation.parent_root),
        chain_id: CHAIN_ID,
        outputs_digest: format!("{:x}", observation.outputs_digest),
        outputs_bcs: observation.outputs_bcs,
        batch_digest: batch_digest(batch_bytes),
        final_root: format!("{:x}", observation.final_root),
        kept: u64::try_from(outputs.len())?,
        execution_us,
        changes,
    })
}
