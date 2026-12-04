//! Local chain-83 withdrawal execution reference. Not a proof or settlement admission.
//!
//! The caller supplies independently pinned parent root and boundary. This module
//! verifies state-derived facts but cannot authenticate cumulative prior counters.
use super::{Parent, PARENT_V1};
use crate::{apply_outputs, state_commitment, AptosExecutor, ExecutionSettings};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    account_address::create_resource_address,
    chain_id::ChainId,
    on_chain_config::OnChainConfig,
    state_store::state_key::StateKey,
    transaction::{SignedTransaction, TransactionOutput, TransactionStatus},
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::TypeTag,
};
use ranvier_core::{
    tao_statement::{outbox_root, Digest, Obligation, TaoBoundary},
    Mode,
};

#[derive(serde::Deserialize, PartialEq, Eq)]
struct Consumed {
    instance: Vec<u8>,
    next_index: u64,
    cumulative_rao: u128,
    prefix_digest: Vec<u8>,
}

/// Context must be pinned by the receiving verifier, not supplied as witness authority.
/// Native state can check root, version, supply, deposit prefix and instance, but
/// cannot authenticate the old cumulative fee, escrow and issuance counters.
pub struct ContextPin {
    pub root: Digest,
    pub version: u64,
    pub instance: Digest,
    pub old: TaoBoundary,
    pub epoch: u64,
    pub height: u64,
}

/// Execution observations only; deliberately omits vkey, predecessor, alpha
/// effects, execution-spec identity and fee-policy identity.
pub struct Projection {
    pub pre_root: Digest,
    pub post_root: Digest,
    pub pre_version: u64,
    pub post_version: u64,
    pub signed_input_digest: Digest,
    pub outputs_digest: Digest,
    pub outputs_bcs: Vec<u8>,
    pub new: TaoBoundary,
    pub fee_transfer: u64,
    pub leaves: Vec<Obligation>,
    pub outbox_root: Digest,
    pub post_parent: Vec<u8>,
}
/// A qualified offline envelope and its actual native execution. The identities
/// are local-only and do not identify a deployed verifier or accepted head.
pub struct EnvelopeProjection {
    pub ordered_inputs: Digest,
    pub execution_spec_id: String,
    pub fee_policy_id: String,
    pub execution: Projection,
}

/// Verify the before-state profile and envelope, bind it to an independently
/// pinned root/version, then execute exactly its one signed withdrawal.
/// No caller-supplied transaction bytes are accepted separately from the envelope.
pub fn execute_envelope(
    parent_bytes: &[u8],
    envelope_bytes: &[u8],
    pin: &ContextPin,
) -> Result<EnvelopeProjection> {
    use super::chain83_local::{chain83_local_spec, verify_chain83_local};
    let batch = verify_chain83_local(parent_bytes, envelope_bytes)?;
    ensure!(
        *batch.parent_root().as_ref() == pin.root && batch.parent_version() == pin.version,
        "envelope differs from independently pinned parent"
    );
    let [signed] = batch.transactions() else {
        anyhow::bail!("withdrawal envelope requires exactly one transaction")
    };
    let parent: Parent = bcs::from_bytes(parent_bytes)?;
    let spec = chain83_local_spec(&parent.values)?;
    let execution = execute(parent_bytes, signed, pin)?;
    Ok(EnvelopeProjection {
        ordered_inputs: *batch.digest().as_ref(),
        execution_spec_id: spec.execution_spec_id,
        fee_policy_id: spec.fee_policy_id,
        execution,
    })
}

fn view<T: serde::de::DeserializeOwned>(
    state: &Parent,
    module: &str,
    function: &str,
    types: Vec<TypeTag>,
    args: Vec<Vec<u8>>,
) -> Result<T> {
    let values = aptos_vm::AptosVM::execute_view_function(
        state,
        format!("0x1::{module}").parse()?,
        Identifier::new(function)?,
        types,
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("view {module}::{function}: {e:?}"))?;
    let [value] = values.as_slice() else {
        anyhow::bail!("invalid view result")
    };
    Ok(bcs::from_bytes(value)?)
}
fn supply(state: &Parent) -> Result<u128> {
    let tao: TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let metadata: TypeTag = "0x1::fungible_asset::Metadata".parse()?;
    let total: Option<u128> = view(state, "coin", "supply", vec![tao.clone()], vec![])?;
    let coin: Option<u128> = view(state, "coin", "coin_supply", vec![tao], vec![])?;
    let fa: Option<u128> = view(
        state,
        "fungible_asset",
        "supply",
        vec![metadata],
        vec![bcs::to_bytes(&AccountAddress::TEN)?],
    )?;
    let total = total.context("untracked total")?;
    ensure!(
        coin.context("untracked coin")?
            .checked_add(fa.context("untracked FA")?)
            == Some(total),
        "supply branches mismatch"
    );
    Ok(total)
}
fn balance(state: &Parent, address: AccountAddress) -> Result<u64> {
    view(
        state,
        "coin",
        "balance",
        vec!["0x1::tao_coin::TaoCoin".parse()?],
        vec![bcs::to_bytes(&address)?],
    )
}
fn consumed(state: &Parent) -> Result<Consumed> {
    let key = StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?;
    Ok(bcs::from_bytes(
        state
            .values
            .get(&key)
            .context("missing consumed deposit state")?
            .bytes(),
    )?)
}
/// Execute exactly one direct signed fee-payer withdrawal. The hard pin is the
/// private chain-83 qualification framework, not a deployed execution policy.
pub fn execute(parent_bytes: &[u8], tx_bytes: &[u8], pin: &ContextPin) -> Result<Projection> {
    use aptos_types::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};
    let mut parent: Parent = bcs::from_bytes(parent_bytes)?;
    ensure!(
        parent.tag == PARENT_V1 && bcs::to_bytes(&parent)? == parent_bytes,
        "noncanonical parent"
    );
    let pre_root = state_commitment(&parent.values)?;
    ensure!(
        *pre_root.as_ref() == pin.root && parent.version == pin.version,
        "wrong parent context"
    );
    ensure!(
        ChainId::fetch_config(&parent)
            .context("missing chain")?
            .id()
            == 83,
        "wrong chain"
    );
    ensure!(
        crate::profile::framework_digest(&parent.values)?
            == "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf",
        "unqualified framework"
    );
    let c = consumed(&parent)?;
    ensure!(
        c.instance == pin.instance
            && c.next_index == pin.old.deposits_count
            && c.cumulative_rao == pin.old.deposits_cumulative
            && c.prefix_digest == pin.old.deposits_digest,
        "deposit context mismatch"
    );
    let supply0 = supply(&parent)?;
    ensure!(supply0 == pin.old.supply, "old supply mismatch");
    let tx: SignedTransaction = bcs::from_bytes(tx_bytes)?;
    ensure!(
        bcs::to_bytes(&tx)? == tx_bytes && tx.chain_id().id() == 83,
        "wrong signed transaction"
    );
    let sponsor = match tx.authenticator_ref() {
        TransactionAuthenticator::FeePayer {
            sender: AccountAuthenticator::Ed25519 { .. },
            secondary_signer_addresses,
            secondary_signers,
            fee_payer_address,
            fee_payer_signer: AccountAuthenticator::Ed25519 { .. },
            ..
        } if secondary_signer_addresses.is_empty() && secondary_signers.is_empty() => {
            *fee_payer_address
        }
        _ => anyhow::bail!("unsupported authenticator"),
    };
    let holder = create_resource_address(AccountAddress::ONE, b"ranvier fee holding");
    ensure!(sponsor != holder, "sponsor is fee holder");
    let sponsor0 = balance(&parent, sponsor)?;
    let holder0 = balance(&parent, holder)?;
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let outputs: Vec<TransactionOutput> =
        vm.execute(&parent, vec![tx.clone()], Mode::SequentialOnly)?;
    let [output] = outputs.as_slice() else {
        anyhow::bail!("incorrect output count")
    };
    ensure!(
        matches!(output.status(), TransactionStatus::Keep(_)) && !output.has_new_epoch_event(),
        "unsupported status"
    );
    let fee = output.try_extract_fee_statement()?.context("missing fee")?;
    ensure!(fee.gas_used() == output.gas_used(), "gas mismatch");
    // Refund attribution requires authenticated storage-principal accounting,
    // which this withdrawal-only adapter does not derive.
    ensure!(
        fee.storage_fee_refund() == 0,
        "storage refunds require escrow accounting"
    );
    let net = fee
        .gas_used()
        .checked_mul(tx.gas_unit_price())
        .and_then(|x| x.checked_sub(fee.storage_fee_refund()))
        .context("fee arithmetic")?;
    apply_outputs(&mut parent.values, &outputs);
    ensure!(
        crate::profile::framework_digest(&parent.values)?
            == "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf",
        "framework changed"
    );
    ensure!(consumed(&parent)? == c, "deposit cursor changed");
    let supply1 = supply(&parent)?;
    ensure!(
        sponsor0.checked_sub(balance(&parent, sponsor)?) == Some(net)
            && balance(&parent, holder)?.checked_sub(holder0) == Some(net),
        "fee transfer mismatch"
    );
    let mut outbox =
        crate::withdrawal_effects::WithdrawalOutbox::new(pin.instance, pin.epoch, pin.height);
    outbox.observe(&tx, output, supply0, supply1)?;
    let leaves = outbox.leaves().to_vec();
    let mut new = pin.old;
    new.supply = supply1;
    let issued = leaves
        .iter()
        .try_fold(0u128, |sum, l| sum.checked_add(u128::from(l.amount)))
        .context("issue overflow")?;
    new.issued_withdrawals = new
        .issued_withdrawals
        .checked_add(issued)
        .context("issue overflow")?;
    new.fee_account_transferred = new
        .fee_account_transferred
        .checked_add(u128::from(net))
        .context("fee counter overflow")?;
    let post_root = state_commitment(&parent.values)?;
    let pre_version = parent.version;
    parent.version = parent.version.checked_add(1).context("version overflow")?;
    let outputs_bcs = bcs::to_bytes(&outputs)?;
    Ok(Projection {
        pre_root: *pre_root.as_ref(),
        post_root: *post_root.as_ref(),
        pre_version,
        post_version: parent.version,
        signed_input_digest: *HashValue::sha3_256_of(tx_bytes).as_ref(),
        outputs_digest: *HashValue::sha3_256_of(&outputs_bcs).as_ref(),
        outputs_bcs,
        new,
        fee_transfer: net,
        outbox_root: outbox_root(&leaves).context("invalid outbox")?,
        leaves,
        post_parent: bcs::to_bytes(&parent)?,
    })
}
