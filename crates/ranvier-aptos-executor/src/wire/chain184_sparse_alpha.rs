//! SOURCE-ONLY EXPERIMENT: NOT BUILT, TESTED, PROOF-ELIGIBLE OR L1 AUTHORITY.
//! Actual signed VM projection over an authenticated parent witness. The
//! caller must requalify all profile pins and capture all projection reads.
use super::chain83_alpha::{Fee, PaymentState, Supply, TrustedPins};
use super::*;
use crate::authenticated_state::{CumulativeOverlay, WitnessState};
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
pub struct SparseObservation {
    pub parent_root: HashValue,
    pub final_root: HashValue,
    pub final_version: u64,
    pub signed_bcs: Vec<u8>,
    pub outputs_bcs: Vec<u8>,
    pub fees: Vec<Fee>,
    pub payment_states: Vec<PaymentState>,
    /// Exact, ordered Alpha effect rows derived from VM outputs and state.
    pub alpha_effects: Vec<ranvier_core::alpha_effects::PaymentEffect>,
    /// Capability expiry authenticated from the pre-state for each payment.
    pub capability_expirations: Vec<u64>,
    pub tao_supply: Vec<Supply>,
    /// Tracked Alpha total, if its pinned Move supply view returns one.
    pub alpha_total_supply: Vec<Option<u128>>,
    pub payer_balances: Vec<u64>,
    pub holding_balances: Vec<u64>,
}

fn check_replay_sequence(parent: Option<u64>, index: usize, replay: ReplayProtector) -> Result<()> {
    let expected = parent.unwrap_or(0).checked_add(u64::try_from(index)?)
        .context("sender sequence overflow")?;
    ensure!(matches!(replay, ReplayProtector::SequenceNumber(n) if n == expected),
        "unsupported replay protector or wrong sender sequence");
    Ok(())
}

#[cfg(test)]
mod replay_sequence_tests {
    use super::*;
    #[test]
    fn absent_and_present_senders_require_their_expected_sequence() {
        assert!(check_replay_sequence(None, 0, ReplayProtector::SequenceNumber(0)).is_ok());
        assert!(check_replay_sequence(None, 0, ReplayProtector::SequenceNumber(1)).is_err());
        assert!(check_replay_sequence(Some(7), 0, ReplayProtector::SequenceNumber(7)).is_ok());
        assert!(check_replay_sequence(Some(7), 0, ReplayProtector::SequenceNumber(8)).is_err());
        assert!(check_replay_sequence(None, 1, ReplayProtector::SequenceNumber(1)).is_ok());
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
            && cap.min == 0
            && cap.max >= 2,
        "typed grant mismatch"
    );
    Ok(cap)
}
fn view<T: serde::de::DeserializeOwned>(
    state: &impl TStateView<Key = StateKey>,
    module: ModuleId,
    name: &str,
    types: Vec<move_core_types::language_storage::TypeTag>,
    args: Vec<Vec<u8>>,
) -> Result<T> {
    let values = aptos_vm::AptosVM::execute_view_function(
        state,
        module,
        Identifier::new(name)?,
        types,
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("view {name}: {e:?}"))?;
    ensure!(values.len() == 1, "unexpected view result count");
    Ok(bcs::from_bytes(&values[0])?)
}

fn payment_state(
    state: &impl TStateView<Key = StateKey>,
    pins: &TrustedPins,
) -> Result<PaymentState> {
    let values = aptos_vm::AptosVM::execute_view_function(
        state,
        ModuleId::new(pins.owner, Identifier::new("fixture_alpha")?),
        Identifier::new("payment_state")?,
        vec![],
        vec![
            bcs::to_bytes(&pins.owner)?,
            bcs::to_bytes(&pins.agent)?,
            bcs::to_bytes(&pins.provider)?,
        ],
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("payment_state: {e:?}"))?;
    ensure!(values.len() == 6, "payment_state count");
    Ok(PaymentState {
        vault: bcs::from_bytes(&values[0])?,
        grant_remaining: bcs::from_bytes(&values[1])?,
        receipts: bcs::from_bytes(&values[2])?,
        nonce0_used: bcs::from_bytes(&values[3])?,
        nonce1_used: bcs::from_bytes(&values[4])?,
        provider_balance: bcs::from_bytes(&values[5])?,
    })
}

fn supply(state: &impl TStateView<Key = StateKey>) -> Result<Supply> {
    let coin: move_core_types::language_storage::TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let metadata = "0x1::fungible_asset::Metadata".parse()?;
    let module = ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?);
    let total: Option<u128> = view(state, module.clone(), "supply", vec![coin.clone()], vec![])?;
    let coin: Option<u128> = view(state, module, "coin_supply", vec![coin], vec![])?;
    let fungible: Option<u128> = view(
        state,
        ModuleId::new(AccountAddress::ONE, Identifier::new("fungible_asset")?),
        "supply",
        vec![metadata],
        vec![bcs::to_bytes(&AccountAddress::TEN)?],
    )?;
    if let (Some(t), Some(c), Some(f)) = (total, coin, fungible) {
        ensure!(c.checked_add(f) == Some(t), "supply mismatch");
    }
    Ok(Supply {
        total,
        coin,
        fungible,
    })
}

fn alpha_supply(
    state: &impl TStateView<Key = StateKey>,
    owner: AccountAddress,
) -> Result<Option<u128>> {
    let asset = format!("{}::fixture_alpha::Alpha", owner.to_hex_literal()).parse()?;
    view(
        state,
        ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
        "supply",
        vec![asset],
        vec![],
    )
}

fn balance(state: &impl TStateView<Key = StateKey>, address: AccountAddress) -> Result<u64> {
    view(
        state,
        ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
        "balance",
        vec!["0x1::tao_coin::TaoCoin".parse()?],
        vec![bcs::to_bytes(&address)?],
    )
}

pub fn execute(
    witness: &WitnessState,
    signed_bcs: &[u8],
    pins: &TrustedPins,
) -> Result<SparseObservation> {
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
        bcs::to_bytes(&txns)? == signed_bcs && txns.len() == 2,
        "expected two canonical signed transactions"
    );
    let account_key = StateKey::resource_typed::<AccountResource>(&pins.agent)?;
    // The pinned profile permits deferred creation of a sender account. The
    // authenticated absence is distinct from a missing witness opening.
    let parent_sequence = witness.get_state_value(&account_key)?
        .map(|value| bcs::from_bytes::<AccountResource>(value.bytes()).map(|account| account.sequence_number()))
        .transpose()?;
    for (index, tx) in txns.iter().enumerate() {
        check_replay_sequence(parent_sequence, index, tx.replay_protector())?;
        ensure!(
            tx.chain_id() == chain && tx.sender() == pins.agent,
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
                && *fee_payer_address == pins.payer =>
            {
                ()
            }
            _ => bail!("unsupported authenticator"),
        }
        let TransactionPayload::EntryFunction(entry) = tx.payload() else {
            bail!("unsupported payload")
        };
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
            owner == pins.owner && provider == pins.provider && nonce == index as u64 && amount > 0,
            "unsupported payment arguments"
        );
        if index > 0 {
            ensure!(
                txns[0].sequence_number().checked_add(1) == Some(tx.sequence_number()),
                "signed order mismatch"
            );
        }
        tx.verify_signature().context("invalid signature")?;
    }
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let outputs = executor.execute(witness, txns.clone(), Mode::SequentialOnly)?;
    ensure!(outputs.len() == 2, "VM output count");
    ensure!(
        matches!(
            outputs[0].status(),
            TransactionStatus::Keep(ExecutionStatus::Success)
        ),
        "first transaction not successful"
    );
    ensure!(
        matches!(outputs[1].status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort { location, code: 204, .. }) if location == &move_core_types::vm_status::AbortLocation::Module(module_ids[1].clone())),
        "second transaction not expected kept abort"
    );
    let roots = witness.roots_after(&outputs)?;
    let mut state = CumulativeOverlay::new(witness);
    let mut fees = Vec::new();
    let mut alpha_effects = Vec::new();
    let mut capability_expirations = Vec::new();
    let mut payment_states = vec![payment_state(&state, pins)?];
    let mut tao_supply = vec![supply(&state)?];
    let mut alpha_total_supply = vec![alpha_supply(&state, pins.owner)?];
    let mut payer_balances = vec![balance(&state, pins.payer)?];
    let mut holding_balances = vec![balance(&state, pins.fee_holding)?];
    let alpha_type: move_core_types::language_storage::TypeTag =
        format!("{}::fixture_alpha::Alpha", pins.owner.to_hex_literal()).parse()?;
    let alpha_metadata: Option<AccountAddress> = view(
        &state,
        ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
        "paired_metadata",
        vec![alpha_type.clone()],
        vec![],
    )?;
    let alpha_metadata = alpha_metadata.context("Alpha metadata absent")?;
    for (index, (tx, output)) in txns.iter().zip(&outputs).enumerate() {
        let before = typed_grant(&state, pins, &payment_states[index])?;
        capability_expirations.push(before.expiry);
        let event_type: move_core_types::language_storage::TypeTag = format!(
            "{}::payment_vault::PaymentExecuted",
            pins.owner.to_hex_literal()
        )
        .parse()?;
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
        let offset = if index == 0 { 2 } else { 0 };
        ensure!(
            output.events().len() == offset + 3
                && output.events()[offset].type_tag() == &withdraw_event
                && output.events()[offset + 1].type_tag() == &deposit_event
                && output.events()[offset + 2].type_tag() == &fee_event,
            "unsupported fee events"
        );
        if index == 0 {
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
                            alpha_metadata
                        ),
                        amount
                    ),
                "Alpha deposit mismatch"
            );
            ensure!(
                event.id == before.id
                    && event.owner == pins.owner
                    && event.agent == pins.agent
                    && event.nonce == 0
                    && event.recipient == pins.provider
                    && event.amount == amount
                    && event.statement == b"service"
                    && before.spent.checked_add(amount) == Some(event.spent)
                    && before.total.checked_sub(event.spent) == Some(event.remaining),
                "typed payment event mismatch"
            );
        } else {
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
            metadata: alpha_metadata.into_bytes(),
            fixture_module_sha3: *pins.fixture_module_sha3.as_ref(),
            vault_module_sha3: *pins.vault_module_sha3.as_ref(),
            owner: pins.owner.into_bytes(),
            agent: pins.agent.into_bytes(),
            sponsor: pins.payer.into_bytes(),
            payee: pins.provider.into_bytes(),
            sequence: tx.sequence_number(),
            nonce,
            requested,
            paid: if index == 0 { requested } else { 0 },
            grant_id: before.id,
            grant_total: before.total,
            status: index as u8,
            abort_code: if index == 0 { 0 } else { 204 },
            before: state_row(&payment_states[index]),
            after: state_row(&payment_states[index + 1]),
        });
        tao_supply.push(supply(&state)?);
        alpha_total_supply.push(alpha_supply(&state, pins.owner)?);
        payer_balances.push(balance(&state, pins.payer)?);
        holding_balances.push(balance(&state, pins.fee_holding)?);
        // The Alpha vault is Coin-backed: its debit is a state delta, not
        // an FA Withdraw event. The only Alpha FA event is the provider deposit.
        let paid = if index == 0 { requested } else { 0 };
        let before_alpha = &payment_states[index];
        let after_alpha = &payment_states[index + 1];
        ensure!(before_alpha.vault.checked_sub(paid) == Some(after_alpha.vault)
            && before_alpha.provider_balance.checked_add(paid) == Some(after_alpha.provider_balance),
            "per-output Alpha transfer mismatch");
        // Exact event allowlist above leaves one TAO withdraw and one deposit;
        // both were independently matched to the FeeStatement transfer.
        ensure!(withdraw.1 == deposit.1 && u128::from(withdraw.1) == transfer,
            "TAO event conservation mismatch");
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
    let requested: u64 = match txns[0].payload() {
        TransactionPayload::EntryFunction(e) => bcs::from_bytes(&e.args()[3])?,
        _ => unreachable!(),
    };
    let before = &payment_states[0];
    let after = &payment_states[1];
    ensure!(
        !before.nonce0_used
            && before.vault.checked_sub(requested) == Some(after.vault)
            && before.grant_remaining.checked_sub(requested) == Some(after.grant_remaining)
            && before.receipts.checked_add(1) == Some(after.receipts)
            && after.nonce0_used
            && before.nonce1_used == after.nonce1_used
            && before.provider_balance.checked_add(requested) == Some(after.provider_balance),
        "success Alpha effect mismatch"
    );
    ensure!(
        payment_states[1] == payment_states[2],
        "kept abort changed Alpha state"
    );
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
        .checked_add(2)
        .context("version overflow")?;
    Ok(SparseObservation {
        parent_root: witness.root(),
        final_root,
        final_version,
        signed_bcs: signed_bcs.to_vec(),
        outputs_bcs: bcs::to_bytes(&outputs)?,
        fees,
        payment_states,
        alpha_effects,
        capability_expirations,
        tao_supply,
        alpha_total_supply,
        payer_balances,
        holding_balances,
    })
}
